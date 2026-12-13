"""
EPSS Enrichment

Enriches findings with CVE IDs with EPSS (Exploit Prediction Scoring System) data
from the FIRST API.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from vulcan.models import EPSSConfig, Finding
from vulcan.util.logging import get_logger
from vulcan.util.subprocess import run_command_sync

logger = get_logger(__name__)


class EPSSCache:
    """File-based cache for EPSS scores."""

    def __init__(self, cache_path: Path, max_age_days: int = 30):
        self.cache_path = cache_path
        self.max_age_seconds = max_age_days * 24 * 3600
        self._cache: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        """Load cache from disk."""
        if self.cache_path.exists():
            try:
                with open(self.cache_path) as f:
                    data = json.load(f)
                    self._cache = data.get("epss", {})
                    # Check cache age
                    cached_time = data.get("timestamp", 0)
                    if time.time() - cached_time > self.max_age_seconds:
                        logger.info("EPSS cache expired, will refresh")
                        self._cache = {}
            except Exception as e:
                logger.warning(f"Failed to load EPSS cache: {e}")
                self._cache = {}

    def save(self) -> None:
        """Save cache to disk."""
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "timestamp": time.time(),
            "epss": self._cache,
        }
        with open(self.cache_path, "w") as f:
            json.dump(data, f)

    def get(self, cve_id: str) -> dict | None:
        """Get cached EPSS data for a CVE."""
        return self._cache.get(cve_id.upper())

    def set(self, cve_id: str, epss: float, percentile: float | None = None) -> None:
        """Store EPSS data for a CVE."""
        self._cache[cve_id.upper()] = {
            "epss": epss,
            "percentile": percentile,
            "cached_at": time.time(),
        }


async def fetch_epss_batch(
    cve_ids: list[str],
    config: EPSSConfig,
) -> dict[str, dict]:
    """
    Fetch EPSS scores for a batch of CVEs from FIRST API.

    Args:
        cve_ids: List of CVE IDs (e.g., ["CVE-2023-1234", "CVE-2023-5678"])
        config: EPSSConfig with API settings

    Returns:
        Dict mapping CVE ID -> {"epss": float, "percentile": float}
    """
    if not cve_ids:
        return {}

    # Filter valid CVE IDs
    valid_cves = [cve for cve in cve_ids if cve and cve.upper().startswith("CVE-")]

    if not valid_cves:
        return {}

    # Batch into chunks of batch_size
    results = {}
    batch_size = config.batch_size

    for i in range(0, len(valid_cves), batch_size):
        batch = valid_cves[i:i + batch_size]
        cve_param = ",".join(batch)

        try:
            async with httpx.AsyncClient(timeout=config.timeout_seconds) as client:
                response = await client.get(
                    config.api_url,
                    params={"cve": cve_param},
                )
                response.raise_for_status()
                data = response.json()

                for item in data.get("data", []):
                    cve = item.get("cve", "").upper()
                    epss = item.get("epss")
                    percentile = item.get("percentile")
                    if cve and epss is not None:
                        results[cve] = {
                            "epss": float(epss),
                            "percentile": float(percentile) if percentile is not None else None,
                        }

        except Exception as e:
            logger.warning(f"EPSS API call failed for batch: {e}")
            # Continue with other batches

    return results


def enrich_findings_with_epss(
    findings: list[Finding],
    config: EPSSConfig,
    cache: EPSSCache | None = None,
) -> list[Finding]:
    """
    Enrich findings with EPSS scores.

    For each finding with CVE IDs, fetch EPSS data and attach to finding.
    Uses cache to avoid repeated API calls.

    Args:
        findings: List of findings to enrich
        config: EPSS configuration
        cache: Optional EPSSCache instance

    Returns:
        Enriched findings (modified in place, also returned)
    """
    if not config.enabled:
        return findings

    # Collect unique CVEs from findings
    cve_ids = set()
    cve_to_findings: dict[str, list[Finding]] = {}

    for finding in findings:
        for cve in finding.cve_ids:
            cve_upper = cve.upper()
            cve_ids.add(cve_upper)
            if cve_upper not in cve_to_findings:
                cve_to_findings[cve_upper] = []
            cve_to_findings[cve_upper].append(finding)

    if not cve_ids:
        return findings

    # Initialize cache if not provided
    if cache is None:
        cache = EPSSCache(config.cache_path)

    # Check cache first
    to_fetch = []
    for cve in cve_ids:
        cached = cache.get(cve)
        if cached:
            # Apply cached data to findings
            for finding in cve_to_findings[cve]:
                finding.epss = cached.get("epss")
                finding.epss_percentile = cached.get("percentile")
        else:
            to_fetch.append(cve)

    # Fetch missing from API
    if to_fetch:
        logger.info(f"Fetching EPSS for {len(to_fetch)} CVEs")
        # This would be async in real implementation
        # For sync wrapper, we'll use a simple sync call
        epss_data = fetch_epss_sync(to_fetch, config)

        for cve, data in epss_data.items():
            cache.set(cve, data["epss"], data.get("percentile"))
            for finding in cve_to_findings[cve]:
                finding.epss = data.get("epss")
                finding.epss_percentile = data.get("percentile")

        # Save cache
        cache.save()

    # Mark findings where EPSS was unavailable
    for finding in findings:
        if finding.cve_ids and finding.epss is None:
            finding.add_status("epss_unavailable")

    return findings


def fetch_epss_sync(cve_ids: list[str], config: EPSSConfig) -> dict[str, dict]:
    """
    Synchronous EPSS fetch for use in non-async contexts.

    Note: In production, use the async version for better performance.
    """
    results = {}
    batch_size = config.batch_size

    for i in range(0, len(cve_ids), batch_size):
        batch = cve_ids[i:i + batch_size]
        cve_param = ",".join(batch)

        try:
            result = run_command_sync(
                ["curl", "-s", f"{config.api_url}?cve={cve_param}"],
                timeout=config.timeout_seconds,
            )
            if result.returncode == 0:
                data = json.loads(result.stdout)
                for item in data.get("data", []):
                    cve = item.get("cve", "").upper()
                    epss = item.get("epss")
                    percentile = item.get("percentile")
                    if cve and epss is not None:
                        results[cve] = {
                            "epss": float(epss),
                            "percentile": float(percentile) if percentile is not None else None,
                        }
        except Exception as e:
            logger.warning(f"EPSS sync fetch failed: {e}")

    return results


# Async version for pipeline
async def enrich_epss_async(
    findings: list[Finding],
    config: EPSSConfig,
    cache_path: Path | None = None,
) -> list[Finding]:
    """Async version of EPSS enrichment for pipeline."""
    if not config.enabled:
        return findings

    cache = EPSSCache(cache_path or Path(config.cache_path))

    # Collect CVEs
    cve_ids = set()
    cve_to_findings: dict[str, list[Finding]] = {}

    for finding in findings:
        for cve in finding.cve_ids:
            cve_upper = cve.upper()
            cve_ids.add(cve_upper)
            if cve_upper not in cve_to_findings:
                cve_to_findings[cve_upper] = []
            cve_to_findings[cve_upper].append(finding)

    if not cve_ids:
        return findings

    # Check cache
    to_fetch = []
    for cve in cve_ids:
        cached = cache.get(cve)
        if cached:
            for finding in cve_to_findings[cve]:
                finding.epss = cached.get("epss")
                finding.epss_percentile = cached.get("percentile")
        else:
            to_fetch.append(cve)

    # Fetch missing
    if to_fetch:
        epss_data = await fetch_epss_batch(to_fetch, config)
        for cve, data in epss_data.items():
            cache.set(cve, data["epss"], data.get("percentile"))
            for finding in cve_to_findings[cve]:
                finding.epss = data.get("epss")
                finding.epss_percentile = data.get("percentile")

        cache.save()

    # Mark unavailable
    for finding in findings:
        if finding.cve_ids and finding.epss is None:
            finding.add_status("epss_unavailable")

    return findings

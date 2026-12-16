"""
SonarCloud SAST Adapter

Runs sonar-scanner and fetches results via SonarCloud Web API.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import httpx

from vulcan.models import (
    Finding,
    FindingCategory,
    SourceTool,
    normalize_severity,
)
from vulcan.util.logging import get_logger
from vulcan.util.redact import redact_finding_raw
from vulcan.util.subprocess import SubprocessResult, run_command_sync

logger = get_logger(__name__)


class SonarCloudClient:
    """Client for SonarCloud Web API."""

    def __init__(
        self,
        token: str,
        organization: str,
        project_key: str,
        host_url: str = "https://sonarcloud.io",
        timeout: int = 600,
    ):
        self.token = token
        self.organization = organization
        self.project_key = project_key
        self.host_url = host_url.rstrip("/")
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None
        self._rule_cache: dict[str, dict] = {}

    async def __aenter__(self):
        self._client = httpx.AsyncClient(
            auth=(self.token, ""),
            timeout=httpx.Timeout(self.timeout),
            base_url=self.host_url,
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._client:
            await self._client.aclose()

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    async def _request(self, method: str, endpoint: str, **kwargs) -> httpx.Response:
        if not self._client:
            raise RuntimeError("Client not initialized. Use async context manager.")
        url = f"{self.host_url}{endpoint}"
        response = await self._client.request(method, url, headers=self._headers(), **kwargs)
        response.raise_for_status()
        return response

    async def wait_for_ce_task(self, ce_task_id: str, poll_interval: int = 10) -> dict[str, Any]:
        """Poll CE task until completion."""
        while True:
            response = await self._request("GET", f"/api/ce/task?id={ce_task_id}")
            data = response.json()
            task = data.get("task", {})
            status = task.get("status")

            if status == "SUCCESS":
                return task
            elif status in ("FAILED", "CANCELED"):
                raise RuntimeError(f"SonarCloud analysis failed: {task.get('errorMessage', 'Unknown error')}")

            logger.debug(f"CE task {ce_task_id} status: {status}, waiting...")
            await asyncio.sleep(poll_interval)

    async def fetch_issues(self, branch: str = None, pull_request: str = None) -> list[dict]:
        """Fetch issues (vulnerabilities, bugs, code smells) with pagination."""
        all_issues = []
        page = 1
        page_size = 500

        while True:
            params = {
                "componentKeys": self.project_key,
                "types": "VULNERABILITY",
                "resolved": "false",
                "ps": page_size,
                "p": page,
            }

            if branch:
                params["branch"] = branch
            if pull_request:
                params["pullRequest"] = pull_request

            response = await self._request("GET", "/api/issues/search", params=params)
            data = response.json()

            issues = data.get("issues", [])
            all_issues.extend(issues)

            if len(issues) < page_size:
                break

            page += 1

        return all_issues

    async def fetch_hotspots(self) -> list[dict]:
        """Fetch security hotspots with pagination."""
        all_hotspots = []
        page = 1
        page_size = 500

        while True:
            params = {
                "projectKey": self.project_key,
                "status": "TO_REVIEW",
                "ps": page_size,
                "p": page,
            }

            response = await self._request("GET", "/api/hotspots/search", params=params)
            data = response.json()

            hotspots = data.get("hotspots", [])
            all_hotspots.extend(hotspots)

            if len(hotspots) < page_size:
                break

            page += 1

        return all_hotspots

    async def get_rule(self, rule_key: str) -> dict:
        """Get rule details (cached)."""
        if rule_key not in self._rule_cache:
            try:
                endpoint = f"/api/rules/show?key={rule_key}"
                if self.organization:
                    endpoint += f"&organization={self.organization}"
                response = await self._request("GET", endpoint)
                self._rule_cache[rule_key] = response.json().get("rule", {})
            except Exception as e:
                logger.warning(f"Failed to fetch Sonar rule {rule_key}: {e}")
                self._rule_cache[rule_key] = {}
        return self._rule_cache[rule_key]


import asyncio  # Moved to top in final version


def run_sonar_scanner(
    workspace: Path,
    token: str,
    organization: str,
    project_key: str,
    host_url: str = "https://sonarcloud.io",
    timeout: int = 600,
) -> SubprocessResult:
    """
    Run sonar-scanner on the workspace.

    Args:
        workspace: Path to source code
        token: SonarCloud token
        organization: SonarCloud organization
        project_key: SonarCloud project key
        host_url: SonarCloud host URL
        timeout: Timeout in seconds

    Returns:
        SubprocessResult with scanner output
    """
    cmd = [
        "sonar-scanner",
        "-Dsonar.host.url=" + host_url,
        "-Dsonar.token=" + token,
        "-Dsonar.organization=" + organization,
        "-Dsonar.projectKey=" + project_key,
        "-Dsonar.sources=.",
        "-Dsonar.working.directory=/tmp/.scannerwork",
        "-Dsonar.qualitygate.wait=false",
    ]

    logger.info("Running SonarScanner", project_key=project_key)
    return run_command_sync(cmd, cwd=workspace, timeout=timeout, check=False)


def parse_ce_task_output(scanner_output: str) -> str | None:
    """Extract CE task ID from sonar-scanner output."""
    match = re.search(r"Task ID:\s*([a-zA-Z0-9_-]+)", scanner_output)
    if match:
        return match.group(1)

    match = re.search(r"api/ce/task\?id=([a-zA-Z0-9_-]+)", scanner_output)
    if match:
        return match.group(1)

    return None


async def fetch_sonar_results(
    client: SonarCloudClient,
    branch: str = None,
    pull_request: str = None,
) -> tuple[list[dict], list[dict]]:
    """
    Fetch both issues and hotspots from SonarCloud.

    Returns:
        Tuple of (issues, hotspots)
    """
    issues, hotspots = await asyncio.gather(
        client.fetch_issues(branch=branch, pull_request=pull_request),
        client.fetch_hotspots(),
    )
    return issues, hotspots


def normalize_sonar_issue(raw: dict[str, Any], rule_cache: dict[str, dict]) -> Finding:
    """Normalize a SonarCloud issue to unified Finding schema."""
    rule_key = raw.get("rule", "")
    component = raw.get("component", "")  # Format: project:path/to/file.py
    file_path = component.split(":", 1)[-1] if ":" in component else component

    # Extract line info
    line_start = raw.get("line")
    text_range = raw.get("textRange", {})
    if not line_start and text_range:
        line_start = text_range.get("startLine")
        line_end = text_range.get("endLine")
    else:
        line_end = raw.get("endLine", line_start)

    # Severity
    raw_severity = raw.get("severity", "INFO")
    if "impacts" in raw and raw["impacts"]:
        # Use highest severity impact, but only if higher than main severity
        severities = [i.get("severity", "INFO") for i in raw["impacts"]]
        severity_order = {"BLOCKER": 5, "CRITICAL": 4, "MAJOR": 3, "MINOR": 2, "INFO": 1}
        impact_severity = max(severities, key=lambda s: severity_order.get(s, 0))
        if severity_order.get(impact_severity, 0) > severity_order.get(raw_severity, 0):
            raw_severity = impact_severity

    # CWE from rule
    rule = rule_cache.get(rule_key, {})
    cwe_ids = []
    if "tags" in rule:
        cwe_ids = []
        for t in rule["tags"]:
            if t.startswith("cwe:"):
                cwe_ids.append(t[4:])
            elif t.startswith("cwe-"):
                parts = t.split("-", 1)
                if len(parts) > 1 and parts[1].isdigit():
                    cwe_ids.append(parts[1])
    elif "cwe" in rule:
        cwe_ids = [str(rule["cwe"])]

    # Generate stable ID
    finding_id = Finding.generate_id(
        source_tool=SourceTool.SONARCLOUD,
        rule_id_or_cve=rule_key,
        file=file_path,
        line=line_start,
        package=None,
    )

    return Finding(
        id=finding_id,
        source_tool=SourceTool.SONARCLOUD,
        category=FindingCategory.CODE,
        title=raw.get("message", rule_key),
        description=raw.get("message", ""),
        rule_id=rule_key,
        cve_ids=[],
        cwe_ids=cwe_ids,
        file=file_path if file_path else None,
        line_start=line_start,
        line_end=line_end,
        language=raw.get("lang") or raw.get("language"),
        package=None,
        raw_severity=raw_severity,
        severity=normalize_severity(SourceTool.SONARCLOUD, raw_severity),
        cvss=None,
        epss=None,
        epss_percentile=None,
        raw=redact_finding_raw(raw),
    )


def normalize_sonar_hotspot(raw: dict[str, Any], rule_cache: dict[str, dict]) -> Finding:
    """Normalize a SonarCloud hotspot to unified Finding schema."""
    rule_key = raw.get("ruleKey", "")
    component = raw.get("component", "")
    file_path = component.split(":", 1)[-1] if ":" in component else component

    # Line info
    line_start = raw.get("line")
    line_end = raw.get("line")  # Hotspots typically single line

    # Severity from vulnerabilityProbability
    prob = raw.get("vulnerabilityProbability", "LOW")
    raw_severity = {"HIGH": "CRITICAL", "MEDIUM": "MAJOR", "LOW": "MINOR"}.get(prob, "MINOR")

    # CWE from rule
    rule = rule_cache.get(rule_key, {})
    cwe_ids = []
    if "tags" in rule:
        cwe_ids = []
        for t in rule["tags"]:
            if t.startswith("cwe:"):
                cwe_ids.append(t[4:])
            elif t.startswith("cwe-"):
                parts = t.split("-", 1)
                if len(parts) > 1 and parts[1].isdigit():
                    cwe_ids.append(parts[1])

    finding_id = Finding.generate_id(
        source_tool=SourceTool.SONARCLOUD,
        rule_id_or_cve=rule_key,
        file=file_path,
        line=line_start,
        package=None,
    )

    return Finding(
        id=finding_id,
        source_tool=SourceTool.SONARCLOUD,
        category=FindingCategory.CODE,
        title=f"Hotspot: {raw.get('message', rule_key)}",
        description=raw.get("message", ""),
        rule_id=rule_key,
        cve_ids=[],
        cwe_ids=cwe_ids,
        file=file_path if file_path else None,
        line_start=line_start,
        line_end=line_end,
        language=raw.get("language"),
        package=None,
        raw_severity=raw_severity,
        severity=normalize_severity(SourceTool.SONARCLOUD, raw_severity),
        cvss=None,
        epss=None,
        epss_percentile=None,
        raw=redact_finding_raw(raw),
    )


def dedupe_sonar_findings(findings: list[Finding]) -> list[Finding]:
    """
    Deduplicate SonarCloud findings.

    Merge identical (rule, file, line) from issues+hotspots.
    """
    seen = {}
    deduped = []

    for finding in findings:
        key = (
            finding.source_tool,
            finding.category,
            finding.rule_id,
            finding.file,
            finding.line_start,
        )

        if key not in seen:
            seen[key] = finding
            deduped.append(finding)
        else:
            # Merge - keep the one with higher severity
            existing = seen[key]
            if finding.severity > existing.severity:
                seen[key] = finding
                # Replace in deduped list
                idx = deduped.index(existing)
                deduped[idx] = finding

    logger.info(f"Deduplicated {len(findings)} Sonar findings to {len(deduped)}")
    return deduped


async def run_sonar_scan(
    workspace: Path,
    output_dir: Path,
    config: Any,
) -> list[Finding]:
    """
    Run complete SonarCloud scan pipeline.

    Args:
        workspace: Path to source code
        output_dir: Output directory for intermediate files
        config: VulcanConfig object

    Returns:
        List of normalized, deduplicated Finding objects
    """
    work_dir = output_dir / "work"
    work_dir.mkdir(parents=True, exist_ok=True)

    # Check for required credentials
    token = getattr(config, 'sonar_token', None)
    organization = getattr(config, 'sonar_organization', None)
    project_key = getattr(config, 'sonar_project_key', None)
    host_url = getattr(config, 'sonar_host_url', "https://sonarcloud.io")

    if not token or not organization or not project_key:
        logger.warning("SonarCloud credentials not configured, skipping SAST scan")
        return []

    # Run sonar-scanner
    result = run_sonar_scanner(
        workspace=workspace,
        token=token,
        organization=organization,
        project_key=project_key,
        host_url=host_url,
    )

    skip_ce_wait = False
    if result.returncode != 0:
        if "Automatic Analysis is enabled" in (result.stderr or "") or "Automatic Analysis is enabled" in (result.stdout or ""):
            logger.warning("SonarCloud Automatic Analysis is enabled; fetching existing issues/hotspots via API")
        else:
            logger.error("SonarScanner failed; falling back to existing SonarCloud API results", stderr=result.stderr)
        skip_ce_wait = True

    ce_task_id = None
    if not skip_ce_wait:
        # Extract CE task ID
        ce_task_id = parse_ce_task_output(result.stdout)

        if not ce_task_id:
            for report_task in (Path("/tmp/.scannerwork/report-task.txt"), workspace / ".scannerwork" / "report-task.txt"):
                if report_task.exists():
                    content = report_task.read_text()
                    match = re.search(r"ceTaskId=([a-zA-Z0-9_-]+)", content)
                    if match:
                        ce_task_id = match.group(1)
                        break

        if not ce_task_id:
            logger.error("Could not extract CE task ID from SonarScanner output")
            return []

    # Wait for analysis and fetch results
    async with SonarCloudClient(
        token=token,
        organization=organization,
        project_key=project_key,
        host_url=host_url,
    ) as client:
        try:
            if not skip_ce_wait and ce_task_id:
                task = await client.wait_for_ce_task(ce_task_id)
                analysis_id = task.get("analysisId")

                if not analysis_id:
                    logger.error("No analysis ID in CE task result")
                    return []

            # Fetch issues and hotspots
            issues, hotspots = await fetch_sonar_results(client)

            # Build rule cache
            rule_cache = {}
            for issue in issues:
                rule_key = issue.get("rule")
                if rule_key and rule_key not in rule_cache:
                    rule_cache[rule_key] = await client.get_rule(rule_key)

            for hotspot in hotspots:
                rule_key = hotspot.get("ruleKey")
                if rule_key and rule_key not in rule_cache:
                    rule_cache[rule_key] = await client.get_rule(rule_key)

            # Normalize
            normalized_issues = [normalize_sonar_issue(i, rule_cache) for i in issues]
            normalized_hotspots = [normalize_sonar_hotspot(h, rule_cache) for h in hotspots]

            all_findings = normalized_issues + normalized_hotspots
            deduped = dedupe_sonar_findings(all_findings)

            logger.info(f"SonarCloud produced {len(deduped)} findings after normalization and dedup")
            return deduped

        except Exception as e:
            logger.error(f"SonarCloud analysis failed: {e}")
            return []


# Sync wrapper for pipeline
def run_sonar_scan_sync(
    workspace: Path,
    output_dir: Path,
    config: Any,
) -> list[Finding]:
    """Synchronous wrapper for SonarCloud scan."""
    return asyncio.run(run_sonar_scan(workspace, output_dir, config))

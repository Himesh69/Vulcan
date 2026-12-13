"""
Trivy SCA Adapter

Runs Trivy scanner and parses JSON output into unified Finding objects.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vulcan.models import (
    Finding,
    FindingCategory,
    PackageRef,
    SourceTool,
    normalize_severity,
)
from vulcan.util.logging import get_logger
from vulcan.util.redact import redact_finding_raw
from vulcan.util.subprocess import SubprocessResult, run_command_sync

logger = get_logger(__name__)


def run_trivy(
    workspace: Path,
    output_path: Path,
    exclude_paths: list[str] = None,
    timeout: int = 600,
) -> SubprocessResult:
    """
    Run Trivy filesystem scan.

    Args:
        workspace: Path to scan (mounted at /workspace in container)
        output_path: Path to write Trivy JSON output
        exclude_paths: List of paths to exclude
        timeout: Timeout in seconds

    Returns:
        SubprocessResult with Trivy output
    """
    # Build exclude args
    exclude_args = []
    if exclude_paths:
        for path in exclude_paths:
            exclude_args.extend(["--skip-dirs", path])

    cmd = [
        "trivy",
        "fs",
        "--scanners", "vuln,secret",
        "--format", "json",
        "--output", str(output_path),
        *exclude_args,
        str(workspace),
    ]

    logger.info("Running Trivy scan", workspace=str(workspace), output=str(output_path))
    return run_command_sync(cmd, timeout=timeout, check=False)


def parse_trivy_json(json_path: Path) -> dict[str, Any]:
    """Parse Trivy JSON output file."""
    with open(json_path) as f:
        return json.load(f)


def extract_trivy_findings(trivy_data: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Extract findings from Trivy JSON structure.

    Trivy output structure:
    {
        "Results": [
            {
                "Target": "requirements.txt",
                "Type": "pip",
                "Vulnerabilities": [...],
                "Secrets": [...]
            }
        ]
    }
    """
    findings = []

    for result in trivy_data.get("Results", []):
        target = result.get("Target", "")
        target_type = result.get("Type", "")

        # Process vulnerabilities
        for vuln in result.get("Vulnerabilities", []):
            vuln["_target"] = target
            vuln["_target_type"] = target_type
            vuln["_finding_type"] = "vulnerability"
            findings.append(vuln)

        # Process secrets
        for secret in result.get("Secrets", []):
            secret["_target"] = target
            secret["_target_type"] = target_type
            secret["_finding_type"] = "secret"
            findings.append(secret)

    return findings


def normalize_trivy_finding(raw: dict[str, Any]) -> Finding:
    """
    Normalize a single Trivy finding to unified Finding schema.

    Args:
        raw: Raw Trivy vulnerability or secret object

    Returns:
        Normalized Finding object
    """
    finding_type = raw.get("_finding_type", "vulnerability")
    target = raw.get("_target", "")
    target_type = raw.get("_target_type", "")

    if finding_type == "secret":
        return _normalize_trivy_secret(raw, target)
    else:
        return _normalize_trivy_vulnerability(raw, target, target_type)


def _normalize_trivy_vulnerability(raw: dict[str, Any], target: str, target_type: str) -> Finding:
    """Normalize Trivy vulnerability finding."""
    vuln_id = raw.get("VulnerabilityID", "")
    pkg_name = raw.get("PkgName", "")
    installed_version = raw.get("InstalledVersion", "")
    fixed_version = raw.get("FixedVersion", "")
    raw_severity = raw.get("Severity", "UNKNOWN")
    cvss = raw.get("CVSS", {}).get("nvd", {}).get("V3Score") if raw.get("CVSS") else None

    # If no NVD V3, try vendor
    if cvss is None and raw.get("CVSS"):
        for vendor_data in raw["CVSS"].values():
            if isinstance(vendor_data, dict) and "V3Score" in vendor_data:
                cvss = vendor_data["V3Score"]
                break

    # CWE IDs
    cwe_ids = raw.get("CWEIDs", []) or raw.get("CweIDs", [])

    # Package reference
    package = None
    if pkg_name:
        package = PackageRef(
            name=pkg_name,
            version=installed_version,
            fixed_version=fixed_version if fixed_version else None,
            ecosystem="pypi" if target_type in ("pip", "poetry", "pipenv") else "unknown",
        )

    # Generate stable ID
    finding_id = Finding.generate_id(
        source_tool=SourceTool.TRIVY,
        rule_id_or_cve=vuln_id,
        file=target,
        line=None,
        package=package,
    )

    return Finding(
        id=finding_id,
        source_tool=SourceTool.TRIVY,
        category=FindingCategory.DEPENDENCY,
        title=raw.get("Title", vuln_id),
        description=raw.get("Description", ""),
        rule_id=vuln_id,
        cve_ids=[vuln_id] if vuln_id else [],
        cwe_ids=cwe_ids,
        file=target if target else None,
        line_start=None,
        line_end=None,
        language=None,
        package=package,
        raw_severity=raw_severity,
        severity=normalize_severity(SourceTool.TRIVY, raw_severity),
        cvss=cvss,
        epss=None,
        epss_percentile=None,
        raw=redact_finding_raw(raw),
    )


def _normalize_trivy_secret(raw: dict[str, Any], target: str) -> Finding:
    """Normalize Trivy secret finding."""
    rule_id = raw.get("RuleID", "secret")
    raw_severity = "CRITICAL"  # Secrets are always critical

    finding_id = Finding.generate_id(
        source_tool=SourceTool.TRIVY,
        rule_id_or_cve=rule_id,
        file=target,
        line=raw.get("StartLine"),
        package=None,
    )

    # Redact secret value in description
    description = raw.get("Match", "")
    if "Secret" in raw:
        description = f"Secret detected: {raw.get('RuleID', 'unknown')}"

    return Finding(
        id=finding_id,
        source_tool=SourceTool.TRIVY,
        category=FindingCategory.SECRET,
        title=f"Secret: {raw.get('RuleID', 'unknown')}",
        description=description,
        rule_id=rule_id,
        cve_ids=[],
        cwe_ids=["CWE-798"],  # Hard-coded credentials
        file=target if target else None,
        line_start=raw.get("StartLine"),
        line_end=raw.get("EndLine"),
        language=None,
        package=None,
        raw_severity=raw_severity,
        severity=normalize_severity(SourceTool.TRIVY, raw_severity),
        cvss=None,
        epss=None,
        epss_percentile=None,
        raw=redact_finding_raw(raw),
    )


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """
    Deduplicate findings.

    For Trivy: merge identical (CVE, package, version, manifest)
    """
    seen = {}
    deduped = []

    for finding in findings:
        if finding.category == FindingCategory.DEPENDENCY and finding.package:
            key = (
                finding.source_tool,
                finding.category,
                finding.rule_id,
                finding.package.name,
                finding.package.version,
                finding.file,
            )
        elif finding.category == FindingCategory.SECRET:
            key = (
                finding.source_tool,
                finding.category,
                finding.rule_id,
                finding.file,
                finding.line_start,
            )
        else:
            key = (finding.id,)  # Fallback to unique ID

        if key not in seen:
            seen[key] = finding
            deduped.append(finding)
        else:
            # Merge raw references
            existing = seen[key]
            if isinstance(existing.raw, dict) and isinstance(finding.raw, dict):
                # Combine raw data
                existing.raw.setdefault("_duplicates", []).append(finding.raw)

    logger.info(f"Deduplicated {len(findings)} Trivy findings to {len(deduped)}")
    return deduped


def run_trivy_scan(
    workspace: Path,
    output_dir: Path,
    config: Any,
) -> list[Finding]:
    """
    Run complete Trivy scan pipeline.

    Args:
        workspace: Path to scan
        output_dir: Output directory for intermediate files
        config: VulcanConfig object

    Returns:
        List of normalized, deduplicated Finding objects
    """
    work_dir = output_dir / "work"
    work_dir.mkdir(parents=True, exist_ok=True)

    trivy_output = work_dir / "trivy.json"

    # Run Trivy
    result = run_trivy(
        workspace=workspace,
        output_path=trivy_output,
        exclude_paths=config.trivy_exclude_paths if hasattr(config, 'trivy_exclude_paths') else None,
    )

    if result.returncode != 0 and not trivy_output.exists():
        logger.warning("Trivy scan failed or produced no output", stderr=result.stderr)
        return []

    # Parse and normalize
    if trivy_output.exists():
        trivy_data = parse_trivy_json(trivy_output)
        raw_findings = extract_trivy_findings(trivy_data)
        normalized = [normalize_trivy_finding(f) for f in raw_findings]
        deduped = dedupe_findings(normalized)

        logger.info(f"Trivy produced {len(deduped)} findings after normalization and dedup")
        return deduped

    return []

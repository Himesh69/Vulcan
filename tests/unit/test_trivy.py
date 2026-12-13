"""
Unit tests for Trivy ingestion adapter.
"""

import json
from pathlib import Path

import pytest

from src.vulcan.ingest.trivy import (
    parse_trivy_json,
    extract_trivy_findings,
    normalize_trivy_finding,
    dedupe_findings,
)
from src.vulcan.models import SourceTool, FindingCategory, PackageRef


FIXTURE_PATH = Path(__file__).parent.parent / "fixtures" / "trivy.json"


def test_parse_trivy_json():
    """Test parsing Trivy JSON fixture."""
    data = parse_trivy_json(FIXTURE_PATH)
    assert "Results" in data
    assert len(data["Results"]) == 2


def test_extract_trivy_findings():
    """Test extracting findings from Trivy JSON."""
    data = parse_trivy_json(FIXTURE_PATH)
    findings = extract_trivy_findings(data)

    # Should have 2 vulns + 1 secret from first result + 1 vuln from second = 4
    assert len(findings) == 4

    vulns = [f for f in findings if f["_finding_type"] == "vulnerability"]
    secrets = [f for f in findings if f["_finding_type"] == "secret"]

    assert len(vulns) == 3
    assert len(secrets) == 1


def test_normalize_trivy_vulnerability():
    """Test normalizing a Trivy vulnerability."""
    data = parse_trivy_json(FIXTURE_PATH)
    findings = extract_trivy_findings(data)
    vuln = findings[0]  # First vulnerability

    normalized = normalize_trivy_finding(vuln)

    assert normalized.source_tool == SourceTool.TRIVY
    assert normalized.category == FindingCategory.DEPENDENCY
    assert normalized.rule_id == "CVE-2023-1234"
    assert normalized.cve_ids == ["CVE-2023-1234"]
    assert normalized.cwe_ids == ["CWE-502"]
    assert normalized.severity == 4  # HIGH -> 4
    assert normalized.package is not None
    assert normalized.package.name == "PyYAML"
    assert normalized.package.version == "5.4.1"
    assert normalized.package.fixed_version == "6.0.1"


def test_normalize_trivy_secret():
    """Test normalizing a Trivy secret finding."""
    data = parse_trivy_json(FIXTURE_PATH)
    findings = extract_trivy_findings(data)
    secret = findings[2]  # The secret finding

    normalized = normalize_trivy_finding(secret)

    assert normalized.source_tool == SourceTool.TRIVY
    assert normalized.category == FindingCategory.SECRET
    assert normalized.severity == 5  # CRITICAL -> 5
    assert normalized.cwe_ids == ["CWE-798"]


def test_dedupe_findings():
    """Test deduplication of findings."""
    data = parse_trivy_json(FIXTURE_PATH)
    findings = extract_trivy_findings(data)
    normalized = [normalize_trivy_finding(f) for f in findings]

    # Add a duplicate
    duplicate = normalized[0].model_copy()
    duplicate.id = "different-id"
    all_findings = normalized + [duplicate]

    deduped = dedupe_findings(all_findings)

    # Should deduplicate based on CVE + package + version + manifest
    assert len(deduped) == len(normalized)


def test_severity_normalization():
    """Test Trivy severity normalization."""
    from src.vulcan.models import normalize_severity, SourceTool

    assert normalize_severity(SourceTool.TRIVY, "UNKNOWN") == 1
    assert normalize_severity(SourceTool.TRIVY, "LOW") == 2
    assert normalize_severity(SourceTool.TRIVY, "MEDIUM") == 3
    assert normalize_severity(SourceTool.TRIVY, "HIGH") == 4
    assert normalize_severity(SourceTool.TRIVY, "CRITICAL") == 5
    assert normalize_severity(SourceTool.TRIVY, "unknown") == 1  # case insensitive


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
"""
Unit tests for SonarCloud ingestion adapter.
"""

import json
from pathlib import Path

import pytest

from src.vulcan.ingest.sonarcloud import (
    parse_ce_task_output,
    normalize_sonar_issue,
    normalize_sonar_hotspot,
    dedupe_sonar_findings,
)
from src.vulcan.models import SourceTool, FindingCategory


FIXTURE_PATH = Path(__file__).parent.parent / "fixtures" / "sonar_issues.json"


def test_parse_ce_task_output():
    """Test extracting CE task ID from scanner output."""
    output = "Analysis report uploaded. Task ID: abc123def"
    task_id = parse_ce_task_output(output)
    assert task_id == "abc123def"

    output2 = "Task ID: XYZ789"
    task_id2 = parse_ce_task_output(output2)
    assert task_id2 == "XYZ789"

    output3 = "No task ID here"
    assert parse_ce_task_output(output3) is None


def test_normalize_sonar_issue():
    """Test normalizing a SonarCloud issue."""
    with open(Path(__file__).parent.parent / "fixtures" / "sonar_issues.json") as f:
        data = json.load(f)

    raw_issue = data["issues"][0]
    rule_cache = {
        "python:S2076": {
            "tags": ["cwe-89", "security", "sql-injection"]
        }
    }

    normalized = normalize_sonar_issue(raw_issue, rule_cache)

    assert normalized.source_tool == SourceTool.SONARCLOUD
    assert normalized.category == FindingCategory.CODE
    assert normalized.rule_id == "python:S2076"
    assert normalized.cwe_ids == ["89"]
    assert normalized.severity == 4  # CRITICAL -> 4
    assert normalized.file == "app/db.py"
    assert normalized.line_start == 42


def test_normalize_sonar_hotspot():
    """Test normalizing a SonarCloud hotspot."""
    with open(Path(__file__).parent.parent / "fixtures" / "sonar_issues.json") as f:
        data = json.load(f)

    raw_hotspot = data["hotspots"][0]
    rule_cache = {
        "python:S2095": {
            "tags": ["cwe-22", "security"]
        }
    }

    normalized = normalize_sonar_hotspot(raw_hotspot, rule_cache)

    assert normalized.source_tool == SourceTool.SONARCLOUD
    assert normalized.category == FindingCategory.CODE
    assert normalized.rule_id == "python:S2095"
    assert normalized.cwe_ids == ["22"]
    assert normalized.severity == 4  # HIGH probability -> CRITICAL -> 4
    assert "Hotspot:" in normalized.title


def test_dedupe_sonar_findings():
    """Test deduplication of Sonar issues and hotspots."""
    from src.vulcan.models import Finding, SourceTool, FindingCategory

    # Create two findings with same rule, file, line
    f1 = Finding(
        id="1",
        source_tool=SourceTool.SONARCLOUD,
        category=FindingCategory.CODE,
        rule_id="python:S2076",
        file="app/db.py",
        line_start=42,
        severity=4,
        raw_severity="CRITICAL",
        title="SQL Injection",
        description="",
    )
    f2 = Finding(
        id="2",
        source_tool=SourceTool.SONARCLOUD,
        category=FindingCategory.CODE,
        rule_id="python:S2076",
        file="app/db.py",
        line_start=42,
        severity=3,
        raw_severity="MAJOR",
        title="SQL Injection (duplicate)",
        description="",
    )

    # Dedupe should keep the higher severity one
    from src.vulcan.ingest.sonarcloud import dedupe_sonar_findings
    deduped = dedupe_sonar_findings([f1, f2])

    assert len(deduped) == 1
    assert deduped[0].severity == 4  # Higher severity kept


def test_severity_normalization():
    """Test SonarCloud severity normalization."""
    from src.vulcan.models import normalize_severity, SourceTool

    assert normalize_severity(SourceTool.SONARCLOUD, "INFO") == 1
    assert normalize_severity(SourceTool.SONARCLOUD, "MINOR") == 2
    assert normalize_severity(SourceTool.SONARCLOUD, "MAJOR") == 3
    assert normalize_severity(SourceTool.SONARCLOUD, "CRITICAL") == 4
    assert normalize_severity(SourceTool.SONARCLOUD, "BLOCKER") == 5
    assert normalize_severity(SourceTool.SONARCLOUD, "HOTSPOT_LOW") == 2
    assert normalize_severity(SourceTool.SONARCLOUD, "HOTSPOT_MEDIUM") == 3
    assert normalize_severity(SourceTool.SONARCLOUD, "HOTSPOT_HIGH") == 4


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
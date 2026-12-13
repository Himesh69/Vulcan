"""
Unit tests for classifier module.
"""

import pytest
from src.vulcan.models import Finding, SourceTool, FindingCategory, PackageRef
from src.vulcan.classify import classify_finding, route_for_joern, route_for_llm


def test_classify_trivy_secret():
    """Test classification of Trivy secret findings."""
    finding = Finding(
        id="test-1",
        source_tool=SourceTool.TRIVY,
        category=FindingCategory.SECRET,
        title="AWS Secret",
        description="",
        rule_id="aws-access-key",
        severity=5,
        raw_severity="CRITICAL",
    )
    assert classify_finding(finding) == FindingCategory.SECRET


def test_classify_trivy_dependency():
    """Test classification of Trivy dependency findings."""
    finding = Finding(
        id="test-2",
        source_tool=SourceTool.TRIVY,
        category=FindingCategory.OTHER,
        title="CVE-2023-1234",
        description="",
        rule_id="CVE-2023-1234",
        package=PackageRef(name='PyYAML', version='5.4.1'),
        severity=4,
        raw_severity="HIGH",
    )
    assert classify_finding(finding) == FindingCategory.DEPENDENCY


def test_classify_sonar_secret():
    """Test classification of SonarCloud secret findings."""
    finding = Finding(
        id="test-3",
        source_tool=SourceTool.SONARCLOUD,
        category=FindingCategory.CODE,
        title="Hardcoded password",
        description="",
        rule_id="python:S2068_secret",
        file="config.py",
        line_start=10,
        severity=4,
        raw_severity="MAJOR",
    )
    assert classify_finding(finding) == FindingCategory.SECRET


def test_classify_sonar_code():
    """Test classification of SonarCloud code findings."""
    finding = Finding(
        id="test-4",
        source_tool=SourceTool.SONARCLOUD,
        category=FindingCategory.OTHER,
        title="SQL Injection",
        description="",
        rule_id="python:S2076",
        file="app/db.py",
        line_start=42,
        severity=4,
        raw_severity="CRITICAL",
    )
    assert classify_finding(finding) == FindingCategory.CODE


def test_route_for_joern():
    """Test routing decisions for Joern."""
    assert route_for_joern(FindingCategory.DEPENDENCY) is True
    assert route_for_joern(FindingCategory.CODE) is True
    assert route_for_joern(FindingCategory.SECRET) is False
    assert route_for_joern(FindingCategory.OTHER) is False


def test_route_for_llm():
    """Test routing decisions for LLM."""
    # Only ambiguous code/dependency findings
    assert route_for_llm(FindingCategory.CODE, "ambiguous") is True
    assert route_for_llm(FindingCategory.DEPENDENCY, "ambiguous") is True
    assert route_for_llm(FindingCategory.CODE, "conclusive_danger") is False
    assert route_for_llm(FindingCategory.DEPENDENCY, "conclusive_safe") is False
    assert route_for_llm(FindingCategory.SECRET, "ambiguous") is False
    assert route_for_llm(FindingCategory.OTHER, "ambiguous") is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
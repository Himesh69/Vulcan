"""
Unit tests for normalize module.
"""

import pytest
from src.vulcan.models import SourceTool, normalize_severity


def test_normalize_severity_trivy():
    """Test Trivy severity normalization."""
    assert normalize_severity(SourceTool.TRIVY, "UNKNOWN") == 1
    assert normalize_severity(SourceTool.TRIVY, "LOW") == 2
    assert normalize_severity(SourceTool.TRIVY, "MEDIUM") == 3
    assert normalize_severity(SourceTool.TRIVY, "HIGH") == 4
    assert normalize_severity(SourceTool.TRIVY, "CRITICAL") == 5
    assert normalize_severity(SourceTool.TRIVY, "unknown") == 1
    assert normalize_severity(SourceTool.TRIVY, "Unknown") == 1
    assert normalize_severity(SourceTool.TRIVY, "medium") == 3


def test_normalize_severity_sonarcloud():
    """Test SonarCloud severity normalization."""
    assert normalize_severity(SourceTool.SONARCLOUD, "INFO") == 1
    assert normalize_severity(SourceTool.SONARCLOUD, "MINOR") == 2
    assert normalize_severity(SourceTool.SONARCLOUD, "MAJOR") == 3
    assert normalize_severity(SourceTool.SONARCLOUD, "CRITICAL") == 4
    assert normalize_severity(SourceTool.SONARCLOUD, "BLOCKER") == 5
    assert normalize_severity(SourceTool.SONARCLOUD, "HOTSPOT_LOW") == 2
    assert normalize_severity(SourceTool.SONARCLOUD, "HOTSPOT_MEDIUM") == 3
    assert normalize_severity(SourceTool.SONARCLOUD, "HOTSPOT_HIGH") == 4


def test_normalize_severity_unknown():
    """Test unknown severity defaults to 3 (MEDIUM)."""
    assert normalize_severity(SourceTool.TRIVY, "RANDOM") == 3
    assert normalize_severity(SourceTool.SONARCLOUD, "RANDOM") == 3


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
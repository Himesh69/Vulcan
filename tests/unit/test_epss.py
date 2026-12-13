"""
Unit tests for EPSS enrichment.
"""

from unittest.mock import AsyncMock, patch, MagicMock
import pytest
from src.vulcan.ingest.epss import EPSSCache, enrich_findings_with_epss, fetch_epss_sync
from src.vulcan.models import Finding, FindingCategory, SourceTool, EPSSConfig
from pathlib import Path
import tempfile


def test_epss_cache():
    """Test EPSS cache operations."""
    with tempfile.TemporaryDirectory() as tmpdir:
        cache_path = Path(tmpdir) / "epss.json"
        cache = EPSSCache(cache_path)

        # Test set/get
        cache.set("CVE-2023-1234", 0.5, 0.8)
        cached = cache.get("CVE-2023-1234")
        assert cached is not None
        assert cached["epss"] == 0.5
        assert cached["percentile"] == 0.8

        # Test case insensitivity
        cached2 = cache.get("cve-2023-1234")
        assert cached2 is not None
        assert cached2["epss"] == 0.5

        # Test missing
        assert cache.get("CVE-9999-9999") is None

        # Test persistence
        cache.save()
        cache2 = EPSSCache(cache_path)
        cached3 = cache2.get("CVE-2023-1234")
        assert cached3 is not None
        assert cached3["epss"] == 0.5


def test_fetch_epss_sync():
    """Test sync EPSS fetch (mocked)."""
    with patch('src.vulcan.ingest.epss.run_command_sync') as mock_run:
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout='{"data": [{"cve": "CVE-2023-1234", "epss": "0.5", "percentile": "0.8"}]}'
        )

        config = EPSSConfig()
        result = fetch_epss_sync(["CVE-2023-1234", "CVE-2023-5678"], config)

        assert "CVE-2023-1234" in result
        assert result["CVE-2023-1234"]["epss"] == 0.5
        assert result["CVE-2023-1234"]["percentile"] == 0.8


def test_enrich_findings_with_epss():
    """Test enriching findings with EPSS data."""
    findings = [
        Finding(
            id="1",
            source_tool=SourceTool.TRIVY,
            category=FindingCategory.DEPENDENCY,
            title="CVE-2023-1234",
            description="",
            rule_id="CVE-2023-1234",
            cve_ids=["CVE-2023-1234"],
            severity=4,
            raw_severity="HIGH",
        ),
        Finding(
            id="2",
            source_tool=SourceTool.TRIVY,
            category=FindingCategory.DEPENDENCY,
            title="CVE-2023-5678",
            description="",
            rule_id="CVE-2023-5678",
            cve_ids=["CVE-2023-5678"],
            severity=3,
            raw_severity="MEDIUM",
        ),
    ]

    config = EPSSConfig(enabled=True)

    with patch('src.vulcan.ingest.epss.fetch_epss_sync') as mock_fetch:
        mock_fetch.return_value = {
            "CVE-2023-1234": {"epss": 0.75, "percentile": 0.9},
            "CVE-2023-5678": {"epss": 0.1, "percentile": 0.2},
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            config.cache_path = Path(tmpdir) / "epss.json"
            enrich_findings_with_epss(findings, config)

    assert findings[0].epss == 0.75
    assert findings[0].epss_percentile == 0.9
    assert findings[1].epss == 0.1
    assert findings[1].epss_percentile == 0.2


def test_enrich_findings_no_cves():
    """Test enrichment with findings that have no CVEs."""
    findings = [
        Finding(
            id="1",
            source_tool=SourceTool.SONARCLOUD,
            category=FindingCategory.CODE,
            title="SQL Injection",
            description="",
            rule_id="python:S2076",
            severity=4,
            raw_severity="CRITICAL",
            cve_ids=[],
        ),
    ]

    config = EPSSConfig(enabled=True)

    with tempfile.TemporaryDirectory() as tmpdir:
        config.cache_path = Path(tmpdir) / "epss.json"
        enrich_findings_with_epss(findings, config)

    # Should not crash and should not add epss
    assert findings[0].epss is None


def test_enrich_findings_disabled():
    """Test that enrichment is skipped when disabled."""
    findings = [
        Finding(
            id="1",
            source_tool=SourceTool.TRIVY,
            category=FindingCategory.DEPENDENCY,
            title="CVE-2023-1234",
            description="",
            rule_id="CVE-2023-1234",
            cve_ids=["CVE-2023-1234"],
            severity=4,
            raw_severity="HIGH",
        ),
    ]

    config = EPSSConfig(enabled=False)
    enrich_findings_with_epss(findings, config)

    assert findings[0].epss is None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
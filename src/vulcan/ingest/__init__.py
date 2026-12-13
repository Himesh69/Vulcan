"""
VULCAN Ingestion Package

Contains adapters for Trivy, SonarCloud, normalization, and EPSS enrichment.
"""

from vulcan.ingest.epss import (
    EPSSCache,
    enrich_epss_async,
    enrich_findings_with_epss,
    fetch_epss_batch,
    fetch_epss_sync,
)
from vulcan.ingest.normalize import apply_severity_overrides, normalize_finding, normalize_findings
from vulcan.ingest.sonarcloud import (
    dedupe_sonar_findings,
    fetch_sonar_results,
    normalize_sonar_hotspot,
    normalize_sonar_issue,
    parse_ce_task_output,
    run_sonar_scan,
    run_sonar_scan_sync,
    run_sonar_scanner,
)
from vulcan.ingest.trivy import (
    dedupe_findings,
    extract_trivy_findings,
    normalize_trivy_finding,
    parse_trivy_json,
    run_trivy,
    run_trivy_scan,
)

__all__ = [
    # Trivy
    "run_trivy",
    "parse_trivy_json",
    "extract_trivy_findings",
    "normalize_trivy_finding",
    "dedupe_findings",
    "run_trivy_scan",
    # SonarCloud
    "run_sonar_scanner",
    "parse_ce_task_output",
    "fetch_sonar_results",
    "normalize_sonar_issue",
    "normalize_sonar_hotspot",
    "dedupe_sonar_findings",
    "run_sonar_scan",
    "run_sonar_scan_sync",
    # Normalize
    "normalize_finding",
    "normalize_findings",
    "apply_severity_overrides",
    # EPSS
    "EPSSCache",
    "fetch_epss_batch",
    "enrich_findings_with_epss",
    "fetch_epss_sync",
    "enrich_epss_async",
]

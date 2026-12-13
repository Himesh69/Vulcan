"""
Finding Normalization

Unified normalization logic for findings from all sources.
"""

from __future__ import annotations

from typing import Any

# Re-export severity normalization
from vulcan.models import (
    Finding,
    SourceTool,
)


def normalize_finding(raw: dict[str, Any], source: SourceTool) -> Finding:
    """
    Normalize a raw finding from any source to unified Finding schema.

    This is a dispatcher that calls source-specific normalizers.
    """
    if source == SourceTool.TRIVY:
        from vulcan.ingest.trivy import normalize_trivy_finding
        return normalize_trivy_finding(raw)
    elif source == SourceTool.SONARCLOUD:
        # SonarCloud normalization is handled in sonarcloud.py
        # This is a placeholder for future sources
        raise NotImplementedError("SonarCloud normalization is in sonarcloud.py")
    else:
        raise ValueError(f"Unknown source: {source}")


def normalize_findings(findings: list[Finding]) -> list[Finding]:
    """
    Apply any cross-source normalization.

    Currently a pass-through since source-specific normalization
    already produces unified Finding objects.
    """
    return findings


def apply_severity_overrides(findings: list[Finding]) -> list[Finding]:
    """
    Apply any severity overrides based on finding properties.

    For example, if CVSS exists for SCA findings, it may adjust
    within the normalized band.
    """
    # TODO: Implement CVSS-based adjustment within band (PRD 6.2)
    return findings

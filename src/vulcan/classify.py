"""
Finding Classifier

Deterministic rules to classify findings into categories:
- dependency (Trivy vuln with package)
- code (SonarCloud issue/hotspot with file+line)
- secret (Trivy secret or Sonar secret rule)
- other (IaC, license, config, etc.)
"""

from __future__ import annotations

from typing import Any

from vulcan.models import Finding, FindingCategory, SourceTool

# SonarCloud rule tags that indicate secrets
SECRET_RULE_TAGS = {
    "secret",
    "credential",
    "password",
    "api_key",
    "token",
    "key",
    "hardcoded",
}


def classify_finding(finding: Finding) -> FindingCategory:
    """
    Classify a single finding deterministically.

    Rules (from PRD 6.3):
    - Trivy secret result, or Sonar rule tagged secret/credentials → secret
    - Trivy vulnerability with a package → dependency
    - Sonar issue/hotspot with a file+line → code
    - Anything else → other
    """
    # Trivy secret findings
    if finding.source_tool == SourceTool.TRIVY:
        if finding.category == FindingCategory.SECRET:
            # Already classified by Trivy normalizer
            return FindingCategory.SECRET
        if finding.package:
            return FindingCategory.DEPENDENCY

    # SonarCloud findings
    if finding.source_tool == SourceTool.SONARCLOUD:
        # Check for secret-related rules
        if finding.rule_id:
            rule_lower = finding.rule_id.lower()
            if any(tag in rule_lower for tag in SECRET_RULE_TAGS):
                return FindingCategory.SECRET

        # Issues/hotspots with file location are code findings
        if finding.file and finding.line_start:
            return FindingCategory.CODE

    # Default fallback based on existing category
    return finding.category


def classify_findings(findings: list[Any]) -> list[Any]:
    """
    Classify a list of findings.

    Updates the category field on each finding in place.

    Args:
        findings: List of Finding objects

    Returns:
        Same list with updated categories
    """
    for finding in findings:
        if hasattr(finding, 'category'):
            finding.category = classify_finding(finding)

    # Log classification summary
    from collections import Counter
    categories = Counter(f.category for f in findings if hasattr(f, 'category'))
    from vulcan.util.logging import get_logger
    logger = get_logger(__name__)
    logger.info(f"Classified findings: {dict(categories)}")

    return findings


def route_for_joern(category: FindingCategory) -> bool:
    """
    Determine if a finding should be sent to Joern analysis.

    Rules (from PRD 6.3):
    - dependency and code → Joern stage
    - secret → skip Joern; bucket conclusive_danger
    - other → skip Joern; bucket not_analyzed
    """
    return category in (FindingCategory.DEPENDENCY, FindingCategory.CODE)


def route_for_llm(category: FindingCategory, bucket: str) -> bool:
    """
    Determine if a finding should be sent to LLM.

    Rules (from PRD 6.5):
    - Only ambiguous findings in {code, dependency} category
    """
    return bucket == "ambiguous" and category in (FindingCategory.CODE, FindingCategory.DEPENDENCY)

"""
Confidence Heuristics

Implements PRD Section 6.6 confidence scoring per bucket.
"""

from __future__ import annotations

from vulcan.models import Finding, FindingBucket, FindingCategory, TaintStatus


def compute_confidence(finding: Finding) -> int:
    """
    Compute confidence score (0-100) based on bucket and evidence quality.
    
    PRD 6.6 Confidence Heuristics:
    - conclusive_danger + full path: 95
    - conclusive_danger + incomplete: 90
    - conclusive_safe + sanitizer: 90
    - conclusive_safe + constant arg: 92
    - conclusive_safe + not_reachable: 65
    - ambiguous + llm: llm.confidence
    - ambiguous no llm: 40
    - secret: 90
    - not_analyzed: None
    """

    bucket = finding.bucket
    category = finding.category

    if bucket == FindingBucket.CONCLUSIVE_DANGER:
        # Check if we have full taint path
        if finding.taint and finding.taint.path and len(finding.taint.path) > 0:
            return 95
        return 90

    elif bucket == FindingBucket.CONCLUSIVE_SAFE:
        if category == FindingCategory.SECRET:
            return 90

        # Check for sanitizer
        if finding.taint and finding.taint.sanitizers_found:
            return 90

        # Check for constant argument (safe sink)
        if finding.taint and finding.taint.status == TaintStatus.SAFE:
            return 92

        # Not reachable
        if finding.reachability and finding.reachability.status.value == "not_reachable":
            return 65

        return 70

    elif bucket == FindingBucket.AMBIGUOUS:
        # If LLM provided assessment, use its confidence
        if finding.llm and finding.llm.confidence:
            return finding.llm.confidence
        return 40

    elif bucket == FindingBucket.NOT_ANALYZED:
        return 0  # No confidence for unanalyzed

    return 50  # Default fallback


def compute_confidences(findings: list) -> list:
    """Compute confidence for all findings."""
    for finding in findings:
        if finding.confidence is None:
            finding.confidence = compute_confidence(finding)
    return findings

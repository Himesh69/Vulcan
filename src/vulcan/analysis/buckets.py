"""
Bucket Assignment Rules

Implements PRD Section 6.4c bucketing table.
Assigns findings to: conclusive_safe, conclusive_danger, ambiguous, not_analyzed
"""

from __future__ import annotations

from vulcan.models import Finding, FindingBucket, FindingCategory, ReachabilityStatus, TaintStatus


def assign_bucket(finding: Finding) -> FindingBucket:
    """
    Assign finding to a bucket based on reachability and taint analysis.
    
    PRD 6.4c Bucketing Rules:
    | Reachability | Taint     | Sanitizer | Bucket            |
    |--------------|-----------|-----------|-------------------|
    | reachable    | danger    | no        | conclusive_danger |
    | reachable    | safe      | yes       | conclusive_safe   |
    | reachable    | ambiguous | -         | ambiguous         |
    | not_reachable| -         | -         | conclusive_safe   |
    | unknown      | -         | -         | ambiguous         |
    | -            | not_applicable (secret) | - | conclusive_danger |
    """

    # Secret findings are always conclusive_danger (handled before Joern)
    if finding.category == FindingCategory.SECRET:
        return FindingBucket.CONCLUSIVE_DANGER

    # Other category findings not sent to Joern
    if finding.category == FindingCategory.OTHER:
        return FindingBucket.NOT_ANALYZED

    # Dependency and Code findings go through Joern
    reachability = finding.reachability
    taint = finding.taint

    if not reachability:
        # No Joern analysis performed
        return FindingBucket.AMBIGUOUS

    reach_status = reachability.status
    taint_status = taint.status if taint else TaintStatus.NOT_APPLICABLE
    has_sanitizer = taint and len(taint.sanitizers_found) > 0

    # Apply bucketing rules
    if reach_status == ReachabilityStatus.REACHABLE:
        if taint_status == TaintStatus.DANGER:
            return FindingBucket.CONCLUSIVE_DANGER
        elif taint_status == TaintStatus.SAFE or has_sanitizer:
            return FindingBucket.CONCLUSIVE_SAFE
        else:  # ambiguous or not_applicable
            return FindingBucket.AMBIGUOUS

    elif reach_status == ReachabilityStatus.NOT_REACHABLE:
        # Not reachable from any entry point = safe
        return FindingBucket.CONCLUSIVE_SAFE

    else:  # UNKNOWN
        return FindingBucket.AMBIGUOUS


def bucket_findings(findings: list) -> list:
    """Assign buckets to a list of findings."""
    for finding in findings:
        finding.bucket = assign_bucket(finding)
    return findings


def get_bucket_stats(findings: list) -> dict[str, int]:
    """Get count of findings per bucket."""
    from collections import Counter
    return dict(Counter(f.bucket.value for f in findings))

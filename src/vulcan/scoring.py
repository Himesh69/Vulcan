"""
Scoring Engine

Composite scoring with renormalization, tier boundaries, and confidence.
Implements PRD Section 6.6 scoring formula.
"""

from __future__ import annotations

from typing import Any

from vulcan.analysis import compute_confidence
from vulcan.models import (
    PriorityTier,
    Reachability,
    ReachabilityStatus,
    ScoringWeights,
    TaintStatus,
    TierThresholds,
)

# Default weights from PRD 6.6
DEFAULT_WEIGHTS = ScoringWeights(
    severity=0.35,
    epss=0.20,
    reachability=0.25,
    taint=0.20,
)

# Default tier thresholds from PRD 6.6
DEFAULT_THRESHOLDS = TierThresholds(
    p1_min=75,
    p2_min=50,
    p3_min=25,
)


def normalize_severity_score(severity: int) -> float:
    """Normalize severity (1-5) to 0-1 scale."""
    return (severity - 1) / 4.0


def normalize_epss_score(epss: float | None) -> float | None:
    """EPSS is already 0-1 scale."""
    return epss


def normalize_reachability_score(reachability: Reachability | None) -> float:
    """Convert reachability to 0-1 score."""
    if not reachability:
        return 0.5  # Unknown = middle

    if reachability.status == ReachabilityStatus.REACHABLE:
        return 1.0
    elif reachability.status == ReachabilityStatus.NOT_REACHABLE:
        return 0.1
    else:  # UNKNOWN
        return 0.5


def normalize_taint_score(taint: Any | None, llm: Any | None = None) -> float | None:
    """
    Convert taint analysis to 0-1 score.
    
    If taint is not applicable (e.g., for dependency findings without code paths),
    returns None to exclude from scoring.
    """
    if not taint:
        return None

    if taint.status == TaintStatus.DANGER:
        return 1.0
    elif taint.status == TaintStatus.SAFE:
        return 0.0
    elif taint.status == TaintStatus.AMBIGUOUS:
        # Use LLM verdict if available
        if llm and llm.verdict:
            if llm.verdict.value == "likely_exploitable":
                return 0.85 * (llm.confidence / 100.0)
            elif llm.verdict.value == "likely_safe":
                return 0.15 * (llm.confidence / 100.0)
            else:  # uncertain
                return 0.5 * (llm.confidence / 100.0)
        return 0.5  # ambiguous default
    elif taint.status == TaintStatus.NOT_APPLICABLE:
        return None

    return None


def compute_finding_score(
    finding,
    weights: ScoringWeights = DEFAULT_WEIGHTS,
) -> float:
    """
    Compute composite score for a finding.
    
    Formula: score = 100 * Σ(w_i * v_i) / Σ(w_i) where v_i are normalized component scores.
    Components with None values are excluded from both numerator and denominator.
    """
    # Severity component (always present)
    sev_score = normalize_severity_score(finding.severity)
    components = [("severity", weights.severity, sev_score)]

    # EPSS component (only for CVE findings)
    if finding.epss is not None:
        epss_score = normalize_epss_score(finding.epss)
        if epss_score is not None:
            components.append(("epss", weights.epss, epss_score))

    # Reachability component (for dependency and code findings)
    if finding.reachability:
        reach_score = normalize_reachability_score(finding.reachability)
        components.append(("reachability", weights.reachability, reach_score))

    # Taint component (for code findings with taint analysis)
    taint_score = normalize_taint_score(finding.taint, finding.llm)
    if taint_score is not None:
        components.append(("taint", weights.taint, taint_score))

    # Compute weighted average
    total_weight = sum(w for _, w, _ in components)
    weighted_sum = sum(w * v for _, w, v in components)

    if total_weight == 0:
        return 0.0

    score = 100.0 * weighted_sum / total_weight

    # Apply overrides
    score = apply_overrides(finding, score)

    return max(0.0, min(100.0, score))


def apply_overrides(finding, score: float) -> float:
    """Apply scoring overrides per PRD 6.6."""

    # Secret findings: minimum score of 85
    if finding.category.value == "secret":
        return max(score, 85.0)

    # Other category: use only severity + EPSS
    if finding.category.value == "other":
        # Recompute without reachability/taint
        sev_score = normalize_severity_score(finding.severity)
        epss_score = normalize_epss_score(finding.epss) if finding.epss is not None else 0.0

        weights = DEFAULT_WEIGHTS
        total_w = weights.severity + weights.epss
        if total_w > 0:
            score = 100.0 * (weights.severity * sev_score + weights.epss * epss_score) / total_w

    return score


def assign_tier(score: float, thresholds: TierThresholds = DEFAULT_THRESHOLDS) -> PriorityTier:
    """Assign priority tier based on score."""
    if score >= thresholds.p1_min:
        return PriorityTier.P1
    elif score >= thresholds.p2_min:
        return PriorityTier.P2
    elif score >= thresholds.p3_min:
        return PriorityTier.P3
    else:
        return PriorityTier.P4


def score_findings(findings, weights: ScoringWeights = DEFAULT_WEIGHTS, thresholds: TierThresholds = DEFAULT_THRESHOLDS):
    """Score all findings and assign tiers."""
    for finding in findings:
        finding.score = compute_finding_score(finding, weights)
        finding.tier = assign_tier(finding.score, thresholds)
        # Confidence already computed in analysis stage
    return findings


def generate_explanation(finding) -> str:
    """Generate human-readable explanation for a finding's score and tier."""

    # Ensure confidence is computed
    if finding.confidence is None:
        finding.confidence = compute_confidence(finding)

    parts = []

    # Tier header
    if finding.tier:
        parts.append(f"Priority: {finding.tier.value} (score: {finding.score:.1f}/100)")

    # Category-specific explanation
    cat = finding.category.value if finding.category else "unknown"

    if cat == "secret":
        parts.append("Hard-coded secret detected. Secrets in source code pose immediate risk of credential leakage.")

    elif cat == "dependency":
        if finding.reachability and finding.reachability.status.value == "reachable":
            parts.append(f"Vulnerable dependency is reachable from entry points. Call path: {' -> '.join(finding.reachability.call_path[:3])}")
        elif finding.reachability and finding.reachability.status.value == "not_reachable":
            parts.append("Vulnerable dependency is not reachable from any entry point. Risk is theoretical.")
        else:
            parts.append("Dependency reachability could not be determined.")

    elif cat == "code":
        if finding.taint:
            if finding.taint.status.value == "danger":
                parts.append(f"Tainted data flows from source ({finding.taint.source}) to sink ({finding.taint.sink}) without sanitization.")
            elif finding.taint.status.value == "safe":
                sanitizers = ", ".join(finding.taint.sanitizers_found) if finding.taint.sanitizers_found else "built-in"
                parts.append(f"Taint path is sanitized by: {sanitizers}.")
            elif finding.taint.status.value == "ambiguous":
                parts.append("Taint analysis inconclusive. Data flow to sink exists but sanitization status unclear.")
                if finding.llm:
                    parts.append(f"LLM assessment: {finding.llm.verdict.value} (confidence: {finding.llm.confidence}%). {finding.llm.rationale}")

    # Confidence
    if finding.confidence is not None:
        parts.append(f"Confidence: {finding.confidence}%")

    # LLM details
    if finding.llm:
        parts.append(f"LLM verdict: {finding.llm.verdict.value} (confidence: {finding.llm.confidence}%). {finding.llm.rationale}")
        if finding.llm.suggested_fix:
            parts.append(f"Suggested fix: {finding.llm.suggested_fix}")

    # Analysis status
    if finding.analysis_status:
        parts.append(f"Analysis notes: {', '.join(finding.analysis_status)}")

    return " ".join(parts)


def generate_fix_hint(finding) -> str | None:
    """Generate a concise fix hint."""
    if finding.llm and finding.llm.suggested_fix:
        return finding.llm.suggested_fix

    cat = finding.category.value if finding.category else "unknown"

    if cat == "secret":
        return "Move secret to environment variable or secret manager; rotate compromised credential."

    elif cat == "dependency":
        if finding.package and finding.package.fixed_version:
            return f"Upgrade {finding.package.name} from {finding.package.version} to {finding.package.fixed_version} or later."
        return "Upgrade to a non-vulnerable version."

    elif cat == "code":
        if finding.taint and finding.taint.status.value == "danger":
            return "Add input validation/sanitization before the sink; use parameterized queries or safe APIs."
        elif finding.taint and finding.taint.status.value == "safe":
            return "No fix needed; existing sanitization is adequate."

    return "Review and apply appropriate mitigation."

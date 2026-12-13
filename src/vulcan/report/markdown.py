"""
Markdown Report Writer

Human-readable Markdown report output.
"""

from __future__ import annotations

from pathlib import Path

from vulcan.models import FindingBucket, PriorityTier, Report
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


def write_markdown_report(report: Report, output_path: Path) -> None:
    """
    Write human-readable Markdown report.
    
    Args:
        report: Report object to write
        output_path: Path to write Markdown file
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)

    lines = []

    # Header
    lines.append("# VULCAN Security Analysis Report")
    lines.append("")
    lines.append(f"**Version:** {report.meta.vulcan_version}")
    lines.append(f"**Timestamp:** {report.meta.timestamp.isoformat()}")
    if report.meta.repo_path:
        lines.append(f"**Repository:** {report.meta.repo_path}")
    if report.meta.commit:
        lines.append(f"**Commit:** {report.meta.commit}")
    if report.meta.branch:
        lines.append(f"**Branch:** {report.meta.branch}")
    lines.append("")

    # Summary
    lines.append("## Summary")
    lines.append("")
    s = report.summary
    lines.append(f"- **Total Findings:** {s.total_findings}")
    lines.append(f"- **Noise Reduction:** {s.noise_reduction_pct:.1f}%")
    lines.append(f"- **LLM Calls:** {s.llm_calls} (cache hits: {s.llm_cache_hits})")
    lines.append(f"- **LLM Call Ratio:** {s.llm_call_ratio:.1f}%")
    lines.append("")

    # By Tier
    lines.append("### Findings by Priority Tier")
    lines.append("")
    lines.append("| Tier | Count |")
    lines.append("|------|-------|")
    for tier_str in ["P1", "P2", "P3", "P4"]:
        tier = PriorityTier(tier_str)
        count = s.by_tier.get(tier, 0)
        if count > 0:
            lines.append(f"| {tier_str} | {count} |")
    lines.append("")

    # By Bucket
    lines.append("### Findings by Bucket")
    lines.append("")
    lines.append("| Bucket | Count |")
    lines.append("|--------|-------|")
    for bucket_str in ["conclusive_danger", "conclusive_safe", "ambiguous", "not_analyzed"]:
        bucket = FindingBucket(bucket_str)
        count = s.by_bucket.get(bucket, 0)
        if count > 0:
            lines.append(f"| {bucket_str} | {count} |")
    lines.append("")

    # By Severity
    lines.append("### Findings by Severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in range(5, 0, -1):
        count = s.by_severity.get(sev, 0)
        if count > 0:
            lines.append(f"| {sev} | {count} |")
    lines.append("")

    # By Source
    lines.append("### Findings by Source")
    lines.append("")
    lines.append("| Source | Count |")
    lines.append("|--------|-------|")
    for source, count in s.by_source.items():
        if count > 0:
            lines.append(f"| {source.value} | {count} |")
    lines.append("")

    # Source Status
    lines.append("## Source Scanner Status")
    lines.append("")
    lines.append("| Scanner | Status | Findings |")
    lines.append("|---------|--------|----------|")
    for src in report.sources:
        lines.append(f"| {src.name.value} | {src.status} | {src.findings_emitted} |")
    lines.append("")

    # Warnings
    if report.warnings:
        lines.append("## Warnings")
        lines.append("")
        for warning in report.warnings:
            lines.append(f"- {warning}")
        lines.append("")

    # Top Findings
    lines.append("## Top Findings")
    lines.append("")

    # Sort by tier priority, then score
    tier_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    sorted_findings = sorted(
        report.findings,
        key=lambda f: (
            tier_order.get(f.tier.value, 4) if f.tier else 4,
            -f.score if f.score else 0
        )
    )

    # Show top 20
    top_n = min(20, len(sorted_findings))
    for i, finding in enumerate(sorted_findings[:top_n]):
        lines.append(f"### {i+1}. {finding.title}")
        lines.append("")
        lines.append(f"- **ID:** {finding.id}")
        lines.append(f"- **Source:** {finding.source_tool.value}")
        lines.append(f"- **Category:** {finding.category.value}")
        lines.append(f"- **Severity:** {finding.severity}/5 ({finding.raw_severity})")
        if finding.cve_ids:
            lines.append(f"- **CVEs:** {', '.join(finding.cve_ids)}")
        if finding.cwe_ids:
            lines.append(f"- **CWEs:** {', '.join(finding.cwe_ids)}")
        if finding.file:
            lines.append(f"- **File:** {finding.file}:{finding.line_start}-{finding.line_end or finding.line_start}")
        if finding.rule_id:
            lines.append(f"- **Rule:** {finding.rule_id}")
        lines.append(f"- **Score:** {finding.score:.1f}/100")
        if finding.tier:
            lines.append(f"- **Tier:** {finding.tier.value}")
        if finding.bucket:
            lines.append(f"- **Bucket:** {finding.bucket.value}")
        if finding.confidence is not None:
            lines.append(f"- **Confidence:** {finding.confidence}%")
        if finding.explanation:
            lines.append(f"- **Explanation:** {finding.explanation}")
        if finding.fix_hint:
            lines.append(f"- **Fix Hint:** {finding.fix_hint}")
        lines.append("")

    # Conclusive Safe (filtered)
    conclusive_safe = [f for f in report.findings if f.bucket.value == "conclusive_safe"]
    if conclusive_safe:
        lines.append("## Filtered as Conclusive Safe")
        lines.append("")
        lines.append(f"The following {len(conclusive_safe)} findings were determined to be safe and filtered from the priority list:")
        lines.append("")
        for f in conclusive_safe[:10]:
            lines.append(f"- {f.id}: {f.title} (severity {f.severity})")
        if len(conclusive_safe) > 10:
            lines.append(f"... and {len(conclusive_safe) - 10} more")
        lines.append("")

    # Diagnostics
    if report.warnings:
        lines.append("## Diagnostics")
        lines.append("")
        for warning in report.warnings:
            lines.append(f"- {warning}")
        lines.append("")

    # Footer
    lines.append("---")
    lines.append(f"*Report generated by VULCAN v{report.meta.vulcan_version}*")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines))
    logger.info(f"Markdown report written: {output_path}")


def write_text_report(report: Report, output_path: Path) -> None:
    """Write plain text report (alias for markdown)."""
    write_markdown_report(report, output_path)

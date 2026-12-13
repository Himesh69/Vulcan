#!/usr/bin/env python3
"""
VULCAN Evaluation Script

Compares VULCAN report.json against ground_truth.yaml to compute:
- Noise reduction percentage
- LLM call ratio
- Top-5 precision vs severity-only ranking
- Bucket assignment accuracy
- Tier assignment accuracy
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml
from rich.console import Console
from rich.table import Table

console = Console()


def load_report(report_path: Path) -> dict[str, Any]:
    """Load VULCAN report.json."""
    with open(report_path) as f:
        return json.load(f)


def load_ground_truth(gt_path: Path) -> dict[str, Any]:
    """Load ground_truth.yaml."""
    with open(gt_path) as f:
        return yaml.safe_load(f)


def compute_metrics(report: dict, ground_truth: dict) -> dict[str, Any]:
    """Compute evaluation metrics."""
    findings = report.get("findings", [])
    gt_cases = {case["case_id"]: case for case in ground_truth.get("ground_truth", [])}
    
    # Summary from report
    summary = report.get("summary", {})
    
    metrics = {
        "total_findings": summary.get("total_findings", 0),
        "noise_reduction_pct": summary.get("noise_reduction_pct", 0.0),
        "llm_calls": summary.get("llm_calls", 0),
        "llm_cache_hits": summary.get("llm_cache_hits", 0),
        "llm_call_ratio": summary.get("llm_call_ratio", 0.0),
        "by_tier": summary.get("by_tier", {}),
        "by_bucket": summary.get("by_bucket", {}),
    }
    
    # Bucket accuracy
    bucket_correct = 0
    bucket_total = 0
    
    tier_correct = 0
    tier_total = 0
    
    for finding in findings:
        finding_id = finding.get("id")
        if finding_id in gt_cases:
            gt = gt_cases[finding_id]
            bucket_total += 1
            if finding.get("bucket") == gt.get("expected", {}).get("bucket"):
                bucket_correct += 1
            
            tier_total += 1
            if finding.get("tier") == gt.get("expected", {}).get("priority_tier"):
                tier_correct += 1
    
    metrics["bucket_accuracy"] = bucket_correct / bucket_total if bucket_total > 0 else 0.0
    metrics["tier_accuracy"] = tier_correct / tier_total if tier_total > 0 else 0.0
    
    # Top-5 precision
    tier_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            tier_order.get(f.get("tier", "P4"), 4),
            -f.get("score", 0)
        )
    )
    
    top5 = sorted_findings[:5]
    top5_gt_correct = sum(
        1 for f in top5 
        if f.get("id") in gt_cases and gt_cases[f["id"]].get("expected", {}).get("priority_tier") in ["P1", "P2"]
    )
    metrics["top5_precision"] = top5_gt_correct / 5 if top5 else 0.0
    
    # Severity-only baseline (for comparison)
    severity_sorted = sorted(findings, key=lambda f: -f.get("severity", 0))
    top5_sev = severity_sorted[:5]
    top5_sev_correct = sum(
        1 for f in top5_sev
        if f.get("id") in gt_cases and gt_cases[f["id"]].get("expected", {}).get("priority_tier") in ["P1", "P2"]
    )
    metrics["top5_precision_severity_only"] = top5_sev_correct / 5 if top5_sev else 0.0
    
    return metrics


def print_metrics(metrics: dict[str, Any]) -> None:
    """Print metrics in a nice table."""
    console.print("\n[bold cyan]VULCAN Evaluation Results[/bold cyan]\n")
    
    # Core metrics
    table = Table(title="Core Metrics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    for key, value in metrics.items():
        if key not in ["by_tier", "by_bucket"]:
            if isinstance(value, float):
                table.add_row(key, f"{value:.2%}" if "pct" in key or "ratio" in key or "accuracy" in key or "precision" in key else f"{value:.2f}")
            else:
                table.add_row(key, str(value))
    
    console.print(table)
    
    # By tier
    if metrics.get("by_tier"):
        tier_table = Table(title="Findings by Tier")
        tier_table.add_column("Tier", style="cyan")
        tier_table.add_column("Count", style="green")
        for tier in ["P1", "P2", "P3", "P4"]:
            if tier in metrics["by_tier"]:
                tier_table.add_row(tier, str(metrics["by_tier"][tier]))
        console.print(tier_table)
    
    # By bucket
    if metrics.get("by_bucket"):
        bucket_table = Table(title="Findings by Bucket")
        bucket_table.add_column("Bucket", style="cyan")
        bucket_table.add_column("Count", style="green")
        for bucket in ["conclusive_danger", "conclusive_safe", "ambiguous", "not_analyzed"]:
            if bucket in metrics["by_bucket"]:
                bucket_table.add_row(bucket, str(metrics["by_bucket"][bucket]))
        console.print(bucket_table)


def main():
    parser = argparse.ArgumentParser(description="VULCAN Evaluation Script")
    parser.add_argument("report", type=Path, help="Path to report.json")
    parser.add_argument("ground_truth", type=Path, help="Path to ground_truth.yaml")
    parser.add_argument("--output", type=Path, help="Output JSON path for metrics")
    parser.add_argument("--fail-on-bucket-acc", type=float, help="Fail if bucket accuracy below threshold")
    parser.add_argument("--fail-on-tier-acc", type=float, help="Fail if tier accuracy below threshold")
    
    args = parser.parse_args()
    
    if not args.report.exists():
        console.print(f"[red]Report not found: {args.report}[/red]")
        sys.exit(1)
    
    if not args.ground_truth.exists():
        console.print(f"[red]Ground truth not found: {args.ground_truth}[/red]")
        sys.exit(1)
    
    report = load_report(args.report)
    ground_truth = load_ground_truth(args.ground_truth)
    
    metrics = compute_metrics(report, ground_truth)
    print_metrics(metrics)
    
    # Check thresholds
    exit_code = 0
    if args.fail_on_bucket_acc and metrics["bucket_accuracy"] < args.fail_on_bucket_acc:
        console.print(f"[red]Bucket accuracy {metrics['bucket_accuracy']:.2%} below threshold {args.fail_on_bucket_acc:.2%}[/red]")
        exit_code = 1
    
    if args.fail_on_tier_acc and metrics["tier_accuracy"] < args.fail_on_tier_acc:
        console.print(f"[red]Tier accuracy {metrics['tier_accuracy']:.2%} below threshold {args.fail_on_tier_acc:.2%}[/red]")
        exit_code = 1
    
    if args.output:
        with open(args.output, "w") as f:
            json.dump(metrics, f, indent=2)
        console.print(f"\n[green]Metrics saved to {args.output}[/green]")
    
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
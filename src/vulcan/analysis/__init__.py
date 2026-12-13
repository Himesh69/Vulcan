"""
VULCAN Analysis Package

Joern-based reachability and taint analysis, bucketing, confidence, and code slicing.
"""

from .buckets import assign_bucket, bucket_findings, get_bucket_stats
from .confidence import compute_confidence, compute_confidences
from .joern_runner import (
    apply_joern_results,
    build_cpg,
    parse_joern_results,
    prepare_findings_input,
    run_joern_analysis,
    run_joern_script,
)
from .slices import extract_code_slice, extract_method_slice, get_slice_for_llm

__all__ = [
    "build_cpg",
    "run_joern_script",
    "parse_joern_results",
    "prepare_findings_input",
    "apply_joern_results",
    "run_joern_analysis",
    "assign_bucket",
    "bucket_findings",
    "get_bucket_stats",
    "compute_confidence",
    "compute_confidences",
    "extract_code_slice",
    "extract_method_slice",
    "get_slice_for_llm",
]

"""
VULCAN - Security Findings Consolidation & Prioritization Pipeline

A platform-agnostic Docker container that consolidates Trivy (SCA) and SonarCloud (SAST)
findings, applies Joern CPG-based reachability and taint analysis, optionally enriches
with LLM contextual reasoning, and outputs a ranked report.
"""

__version__ = "1.0.0"
__author__ = "Team 08, VVIT Capstone"
__license__ = "MIT"

from vulcan.config import VulcanConfig, load_config
from vulcan.models import (
    ExitCode,
    Finding,
    FindingBucket,
    FindingCategory,
    LLMProvider,
    PriorityTier,
    ReachabilityStatus,
    Report,
    ScanMeta,
    SourceTool,
    TaintStatus,
)

__all__ = [
    "__version__",
    "__author__",
    "__license__",
    "Finding",
    "Report",
    "ScanMeta",
    "SourceTool",
    "FindingCategory",
    "FindingBucket",
    "ReachabilityStatus",
    "TaintStatus",
    "PriorityTier",
    "LLMProvider",
    "ExitCode",
    "load_config",
    "VulcanConfig",
]

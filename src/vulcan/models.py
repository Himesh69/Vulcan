"""
VULCAN Core Data Models

All schemas for the VULCAN pipeline. Uses Pydantic v2 for strict validation.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# =============================================================================
# Enums
# =============================================================================

class SourceTool(str, Enum):
    TRIVY = "trivy"
    SONARCLOUD = "sonarcloud"


class FindingCategory(str, Enum):
    DEPENDENCY = "dependency"
    CODE = "code"
    SECRET = "secret"
    OTHER = "other"


class FindingBucket(str, Enum):
    CONCLUSIVE_SAFE = "conclusive_safe"
    CONCLUSIVE_DANGER = "conclusive_danger"
    AMBIGUOUS = "ambiguous"
    NOT_ANALYZED = "not_analyzed"


class ReachabilityStatus(str, Enum):
    REACHABLE = "reachable"
    NOT_REACHABLE = "not_reachable"
    UNKNOWN = "unknown"


class TaintStatus(str, Enum):
    DANGER = "danger"
    SAFE = "safe"
    AMBIGUOUS = "ambiguous"
    NOT_APPLICABLE = "not_applicable"


class PriorityTier(str, Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class LLMProvider(str, Enum):
    ANTHROPIC = "anthropic"
    OLLAMA = "ollama"
    OPENAI = "openai"
    AZURE_OPENAI = "azure_openai"
    GOOGLE_VERTEX = "google_vertex"
    COHERE = "cohere"
    MISTRAL = "mistral"


class LLMExploitability(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class LLMImpact(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class LLMScope(str, Enum):
    LOCAL = "local"
    COMPONENT = "component"
    SYSTEM = "system"


class LLMVerdict(str, Enum):
    LIKELY_EXPLOITABLE = "likely_exploitable"
    LIKELY_SAFE = "likely_safe"
    UNCERTAIN = "uncertain"


class ExitCode(int, Enum):
    SUCCESS = 0
    GATE_FAILED = 1
    CONFIG_ERROR = 2
    SCANNERS_FAILED = 3
    OUTPUT_ERROR = 4
    INTERNAL_ERROR = 5


# =============================================================================
# Supporting Models
# =============================================================================

class PackageRef(BaseModel):
    """Reference to a package/dependency."""
    model_config = ConfigDict(extra="forbid")

    name: str
    version: str
    fixed_version: str | None = None
    ecosystem: str = "pypi"


class Location(BaseModel):
    """Source code location."""
    model_config = ConfigDict(extra="forbid")

    file: str
    line_start: int | None = None
    line_end: int | None = None


class Reachability(BaseModel):
    """Reachability analysis result."""
    model_config = ConfigDict(extra="forbid")

    status: ReachabilityStatus
    entry_points: list[str] = Field(default_factory=list)
    call_path: list[str] = Field(default_factory=list)
    symbol_level: bool = False
    notes: str | None = None


class TaintPathStep(BaseModel):
    """Single step in a taint path."""
    model_config = ConfigDict(extra="forbid")

    file: str
    line: int
    code: str


class TaintResult(BaseModel):
    """Taint analysis result."""
    model_config = ConfigDict(extra="forbid")

    status: TaintStatus
    source: str | None = None
    sink: str | None = None
    path: list[TaintPathStep] = Field(default_factory=list)
    sanitizers_found: list[str] = Field(default_factory=list)
    notes: str | None = None


class LLMAssessment(BaseModel):
    """LLM contextual reasoning output."""
    model_config = ConfigDict(extra="forbid")

    exploitability: LLMExploitability
    impact: LLMImpact
    scope: LLMScope
    verdict: LLMVerdict
    confidence: int = Field(ge=0, le=100)
    rationale: str
    suggested_fix: str


class Finding(BaseModel):
    """
    Unified finding schema. All scanners normalize to this.
    """
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    # Core identity
    id: str
    source_tool: SourceTool
    category: FindingCategory = FindingCategory.OTHER

    # Finding details
    title: str
    description: str
    rule_id: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)

    # Location
    file: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    language: str | None = None

    # Package info (for SCA findings)
    package: PackageRef | None = None

    # Severity
    raw_severity: str
    severity: int = Field(ge=1, le=5)  # Normalized 1-5
    cvss: float | None = None

    # EPSS
    epss: float | None = None
    epss_percentile: float | None = None

    # Raw scanner record for traceability
    raw: dict[str, Any] = Field(default_factory=dict)

    # --- Filled by later stages ---
    reachability: Reachability | None = None
    taint: TaintResult | None = None
    bucket: FindingBucket = FindingBucket.NOT_ANALYZED
    confidence: int | None = Field(default=None, ge=0, le=100)
    llm: LLMAssessment | None = None
    analysis_status: list[str] = Field(default_factory=list)

    # Scoring
    score: float | None = Field(default=None, ge=0, le=100)
    tier: PriorityTier | None = None
    explanation: str | None = None
    fix_hint: str | None = None

    @classmethod
    def generate_id(
        cls,
        source_tool: SourceTool,
        rule_id_or_cve: str,
        file: str | None,
        line: int | None,
        package: PackageRef | None = None,
    ) -> str:
        """Generate stable finding ID."""
        parts = [source_tool.value, rule_id_or_cve]
        if file:
            parts.append(file)
        if line:
            parts.append(str(line))
        if package:
            parts.append(f"{package.name}@{package.version}")
        raw = "|".join(parts)
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def add_status(self, status: str) -> None:
        """Add analysis status tag."""
        if status not in self.analysis_status:
            self.analysis_status.append(status)


class ScanMeta(BaseModel):
    """Metadata about a scan run."""
    model_config = ConfigDict(extra="forbid")

    vulcan_version: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    repo_path: str | None = None
    commit: str | None = None
    branch: str | None = None
    scanners_used: list[SourceTool] = Field(default_factory=list)
    llm_provider: LLMProvider | None = None
    llm_model: str | None = None
    prompt_version: str | None = None
    config_hash: str | None = None
    flags: dict[str, Any] = Field(default_factory=dict)


class SourceSummary(BaseModel):
    """Summary per source scanner."""
    model_config = ConfigDict(extra="forbid")

    name: SourceTool
    status: Literal["success", "skipped", "failed", "partial"]
    artifact_path: str | None = None
    records_read: int = 0
    findings_emitted: int = 0
    warnings: list[str] = Field(default_factory=list)


class SummaryMetrics(BaseModel):
    """Aggregate summary metrics."""
    model_config = ConfigDict(extra="forbid")

    total_findings: int = 0
    by_source: dict[SourceTool, int] = Field(default_factory=dict)
    by_category: dict[FindingCategory, int] = Field(default_factory=dict)
    by_bucket: dict[FindingBucket, int] = Field(default_factory=dict)
    by_tier: dict[PriorityTier, int] = Field(default_factory=dict)
    by_severity: dict[int, int] = Field(default_factory=dict)
    llm_calls: int = 0
    llm_cache_hits: int = 0
    llm_skipped_budget: int = 0
    llm_skipped_no_key: int = 0
    noise_reduction_pct: float = 0.0
    llm_call_ratio: float = 0.0
    duration_seconds: dict[str, float] = Field(default_factory=dict)


class Report(BaseModel):
    """Complete VULCAN report - source of truth."""
    model_config = ConfigDict(extra="forbid")

    meta: ScanMeta
    sources: list[SourceSummary]
    summary: SummaryMetrics
    findings: list[Finding]
    warnings: list[str] = Field(default_factory=list)
    correlations: list[dict[str, Any]] = Field(default_factory=list)

    def to_json(self) -> str:
        return self.model_dump_json(indent=2, exclude_none=True)


class GateResult(BaseModel):
    """Gate evaluation result."""
    model_config = ConfigDict(extra="forbid")

    passed: bool
    highest_tier_found: PriorityTier | None = None
    failing_findings: list[str] = Field(default_factory=list)  # finding IDs
    fail_on: PriorityTier


# =============================================================================
# Configuration Models
# =============================================================================

class SeverityNormalizationRule(BaseModel):
    """Rule for normalizing source severity to 1-5."""
    model_config = ConfigDict(extra="forbid")

    source: SourceTool
    raw_values: list[str]
    normalized: int = Field(ge=1, le=5)


class LanguageProfile(BaseModel):
    """Language-specific Joern configuration."""
    model_config = ConfigDict(extra="forbid")

    language: str
    frontend: str
    entry_points: dict[str, Any] = Field(default_factory=dict)
    sources: list[dict[str, Any]] = Field(default_factory=list)
    sinks: dict[str, list[str]] = Field(default_factory=dict)
    import_map: dict[str, str] = Field(default_factory=dict)


class ScoringWeights(BaseModel):
    """Scoring component weights."""
    model_config = ConfigDict(extra="forbid")

    severity: float = 0.35
    epss: float = 0.20
    reachability: float = 0.25
    taint: float = 0.20


class TierThresholds(BaseModel):
    """Priority tier thresholds."""
    model_config = ConfigDict(extra="forbid")

    p1_min: int = 75
    p2_min: int = 50
    p3_min: int = 25


class LLMModelConfig(BaseModel):
    """Configuration for a specific model to test in benchmarking."""
    model_config = ConfigDict(extra="forbid")

    name: str
    provider: LLMProvider
    model: str
    api_key_env: str | None = None  # Environment variable name for API key
    base_url: str | None = None
    temperature: float = 0.0
    max_retries: int = 2
    timeout_seconds: int = 60
    max_tokens: int = 1024
    extra_params: dict[str, Any] = Field(default_factory=dict)


class BenchmarkConfig(BaseModel):
    """Configuration for model benchmarking."""
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    models: list[str] = Field(default_factory=list)  # Model names from models dict
    test_findings: int = 50  # Number of findings to test
    output_path: str = "/output/benchmark_results.json"
    compare_metrics: list[str] = Field(default_factory=lambda: [
        "accuracy", "latency", "cost", "consistency"
    ])
    ground_truth_path: str | None = None  # Path to ground truth for accuracy


class LLMConfig(BaseModel):
    """LLM configuration."""
    model_config = ConfigDict(extra="forbid")

    provider: LLMProvider = LLMProvider.ANTHROPIC
    model: str = "claude-3-5-sonnet-latest"
    max_calls: int = 25
    temperature: float = 0.0
    max_retries: int = 2
    timeout_seconds: int = 60
    concurrency: int = 3
    prompt_version: str = "1.0"
    ollama_host: str = "http://host.docker.internal:11434"

    # Batching and rate limiting (for free tier providers)
    batch_size: int = 1  # 1 = no batching, >1 = batch multiple findings per call
    rate_limit_rpm: int = 0  # 0 = no limit
    rate_limit_rpd: int = 0  # 0 = no limit

    # API keys (loaded from env by config loader)
    anthropic_api_key: str | None = None
    openai_api_key: str | None = None
    openai_base_url: str | None = None
    openrouter_api_key: str | None = None

    # Multi-model benchmarking
    models: dict[str, LLMModelConfig] = Field(default_factory=dict)
    benchmark: BenchmarkConfig | None = None

    @property
    def provider_kwargs(self) -> dict:
        """Get kwargs for provider creation based on config."""
        base = {
            "model": self.model,
            "temperature": self.temperature,
            "max_retries": self.max_retries,
            "timeout_seconds": self.timeout_seconds,
            "batch_size": self.batch_size,
            "rate_limit_rpm": self.rate_limit_rpm,
            "rate_limit_rpd": self.rate_limit_rpd,
        }

        if self.provider == LLMProvider.ANTHROPIC:
            base["api_key"] = getattr(self, 'anthropic_api_key', None)
        elif self.provider == LLMProvider.OPENAI:
            base["api_key"] = getattr(self, 'openai_api_key', None)
            base["base_url"] = getattr(self, 'openai_base_url', None)
        elif self.provider == LLMProvider.OLLAMA:
            base["host"] = self.ollama_host

        return base


class JoernConfig(BaseModel):
    """Joern configuration."""
    model_config = ConfigDict(extra="forbid")

    memory_mb: int = 3072
    timeout_seconds: int = 300
    use_server_mode: bool = False
    server_url: str | None = None


class EPSSConfig(BaseModel):
    """EPSS enrichment configuration."""
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    api_url: str = "https://api.first.org/data/v1/epss"
    batch_size: int = 100
    cache_path: str = "/output/.cache/epss.json"
    offline_csv_path: str | None = None
    timeout_seconds: int = 30


class VulcanConfig(BaseModel):
    """Main VULCAN configuration."""
    model_config = ConfigDict(extra="forbid")

    # Trivy
    enable_trivy: bool = True
    trivy_exclude_paths: list[str] = Field(default_factory=list)
    trivy_cache_dir: str = "/tmp/trivy-cache"
    trivy_db_repository: str = "ghcr.io/aquasecurity/trivy-db:2"

    # SonarCloud
    enable_sonarcloud: bool = True
    sonar_project_key: str | None = None
    sonar_organization: str | None = None
    sonar_host_url: str = "https://sonarcloud.io"
    sonar_token: str | None = None

    # Language
    language: str = "python"
    language_profile: str | None = None  # path to custom profile

    # Scoring
    scoring_weights: ScoringWeights = Field(default_factory=ScoringWeights)
    tier_thresholds: TierThresholds = Field(default_factory=TierThresholds)

    # LLM
    llm: LLMConfig = Field(default_factory=LLMConfig)

    # Joern
    joern: JoernConfig = Field(default_factory=JoernConfig)
    joern_java_opts: str = "-Xmx3g"

    # EPSS
    epss: EPSSConfig = Field(default_factory=EPSSConfig)

    # Sanitizers
    sanitizers_path: str = "rules/sanitizers.yaml"
    vuln_symbols_path: str = "rules/vuln_symbols.yaml"

    # Output
    output_dir: str = "/output"
    work_dir: str = "/output/work"
    workspace_path: str | None = None  # set dynamically at runtime

    # Gate
    fail_on: PriorityTier = PriorityTier.P1

    # Misc
    verbose: bool = False
    resume: bool = False


# =============================================================================
# Severity Normalization Tables (from PRD 6.2)
# =============================================================================

DEFAULT_SEVERITY_NORMALIZATION: list[SeverityNormalizationRule] = [
    # Trivy
    SeverityNormalizationRule(source=SourceTool.TRIVY, raw_values=["UNKNOWN"], normalized=1),
    SeverityNormalizationRule(source=SourceTool.TRIVY, raw_values=["LOW"], normalized=2),
    SeverityNormalizationRule(source=SourceTool.TRIVY, raw_values=["MEDIUM"], normalized=3),
    SeverityNormalizationRule(source=SourceTool.TRIVY, raw_values=["HIGH"], normalized=4),
    SeverityNormalizationRule(source=SourceTool.TRIVY, raw_values=["CRITICAL"], normalized=5),
    # SonarCloud
    SeverityNormalizationRule(source=SourceTool.SONARCLOUD, raw_values=["INFO"], normalized=1),
    SeverityNormalizationRule(source=SourceTool.SONARCLOUD, raw_values=["MINOR"], normalized=2),
    SeverityNormalizationRule(source=SourceTool.SONARCLOUD, raw_values=["MAJOR"], normalized=3),
    SeverityNormalizationRule(source=SourceTool.SONARCLOUD, raw_values=["CRITICAL"], normalized=4),
    SeverityNormalizationRule(source=SourceTool.SONARCLOUD, raw_values=["BLOCKER"], normalized=5),
    # Hotspot probabilities
    SeverityNormalizationRule(source=SourceTool.SONARCLOUD, raw_values=["HOTSPOT_LOW"], normalized=2),
    SeverityNormalizationRule(source=SourceTool.SONARCLOUD, raw_values=["HOTSPOT_MEDIUM"], normalized=3),
    SeverityNormalizationRule(source=SourceTool.SONARCLOUD, raw_values=["HOTSPOT_HIGH"], normalized=4),
]


def normalize_severity(source: SourceTool, raw: str) -> int:
    """Normalize raw severity to 1-5 scale."""
    raw_upper = raw.upper()
    for rule in DEFAULT_SEVERITY_NORMALIZATION:
        if rule.source == source and raw_upper in [v.upper() for v in rule.raw_values]:
            return rule.normalized
    # Default fallback
    return 3


# =============================================================================
# Helper Functions
# =============================================================================

def compute_config_hash(config: VulcanConfig) -> str:
    """Compute hash of config for reproducibility tracking."""
    # Exclude runtime-only fields
    data = config.model_dump(exclude={"llm": {"prompt_version"}})
    json_str = json.dumps(data, sort_keys=True, default=str)
    return hashlib.sha256(json_str.encode()).hexdigest()[:16]

"""
VULCAN Configuration Loader

Loads configuration from YAML file and environment variables.
Environment variables take precedence over YAML.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from vulcan.models import (
    DEFAULT_SEVERITY_NORMALIZATION,
    EPSSConfig,
    FindingBucket,
    FindingCategory,
    JoernConfig,
    LanguageProfile,
    LLMConfig,
    LLMExploitability,
    LLMImpact,
    LLMProvider,
    LLMScope,
    LLMVerdict,
    PriorityTier,
    ReachabilityStatus,
    ScoringWeights,
    SeverityNormalizationRule,
    SourceTool,
    TaintStatus,
    TierThresholds,
    VulcanConfig,
    normalize_severity,
)

# =============================================================================
# Environment Variable Mapping
# =============================================================================

ENV_MAPPING = {
    # SonarCloud
    "SONAR_TOKEN": "sonar_token",
    "SONAR_ORGANIZATION": "sonar_organization",
    "SONAR_PROJECT_KEY": "sonar_project_key",
    "SONAR_HOST_URL": "sonar_host_url",

    # LLM
    "ANTHROPIC_API_KEY": "anthropic_api_key",
    "VULCAN_LLM_PROVIDER": "llm.provider",
    "VULCAN_LLM_MODEL": "llm.model",
    "OLLAMA_HOST": "llm.ollama_host",
    "VULCAN_MAX_LLM_CALLS": "llm.max_calls",
    "VULCAN_BATCH_SIZE": "llm.batch_size",
    "VULCAN_RATE_LIMIT_RPM": "llm.rate_limit_rpm",
    "VULCAN_RATE_LIMIT_RPD": "llm.rate_limit_rpd",
    "OPENAI_API_KEY": "llm.openai_api_key",
    "OPENAI_BASE_URL": "llm.openai_base_url",
    "OPENROUTER_API_KEY": "llm.openrouter_api_key",

    # Trivy
    "TRIVY_CACHE_DIR": "trivy_cache_dir",
    "TRIVY_DB_REPOSITORY": "trivy_db_repository",

    # Joern
    "JOERN_MEMORY_MB": "joern.memory_mb",
    "JAVA_OPTS": "joern_java_opts",

    # General
    "VULCAN_CONFIG": "config_path",
    "VULCAN_OUTPUT_DIR": "output_dir",
    "VULCAN_VERBOSE": "verbose",
    "VULCAN_RESUME": "resume",
    "VULCAN_FAIL_ON": "fail_on",
}


def _parse_env_value(key: str, value: str) -> Any:
    """Parse environment variable value to appropriate type."""
    # Boolean
    if value.lower() in ("true", "false"):
        return value.lower() == "true"

    # Integer
    if key in ("VULCAN_MAX_LLM_CALLS", "JOERN_MEMORY_MB", "VULCAN_VERBOSE", "VULCAN_RESUME",
               "VULCAN_BATCH_SIZE", "VULCAN_RATE_LIMIT_RPM", "VULCAN_RATE_LIMIT_RPD"):
        try:
            return int(value)
        except ValueError:
            pass

    # Enum mappings
    if key == "VULCAN_LLM_PROVIDER":
        return LLMProvider(value.lower())

    if key == "VULCAN_FAIL_ON":
        return PriorityTier(value.upper())

    return value


def _set_nested(config: dict, path: str, value: Any) -> None:
    """Set nested dict value using dot notation path."""
    keys = path.split(".")
    current = config
    for k in keys[:-1]:
        if k not in current:
            current[k] = {}
        current = current[k]
    current[keys[-1]] = value


def load_config(config_path: str | None = None) -> VulcanConfig:
    """
    Load VULCAN configuration from YAML file and environment variables.

    Priority (highest to lowest):
    1. Environment variables
    2. YAML config file
    3. Defaults

    Args:
        config_path: Path to YAML config file. If None, searches for vulcan.yaml
                     in current directory, then /etc/vulcan/, then uses defaults.

    Returns:
        Validated VulcanConfig instance.
    """
    # Start with empty config dict
    config_dict: dict[str, Any] = {}

    # 1. Load from YAML file if provided or found
    yaml_path = _find_config_file(config_path)
    if yaml_path and yaml_path.exists():
        with open(yaml_path) as f:
            yaml_config = yaml.safe_load(f) or {}
        config_dict = _merge_dicts(config_dict, yaml_config)
        # Flatten nested sections to match VulcanConfig flat fields
        config_dict = _flatten_config(config_dict)

    # 2. Apply environment variable overrides
    for env_var, config_key in ENV_MAPPING.items():
        if env_var in os.environ:
            value = _parse_env_value(env_var, os.environ[env_var])
            _set_nested(config_dict, config_key, value)

    # 3. Handle special env vars not in mapping
    # SONAR_TOKEN is required for SonarCloud but not stored in config
    if "SONAR_TOKEN" in os.environ:
        config_dict.setdefault("sonar_token", os.environ["SONAR_TOKEN"])

    if "ANTHROPIC_API_KEY" in os.environ:
        config_dict.setdefault("anthropic_api_key", os.environ["ANTHROPIC_API_KEY"])

    # 4. Validate and create config object
    try:
        config = VulcanConfig(**config_dict)
    except ValidationError as e:
        raise ValueError(f"Invalid configuration: {e}")

    return config


def _find_config_file(explicit_path: str | None) -> Path | None:
    """Find the config file to use."""
    if explicit_path:
        return Path(explicit_path)

    # Search order
    candidates = [
        Path.cwd() / "vulcan.yaml",
        Path.cwd() / "vulcan.yml",
        Path("/etc/vulcan/vulcan.yaml"),
        Path("/etc/vulcan/vulcan.yml"),
    ]

    for path in candidates:
        if path.exists():
            return path

    return None


def _merge_dicts(base: dict, override: dict) -> dict:
    """Deep merge two dictionaries."""
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _merge_dicts(result[key], value)
        else:
            result[key] = value
    return result


def _flatten_config(config_dict: dict[str, Any]) -> dict[str, Any]:
    """
    Flatten nested YAML config sections to match VulcanConfig flat fields.

    Maps nested sections to flat fields that VulcanConfig expects.
    Nested models (llm, joern, epss, scoring_weights, tier_thresholds) are kept as-is.
    """
    flattened = config_dict.copy()

    # Trivy section -> flat fields
    if "trivy" in config_dict:
        trivy = config_dict["trivy"]
        if isinstance(trivy, dict):
            if "exclude_paths" in trivy:
                flattened["trivy_exclude_paths"] = trivy["exclude_paths"]
            if "cache_dir" in trivy:
                flattened["trivy_cache_dir"] = trivy["cache_dir"]
            if "db_repository" in trivy:
                flattened["trivy_db_repository"] = trivy["db_repository"]
            if "enabled" in trivy:
                flattened["enable_trivy"] = trivy["enabled"]
        # Remove the nested section to avoid extra=forbid error
        flattened.pop("trivy", None)

    # SonarCloud section -> flat fields
    if "sonar" in config_dict:
        sonar = config_dict["sonar"]
        if isinstance(sonar, dict):
            if "project_key" in sonar:
                flattened["sonar_project_key"] = sonar["project_key"]
            if "organization" in sonar:
                flattened["sonar_organization"] = sonar["organization"]
            if "host_url" in sonar:
                flattened["sonar_host_url"] = sonar["host_url"]
            if "enabled" in sonar:
                flattened["enable_sonarcloud"] = sonar["enabled"]
        flattened.pop("sonar", None)

    # Joern section -> nested JoernConfig model (keep as-is if it matches)
    # The model expects joern: JoernConfig, so we keep it

    # EPSS section -> nested EPSSConfig model (keep as-is)

    # Scoring section -> split into scoring_weights and tier_thresholds
    if "scoring" in config_dict:
        scoring = config_dict["scoring"]
        if isinstance(scoring, dict):
            if "weights" in scoring:
                flattened["scoring_weights"] = scoring["weights"]
            if "thresholds" in scoring:
                flattened["tier_thresholds"] = scoring["thresholds"]
        flattened.pop("scoring", None)

    # Output section -> flat fields
    if "output" in config_dict:
        output = config_dict["output"]
        if isinstance(output, dict):
            if "directory" in output:
                flattened["output_dir"] = output["directory"]
            if "work_dir" in output:
                flattened["work_dir"] = output["work_dir"]
            if "fail_on" in output:
                flattened["fail_on"] = output["fail_on"]
            # formats is handled elsewhere (not in VulcanConfig)
        flattened.pop("output", None)

    # Language section -> flat field
    if "language" in config_dict and isinstance(config_dict["language"], dict):
        lang = config_dict["language"]
        if "name" in lang:
            flattened["language"] = lang["name"]
        if "profile" in lang:
            flattened["language_profile"] = lang["profile"]
        flattened.pop("language", None)

    return flattened


def load_language_profile(profile_path: str | None = None) -> LanguageProfile:
    """Load Joern language profile from YAML."""
    if profile_path:
        path = Path(profile_path)
    else:
        # Default to built-in Python profile
        path = Path(__file__).parent.parent.parent / "joern" / "profiles" / "python.yaml"

    if not path.exists():
        raise FileNotFoundError(f"Language profile not found: {path}")

    with open(path) as f:
        data = yaml.safe_load(f) or {}

    return LanguageProfile(**data)


def load_sanitizers(sanitizers_path: str) -> dict[str, Any]:
    """Load sanitizer ruleset from YAML."""
    path = Path(sanitizers_path)
    if not path.exists():
        # Return empty/default sanitizers if file doesn't exist
        return {"sanitizers": []}

    with open(path) as f:
        data = yaml.safe_load(f) or {}

    return data


def load_vuln_symbols(vuln_symbols_path: str) -> dict[str, list[str]]:
    """Load vulnerable symbol map from YAML."""
    path = Path(vuln_symbols_path)
    if not path.exists():
        return {}

    with open(path) as f:
        data = yaml.safe_load(f) or {}

    # Expected format: { "CVE-2023-XXXX": ["func1", "func2"] }
    return data.get("vuln_symbols", {})


def create_example_config() -> str:
    """Generate example vulcan.yaml content."""
    config = VulcanConfig()
    return yaml.dump(config.model_dump(exclude_none=True), sort_keys=False, default_flow_style=False)


# =============================================================================
# Re-export enums and constants for convenience
# =============================================================================

__all__ = [
    "load_config",
    "load_language_profile",
    "load_sanitizers",
    "load_vuln_symbols",
    "create_example_config",
    "normalize_severity",
    "DEFAULT_SEVERITY_NORMALIZATION",
    "VulcanConfig",
    "SourceTool",
    "FindingCategory",
    "FindingBucket",
    "ReachabilityStatus",
    "TaintStatus",
    "PriorityTier",
    "LLMProvider",
    "LLMExploitability",
    "LLMImpact",
    "LLMScope",
    "LLMVerdict",
    "SeverityNormalizationRule",
    "LanguageProfile",
    "ScoringWeights",
    "TierThresholds",
    "LLMConfig",
    "JoernConfig",
    "EPSSConfig",
]

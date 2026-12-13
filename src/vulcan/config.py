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

    # Trivy
    "TRIVY_CACHE_DIR": "trivy_cache_dir",
    "TRIVY_DB_REPOSITORY": "trivy_db_repository",

    # Joern
    "JOERN_MEMORY_MB": "joern.memory_mb",
    "JAVA_OPTS": "joern.java_opts",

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
    if key in ("VULCAN_MAX_LLM_CALLS", "JOERN_MEMORY_MB", "VULCAN_VERBOSE", "VULCAN_RESUME"):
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

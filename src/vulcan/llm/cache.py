"""
LLM Cache

Disk-based cache for LLM responses to ensure reproducibility.
Cache key: sha256(finding_id + code_slice + model + PROMPT_VERSION)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from vulcan.models import LLMAssessment
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


class LLMCache:
    """File-based cache for LLM assessments."""

    def __init__(self, cache_dir: Path):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._memory_cache: dict[str, LLMAssessment] = {}

    def _generate_key(
        self,
        finding_id: str,
        code_slice: str,
        model: str,
        prompt_version: str,
    ) -> str:
        """Generate cache key from finding ID, code slice, model, and prompt version."""
        content = f"{finding_id}|{code_slice}|{model}|{prompt_version}"
        return hashlib.sha256(content.encode()).hexdigest()

    def get(
        self,
        finding_id: str,
        code_slice: str,
        model: str,
        prompt_version: str,
    ) -> LLMAssessment | None:
        """Get cached assessment if exists."""
        key = self._generate_key(finding_id, code_slice, model, prompt_version)

        # Check memory cache first
        if key in self._memory_cache:
            logger.debug(f"LLM cache hit (memory): {finding_id}")
            return self._memory_cache[key]

        # Check disk cache
        cache_file = self.cache_dir / f"{key}.json"
        if cache_file.exists():
            try:
                with open(cache_file) as f:
                    data = json.load(f)
                assessment = LLMAssessment(**data)
                # Populate memory cache
                self._memory_cache[key] = assessment
                logger.debug(f"LLM cache hit (disk): {finding_id}")
                return assessment
            except Exception as e:
                logger.warning(f"Failed to load LLM cache: {e}")

        return None

    def set(
        self,
        finding_id: str,
        code_slice: str,
        model: str,
        prompt_version: str,
        assessment: LLMAssessment,
    ) -> None:
        """Store assessment in cache."""
        key = self._generate_key(finding_id, code_slice, model, prompt_version)

        # Store in memory
        self._memory_cache[key] = assessment

        # Store on disk
        cache_file = self.cache_dir / f"{key}.json"
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            with open(cache_file, "w") as f:
                json.dump(assessment.model_dump(), f, indent=2)
            logger.debug(f"LLM cache stored: {finding_id}")
        except Exception as e:
            logger.warning(f"Failed to store LLM cache: {e}")

    def clear(self) -> None:
        """Clear all cache entries."""
        self._memory_cache.clear()
        for f in self.cache_dir.glob("*.json"):
            try:
                f.unlink()
            except Exception:
                pass
        logger.info("LLM cache cleared")


def create_llm_cache(config) -> LLMCache:
    """Create LLM cache from config."""
    llm_cfg = config.llm if hasattr(config, "llm") else config
    cache_path = Path(getattr(llm_cfg, "cache_path", None) or "/tmp/.cache/llm")
    return LLMCache(cache_path)

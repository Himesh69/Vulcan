"""
LLM Gate

Controls which findings are sent to LLM based on bucket, category, and budget.
"""

from __future__ import annotations

from vulcan.llm.cache import LLMCache
from vulcan.models import Finding
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


class LLMGate:
    """Controls LLM calls based on policy and budget."""

    def __init__(
        self,
        max_calls: int = 25,
        cache: LLMCache | None = None,
        prompt_version: str = "1.0",
    ):
        self.max_calls = max_calls
        self.cache = cache
        self.prompt_version = prompt_version
        self.calls_made = 0
        self.cache_hits = 0
        self.skipped_budget = 0
        self.skipped_no_key = 0

    def should_call_llm(
        self,
        finding: Finding,
        has_api_key: bool = True,
    ) -> bool:
        """
        Determine if a finding should be sent to LLM.
        
        Rules (from PRD 6.5):
        - Only ambiguous findings in {code, dependency} category
        - Must have API key available (or Ollama)
        - Must not exceed max_calls budget
        """
        # Check category
        if finding.category not in ("code", "dependency"):
            return False

        # Check bucket
        if finding.bucket.value != "ambiguous":
            return False

        # Check budget
        if self.calls_made >= self.max_calls:
            logger.debug(f"LLM budget exceeded ({self.max_calls}), skipping {finding.id}")
            finding.analysis_status.append("llm_skipped:budget")
            return False

        # Check API key
        if not has_api_key:
            logger.debug(f"No API key available, skipping LLM for {finding.id}")
            finding.analysis_status.append("llm_skipped:no_key")
            return False

        return True

    def record_call(self, cached: bool = False) -> None:
        """Record an LLM call for budget tracking."""
        if cached:
            self.cache_hits += 1
        else:
            self.calls_made += 1

    def record_skip_budget(self) -> None:
        """Record a finding skipped due to budget."""
        self.skipped_budget += 1

    def record_skip_no_key(self) -> None:
        """Record a finding skipped due to missing API key."""
        self.skipped_no_key += 1

    def get_stats(self) -> dict[str, int]:
        """Get gate statistics."""
        return {
            "calls_made": self.calls_made,
            "cache_hits": self.cache_hits,
            "skipped_budget": self.skipped_budget,
            "skipped_no_key": self.skipped_no_key,
            "budget_remaining": max(0, self.max_calls - self.calls_made),
        }

    def reset(self) -> None:
        """Reset gate counters."""
        self.calls_made = 0
        self.cache_hits = 0
        self.skipped_budget = 0
        self.skipped_no_key = 0


def should_call_llm(finding: Finding, gate: LLMGate, has_api_key: bool = True) -> bool:
    """Convenience function to check if LLM should be called."""
    return gate.should_call_llm(finding, has_api_key)


def get_llm_candidates(
    findings: list,
    gate: LLMGate,
    has_api_key: bool = True,
) -> list:
    """Get list of findings that should be sent to LLM, sorted by priority."""
    candidates = []
    for f in findings:
        if gate.should_call_llm(f, has_api_key):
            # Sort by severity desc, then EPSS desc
            epss = f.epss if f.epss is not None else 0.0
            candidates.append((f, -f.severity, -epss))

    # Sort by severity desc, epss desc
    candidates.sort(key=lambda x: (x[1], x[2]))
    return [c[0] for c in candidates]

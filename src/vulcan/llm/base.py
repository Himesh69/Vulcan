"""
LLM Provider Protocol and Shared Utilities

Abstract base class for LLM providers with shared utilities.
"""

from __future__ import annotations

import asyncio
import json
import time
from abc import ABC, abstractmethod
from typing import Any

from vulcan.models import Finding, LLMAssessment


class RateLimiter:
    """Token bucket rate limiter for RPM/RPD limits."""

    def __init__(self, rpm: int = 0, rpd: int = 0):
        self.rpm = rpm
        self.rpd = rpd
        self._minute_tokens = rpm
        self._day_tokens = rpd
        self._minute_reset = time.time() + 60
        self._day_reset = time.time() + 86400
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: int = 1) -> None:
        """Acquire tokens, blocking until available."""
        if self.rpm == 0 and self.rpd == 0:
            return
        async with self._lock:
            now = time.time()
            # Reset minute bucket
            if now >= self._minute_reset:
                self._minute_tokens = self.rpm
                self._minute_reset = now + 60
            # Reset day bucket
            if now >= self._day_reset:
                self._day_tokens = self.rpd
                self._day_reset = now + 86400

            # Wait if needed
            while self._minute_tokens < tokens or (self.rpd > 0 and self._day_tokens < tokens):
                wait_time = min(
                    self._minute_reset - now if self._minute_tokens < tokens else float('inf'),
                    self._day_reset - now if self.rpd > 0 and self._day_tokens < tokens else float('inf')
                )
                await asyncio.sleep(min(wait_time, 1.0))
                now = time.time()
                if now >= self._minute_reset:
                    self._minute_tokens = self.rpm
                    self._minute_reset = now + 60
                if now >= self._day_reset:
                    self._day_tokens = self.rpd
                    self._day_reset = now + 86400

            self._minute_tokens -= tokens
            if self.rpd > 0:
                self._day_tokens -= tokens


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    def __init__(
        self,
        model: str,
        temperature: float = 0.0,
        max_retries: int = 2,
        timeout_seconds: int = 60,
        batch_size: int = 1,
        rate_limit_rpm: int = 0,
        rate_limit_rpd: int = 0,
    ):
        self.model = model
        self.temperature = temperature
        self.max_retries = max_retries
        self.timeout_seconds = timeout_seconds
        self.batch_size = max(1, batch_size)
        self.rate_limiter = RateLimiter(rate_limit_rpm, rate_limit_rpd)

    @abstractmethod
    async def assess_finding(
        self,
        finding: Finding,
        code_slice: str,
        deterministic_evidence: str,
        prompt_version: str,
    ) -> LLMAssessment:
        """
        Assess a finding using LLM.

        Args:
            finding: The finding to assess
            code_slice: Relevant code context around the finding
            deterministic_evidence: Reachability/taint evidence from Joern
            prompt_version: Version of the prompt template

        Returns:
            LLMAssessment with exploitability, impact, verdict, etc.
        """
        pass

    async def assess_batch(
        self,
        findings: list[Finding],
        code_slices: list[str],
        deterministic_evidence: list[str],
        prompt_version: str,
    ) -> list[LLMAssessment]:
        """
        Assess multiple findings in a single batch call.
        Default implementation: sequential calls with rate limiting.
        Providers should override for true batching.
        """
        await self.rate_limiter.acquire(len(findings))
        results = []
        for finding, code_slice, evidence in zip(findings, code_slices, deterministic_evidence):
            results.append(await self.assess_finding(finding, code_slice, evidence, prompt_version))
        return results

    @abstractmethod
    def get_provider_name(self) -> str:
        """Return provider name for logging/cache keys."""
        pass

    def _validate_assessment(self, assessment: LLMAssessment) -> LLMAssessment:
        """Validate assessment fields are within bounds."""
        if not 0 <= assessment.confidence <= 100:
            assessment.confidence = max(0, min(100, assessment.confidence))
        return assessment

    def _build_deterministic_evidence(self, finding: Finding) -> str:
        """Build deterministic evidence summary from Joern analysis."""
        parts = []

        if finding.reachability:
            r = finding.reachability
            if r.status.value == "reachable":
                parts.append(f"✓ REACHABLE: Call path from entry point: {' -> '.join(r.call_path[:3])}")
            elif r.status.value == "not_reachable":
                parts.append("✗ NOT REACHABLE: No call path from any entry point")
            else:
                parts.append("? REACHABILITY UNKNOWN")

        if finding.taint:
            t = finding.taint
            if t.status.value == "danger":
                parts.append(f"✓ TAINTED: Source '{t.source}' flows to sink '{t.sink}' without sanitization")
            elif t.status.value == "safe":
                parts.append(f"✓ SANITIZED: Taint path contains sanitizers: {', '.join(t.sanitizers_found)}")
            else:
                parts.append("? TAINT STATUS AMBIGUOUS")

        if finding.analysis_status:
            parts.append(f"Analysis notes: {', '.join(finding.analysis_status)}")

        return "\n".join(parts) if parts else "No deterministic evidence available"

    def _parse_llm_response(self, content: str) -> dict:
        """Parse JSON response from LLM."""
        json_start = content.find('{')
        json_end = content.rfind('}') + 1
        if json_start >= 0 and json_end > json_start:
            json_str = content[json_start:json_end]
            return json.loads(json_str)
        raise ValueError("No valid JSON in response")


# Shared prompt templates (used by all providers)
SYSTEM_PROMPT = """You are a senior application security engineer performing contextual vulnerability analysis.
You are given a security finding from static analysis tools, along with deterministic evidence from code property graph analysis (reachability, taint tracking).

Your task is to provide a structured assessment of the finding's real-world exploitability in context.

Guidelines:
- Be precise and conservative - only rate HIGH exploitability if there's clear evidence
- Consider the deterministic evidence as ground truth for reachability/taint
- The code slice shows the relevant context; the finding may be a false positive
- Consider mitigating factors: input validation, sanitization, authorization checks, etc.
- Provide a confidence score reflecting your certainty (0-100)
- Suggest a concrete, minimal fix when applicable"""


def build_user_prompt(
    finding: Finding,
    code_slice: str,
    deterministic_evidence: str,
) -> str:
    """Build the user prompt for any provider."""
    return f"""## Finding Details
- **Rule ID**: {finding.rule_id or 'N/A'}
- **Category**: {finding.category.value}
- **Severity**: {finding.severity}/5 (raw: {finding.raw_severity})
- **CWE IDs**: {', '.join(finding.cwe_ids) if finding.cwe_ids else 'N/A'}
- **File**: {finding.file or 'N/A'}
- **Lines**: {finding.line_start}-{finding.line_end if finding.line_end else finding.line_start}
- **Description**: {finding.description}

## Code Context
```
{code_slice}
```

## Deterministic Evidence
{deterministic_evidence}

## Assessment Required
Please provide a JSON response with the following fields:
- "exploitability": "low" | "medium" | "high"
- "impact": "low" | "medium" | "high"
- "scope": "local" | "component" | "system"
- "verdict": "likely_exploitable" | "likely_safe" | "uncertain"
- "confidence": 0-100 (your certainty in this assessment)
- "rationale": "Brief explanation of your reasoning"
- "suggested_fix": "Concrete, minimal code fix suggestion"

Respond ONLY with valid JSON."""


def build_batch_user_prompt(
    findings: list[Finding],
    code_slices: list[str],
    deterministic_evidence: list[str],
) -> str:
    """Build a batched user prompt for multiple findings."""
    blocks = []
    for i, (finding, code_slice, evidence) in enumerate(zip(findings, code_slices, deterministic_evidence), 1):
        blocks.append(f"""## Finding {i}
- **Rule ID**: {finding.rule_id or 'N/A'}
- **Category**: {finding.category.value}
- **Severity**: {finding.severity}/5 (raw: {finding.raw_severity})
- **CWE IDs**: {', '.join(finding.cwe_ids) if finding.cwe_ids else 'N/A'}
- **File**: {finding.file or 'N/A'}
- **Lines**: {finding.line_start}-{finding.line_end if finding.line_end else finding.line_start}
- **Description**: {finding.description}

## Code Context {i}
```
{code_slice}
```

## Deterministic Evidence {i}
{evidence}""")

    separator = "\n\n---\n\n"
    return f"""You are a senior application security engineer performing contextual vulnerability analysis.
You are given multiple security findings from static analysis tools, along with deterministic evidence from code property graph analysis (reachability, taint tracking).

Your task is to provide a structured assessment of each finding's real-world exploitability in context.

Guidelines:
- Be precise and conservative - only rate HIGH exploitability if there's clear evidence
- Consider the deterministic evidence as ground truth for reachability/taint
- The code slices show the relevant context; findings may be false positives
- Consider mitigating factors: input validation, sanitization, authorization checks, etc.
- Provide a confidence score reflecting your certainty (0-100)
- Suggest a concrete, minimal fix when applicable

{separator.join(blocks)}

## Assessment Required
Please provide a JSON object with an "assessments" array containing one object per finding (all {len(findings)} findings, in order):
{{
  "assessments": [
    {{
    "exploitability": "low" | "medium" | "high",
    "impact": "low" | "medium" | "high",
    "scope": "local" | "component" | "system",
    "verdict": "likely_exploitable" | "likely_safe" | "uncertain",
    "confidence": 0-100,
    "rationale": "Brief explanation",
    "suggested_fix": "Concrete, minimal code fix suggestion"
    }},
    ...
  ]
}}

Respond ONLY with a valid JSON object matching the schema above."""


class LLMProviderFactory:
    """Factory for creating LLM provider instances."""

    _providers = {}

    @classmethod
    def register(cls, name: str, provider_class: type):
        cls._providers[name] = provider_class

    @classmethod
    def create(cls, name: str, **kwargs) -> LLMProvider:
        if name not in cls._providers:
            raise ValueError(f"Unknown LLM provider: {name}. Available: {list(cls._providers.keys())}")
        return cls._providers[name](**kwargs)

    @classmethod
    def get_available(cls) -> list[str]:
        return list(cls._providers.keys())

"""
LLM Provider Protocol and Shared Utilities

Abstract base class for LLM providers with shared utilities.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod

from vulcan.models import Finding, LLMAssessment


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    def __init__(
        self,
        model: str,
        temperature: float = 0.0,
        max_retries: int = 2,
        timeout_seconds: int = 60,
    ):
        self.model = model
        self.temperature = temperature
        self.max_retries = max_retries
        self.timeout_seconds = timeout_seconds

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

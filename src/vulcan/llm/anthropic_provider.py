"""
Anthropic LLM Provider

Uses Anthropic SDK to call Claude models for finding assessment.
"""

from __future__ import annotations

import json
import os

import anthropic

from vulcan.llm.base import LLMProvider
from vulcan.models import Finding, LLMAssessment
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


class AnthropicProvider(LLMProvider):
    """Anthropic Claude provider for finding assessment."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str = "claude-3-5-sonnet-latest",
        temperature: float = 0.0,
        max_retries: int = 2,
        timeout_seconds: int = 60,
    ):
        super().__init__(model, temperature, max_retries, timeout_seconds)

        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise ValueError("ANTHROPIC_API_KEY not provided")

        self.client = anthropic.Anthropic(
            api_key=self.api_key,
            timeout=timeout_seconds,
            max_retries=max_retries,
        )

    def get_provider_name(self) -> str:
        return "anthropic"

    def _build_prompt(
        self,
        finding: Finding,
        code_slice: str,
        deterministic_evidence: str,
    ) -> list[dict[str, str]]:
        """Build the prompt messages for Anthropic."""

        system_prompt = """You are a senior application security engineer performing contextual vulnerability analysis. 
You are given a security finding from static analysis tools, along with deterministic evidence from code property graph analysis (reachability, taint tracking).

Your task is to provide a structured assessment of the finding's real-world exploitability in context.

Guidelines:
- Be precise and conservative - only rate HIGH exploitability if there's clear evidence
- Consider the deterministic evidence as ground truth for reachability/taint
- The code slice shows the relevant context; the finding may be a false positive
- Consider mitigating factors: input validation, sanitization, authorization checks, etc.
- Provide a confidence score reflecting your certainty (0-100)
- Suggest a concrete, minimal fix when applicable"""

        user_prompt = f"""## Finding Details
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

        return [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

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

    async def assess_finding(
        self,
        finding: Finding,
        code_slice: str,
        deterministic_evidence: str,
        prompt_version: str,
    ) -> LLMAssessment:
        """Assess a finding using Anthropic Claude."""

        if not code_slice or code_slice.strip() == "(slice extraction failed)":
            code_slice = "Code slice not available"

        messages = self._build_prompt(finding, code_slice, deterministic_evidence)

        for attempt in range(self.max_retries + 1):
            try:
                logger.debug(f"Calling Anthropic for finding {finding.id}, attempt {attempt + 1}")

                response = self.client.messages.create(
                    model=self.model,
                    max_tokens=1024,
                    temperature=self.temperature,
                    messages=messages,
                )

                # Parse JSON response
                content = response.content[0].text if response.content else "{}"

                # Try to extract JSON from response
                json_start = content.find('{')
                json_end = content.rfind('}') + 1
                if json_start >= 0 and json_end > json_start:
                    json_str = content[json_start:json_end]
                    data = json.loads(json_str)
                else:
                    raise ValueError("No valid JSON in response")

                assessment = LLMAssessment(
                    exploitability=data["exploitability"],
                    impact=data["impact"],
                    scope=data["scope"],
                    verdict=data["verdict"],
                    confidence=data["confidence"],
                    rationale=data["rationale"],
                    suggested_fix=data["suggested_fix"],
                )

                return self._validate_assessment(assessment)

            except (json.JSONDecodeError, KeyError, ValueError) as e:
                logger.warning(f"LLM response parsing failed (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries:
                    # Return default "uncertain" assessment on final failure
                    return LLMAssessment(
                        exploitability="medium",
                        impact="medium",
                        scope="component",
                        verdict="uncertain",
                        confidence=30,
                        rationale=f"LLM response parsing failed after {self.max_retries + 1} attempts: {e}",
                        suggested_fix="Manual review required",
                    )
            except Exception as e:
                logger.error(f"Anthropic API error (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries:
                    return LLMAssessment(
                        exploitability="medium",
                        impact="medium",
                        scope="component",
                        verdict="uncertain",
                        confidence=20,
                        rationale=f"API error after {self.max_retries + 1} attempts: {e}",
                        suggested_fix="Manual review required",
                    )

        # Should not reach here
        return LLMAssessment(
            exploitability="medium",
            impact="medium",
            scope="component",
            verdict="uncertain",
            confidence=20,
            rationale="Max retries exceeded",
            suggested_fix="Manual review required",
        )

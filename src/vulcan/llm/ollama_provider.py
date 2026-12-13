"""
Ollama LLM Provider

Uses local Ollama HTTP API for finding assessment.
"""

from __future__ import annotations

import json

import httpx

from vulcan.llm.base import LLMProvider
from vulcan.models import Finding, LLMAssessment, LLMExploitability, LLMImpact, LLMScope, LLMVerdict
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


class OllamaProvider(LLMProvider):
    """Ollama local LLM provider for finding assessment."""

    def __init__(
        self,
        host: str = "http://host.docker.internal:11434",
        model: str = "llama3.1",
        temperature: float = 0.0,
        max_retries: int = 2,
        timeout_seconds: int = 120,  # Longer timeout for local models
    ):
        super().__init__(model, temperature, max_retries, timeout_seconds)

        self.host = host.rstrip("/")
        self.generate_url = f"{self.host}/api/generate"
        self.client = httpx.AsyncClient(timeout=timeout_seconds)

    def get_provider_name(self) -> str:
        return "ollama"

    def _build_prompt(
        self,
        finding: Finding,
        code_slice: str,
        deterministic_evidence: str,
    ) -> str:
        """Build the prompt for Ollama (single prompt format)."""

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

        return f"{system_prompt}\n\n{user_prompt}"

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

    def _parse_llm_response(self, content: str):
        """Parse JSON response from LLM."""
        json_start = content.find('{')
        json_end = content.rfind('}') + 1
        if json_start >= 0 and json_end > json_start:
            json_str = content[json_start:json_end]
            return json.loads(json_str)
        raise ValueError("No valid JSON in response")

    def _create_fallback_assessment(self, confidence: int, rationale: str):
        """Create a fallback assessment when parsing fails."""
        return LLMAssessment(
            exploitability=LLMExploitability.MEDIUM,
            impact=LLMImpact.MEDIUM,
            scope=LLMScope.COMPONENT,
            verdict=LLMVerdict.UNCERTAIN,
            confidence=confidence,
            rationale=rationale,
            suggested_fix="Manual review required",
        )

    async def assess_finding(
        self,
        finding: Finding,
        code_slice: str,
        deterministic_evidence: str,
        prompt_version: str,
    ):

        if not code_slice or code_slice.strip() == "(slice extraction failed)":
            code_slice = "Code slice not available"

        prompt = self._build_prompt(finding, code_slice, deterministic_evidence)

        payload = {
            "model": self.model,
            "prompt": prompt,
            "temperature": self.temperature,
            "stream": False,
            "format": "json",
            "options": {
                "num_predict": 1024,
                "temperature": self.temperature,
            }
        }

        for attempt in range(self.max_retries + 1):
            try:
                logger.debug(f"Calling Ollama for finding {finding.id}, attempt {attempt + 1}")

                response = await self.client.post(
                    self.generate_url,
                    json=payload,
                    timeout=self.timeout_seconds,
                )
                response.raise_for_status()

                data = response.json()
                content = data.get("response", "{}")

                # Parse JSON response
                parsed = self._parse_llm_response(content)

                assessment = LLMAssessment(
                    exploitability=LLMExploitability(parsed["exploitability"]),
                    impact=LLMImpact(parsed["impact"]),
                    scope=LLMScope(parsed["scope"]),
                    verdict=LLMVerdict(parsed["verdict"]),
                    confidence=parsed["confidence"],
                    rationale=parsed["rationale"],
                    suggested_fix=parsed["suggested_fix"],
                )

                return self._validate_assessment(assessment)

            except (json.JSONDecodeError, KeyError, ValueError) as e:
                logger.warning(f"Ollama response parsing failed (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries:
                    return self._create_fallback_assessment(
                        30,
                        f"Ollama response parsing failed after {self.max_retries + 1} attempts: {e}"
                    )
            except Exception as e:
                logger.error(f"Ollama API error (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries:
                    return self._create_fallback_assessment(
                        20,
                        f"Ollama API error after {self.max_retries + 1} attempts: {e}"
                    )

        return self._create_fallback_assessment(20, "Max retries exceeded")

    async def close(self):
        """Close the HTTP client."""
        await self.client.aclose()

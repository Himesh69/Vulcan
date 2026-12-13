"""
Unified LLM Handler

Single entry point for all LLM providers. Handles Anthropic, OpenAI, Ollama, and others
through a unified interface using the LLMProviderFactory.
"""

from __future__ import annotations

import json
import os

import httpx

from vulcan.llm.base import SYSTEM_PROMPT, LLMProvider as BaseLLMProvider, LLMProviderFactory, build_user_prompt
from vulcan.models import Finding, LLMAssessment, LLMProvider
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


class AnthropicProvider(BaseLLMProvider):
    """Anthropic Claude provider."""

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

        try:
            import anthropic
            self.client = anthropic.Anthropic(
                api_key=self.api_key,
                timeout=timeout_seconds,
                max_retries=max_retries,
            )
        except ImportError:
            raise ValueError("anthropic package not installed. Run: pip install anthropic")

    def get_provider_name(self) -> str:
        return "anthropic"

    async def assess_finding(
        self,
        finding: Finding,
        code_slice: str,
        deterministic_evidence: str,
        prompt_version: str,
    ) -> LLMAssessment:
        if not code_slice or code_slice.strip() == "(slice extraction failed)":
            code_slice = "Code slice not available"

        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(finding, code_slice, deterministic_evidence)},
        ]

        for attempt in range(self.max_retries + 1):
            try:
                logger.debug(f"Calling Anthropic for finding {finding.id}, attempt {attempt + 1}")

                response = self.client.messages.create(
                    model=self.model,
                    max_tokens=1024,
                    temperature=self.temperature,
                    messages=messages,
                )

                content = response.content[0].text if response.content else "{}"
                data = self._parse_llm_response(content)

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
                    return self._fallback_assessment(30, f"Response parsing failed: {e}")
            except Exception as e:
                logger.error(f"Anthropic API error (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries:
                    return self._fallback_assessment(20, f"API error: {e}")

        return self._fallback_assessment(20, "Max retries exceeded")

    def _fallback_assessment(self, confidence: int, rationale: str) -> LLMAssessment:
        from vulcan.models import LLMExploitability, LLMImpact, LLMScope, LLMVerdict
        return LLMAssessment(
            exploitability=LLMExploitability.MEDIUM,
            impact=LLMImpact.MEDIUM,
            scope=LLMScope.COMPONENT,
            verdict=LLMVerdict.UNCERTAIN,
            confidence=confidence,
            rationale=rationale,
            suggested_fix="Manual review required",
        )


class OpenAIProvider(BaseLLMProvider):
    """OpenAI-compatible provider (works with OpenAI, Azure OpenAI, and compatible APIs)."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str = "gpt-4o",
        base_url: str | None = None,
        temperature: float = 0.0,
        max_retries: int = 2,
        timeout_seconds: int = 60,
    ):
        super().__init__(model, temperature, max_retries, timeout_seconds)

        self.api_key = api_key or os.environ.get("OPENAI_API_KEY")
        if not self.api_key:
            raise ValueError("OPENAI_API_KEY not provided")

        self.base_url = base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1"

        try:
            import openai
            self.client = openai.AsyncOpenAI(
                api_key=self.api_key,
                base_url=self.base_url,
                timeout=timeout_seconds,
                max_retries=max_retries,
            )
        except ImportError:
            raise ValueError("openai package not installed. Run: pip install openai")

    def get_provider_name(self) -> str:
        return "openai"

    async def assess_finding(
        self,
        finding: Finding,
        code_slice: str,
        deterministic_evidence: str,
        prompt_version: str,
    ) -> LLMAssessment:
        if not code_slice or code_slice.strip() == "(slice extraction failed)":
            code_slice = "Code slice not available"

        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(finding, code_slice, deterministic_evidence)},
        ]

        for attempt in range(self.max_retries + 1):
            try:
                logger.debug(f"Calling OpenAI for finding {finding.id}, attempt {attempt + 1}")

                from openai.types.chat import ChatCompletionMessageParam

                typed_messages: list[ChatCompletionMessageParam] = [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": build_user_prompt(finding, code_slice, deterministic_evidence)},
                ]

                response = await self.client.chat.completions.create(
                    model=self.model,
                    messages=typed_messages,
                    max_tokens=1024,
                    temperature=self.temperature,
                    response_format={"type": "json_object"},
                )

                content = response.choices[0].message.content if response.choices else "{}"
                data = self._parse_llm_response(content or "{}")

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
                    return self._fallback_assessment(30, f"Response parsing failed: {e}")
            except Exception as e:
                logger.error(f"OpenAI API error (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries:
                    return self._fallback_assessment(20, f"API error: {e}")

        return self._fallback_assessment(20, "Max retries exceeded")

    def _fallback_assessment(self, confidence: int, rationale: str) -> LLMAssessment:
        from vulcan.models import LLMExploitability, LLMImpact, LLMScope, LLMVerdict
        return LLMAssessment(
            exploitability=LLMExploitability.MEDIUM,
            impact=LLMImpact.MEDIUM,
            scope=LLMScope.COMPONENT,
            verdict=LLMVerdict.UNCERTAIN,
            confidence=confidence,
            rationale=rationale,
            suggested_fix="Manual review required",
        )


class OllamaProvider(BaseLLMProvider):
    """Ollama local LLM provider."""

    def __init__(
        self,
        host: str = "http://host.docker.internal:11434",
        model: str = "llama3.1",
        temperature: float = 0.0,
        max_retries: int = 2,
        timeout_seconds: int = 120,
    ):
        super().__init__(model, temperature, max_retries, timeout_seconds)

        self.host = host.rstrip("/")
        self.generate_url = f"{self.host}/api/generate"
        self.client = httpx.AsyncClient(timeout=timeout_seconds)

    def get_provider_name(self) -> str:
        return "ollama"

    async def assess_finding(
        self,
        finding: Finding,
        code_slice: str,
        deterministic_evidence: str,
        prompt_version: str,
    ) -> LLMAssessment:
        if not code_slice or code_slice.strip() == "(slice extraction failed)":
            code_slice = "Code slice not available"

        prompt = f"{SYSTEM_PROMPT}\n\n{build_user_prompt(finding, code_slice, deterministic_evidence)}"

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
                parsed = self._parse_llm_response(content)

                assessment = LLMAssessment(
                    exploitability=parsed["exploitability"],
                    impact=parsed["impact"],
                    scope=parsed["scope"],
                    verdict=parsed["verdict"],
                    confidence=parsed["confidence"],
                    rationale=parsed["rationale"],
                    suggested_fix=parsed["suggested_fix"],
                )

                return self._validate_assessment(assessment)

            except (json.JSONDecodeError, KeyError, ValueError) as e:
                logger.warning(f"Ollama response parsing failed (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries:
                    return self._fallback_assessment(30, f"Response parsing failed: {e}")
            except Exception as e:
                logger.error(f"Ollama API error (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries:
                    return self._fallback_assessment(20, f"API error: {e}")

        return self._fallback_assessment(20, "Max retries exceeded")

    def _fallback_assessment(self, confidence: int, rationale: str) -> LLMAssessment:
        from vulcan.models import LLMExploitability, LLMImpact, LLMScope, LLMVerdict
        return LLMAssessment(
            exploitability=LLMExploitability.MEDIUM,
            impact=LLMImpact.MEDIUM,
            scope=LLMScope.COMPONENT,
            verdict=LLMVerdict.UNCERTAIN,
            confidence=confidence,
            rationale=rationale,
            suggested_fix="Manual review required",
        )

    async def close(self):
        await self.client.aclose()


# Register all providers
LLMProviderFactory.register("anthropic", AnthropicProvider)
LLMProviderFactory.register("openai", OpenAIProvider)
LLMProviderFactory.register("ollama", OllamaProvider)

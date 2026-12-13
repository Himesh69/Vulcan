"""
LLM Provider Protocol

Abstract base class for LLM providers (Anthropic, Ollama, etc.)
"""

from __future__ import annotations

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

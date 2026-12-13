"""
VULCAN LLM Package

LLM enrichment for ambiguous findings with caching, budget control, and multiple providers.
"""

from .base import LLMProvider, LLMProviderFactory
from .cache import LLMCache, create_llm_cache
from .gate import LLMGate, get_llm_candidates, should_call_llm
from .manager import LLMManager, enrich_findings_with_llm
from .prompts import PROMPT_VERSION, build_user_prompt
from .providers import AnthropicProvider, OllamaProvider, OpenAIProvider
from .schema import LLMAssessment

__all__ = [
    "LLMProvider",
    "LLMProviderFactory",
    "AnthropicProvider",
    "OpenAIProvider",
    "OllamaProvider",
    "PROMPT_VERSION",
    "build_user_prompt",
    "LLMAssessment",
    "LLMCache",
    "create_llm_cache",
    "LLMGate",
    "should_call_llm",
    "get_llm_candidates",
    "LLMManager",
    "enrich_findings_with_llm",
]

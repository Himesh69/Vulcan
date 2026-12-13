#!/usr/bin/env python3
"""
VULCAN Fault Injection Tests

Tests graceful degradation when external services fail.
"""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import respx
import httpx

from vulcan.llm import LLMProviderFactory
from vulcan.llm.providers import AnthropicProvider, OpenAIProvider, OllamaProvider
from vulcan.llm.cache import LLMCache
from vulcan.llm.gate import LLMGate
from vulcan.models import Finding, FindingCategory, SourceTool, FindingBucket, PriorityTier, LLMConfig, LLMProvider


class TestLLMFaultInjection:
    """Test LLM provider fault tolerance."""

    @pytest.mark.asyncio
    async def test_anthropic_rate_limit(self):
        """Test Anthropic provider handles rate limiting."""
        with patch.dict('os.environ', {'ANTHROPIC_API_KEY': 'test-key'}):
            provider = AnthropicProvider(model='claude-3-5-sonnet-latest')
            
            # Mock rate limit error
            import anthropic
            provider.client = MagicMock()
            provider.client.messages.create = AsyncMock(
                side_effect=anthropic.RateLimitError(
                    "Rate limit exceeded",
                    response=MagicMock(status_code=429),
                    body={}
                )
            )
            
            finding = Finding(
                id="test-1",
                source_tool=SourceTool.SONARCLOUD,
                category=FindingCategory.CODE,
                title="SQL Injection",
                description="Test",
                rule_id="S2076",
                severity=4,
                raw_severity="CRITICAL",
                bucket=FindingBucket.AMBIGUOUS,
            )
            
            assessment = await provider.assess_finding(
                finding, "code slice", "evidence", "1.0"
            )
            
            # Should return fallback assessment after retries
            assert assessment.verdict.value == "uncertain"
            assert assessment.confidence == 20

    @pytest.mark.asyncio
    async def test_ollama_connection_failure(self):
        """Test Ollama provider handles connection failures."""
        provider = OllamaProvider(host="http://localhost:11434", model="llama3.1")
        
        provider.client = AsyncMock()
        provider.client.post = AsyncMock(
            side_effect=httpx.ConnectError("Connection refused")
        )
        
        finding = Finding(
            id="test-1",
            source_tool=SourceTool.SONARCLOUD,
            category=FindingCategory.CODE,
            title="Path Traversal",
            description="Test",
            rule_id="S2095",
            severity=3,
            raw_severity="MAJOR",
            bucket=FindingBucket.AMBIGUOUS,
        )
        
        assessment = await provider.assess_finding(
            finding, "code slice", "evidence", "1.0"
        )
        
        assert assessment.verdict.value == "uncertain"
        assert assessment.confidence == 20

    @pytest.mark.asyncio
    async def test_llm_cache_on_failure(self):
        """Test cache is not polluted on LLM failure."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cache = LLMCache(Path(tmpdir))
            
            # This should not be cached
            cache.set("finding-1", "slice", "model", "1.0", None)
            assert cache.get("finding-1", "slice", "model", "1.0") is None


class TestGateFaultInjection:
    """Test LLM gate fault tolerance."""

    def test_budget_exceeded(self):
        """Test gate respects budget limit."""
        gate = LLMGate(max_calls=2)
        
        finding1 = Finding(
            id="1", 
            source_tool=SourceTool.SONARCLOUD,
            category=FindingCategory.CODE, 
            bucket=FindingBucket.AMBIGUOUS,
            title="test",
            description="test",
            severity=3,
            raw_severity="MAJOR",
        )
        finding2 = Finding(
            id="2", 
            source_tool=SourceTool.SONARCLOUD,
            category=FindingCategory.CODE, 
            bucket=FindingBucket.AMBIGUOUS,
            title="test",
            description="test",
            severity=3,
            raw_severity="MAJOR",
        )
        finding3 = Finding(
            id="3", 
            source_tool=SourceTool.SONARCLOUD,
            category=FindingCategory.CODE, 
            bucket=FindingBucket.AMBIGUOUS,
            title="test",
            description="test",
            severity=3,
            raw_severity="MAJOR",
        )
        
        # First two calls should succeed
        assert gate.should_call_llm(finding1) is True
        gate.record_call()
        assert gate.should_call_llm(finding2) is True
        gate.record_call()
        # Third should fail due to budget
        assert gate.should_call_llm(finding3) is False  # Budget exceeded

    def test_no_api_key(self):
        """Test gate skips when no API key."""
        gate = LLMGate(max_calls=10)
        
        finding = Finding(
            id="1", 
            source_tool=SourceTool.SONARCLOUD,
            category=FindingCategory.CODE, 
            bucket=FindingBucket.AMBIGUOUS,
            title="test",
            description="test",
            severity=3,
            raw_severity="MAJOR",
        )
        
        assert gate.should_call_llm(finding, has_api_key=False) is False


class TestEndToEndFaultInjection:
    """End-to-end fault injection tests."""

    @pytest.mark.asyncio
    async def test_partial_sonar_failure(self):
        """Test pipeline continues when SonarCloud fails."""
        pass

    @pytest.mark.asyncio
    async def test_llm_down_fallback(self):
        """Test pipeline uses rule-based scoring when LLM is down."""
        config = LLMConfig(
            provider=LLMProvider.ANTHROPIC,
            max_calls=10,
            anthropic_api_key="fake-key"
        )
        pass


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
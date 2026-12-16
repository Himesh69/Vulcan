"""
LLM Manager

High-level manager for LLM enrichment stage.
Coordinates provider selection, cache, gate, and finding assessment.
"""

from __future__ import annotations

import asyncio
from typing import Any

from vulcan.llm import LLMProviderFactory
from vulcan.llm.cache import create_llm_cache
from vulcan.llm.gate import LLMGate, get_llm_candidates
from vulcan.models import LLMConfig
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


class LLMManager:
    """Manages LLM enrichment for findings."""

    def __init__(
        self,
        config: LLMConfig,
        workspace: Any,
        cache: Any | None = None,
    ):
        self.config = config
        self.workspace = workspace
        self.prompt_version = config.prompt_version

        # Initialize cache
        self.cache = cache or create_llm_cache(config)

        # Initialize gate
        self.gate = LLMGate(
            max_calls=config.max_calls,
            cache=self.cache,
            prompt_version=self.prompt_version,
        )

        # Initialize provider (defer failure when no API key is configured)
        try:
            self.provider = self._create_provider(config)
        except ValueError as e:
            logger.warning(f"LLM provider not initialized: {e}")
            self.provider = None

    def _create_provider(self, config: LLMConfig):
        """Create LLM provider from config."""
        provider_name = config.provider.value
        return LLMProviderFactory.create(provider_name, **config.provider_kwargs)

    def _build_deterministic_evidence(self, finding) -> str:
        """Build deterministic evidence string from finding's Joern analysis."""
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

    async def enrich_findings(self, findings: list, has_api_key: bool = True) -> list:
        """
        Enrich ambiguous findings with LLM assessment.

        Args:
            findings: List of all findings
            has_api_key: Whether LLM API key is available

        Returns:
            Updated findings list with LLM assessments attached
        """
        # Reset gate for new run
        self.gate.reset()

        if self.provider is None:
            has_api_key = False

        # Get candidates for LLM
        candidates = get_llm_candidates(findings, self.gate, has_api_key)

        if not candidates:
            logger.info("No findings qualify for LLM enrichment")
            return findings

        # Limit to budget
        candidates = candidates[:self.gate.max_calls - self.gate.calls_made]

        batch_size = max(1, self.config.batch_size)

        if batch_size > 1:
            logger.info(f"Sending {len(candidates)} ambiguous findings to LLM in batches of {batch_size}")
            await self._enrich_batched(candidates, has_api_key)
        else:
            logger.info(f"Sending {len(candidates)} ambiguous findings to LLM (no batching)")
            await self._enrich_sequential(candidates, has_api_key)

        logger.info(
            f"LLM enrichment complete: {self.gate.calls_made} calls, "
            f"{self.gate.cache_hits} cache hits, "
            f"{self.gate.skipped_budget} skipped (budget), "
            f"{self.gate.skipped_no_key} skipped (no key)"
        )

        return findings

    async def _enrich_sequential(self, candidates: list, has_api_key: bool):
        """Process findings sequentially (original behavior)."""
        # Process candidates concurrently with semaphore
        semaphore = asyncio.Semaphore(self.config.concurrency)

        async def process_finding(finding):
            async with semaphore:
                return await self._assess_single(finding, has_api_key)

        tasks = [process_finding(f) for f in candidates]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Apply results
        for i, result in enumerate(results):
            finding = candidates[i]
            if isinstance(result, Exception):
                logger.error(f"LLM assessment failed for {finding.id}: {result}")
                finding.analysis_status.append(f"llm_error:{result}")
            elif result is not None:
                finding.llm = result
                finding.analysis_status.append("llm_assessed")
                self.gate.record_call()
            else:
                finding.analysis_status.append("llm_failed")

    async def _enrich_batched(self, candidates: list, has_api_key: bool):
        """Process findings in batches."""
        batch_size = self.config.batch_size

        # Group candidates into batches
        for i in range(0, len(candidates), batch_size):
            batch = candidates[i:i + batch_size]

            # Check gate for each finding in batch
            valid_batch = []
            for finding in batch:
                if self.gate.should_call_llm(finding, has_api_key):
                    valid_batch.append(finding)
                elif self.gate.calls_made >= self.gate.max_calls:
                    self.gate.record_skip_budget()
                else:
                    self.gate.record_skip_no_key()

            if not valid_batch:
                continue

            # Extract code slices and evidence for batch
            code_slices = []
            evidence_list = []
            for finding in valid_batch:
                code_slice = None
                if hasattr(self, 'workspace') and self.workspace:
                    from vulcan.analysis import get_slice_for_llm
                    code_slice = get_slice_for_llm(finding, self.workspace)
                if not code_slice:
                    code_slice = "Code slice not available"
                code_slices.append(code_slice)
                evidence_list.append(self._build_deterministic_evidence(finding))

            # Check cache for each finding in batch
            uncached_batch = []
            uncached_slices = []
            uncached_evidence = []
            cached_results = {}

            for j, finding in enumerate(valid_batch):
                cached = self.cache.get(
                    finding_id=finding.id,
                    code_slice=code_slices[j],
                    model=self.config.model,
                    prompt_version=self.prompt_version,
                )
                if cached:
                    logger.debug(f"LLM cache hit for {finding.id}")
                    self.gate.record_call(cached=True)
                    cached_results[finding.id] = cached
                else:
                    uncached_batch.append(finding)
                    uncached_slices.append(code_slices[j])
                    uncached_evidence.append(evidence_list[j])

            # Process uncached findings in batch
            if uncached_batch:
                try:
                    assessments = await self.provider.assess_batch(
                        uncached_batch,
                        uncached_slices,
                        uncached_evidence,
                        self.prompt_version,
                    )

                    # Cache and apply results
                    for j, assessment in enumerate(assessments):
                        finding = uncached_batch[j]
                        self.cache.set(
                            finding_id=finding.id,
                            code_slice=uncached_slices[j],
                            model=self.config.model,
                            prompt_version=self.prompt_version,
                            assessment=assessment,
                        )
                        cached_results[finding.id] = assessment

                except Exception as e:
                    logger.error(f"LLM batch assessment failed: {e}")
                    for finding in uncached_batch:
                        finding.analysis_status.append(f"llm_error:{e}")
                    continue

            # Apply all results (cached + new)
            uncached_ids = {f.id for f in uncached_batch}
            for finding in valid_batch:
                if finding.id in cached_results:
                    finding.llm = cached_results[finding.id]
                    if finding.id in uncached_ids:
                        finding.analysis_status.append("llm_assessed")
                        self.gate.record_call()
                    else:
                        finding.analysis_status.append("llm_cached")
                else:
                    finding.analysis_status.append("llm_failed")

    async def _assess_single(self, finding, has_api_key: bool):
        """Assess a single finding with LLM."""

        # Check gate
        if not self.gate.should_call_llm(finding, has_api_key):
            if self.gate.calls_made >= self.gate.max_calls:
                self.gate.record_skip_budget()
            else:
                self.gate.record_skip_no_key()
            return None

        # Extract code slice
        code_slice = None
        if hasattr(self, 'workspace') and self.workspace:
            from vulcan.analysis import get_slice_for_llm
            code_slice = get_slice_for_llm(finding, self.workspace)

        if not code_slice:
            code_slice = "Code slice not available"

        # Build deterministic evidence
        deterministic_evidence = self._build_deterministic_evidence(finding)

        # Check cache
        cached = self.cache.get(
            finding_id=finding.id,
            code_slice=code_slice,
            model=self.config.model,
            prompt_version=self.prompt_version,
        )

        if cached:
            logger.debug(f"LLM cache hit for {finding.id}")
            self.gate.record_call(cached=True)
            return cached

        # Call provider
        try:
            assessment = await self.provider.assess_finding(
                finding=finding,
                code_slice=code_slice,
                deterministic_evidence=deterministic_evidence,
                prompt_version=self.prompt_version,
            )

            # Cache result
            self.cache.set(
                finding_id=finding.id,
                code_slice=code_slice,
                model=self.config.model,
                prompt_version=self.prompt_version,
                assessment=assessment,
            )

            return assessment

        except Exception as e:
            logger.error(f"LLM assessment failed for {finding.id}: {e}")
            raise

    async def close(self):
        """Close provider connections."""
        if hasattr(self.provider, 'close'):
            await self.provider.close()


async def enrich_findings_with_llm(
    findings: list,
    config: Any,
    workspace: Any,
    cache: Any | None = None,
    has_api_key: bool | None = None,
) -> list:
    """
    Enrich findings with LLM assessments.

    Main entry point for LLM enrichment stage.
    """
    llm_config = config.llm if hasattr(config, "llm") else config

    if hasattr(llm_config, "enabled") and not llm_config.enabled:
        logger.info("LLM enrichment disabled by config")
        return findings

    if has_api_key is None:
        from vulcan.models import LLMProvider
        has_api_key = bool(
            llm_config.provider == LLMProvider.OLLAMA
            or getattr(llm_config, "openai_api_key", None)
            or getattr(llm_config, "openrouter_api_key", None)
        )

    manager = LLMManager(llm_config, workspace, cache)
    try:
        return await manager.enrich_findings(findings, has_api_key=has_api_key)
    finally:
        await manager.close()

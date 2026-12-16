"""
VULCAN Pipeline Orchestration

Main pipeline that coordinates all stages: scanning, normalization, classification,
Joern analysis, LLM enrichment, scoring, and reporting.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vulcan.analysis import assign_bucket, compute_confidences, run_joern_analysis
from vulcan.classify import classify_findings, route_for_joern
from vulcan.config import VulcanConfig
from vulcan.ingest import (
    enrich_findings_with_epss,
    run_sonar_scan,
    run_trivy_scan,
)
from vulcan.llm import enrich_findings_with_llm
from vulcan.models import (
    Finding,
    FindingBucket,
    FindingCategory,
    GateResult,
    PriorityTier,
    Report,
    ScanMeta,
    SourceSummary,
    SourceTool,
    SummaryMetrics,
)
from vulcan.report import write_html_report, write_json_report, write_markdown_report, write_sarif_report
from vulcan.scoring import score_findings
from vulcan.util.logging import get_logger, setup_logging

logger = get_logger(__name__)


@dataclass
class PipelineStage:
    """Represents a single pipeline stage with timing."""
    name: str
    start_time: float = 0.0
    end_time: float = 0.0
    findings_in: int = 0
    findings_out: int = 0
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time

    def start(self) -> None:
        self.start_time = time.perf_counter()

    def finish(self, findings_out: int = 0) -> None:
        self.end_time = time.perf_counter()
        self.findings_out = findings_out


class Pipeline:
    """
    Main VULCAN pipeline orchestrator.

    Coordinates all stages and maintains intermediate state for resumability.
    """

    def __init__(self, config: VulcanConfig, output_dir: Path, work_dir: Path):
        self.config = config
        self.output_dir = output_dir
        self.work_dir = work_dir
        self.stages: list[PipelineStage] = []
        self.meta = ScanMeta(
            vulcan_version="1.0.0",
            repo_path=str(config.workspace_path) if hasattr(config, 'workspace_path') else None,
        )
        self.warnings: list[str] = []
        self.findings: list[Finding] = []

        # Ensure work directory exists
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def _record_stage(self, stage: PipelineStage) -> None:
        """Record stage timing and update metadata."""
        self.stages.append(stage)
        self.meta.flags.setdefault("stage_durations", {})[stage.name] = stage.duration

    def _save_intermediate(self, name: str, data: Any) -> None:
        """Save intermediate output for debugging/resume."""
        path = self.work_dir / f"{name}.json"
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        logger.debug(f"Saved intermediate: {path}")

    def _load_intermediate(self, name: str) -> Any | None:
        """Load intermediate output if exists."""
        path = self.work_dir / f"{name}.json"
        if path.exists():
            with open(path) as f:
                return json.load(f)
        return None

    async def run_scan(self, workspace_path: Path) -> dict[str, Any]:
        """
        Run full scan pipeline.

        Stages:
        1. Parallel scanning (Trivy + SonarCloud)
        2. Normalization & dedup
        3. EPSS enrichment
        4. Classification
        5. Joern analysis (reachability + taint + bucketing)
        6. LLM enrichment (ambiguous only)
        7. Scoring & tiering
        8. Report generation
        """
        setup_logging(self.config.verbose)
        logger.info("Starting VULCAN scan pipeline")

        # Stage 1: Parallel Scanning
        stage = PipelineStage("scanning")
        stage.start()

        trivy_findings = []
        sonar_findings = []

        if self.config.enable_trivy:
            logger.info("Running Trivy scan")
            trivy_findings = run_trivy_scan(workspace_path, self.output_dir, self.config)
        else:
            self.warnings.append("Trivy scanning disabled by config")

        if self.config.enable_sonarcloud:
            logger.info("Running SonarCloud scan")
            sonar_findings = await run_sonar_scan(workspace_path, self.output_dir, self.config)
        else:
            self.warnings.append("SonarCloud scanning disabled by config")

        stage.finish(findings_out=len(trivy_findings) + len(sonar_findings))
        self._record_stage(stage)

        # Stage 2: Normalization & Dedup (already done in ingestion)
        stage = PipelineStage("normalization")
        stage.start()
        stage.findings_in = len(trivy_findings) + len(sonar_findings)

        all_findings = trivy_findings + sonar_findings
        self.findings = all_findings

        stage.finish(findings_out=len(self.findings))
        self._record_stage(stage)

        # Stage 3: EPSS Enrichment
        stage = PipelineStage("epss_enrichment")
        stage.start()
        stage.findings_in = len(self.findings)

        from vulcan.ingest.epss import EPSSCache
        epss_cache = EPSSCache(self.output_dir / ".cache" / "epss.json")
        self.findings = enrich_findings_with_epss(self.findings, self.config.epss, epss_cache)

        stage.finish(findings_out=len(self.findings))
        self._record_stage(stage)

        # Stage 4: Classification
        stage = PipelineStage("classification")
        stage.start()
        stage.findings_in = len(self.findings)

        self.findings = classify_findings(self.findings)

        stage.finish(findings_out=len(self.findings))
        self._record_stage(stage)

        # Stage 5: Joern Analysis
        stage = PipelineStage("joern_analysis")
        stage.start()
        stage.findings_in = len(self.findings)

        logger.info("Running Joern analysis (reachability + taint + bucketing)")
        self.findings = run_joern_analysis(workspace_path, self.output_dir, self.findings, self.config)

        # Apply bucketing and confidence for findings that went through Joern
        for f in self.findings:
            if route_for_joern(f.category):
                f.bucket = assign_bucket(f)

        self.findings = compute_confidences(self.findings)

        # Count bucket stats
        from vulcan.analysis import get_bucket_stats
        bucket_stats = get_bucket_stats(self.findings)
        logger.info(f"Bucket assignment complete: {bucket_stats}")

        stage.finish(findings_out=len(self.findings))
        self._record_stage(stage)

        # Stage 6: LLM Enrichment
        stage = PipelineStage("llm_enrichment")
        stage.start()
        stage.findings_in = len(self.findings)

        # Determine if API key is available (Ollama does not require one)
        from vulcan.models import LLMProvider
        has_api_key = bool(
            self.config.llm.provider == LLMProvider.OLLAMA
            or self.config.llm.openai_api_key
            or self.config.llm.openrouter_api_key
        )

        logger.info(f"Running LLM enrichment (has_api_key={has_api_key})")
        self.findings = await enrich_findings_with_llm(
            self.findings, self.config, workspace_path, has_api_key=has_api_key
        )

        stage.finish(findings_out=len(self.findings))
        self._record_stage(stage)

        # Stage 7: Scoring & Tiering
        stage = PipelineStage("scoring")
        stage.start()
        stage.findings_in = len(self.findings)

        logger.info("Running scoring and tiering")
        self.findings = score_findings(
            self.findings,
            self.config.scoring_weights,
            self.config.tier_thresholds,
        )

        stage.finish(findings_out=len(self.findings))
        self._record_stage(stage)

        # Stage 8: Report Generation
        stage = PipelineStage("reporting")
        stage.start()

        report = self._generate_report()
        gate_result = self._evaluate_gate(report)
        report.gate = gate_result
        self._save_reports(report)

        stage.finish()
        self._record_stage(stage)

        return {
            "report": report.model_dump(exclude_none=True),
            "summary": report.summary.model_dump(),
            "findings": [f.model_dump(exclude_none=True) for f in report.findings],
            "warnings": self.warnings,
            "gate_failed": not gate_result.passed,
            "gate_result": gate_result.model_dump(),
            "stages": [
                {
                    "name": s.name,
                    "duration": s.duration,
                    "findings_in": s.findings_in,
                    "findings_out": s.findings_out,
                    "warnings": s.warnings,
                    "errors": s.errors,
                }
                for s in self.stages
            ],
        }

    def run_analyze(
        self,
        trivy_report_path: Path,
        sonar_report_path: Path | None,
        source_path: Path | None,
    ) -> dict[str, Any]:
        """
        Run analysis on pre-generated scanner reports (ingest mode).

        Skips Stage 1 (scanning), starts from normalization.
        """
        setup_logging(self.config.verbose)
        logger.info("Starting VULCAN ingest pipeline")

        # Stage 1: Load and parse reports
        stage = PipelineStage("ingest_reports")
        stage.start()

        trivy_findings = []
        sonar_findings = []

        # TODO: Implement actual loading from JSON files (M3)
        logger.info(f"Loading Trivy report from {trivy_report_path}")
        self.warnings.append("Ingest mode not fully implemented - M3")

        if sonar_report_path:
            logger.info(f"Loading Sonar report from {sonar_report_path}")
            self.warnings.append("Sonar ingest not fully implemented - M3")

        stage.finish(findings_out=len(trivy_findings) + len(sonar_findings))
        self._record_stage(stage)

        # For now, fall back to running scan on source path
        if source_path:
            return self.run_scan(source_path)
        else:
            # Return minimal result
            return {
                "report": None,
                "summary": {},
                "findings": [],
                "warnings": self.warnings,
                "gate_failed": False,
                "gate_result": None,
                "stages": [{"name": s.name, "duration": s.duration, "findings_in": s.findings_in, "findings_out": s.findings_out, "warnings": s.warnings, "errors": s.errors} for s in self.stages],
            }

    def _generate_report(self) -> Report:
        """Generate final report from findings."""
        # Compute summary metrics
        by_source: dict[SourceTool, int] = {}
        by_category: dict[FindingCategory, int] = {}
        by_bucket: dict[FindingBucket, int] = {}
        by_tier: dict[PriorityTier, int] = {}
        by_severity: dict[int, int] = {}

        llm_calls = 0
        llm_cache_hits = 0
        llm_skipped_budget = 0
        llm_skipped_no_key = 0

        for f in self.findings:
            by_source[f.source_tool] = by_source.get(f.source_tool, 0) + 1
            by_category[f.category] = by_category.get(f.category, 0) + 1
            by_bucket[f.bucket] = by_bucket.get(f.bucket, 0) + 1
            if f.tier:
                by_tier[f.tier] = by_tier.get(f.tier, 0) + 1
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1

            if f.llm:
                llm_calls += 1
            if "llm_cached" in f.analysis_status:
                llm_cache_hits += 1
            if "llm_skipped:budget" in f.analysis_status:
                llm_skipped_budget += 1
            if "llm_skipped:no_key" in f.analysis_status:
                llm_skipped_no_key += 1

        total = len(self.findings)
        conclusive_safe = by_bucket.get(FindingBucket.CONCLUSIVE_SAFE, 0)
        noise_reduction = (conclusive_safe / total * 100) if total > 0 else 0.0
        llm_call_ratio = (llm_calls / total * 100) if total > 0 else 0.0

        # Stage durations
        durations = {s.name: s.duration for s in self.stages}

        summary = SummaryMetrics(
            total_findings=total,
            by_source=by_source,
            by_category=by_category,
            by_bucket=by_bucket,
            by_tier=by_tier,
            by_severity=by_severity,
            llm_calls=llm_calls,
            llm_cache_hits=llm_cache_hits,
            llm_skipped_budget=llm_skipped_budget,
            llm_skipped_no_key=llm_skipped_no_key,
            noise_reduction_pct=noise_reduction,
            llm_call_ratio=llm_call_ratio,
            duration_seconds=durations,
        )

        # Source summaries
        sources = [
            SourceSummary(
                name=SourceTool.TRIVY,
                status="success" if self.config.enable_trivy else "skipped",
                records_read=by_source.get(SourceTool.TRIVY, 0),
                findings_emitted=by_source.get(SourceTool.TRIVY, 0),
            ),
            SourceSummary(
                name=SourceTool.SONARCLOUD,
                status="success" if self.config.enable_sonarcloud else "skipped",
                records_read=by_source.get(SourceTool.SONARCLOUD, 0),
                findings_emitted=by_source.get(SourceTool.SONARCLOUD, 0),
            ),
        ]

        meta = ScanMeta(
            vulcan_version="1.0.0",
            scanners_used=[s for s in SourceTool if by_source.get(s, 0) > 0],
            flags=self.meta.flags,
        )

        return Report(
            meta=meta,
            sources=sources,
            summary=summary,
            findings=self.findings,
            warnings=self.warnings,
        )

    def _save_reports(self, report: Report) -> None:
        """Save all report formats."""
        # JSON (canonical)
        json_path = self.output_dir / "report.json"
        json_path.write_text(report.to_json())
        logger.info(f"Report written: {json_path}")

        # Markdown
        md_path = self.output_dir / "report.md"
        write_markdown_report(report, md_path)
        logger.info(f"Markdown report written: {md_path}")

        # HTML
        html_path = self.output_dir / "report.html"
        write_html_report(report, html_path)
        logger.info(f"HTML report written: {html_path}")

        # SARIF
        sarif_path = self.output_dir / "report.sarif"
        write_sarif_report(report, sarif_path)

    def _evaluate_gate(self, report: Report) -> GateResult:
        """Evaluate the exit gate."""
        if self.config.fail_on == PriorityTier.P1:
            failing = [f.id for f in report.findings if f.tier == PriorityTier.P1]
        elif self.config.fail_on == PriorityTier.P2:
            failing = [f.id for f in report.findings if f.tier in (PriorityTier.P1, PriorityTier.P2)]
        elif self.config.fail_on == PriorityTier.P3:
            failing = [f.id for f in report.findings if f.tier in (PriorityTier.P1, PriorityTier.P2, PriorityTier.P3)]
        else:
            failing = []

        highest = None
        for tier in [PriorityTier.P1, PriorityTier.P2, PriorityTier.P3, PriorityTier.P4]:
            if any(f.tier == tier for f in report.findings):
                highest = tier
                break

        return GateResult(
            passed=len(failing) == 0,
            highest_tier_found=highest,
            failing_findings=failing,
            fail_on=self.config.fail_on,
        )


async def run_scan(
    workspace_path: Path,
    output_path: Path,
    config: VulcanConfig,
) -> dict[str, Any]:
    """Entry point for full scan (async)."""
    # Add workspace path to config for metadata
    config.workspace_path = workspace_path

    pipeline = Pipeline(config, output_path, output_path / "work")
    return await pipeline.run_scan(workspace_path)


def run_analyze(
    trivy_report_path: Path,
    sonar_report_path: Path | None,
    source_path: Path | None,
    output_path: Path,
    config: VulcanConfig,
) -> dict[str, Any]:
    """Entry point for ingest mode (sync wrapper)."""
    pipeline = Pipeline(config, output_path, output_path / "work")
    return pipeline.run_analyze(trivy_report_path, sonar_report_path, source_path)

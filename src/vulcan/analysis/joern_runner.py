"""
Joern Runner - CPG Build and Script Execution

Handles building Code Property Graphs and running the analyze.sc script.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import yaml

from vulcan.models import Finding, FindingBucket
from vulcan.util.logging import get_logger
from vulcan.util.subprocess import SubprocessResult, run_command_sync

logger = get_logger(__name__)


class JoernError(Exception):
    """Raised when Joern execution fails."""
    def __init__(self, message: str, result: SubprocessResult | None = None):
        super().__init__(message)
        self.result = result


def detect_language(workspace: Path) -> str:
    """
    Detect the primary language of the workspace.

    For MVP, only Python is supported.
    """
    # Check for Python files
    if list(workspace.rglob("*.py")):
        return "python"
    # Could add Java, JS detection here for future
    return "python"


def select_frontend(language: str) -> str:
    """Select Joern frontend for language."""
    frontends = {
        "python": "pysrc2cpg",
        "java": "java-frontend",
        "javascript": "js2cpg",
        "typescript": "js2cpg",
    }
    return frontends.get(language, "pysrc2cpg")


def build_cpg(
    workspace: Path,
    output_dir: Path,
    language: str = "python",
    memory_mb: int = 3072,
    timeout_seconds: int = 300,
) -> SubprocessResult:
    """
    Build CPG using joern-parse.

    Args:
        workspace: Source code directory
        output_dir: Directory to write CPG (will create cpg.bin)
        language: Programming language
        memory_mb: JVM heap memory in MB
        timeout_seconds: Timeout for CPG build

    Returns:
        SubprocessResult with build output
    """
    frontend = select_frontend(language)
    cpg_output = output_dir / "cpg.bin"

    cmd = [
        "joern-parse",
        "--output", str(cpg_output),
        str(workspace),
    ]

    env = {
        **subprocess.os.environ,
        "JAVA_OPTS": f"-Xmx{memory_mb}m -Xms{memory_mb}m",
    }

    logger.info("Building CPG", workspace=str(workspace), frontend=frontend, output=str(cpg_output))

    result = run_command_sync(cmd, cwd=output_dir, env=env, timeout=timeout_seconds, check=False)

    if result.returncode != 0:
        logger.error("CPG build failed", stderr=result.stderr)
    else:
        logger.info("CPG build completed", output=str(cpg_output))

    return result


def run_joern_script(
    script_path: Path,
    cpg_path: Path,
    findings_input: Path,
    output_path: Path,
    profile_path: Path,
    timeout_seconds: int = 300,
    memory_mb: int = 3072,
) -> SubprocessResult:
    """
    Run Joern analysis script.

    Args:
        script_path: Path to analyze.sc
        cpg_path: Path to CPG binary
        findings_input: JSON file with findings to analyze
        output_path: JSON file to write results
        profile_path: Language profile YAML
        timeout_seconds: Timeout for script execution
        memory_mb: JVM heap memory

    Returns:
        SubprocessResult with script output
    """
    cmd = [
        "joern",
        "--script", str(script_path),
        "--param", f"cpgFile={cpg_path}",
        "--param", f"findingsFile={findings_input}",
        "--param", f"outputFile={output_path}",
        "--param", f"profileFile={profile_path}",
    ]

    import os
    import tempfile
    env = {
        **os.environ,
        "JAVA_OPTS": f"-Xmx{memory_mb}m -Xms{memory_mb}m",
    }

    logger.info("Running Joern analysis script", script=str(script_path), cpg=str(cpg_path))

    with tempfile.TemporaryDirectory(prefix="vulcan_joern_") as joern_tmp:
        result = run_command_sync(cmd, cwd=Path(joern_tmp), env=env, timeout=timeout_seconds, check=False)

    if result.returncode != 0:
        logger.error("Joern script failed", stderr=result.stderr)
    else:
        logger.info("Joern script completed", output=str(output_path))

    return result


def _resolve_joern_dir() -> Path:
    """Resolve the directory containing Joern scripts and profiles."""
    candidates: list[Path] = []
    vulcan_home = os.environ.get("VULCAN_HOME")
    if vulcan_home:
        candidates.append(Path(vulcan_home) / "joern")
    # Repo root relative to src/vulcan/analysis/joern_runner.py
    candidates.append(Path(__file__).resolve().parent.parent.parent.parent / "joern")
    # Standard container location
    candidates.append(Path("/app/joern"))

    for candidate in candidates:
        if (candidate / "analyze.sc").exists():
            return candidate
    return candidates[0]


def _prepare_profile_json(profile_path: Path, output_path: Path) -> Path:
    """Convert YAML language profile to the JSON shape expected by analyze.sc."""
    if profile_path.suffix.lower() == ".json":
        return profile_path

    with profile_path.open() as f:
        raw = yaml.safe_load(f) or {}

    # Normalize entry_points from list of {type: pattern} to {type: [pattern, ...]}
    raw_entries = raw.get("entry_points", {})
    if isinstance(raw_entries, list):
        entry_points: dict[str, list[str]] = {}
        for item in raw_entries:
            if isinstance(item, dict):
                for k, v in item.items():
                    entry_points.setdefault(str(k), []).append(str(v))
    elif isinstance(raw_entries, dict):
        entry_points = {
            str(k): [str(x) for x in (v if isinstance(v, list) else [v])]
            for k, v in raw_entries.items()
        }
    else:
        entry_points = {}

    # Normalize sources from list of {type: name} to [{"type": ..., "name": ...}]
    raw_sources = raw.get("sources", [])
    sources: list[dict[str, str]] = []
    if isinstance(raw_sources, list):
        for item in raw_sources:
            if isinstance(item, dict):
                if "type" in item and "name" in item:
                    sources.append({"type": str(item["type"]), "name": str(item["name"])})
                else:
                    for k, v in item.items():
                        sources.append({"type": str(k), "name": str(v)})

    normalized = {
        "language": raw.get("language", "python"),
        "frontend": raw.get("frontend", "pysrc2cpg"),
        "entry_points": entry_points,
        "sources": sources,
        "sinks": raw.get("sinks", {}),
        "import_map": raw.get("import_map", {}),
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w") as f:
        json.dump(normalized, f, indent=2)
    return output_path


def parse_joern_results(results_path: Path) -> list[dict[str, Any]]:
    """Parse Joern analysis results JSON."""
    if not results_path.exists():
        logger.warning("Joern results file not found", path=str(results_path))
        return []

    try:
        with results_path.open() as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("results"), list):
            return data["results"]
        logger.warning("Unexpected Joern results format", path=str(results_path))
        return []
    except json.JSONDecodeError as e:
        logger.error("Failed to parse Joern results", error=str(e))
        return []


def prepare_findings_input(findings: list[Finding], output_path: Path) -> None:
    """Prepare findings input file for Joern script."""
    data = []
    for f in findings:
        data.append({
            "finding_id": f.id,
            "category": f.category.value,
            "file": f.file,
            "line_start": f.line_start,
            "line_end": f.line_end,
            "rule_id": f.rule_id,
            "cve_ids": f.cve_ids,
            "cwe_ids": f.cwe_ids,
            "package": {
                "name": f.package.name,
                "version": f.package.version,
            } if f.package else None,
            "vuln_symbols": f.raw.get("vuln_symbols", []),
        })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w") as f:
        json.dump(data, f, indent=2)

    logger.debug(f"Prepared {len(data)} findings for Joern", output=str(output_path))


def apply_joern_results(
    findings: list[Finding],
    joern_results: list[dict[str, Any]],
) -> list[Finding]:
    """
    Apply Joern analysis results to findings.

    Updates reachability, taint, bucket, confidence, and analysis_status.
    """
    results_by_id = {r["finding_id"]: r for r in joern_results}

    for finding in findings:
        if finding.id not in results_by_id:
            # No Joern result for this finding
            finding.analysis_status.append("joern_no_result")
            continue

        result = results_by_id[finding.id]

        # Update reachability
        if "reachability" in result:
            r = result["reachability"]
            from vulcan.models import Reachability, ReachabilityStatus
            finding.reachability = Reachability(
                status=ReachabilityStatus(r.get("status", "unknown")),
                entry_points=r.get("entry_points", []),
                call_path=r.get("call_path", []),
                symbol_level=r.get("symbol_level", False),
                notes=r.get("notes"),
            )

        # Update taint
        if "taint" in result:
            t = result["taint"]
            from vulcan.models import TaintPathStep, TaintResult, TaintStatus
            raw_source = t.get("source")
            raw_sink = t.get("sink")
            source = (raw_source[0] if raw_source else None) if isinstance(raw_source, list) else raw_source
            sink = (raw_sink[0] if raw_sink else None) if isinstance(raw_sink, list) else raw_sink
            finding.taint = TaintResult(
                status=TaintStatus(t.get("status", "ambiguous")),
                source=source,
                sink=sink,
                path=[
                    TaintPathStep(file=p["file"], line=p["line"], code=p["code"])
                    for p in t.get("path", [])
                ],
                sanitizers_found=t.get("sanitizers_found", []),
                notes=t.get("notes"),
            )

        # Update bucket
        if "bucket" in result:
            try:
                finding.bucket = FindingBucket(result["bucket"])
            except ValueError:
                finding.bucket = FindingBucket.NOT_ANALYZED
                finding.analysis_status.append(f"invalid_bucket:{result['bucket']}")

        # Update confidence
        if "confidence" in result:
            finding.confidence = result["confidence"]

        # Update analysis status
        if "analysis_status" in result:
            if isinstance(result["analysis_status"], list):
                finding.analysis_status.extend(result["analysis_status"])
            else:
                finding.analysis_status.append(str(result["analysis_status"]))

    return findings


def run_joern_analysis(
    workspace: Path,
    output_dir: Path,
    findings: list[Finding],
    config: Any,
) -> list[Finding]:
    """
    Run complete Joern analysis pipeline.

    Args:
        workspace: Source code directory
        output_dir: Output directory for intermediate files
        findings: List of findings to analyze (dependency + code category)
        config: VulcanConfig with Joern settings

    Returns:
        Updated findings with Joern analysis results
    """
    work_dir = output_dir / "work"
    work_dir.mkdir(parents=True, exist_ok=True)

    # Filter findings that need Joern analysis
    from vulcan.classify import route_for_joern
    joern_findings = [f for f in findings if route_for_joern(f.category)]

    if not joern_findings:
        logger.info("No findings require Joern analysis")
        return findings

    logger.info(f"Running Joern analysis on {len(joern_findings)} findings")

    # Step 1: Build CPG
    language = getattr(config, 'language', 'python')
    cpg_result = build_cpg(
        workspace=workspace,
        output_dir=work_dir,
        language=language,
        memory_mb=config.joern.memory_mb,
        timeout_seconds=config.joern.timeout_seconds,
    )

    if cpg_result.returncode != 0:
        logger.error("CPG build failed, marking all findings as joern_failed:cpg_build")
        for f in joern_findings:
            f.analysis_status.append("joern_failed:cpg_build")
            f.bucket = FindingBucket.AMBIGUOUS
        return findings

    cpg_path = work_dir / "cpg.bin"

    # Step 2: Prepare findings input
    findings_input = work_dir / "findings_for_joern.json"
    prepare_findings_input(joern_findings, findings_input)

    # Step 3: Run Joern script
    joern_dir = _resolve_joern_dir()
    script_path = joern_dir / "analyze.sc"
    custom_profile = getattr(config, "language_profile", None)
    raw_profile_path = Path(custom_profile) if custom_profile else joern_dir / "profiles" / f"{language}.yaml"
    if not raw_profile_path.exists():
        raw_profile_path = joern_dir / "profiles" / "python.yaml"

    if not script_path.exists():
        logger.error("Joern script not found, marking findings as joern_failed:missing_script", script=str(script_path))
        for f in joern_findings:
            f.analysis_status.append("joern_failed:missing_script")
            f.bucket = FindingBucket.AMBIGUOUS
        return findings

    profile_path = _prepare_profile_json(raw_profile_path, work_dir / "joern_profile.json")
    results_output = work_dir / "joern_results.json"

    script_result = run_joern_script(
        script_path=script_path,
        cpg_path=cpg_path,
        findings_input=findings_input,
        output_path=results_output,
        profile_path=profile_path,
        timeout_seconds=config.joern.timeout_seconds,
        memory_mb=config.joern.memory_mb,
    )

    if script_result.returncode != 0:
        logger.error("Joern script failed, marking findings as joern_failed:script")
        for f in joern_findings:
            f.analysis_status.append("joern_failed:script")
            f.bucket = FindingBucket.AMBIGUOUS
        return findings

    # Step 4: Parse and apply results
    joern_results = parse_joern_results(results_output)
    updated_findings = apply_joern_results(findings, joern_results)

    logger.info(f"Joern analysis completed for {len(joern_findings)} findings")
    return updated_findings

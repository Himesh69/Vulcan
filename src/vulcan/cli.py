"""
VULCAN CLI

Main command-line interface using Typer.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from vulcan import __version__
from vulcan.config import create_example_config, load_config
from vulcan.models import (
    ExitCode,
    LLMProvider,
    PriorityTier,
)

# =============================================================================
# App Setup
# =============================================================================

app = typer.Typer(
    name="vulcan",
    help="VULCAN - Security Findings Consolidation & Prioritization Pipeline",
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
)

console = Console()

# =============================================================================
# Global Options
# =============================================================================


def _common_options(ctx: typer.Context) -> None:
    """Store common options in context for subcommands."""
    ctx.ensure_object(dict)


# =============================================================================
# Commands
# =============================================================================


@app.command()
def version(
    ctx: typer.Context,
    json_output: Annotated[bool, typer.Option("--json", "-j", help="Output as JSON")] = False,
) -> None:
    """
    Print VULCAN version and embedded tool versions.
    """
    # TODO: In M2+, query actual tool versions from Docker image
    version_info = {
        "vulcan": __version__,
        "trivy": "0.56.0",      # Placeholder - will be queried at runtime
        "sonar_scanner": "5.0.1",
        "joern": "3.1.0",
        "python": "3.11",
    }

    if json_output:
        console.print_json(json.dumps(version_info))
    else:
        table = Table(title="VULCAN Version Information")
        table.add_column("Component", style="cyan")
        table.add_column("Version", style="green")
        for k, v in version_info.items():
            table.add_row(k, v)
        console.print(table)


@app.command()
def scan(
    ctx: typer.Context,
    path: Annotated[
        Path,
        typer.Option("--path", "-p", help="Path to scan (mounted at /workspace in container)", exists=True, file_okay=False, dir_okay=True, readable=True),
    ] = Path("/workspace"),
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Output directory (mounted at /output in container)", file_okay=False, dir_okay=True, writable=True),
    ] = Path("/output"),
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to vulcan.yaml config file", exists=True, file_okay=True, dir_okay=False, readable=True),
    ] = None,
    no_llm: Annotated[
        bool,
        typer.Option("--no-llm", help="Disable LLM enrichment, use rule-based scoring only"),
    ] = False,
    llm_provider: Annotated[
        LLMProvider | None,
        typer.Option("--llm-provider", help="LLM provider to use"),
    ] = None,
    max_llm_calls: Annotated[
        int | None,
        typer.Option("--max-llm-calls", help="Maximum LLM calls (default: 25)"),
    ] = None,
    fail_on: Annotated[
        PriorityTier | None,
        typer.Option("--fail-on", help="Exit with code 1 if any finding at or above this tier exists"),
    ] = None,
    only: Annotated[
        str | None,
        typer.Option("--only", help="Run only specific scanners: sca, sast, or both"),
    ] = None,
    resume: Annotated[
        bool,
        typer.Option("--resume", help="Resume from intermediate work directory"),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Enable verbose logging"),
    ] = False,
) -> None:
    """
    Run full VULCAN scan on a repository.

    Scans with Trivy (SCA) and SonarCloud (SAST), then runs Joern reachability
    and taint analysis, LLM enrichment for ambiguous findings, and produces
    a ranked report.
    """
    from vulcan.pipeline import run_scan  # Import here to avoid circular imports

    console.print(f"[bold cyan]VULCAN v{__version__}[/bold cyan] - Starting scan...")
    console.print(f"  Path: {path}")
    console.print(f"  Output: {output}")

    # Load configuration
    try:
        vulcan_config = load_config(str(config) if config else None)
    except Exception as e:
        console.print(f"[red]Config error:[/red] {e}")
        raise typer.Exit(ExitCode.CONFIG_ERROR)

    # Override config with CLI flags
    if no_llm:
        vulcan_config.llm.provider = LLMProvider.OPENAI  # Will be checked in gate
        vulcan_config.llm.max_calls = 0
    if llm_provider:
        vulcan_config.llm.provider = llm_provider
    if max_llm_calls is not None:
        vulcan_config.llm.max_calls = max_llm_calls
    if fail_on:
        vulcan_config.fail_on = fail_on
    if only:
        vulcan_config.enable_trivy = only in ("sca", "both")
        vulcan_config.enable_sonarcloud = only in ("sast", "both")
    if resume:
        vulcan_config.resume = True
    if verbose:
        vulcan_config.verbose = True

    # Run the scan pipeline
    try:
        result = asyncio.run(run_scan(
            workspace_path=path,
            output_path=output,
            config=vulcan_config,
        ))

        # Print summary
        _print_scan_summary(result, console)

        # Exit with appropriate code
        if result.get("gate_failed", False):
            raise typer.Exit(ExitCode.GATE_FAILED)

    except typer.Exit:
        raise
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user[/yellow]")
        raise typer.Exit(ExitCode.INTERNAL_ERROR)
    except Exception as e:
        console.print(f"[red]Scan failed:[/red] {e}")
        if verbose:
            console.print_exception()
        raise typer.Exit(ExitCode.SCANNERS_FAILED)


@app.command()
def analyze(
    ctx: typer.Context,
    trivy_report: Annotated[
        Path,
        typer.Option("--trivy-report", "-t", help="Path to Trivy JSON report", exists=True, file_okay=True, dir_okay=False, readable=True),
    ],
    sonar_report: Annotated[
        Path | None,
        typer.Option("--sonar-report", "-s", help="Path to SonarCloud JSON export"),
    ] = None,
    path: Annotated[
        Path | None,
        typer.Option("--path", "-p", help="Path to source code (for Joern analysis)", exists=True, file_okay=False, dir_okay=True, readable=True),
    ] = None,
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Output directory", file_okay=False, dir_okay=True, writable=True),
    ] = Path("/output"),
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to vulcan.yaml config file", exists=True, file_okay=True, dir_okay=False, readable=True),
    ] = None,
    no_llm: Annotated[
        bool,
        typer.Option("--no-llm", help="Disable LLM enrichment"),
    ] = False,
    llm_provider: Annotated[
        LLMProvider | None,
        typer.Option("--llm-provider", help="LLM provider to use"),
    ] = None,
    max_llm_calls: Annotated[
        int | None,
        typer.Option("--max-llm-calls", help="Maximum LLM calls"),
    ] = None,
    fail_on: Annotated[
        PriorityTier | None,
        typer.Option("--fail-on", help="Exit code 1 if findings at or above tier"),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Enable verbose logging"),
    ] = False,
) -> None:
    """
    Run VULCAN analysis on pre-generated scanner reports (ingest mode).

    Useful for testing, offline demos, and CI where scanners run separately.
    """
    from vulcan.pipeline import run_analyze

    console.print(f"[bold cyan]VULCAN v{__version__}[/bold cyan] - Ingest mode...")
    console.print(f"  Trivy report: {trivy_report}")
    if sonar_report:
        console.print(f"  Sonar report: {sonar_report}")
    console.print(f"  Output: {output}")

    try:
        vulcan_config = load_config(str(config) if config else None)
    except Exception as e:
        console.print(f"[red]Config error:[/red] {e}")
        raise typer.Exit(ExitCode.CONFIG_ERROR)

    if no_llm:
        vulcan_config.llm.max_calls = 0
    if llm_provider:
        vulcan_config.llm.provider = llm_provider
    if max_llm_calls is not None:
        vulcan_config.llm.max_calls = max_llm_calls
    if fail_on:
        vulcan_config.fail_on = fail_on
    if verbose:
        vulcan_config.verbose = True

    try:
        result = run_analyze(
            trivy_report_path=trivy_report,
            sonar_report_path=sonar_report,
            source_path=path,
            output_path=output,
            config=vulcan_config,
        )

        _print_scan_summary(result, console)

        if result.get("gate_failed", False):
            raise typer.Exit(ExitCode.GATE_FAILED)

    except typer.Exit:
        raise
    except KeyboardInterrupt:
        console.print("\n[yellow]Analysis interrupted[/yellow]")
        raise typer.Exit(ExitCode.INTERNAL_ERROR)
    except Exception as e:
        console.print(f"[red]Analysis failed:[/red] {e}")
        if verbose:
            console.print_exception()
        raise typer.Exit(ExitCode.SCANNERS_FAILED)


@app.command()
def report(
    ctx: typer.Context,
    from_file: Annotated[
        Path,
        typer.Option("--from", "-f", help="Path to report.json to re-render", exists=True, file_okay=True, dir_okay=False, readable=True),
    ],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory (default: same as report.json parent)"),
    ] = None,
    format: Annotated[
        str | None,
        typer.Option("--format", help="Formats to generate: json, md, html (default: md,html)"),
    ] = None,
) -> None:
    """
    Re-render Markdown and HTML reports from an existing report.json.

    Does not re-run analysis; only regenerates human-readable outputs.
    """
    from vulcan.report import write_markdown_report, write_html_report, read_json_report

    console.print(f"[bold cyan]VULCAN v{__version__}[/bold cyan] - Re-rendering reports...")

    try:
        report = read_json_report(from_file)
        if report is None:
            raise ValueError("Failed to read report.json")

        out_dir = output or from_file.parent
        formats = format.split(",") if format else ["md", "html"]

        if "md" in formats or "markdown" in formats:
            write_markdown_report(report, out_dir / "report.md")
        if "html" in formats:
            write_html_report(report, out_dir / "report.html")

        console.print(f"[green]Reports written to:[/green] {out_dir}")

    except Exception as e:
        console.print(f"[red]Report rendering failed:[/red] {e}")
        raise typer.Exit(ExitCode.INTERNAL_ERROR)


@app.command()
def init(
    ctx: typer.Context,
    path: Annotated[
        Path,
        typer.Argument(help="Directory to initialize (default: current directory)"),
    ] = Path("."),
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite existing files"),
    ] = False,
) -> None:
    """
    Initialize a new VULCAN configuration in a directory.

    Creates vulcan.example.yaml and a basic directory structure.
    """
    config_path = path / "vulcan.example.yaml"

    if config_path.exists() and not force:
        console.print(f"[yellow]Config already exists:[/yellow] {config_path}")
        console.print("Use --force to overwrite")
        raise typer.Exit(ExitCode.CONFIG_ERROR)

    config_path.write_text(create_example_config())
    console.print(f"[green]Created:[/green] {config_path}")

    # Create directory structure
    dirs = [
        path / "joern" / "profiles",
        path / "rules",
        path / "examples" / "ci",
        path / "tests" / "fixtures",
        path / "docs",
    ]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)

    console.print("[green]Initialized VULCAN project structure[/green]")


# =============================================================================
# Helper Functions
# =============================================================================


def _print_scan_summary(result: dict, console: Console) -> None:
    """Print a nice summary of the scan results."""
    summary = result.get("summary", {})
    findings = result.get("findings", [])

    table = Table(title="Scan Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("Total Findings", str(summary.get("total_findings", 0)))
    table.add_row("P1 (Critical)", str(summary.get("by_tier", {}).get("P1", 0)))
    table.add_row("P2 (High)", str(summary.get("by_tier", {}).get("P2", 0)))
    table.add_row("P3 (Medium)", str(summary.get("by_tier", {}).get("P3", 0)))
    table.add_row("P4 (Low)", str(summary.get("by_tier", {}).get("P4", 0)))
    table.add_row("LLM Calls", str(summary.get("llm_calls", 0)))
    table.add_row("LLM Cache Hits", str(summary.get("llm_cache_hits", 0)))
    table.add_row("Noise Reduction", f"{summary.get('noise_reduction_pct', 0):.1f}%")
    table.add_row("LLM Call Ratio", f"{summary.get('llm_call_ratio', 0):.1f}%")

    console.print(table)

    # Show top 5 findings
    if findings:
        top_table = Table(title="Top 5 Findings")
        top_table.add_column("Tier", style="red")
        top_table.add_column("Score", style="yellow")
        top_table.add_column("Source", style="blue")
        top_table.add_column("Category", style="magenta")
        top_table.add_column("Title", style="white")

        for f in findings[:5]:
            tier = f.get("tier", "?")
            tier_style = {"P1": "red", "P2": "yellow", "P3": "blue", "P4": "green"}.get(tier, "white")
            top_table.add_row(
                f"[{tier_style}]{tier}[/{tier_style}]",
                f"{f.get('score', 0):.1f}",
                f.get("source_tool", "?"),
                f.get("category", "?"),
                f.get("title", "")[:60],
            )
        console.print(top_table)


# =============================================================================
# Entry Point
# =============================================================================


def main() -> None:
    """Main entry point for the CLI."""
    app()


if __name__ == "__main__":
    main()

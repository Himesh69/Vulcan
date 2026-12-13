# VULCAN — Security Findings Consolidation & Prioritization Pipeline

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](https://www.docker.com/)

**VULCAN** (Vulnerability Understanding and Contextual Analysis Network) is a platform-agnostic Docker container that consolidates security findings from multiple scanners, applies deterministic code analysis via Joern's Code Property Graph (CPG), optionally enriches with LLM contextual reasoning, and produces a ranked, explainable report.

## The Problem

Security scanners produce long, disconnected lists:
- **SCA** (Software Composition Analysis): Dependency CVEs from Trivy
- **SAST** (Static Application Security Testing): Code issues from SonarCloud

Most findings are not reachable, are already sanitized, or are never exposed to attacker input — yet all compete for developer time. Teams manually triage hundreds of findings per scan with no systematic way to separate signal from noise.

## The Solution

VULCAN runs in any CI/CD system (or locally) and:

1. **Runs Trivy (SCA) and SonarCloud (SAST)** on a repository in parallel
2. **Normalizes** both outputs into one `Finding` schema with a 1–5 severity scale
3. **Uses Joern (CPG)** to compute **reachability** and **source-to-sink taint/data-flow** evidence
4. **Sorts findings** into buckets: `conclusive-safe`, `conclusive-danger`, or `ambiguous`
5. **Sends only ambiguous findings** to an LLM (Claude API or Ollama) for contextual reasoning
6. **Computes a rule-based composite score** (no ML/DL) and outputs a ranked report as **JSON + Markdown + static HTML**

## Key Features

- **Noise reduction pipeline**: Deterministic evidence filters majority of findings before any LLM call
- **LLM cost stays low**: Capped at 25 calls (typically <30% of findings)
- **LLM never decides reachability**: That stays deterministic
- **Every ranking is explainable**: With evidence path (source → sink) and plain-language explanation
- **Platform agnostic**: Works the same from GitHub Actions, GitLab CI, Jenkins, Azure Pipelines, or local shell
- **Free tiers by default**: Ollama supported for local dev; EPSS API free; SonarCloud free tier
- **CPU-only laptop friendly**: Joern memory capped at 3GB; demo repo scans under 10 minutes

## Quickstart

### Prerequisites
- Docker
- SonarCloud account (free tier) with `SONAR_TOKEN`
- Anthropic API key (optional, for LLM enrichment) or Ollama running locally

### Run a Scan

```bash
# Mount your repo and run
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/vulcan-out":/output \
  -e SONAR_TOKEN="your-sonar-token" \
  -e ANTHROPIC_API_KEY="your-anthropic-key" \
  ghcr.io/team08/vulcan:latest scan
```

### With Ollama (No API Cost)

```bash
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/vulcan-out":/output \
  -e SONAR_TOKEN="your-sonar-token" \
  -e VULCAN_LLM_PROVIDER=ollama \
  -e OLLAMA_HOST=http://host.docker.internal:11434 \
  ghcr.io/team08/vulcan:latest scan
```

### Ingest Mode (Pre-generated Reports)

```bash
# If you already have Trivy/Sonar JSON reports
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/vulcan-out":/output \
  ghcr.io/team08/vulcan:latest analyze \
    --trivy-report /workspace/trivy.json \
    --sonar-report /workspace/sonar.json
```

### Re-render Reports

```bash
# Re-generate Markdown/HTML from existing report.json
docker run --rm \
  -v "$PWD/vulcan-out":/output \
  ghcr.io/team08/vulcan:latest report \
    --from /output/report.json
```

## Outputs

All reports written to the mounted `/output` directory:

| File | Description |
|------|-------------|
| `report.json` | Canonical machine-readable report (source of truth) |
| `report.md` | Human-readable summary with evidence paths |
| `report.html` | **Self-contained** interactive HTML (filterable, sortable, offline) |
| `work/` | Intermediate JSON files for debugging |

## Configuration

VULCAN is configured via `vulcan.yaml` (see `vulcan.example.yaml`) and environment variables.

### Key Environment Variables

| Variable | Purpose |
|----------|---------|
| `SONAR_TOKEN` | SonarCloud authentication token |
| `SONAR_ORGANIZATION` | SonarCloud organization key |
| `SONAR_PROJECT_KEY` | SonarCloud project key |
| `ANTHROPIC_API_KEY` | Claude API key (for LLM enrichment) |
| `VULCAN_LLM_PROVIDER` | `anthropic` (default) or `ollama` |
| `VULCAN_LLM_MODEL` | Model identifier |
| `VULCAN_MAX_LLM_CALLS` | Max LLM calls per scan (default: 25) |
| `OLLAMA_HOST` | Ollama endpoint (default: `http://host.docker.internal:11434`) |

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success (gate passed or `--fail-on none`) |
| 1 | Gate failed (finding at or above `--fail-on` tier exists) |
| 2 | Config/usage error |
| 3 | Both scanners failed or fatal pipeline error |
| 4 | Output write error |
| 5 | Internal error |

## CI/CD Integration

Thin wrapper examples in `examples/ci/`:

- **GitHub Actions**: `examples/ci/github-actions.yml`
- **GitLab CI**: `examples/ci/gitlab-ci.yml`
- **Jenkins**: `examples/ci/Jenkinsfile`
- **Azure Pipelines**: `examples/ci/azure-pipelines.yml`

These only call `docker run` — no vendor-specific logic in VULCAN core.

## Architecture

```
[1] CI/CD trigger (docker run vulcan scan)
        |
[2] Parallel scanning (async)
        +--> Trivy SCA  (trivy fs --format json)  ----+
        +--> SonarCloud SAST (sonar-scanner + Web API) +
        |
[2b] Normalize -> unified Finding schema, severity 1-5, dedupe, EPSS enrichment
        |
[3] Finding classifier -> Code | Dependency | Secret | Other
        |
        +-- Secret / Other -> skip Joern
        |
[4] Joern analysis (one CPG per scan)
        |-- Reachability (call graph from entry points)
        |-- Taint / data-flow (sources -> sinks, sanitizer ruleset)
        v
    Buckets: CONCLUSIVE-SAFE | CONCLUSIVE-DANGER | AMBIGUOUS
        |
[5] Gate: only AMBIGUOUS -> LLM contextual reasoning
        |
[6] Composite rule-based scoring + confidence + tier (P1..P4)
        |
[7] Merge + report: report.json, report.md, report.html (+ exit code gate)
```

## Research Grounding

- **Base paper**: VulStamp (Shen et al., arXiv:2506.11484): Joern PDG slicing + LLM intention reasoning
- **Supporting**: Yamaguchi et al. CPG (IEEE S&P 2014); EPSS (ACM DTRAP 2021); SecLLMHolmes (arXiv:2312.12575)
- **Required terminology**: "Trivy SCA + SonarCloud SAST"; "reachability + deterministic data-flow analysis"; "LLM-assisted contextual reasoning"; "severity-centric vulnerability ranking"

## Development

### Build the Image

```bash
docker build -t vulcan:local .
```

### Run Locally

```bash
docker run --rm -v "$PWD":/workspace:ro -v "$PWD/vulcan-out":/output vulcan:local scan
```

### Run Tests

```bash
docker run --rm vulcan:local pytest -v
```

## Project Structure

```
vulcan/
├── Dockerfile
├── pyproject.toml
├── vulcan.example.yaml
├── src/vulcan/
│   ├── cli.py           # Typer CLI
│   ├── config.py        # Configuration loader
│   ├── models.py        # Pydantic v2 schemas
│   ├── pipeline.py      # Orchestration
│   ├── ingest/          # Trivy, SonarCloud, normalize, EPSS
│   ├── analysis/        # Joern runner, buckets, confidence, slices
│   ├── llm/             # Providers, prompts, cache, gate
│   ├── scoring/         # Composite scoring, tiers, explanations
│   ├── report/          # JSON, MD, HTML writers
│   └── util/            # Logging, subprocess, redact
├── joern/
│   ├── analyze.sc       # Scala script for CPG analysis
│   └── profiles/        # Language profiles (python.yaml)
├── rules/
│   ├── sanitizers.yaml  # Sanitizer ruleset
│   └── vuln_symbols.yaml # CVE -> vulnerable function map
├── examples/ci/         # CI wrapper examples
├── tests/               # Unit, integration, fixtures
└── demo-repo/           # Seeded demo app with ground truth
```

## License

MIT License — see [LICENSE](LICENSE) for details.

## Team

VVIT Capstone Project — Team 08
<div align="center">

# VULCAN

**Vulnerability Understanding and Contextual Analysis Network**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![Joern CPG](https://img.shields.io/badge/Joern-4.0_CPG-8B5CF6)](https://joern.io/)

*A containerized security findings consolidation, deterministic reachability/taint verification, and LLM-assisted triage pipeline.*

</div>

---

## Why VULCAN?

Security scanners generate high volumes of disconnected alerts across **SCA** (Trivy dependency CVEs) and **SAST** (SonarCloud code issues). Most findings are unreachable from application entry points, already sanitized, or unexploitable in context — yet they compete equally for engineering time.

**VULCAN** consolidates scanner outputs into a single schema, verifies real-world reachability and data-flow using **Joern Code Property Graphs (CPG)**, routes only genuinely ambiguous findings to an LLM, and produces ranked, explainable **JSON, Markdown, interactive HTML, and SARIF 2.1.0** reports.

---

## Pipeline Architecture

```mermaid
flowchart LR
    A["Trivy (SCA)<br/>+ SonarCloud (SAST)"] --> B["Normalize & Dedupe<br/>+ EPSS Enrichment"]
    B --> C["Classifier<br/>dependency | code | secret | other"]
    C -->|"secret / other"| F["Scoring & Tiering<br/>(P1 – P4)"]
    C -->|"dependency / code"| D["Joern CPG Analysis<br/>Reachability + Taint"]
    D -->|"conclusive_safe / danger"| F
    D -->|"ambiguous"| E["LLM Triage Gate<br/>(OpenAI / OpenRouter / Ollama)"]
    E --> F
    F --> G["Reports<br/>JSON · MD · HTML · SARIF"]
```

---

## Key Capabilities

- **Unified Ingestion:** Runs **Trivy** (SCA) and **SonarCloud** (SAST, with automatic Web API fallback) and normalizes findings into a canonical Pydantic v2 schema on a 1–5 severity scale.
- **Deterministic Filtering First:** Builds a Joern 4 CPG per scan to check package imports, call-graph reachability from entry points, and source-to-sink taint paths with sanitizer rules.
- **Cost-Controlled LLM Triage:** Only `ambiguous` findings pass the LLM gate (configurable `max_calls`, disk cache, and batching via `batch_size` + rate limits). The LLM never overrides deterministic reachability.
- **Exploit-Aware Scoring:** Combines severity, EPSS exploit probability, Joern reachability, taint status, and LLM confidence into composite scores and `P1`–`P4` priority tiers.
- **Actionable Outputs:** Produces `report.json`, `report.md`, a self-contained dark-mode `report.html` dashboard, and `report.sarif` (SARIF 2.1.0 for GitHub Code Scanning).

---

## Quickstart

### 1. Run with OpenAI or OpenRouter

```bash
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/vulcan-output":/workspace/vulcan-output \
  -e SONAR_TOKEN="$SONAR_TOKEN" \
  -e SONAR_ORGANIZATION="$SONAR_ORGANIZATION" \
  -e SONAR_PROJECT_KEY="$SONAR_PROJECT_KEY" \
  -e OPENAI_API_KEY="$OPENAI_API_KEY" \
  -e OPENAI_BASE_URL="https://openrouter.ai/api/v1" \
  himesh723/vulcan:latest scan \
    --path /workspace \
    --output /workspace/vulcan-output
```

### 2. Run Locally with Ollama (Zero API Cost)

```bash
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/vulcan-output":/workspace/vulcan-output \
  -e VULCAN_LLM_PROVIDER=ollama \
  -e OLLAMA_HOST="http://host.docker.internal:11434" \
  himesh723/vulcan:latest scan \
    --path /workspace \
    --output /workspace/vulcan-output
```

### 3. Run Without LLM Enrichment

```bash
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/vulcan-output":/workspace/vulcan-output \
  himesh723/vulcan:latest scan \
    --path /workspace \
    --output /workspace/vulcan-output \
    --no-llm
```

---

## Outputs

All artifacts are written to the configured output directory (`/output` or `--output`):

| Artifact | Purpose |
|---|---|
| `report.json` | Canonical machine-readable report (findings, summary, gate result, timings) |
| `report.md` | Markdown summary for PR comments and CI logs |
| `report.html` | Self-contained interactive dashboard (filter by tier, source, bucket, category, search) |
| `report.sarif` | SARIF 2.1.0 output compatible with GitHub Code Scanning |
| `work/` | Intermediate artifacts (`trivy.json`, `cpg.bin`, `joern_results.json`) |

---

## Configuration

VULCAN can be configured via `vulcan.yaml` (see [vulcan.example.yaml](vulcan.example.yaml)) and environment variables (env vars take precedence).

### Environment Variables

| Variable | Description | Default |
|---|---|---|
| `SONAR_TOKEN` | SonarCloud API / scanner token | — |
| `SONAR_ORGANIZATION` | SonarCloud organization key | — |
| `SONAR_PROJECT_KEY` | SonarCloud project key | — |
| `VULCAN_LLM_PROVIDER` | LLM provider (`openai` or `ollama`) | `openai` |
| `VULCAN_LLM_MODEL` | Model identifier | `gpt-4o-mini` |
| `OPENAI_API_KEY` | API key for OpenAI or OpenRouter | — |
| `OPENAI_BASE_URL` | OpenAI-compatible base URL (e.g., `https://openrouter.ai/api/v1`) | `https://api.openai.com/v1` |
| `OLLAMA_HOST` | Ollama server URL | `http://host.docker.internal:11434` |
| `VULCAN_MAX_LLM_CALLS` | Max LLM-assessed findings per scan | `25` |
| `VULCAN_BATCH_SIZE` | Findings per LLM batch request | `1` |
| `VULCAN_RATE_LIMIT_RPM` | Requests-per-minute throttle (`0` = unlimited) | `0` |
| `VULCAN_FAIL_ON` | Exit-gate threshold (`P1`, `P2`, `P3`, `P4`) | `P1` |

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan succeeded and gate passed |
| `1` | Gate failed (one or more findings at or above `--fail-on` tier) |
| `2` | Configuration or CLI usage error |
| `3` | Scanner or fatal pipeline error |
| `4` | Output write error |
| `5` | Internal / interrupted error |

---

## CI/CD Integration

Ready-to-use pipeline templates are available in [examples/ci/](examples/ci/):

- GitHub Actions: [examples/ci/github-actions.yml](examples/ci/github-actions.yml)
- GitLab CI: [examples/ci/gitlab-ci.yml](examples/ci/gitlab-ci.yml)
- Jenkins: [examples/ci/Jenkinsfile](examples/ci/Jenkinsfile)
- Azure Pipelines: [examples/ci/azure-pipelines.yml](examples/ci/azure-pipelines.yml)

---

## Development

```bash
# Build local container image
docker build -t vulcan:local .

# Run unit tests (in WSL / local Python 3.11+ venv)
pytest -q
```

### Repository Structure

```text
vulcan_v1/
├── Dockerfile
├── pyproject.toml
├── vulcan.example.yaml
├── src/vulcan/
│   ├── cli.py              # Typer CLI entrypoint
│   ├── config.py           # YAML + env configuration loader
│   ├── models.py           # Pydantic v2 schemas
│   ├── classify.py         # Deterministic finding classifier
│   ├── scoring.py          # Composite scoring & P1–P4 tiering
│   ├── pipeline.py         # End-to-end async pipeline orchestrator
│   ├── ingest/             # Trivy, SonarCloud, EPSS, normalization
│   ├── analysis/           # Joern runner, bucketing, confidence, slices
│   ├── llm/                # OpenAI/OpenRouter/Ollama providers, cache, gate
│   ├── report/             # JSON, Markdown, HTML, SARIF writers
│   └── util/               # Logging, subprocess, redaction
├── joern/
│   ├── analyze.sc          # Joern 4 CPG reachability & taint script
│   └── profiles/           # Language profiles (python.yaml)
├── rules/                  # Sanitizer & vulnerable symbol rulesets
├── examples/ci/            # CI/CD workflow examples
├── docs/                   # Architecture, config, decisions, tracker
└── tests/                  # Unit, integration, fault-injection tests
```

---

## Research Foundation

- **VulStamp** (Shen et al., arXiv:2506.11484) — Joern PDG slicing + LLM contextual reasoning
- **Code Property Graphs** (Yamaguchi et al., IEEE S&P 2014)
- **EPSS** (Jacobs et al., ACM DTRAP 2021)
- **SecLLMHolmes** (Ullah et al., arXiv:2312.12575)

---

## License

MIT License — VVIT Capstone Project, Team 08.

# VULCAN Architecture

## Overview

VULCAN is a security findings consolidation and prioritization pipeline that ingests findings from multiple static analysis tools (Trivy SCA, SonarCloud SAST), enriches them with deterministic code property graph analysis (Joern CPG), applies LLM-based contextual reasoning only where static analysis is inconclusive, and produces a ranked, explainable security report.

## System Context

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────┐
│  CI/CD      │────▶│  VULCAN          │────▶│  Reports    │
│  Pipeline   │     │  Container       │     │  (JSON/MD/  │
└─────────────┘     └──────────────────┘     │  HTML)      │
                        ▲                    └─────────────┘
                        │
         ┌──────────────┼──────────────┐
         ▼              ▼              ▼
    ┌──────────┐  ┌────────────┐  ┌─────────┐
    │  Trivy   │  │  SonarCloud│  │  Joern  │
    │  (SCA)   │  │  (SAST)    │  │  (CPG)  │
    └──────────┘  └────────────┘  └─────────┘
```

## Pipeline Stages

### Stage 1: Ingestion (Parallel)
- **Trivy SCA**: Scans dependencies for CVEs, misconfigurations, secrets
- **SonarCloud SAST**: Scans source code for vulnerabilities, bugs, code smells
- **Normalization**: Both outputs mapped to unified `Finding` schema with 1-5 severity scale
- **Deduplication**: Merge identical findings (CVE+package+version, rule+file+line)
- **EPSS Enrichment**: Fetch exploit probability scores for CVEs

### Stage 2: Classification
- **Dependency** (Trivy vuln with package) → Send to Joern
- **Code** (Sonar issue with file+line) → Send to Joern
- **Secret** (Trivy secret or Sonar secret rule) → `conclusive_danger`, skip Joern
- **Other** (IaC, license, config) → `not_analyzed`, skip Joern

### Stage 3: Joern Analysis (Code Property Graph)
- **CPG Build**: `joern-parse` with language-specific frontend (pysrc2cpg for Python)
- **Reachability**: Call graph traversal from entry points to finding location
- **Taint Analysis**: Source-to-sink data flow with sanitizer recognition
- **Bucket Assignment**:
  - `conclusive_danger`: Reachable + tainted path without sanitizer
  - `conclusive_safe`: Not reachable OR sanitized path
  - `ambiguous`: Reachable but taint inconclusive → LLM enrichment
  - `not_analyzed`: Other category, secrets

### Stage 4: LLM Enrichment (Selective)
- **Gate**: Only `ambiguous` findings in `{code, dependency}` category
- **Budget**: Max 25 calls per scan (configurable)
- **Cache**: SHA256 keyed by (finding_id + code_slice + model + prompt_version)
- **Fallback**: Rule-based scoring if LLM unavailable
- **Providers**: Anthropic, OpenAI, Ollama (pluggable)

### Stage 5: Scoring & Tiering
- **Composite Score**: `100 * Σ(w_i * v_i) / Σ(w_i)` over applicable components
- **Weights**: severity=0.35, epss=0.20, reachability=0.25, taint=0.20
- **Renormalization**: Weights redistributed over present components
- **Tiers**: P1≥75, P2 50-74.99, P3 25-49.99, P4<25
- **Overrides**: Secrets→max(85), Other→severity+epss only

### Stage 6: Reporting
- **JSON**: Canonical schema-validated output
- **Markdown**: Human-readable summary with top findings
- **HTML**: Self-contained, filterable, sortable with expandable evidence
- **Exit Codes**: 0=success, 1=gate failed, 2=config, 3=scanners failed, 4=output, 5=internal

## Component Diagram

```
src/vulcan/
├── cli.py                 # Typer CLI entry point
├── config.py              # Configuration loading (YAML + env)
├── models.py              # Pydantic v2 schemas
├── pipeline.py            # Main orchestration
├── classify.py            # Finding classifier
├── scoring.py             # Composite scoring
├── ingest/
│   ├── trivy.py           # Trivy adapter
│   ├── sonarcloud.py      # SonarCloud adapter
│   ├── epss.py            # EPSS enrichment
│   └── normalize.py       # Unified normalization
├── analysis/
│   ├── joern_runner.py    # CPG build & script execution
│   ├── buckets.py         # Bucket assignment rules
│   ├── confidence.py      # Confidence heuristics
│   └── slices.py          # Code slice extraction
├── llm/
│   ├── base.py            # LLMProvider protocol & factory
│   ├── providers.py       # Anthropic, OpenAI, Ollama implementations
│   ├── prompts.py         # Shared prompt templates
│   ├── cache.py           # Disk cache (SHA256 keys)
│   ├── gate.py            # LLM budget enforcement
│   └── manager.py         # Enrichment orchestration
├── report/
│   ├── json_writer.py     # Canonical JSON
│   ├── markdown.py        # Markdown output
│   └── html.py            # Self-contained HTML
└── util/
    ├── logging.py         # Structured logging
    ├── subprocess.py      # Safe subprocess execution
    └── redact.py          # Secret redaction
```

## Data Flow

```
Finding (Trivy/Sonar)
    │
    ▼
normalize_finding() → Finding (unified schema)
    │
    ▼
classify_finding() → category {dependency, code, secret, other}
    │
    ├─ secret ──▶ bucket=conclusive_danger ──▶ scoring
    ├─ other  ──▶ bucket=not_analyzed   ──▶ scoring
    └─ {dependency, code}
              │
              ▼
         run_joern_analysis()
              │
              ▼
         assign_bucket() ──▶ {conclusive_danger, conclusive_safe, ambiguous}
              │
              ▼
    (if ambiguous) enrich_findings_with_llm()
              │
              ▼
         compute_finding_score() → tier
              │
              ▼
         generate_explanation()
              │
              ▼
         Report generation
```

## Deployment

- **Docker**: Multi-stage build (JRE 17 + Python 3.11 + Trivy + sonar-scanner + Joern)
- **CI/CD**: GitHub Actions, GitLab CI, Jenkinsfile, Azure Pipelines
- **Mounts**: `/workspace:ro` (source), `/output:rw` (reports)
- **Env**: `SONAR_TOKEN`, `ANTHROPIC_API_KEY` (or `OPENAI_API_KEY`, `OLLAMA_HOST`)
- **Memory**: Joern limited to 3GB (`-Xmx3g`)

## Extensibility Points

1. **New Scanner**: Implement `ingest.BaseAdapter` protocol
2. **New Language**: Add Joern frontend config in `joern/profiles/`
3. **New LLM Provider**: Implement `LLMProvider` protocol, register in factory
4. **New Output Format**: Add writer in `report/`
5. **Custom Sanitizers**: Extend `rules/sanitizers.yaml`
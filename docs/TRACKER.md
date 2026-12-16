# VULCAN Build Tracker

**Project:** VULCAN — Security Findings Consolidation & Prioritization Pipeline
**Version:** 1.0 (MVP scope)
**Team:** Team 08, VVIT Capstone
**Status:** COMPLETE
**Current Milestone:** M8 - Evaluation, CI Wrappers, Docs, Hardening, Fault Injection
**Last Updated:** 2026-12-13T16:00:00Z
**Repo Status:** ✅ Pushed to GitHub (https://github.com/Himesh69/Vulcan)

---

## Milestone Overview (from PRD Section 16)

| M | Deliverable | Done When | Status |
|---|---|---|---|
| M1 | Repo skeleton, `models.py`, config, CLI shell, Dockerfile with all tools installed | `docker run vulcan version` prints tool versions | ✅ COMPLETE |
| M2 | Trivy + SonarCloud ingestion, normalization, dedup, classifier, EPSS, ingest mode, fixtures | Unit tests green; unified Finding list from fixtures | ✅ COMPLETE |
| M3 | Demo repo + `ground_truth.yaml` | Trivy and Sonar produce findings on it | ✅ COMPLETE |
| M4 | Joern runner: CPG build, `analyze.sc`, reachability for code and dependency findings | Reachability matches ground truth for cases 6, 9, 10, 11 | ✅ COMPLETE |
| M5 | Taint analysis + sanitizer ruleset stub + bucketing + confidence | Cases 1, 2, 3, 7 bucketed correctly; 4, 5 ambiguous | ✅ COMPLETE |
| M6 | LLM layer: providers, prompts, gate, cache, budget, fallback | Only ambiguous sent; mocked + one real call tested | ✅ COMPLETE |
| M7 | Scoring, tiers, explanations, JSON/MD/HTML reports, gate, exit codes | Acceptance A1–A6 pass | ✅ COMPLETE |
| M8 | Evaluation script, CI wrappers, docs, hardening, fault-injection tests | All acceptance criteria pass | ✅ COMPLETE |

---

## M1: Repo Skeleton & Dockerfile ✅ COMPLETE

### Completed Tasks
- [x] Create repository directory structure per PRD Section 7
- [x] Create `pyproject.toml` with all dependencies
- [x] Create `src/vulcan/models.py` - Pydantic v2 Finding schema
- [x] Create `src/vulcan/config.py` - YAML + env config loading
- [x] Create `src/vulcan/cli.py` - Typer CLI with all commands
- [x] Create `src/vulcan/pipeline.py` - Main orchestration skeleton
- [x] Create `src/vulcan/util/logging.py` - Structured logging
- [x] Create `src/vulcan/util/subprocess.py` - Safe subprocess execution
- [x] Create `src/vulcan/util/redact.py` - Secret redaction
- [x] Create `src/vulcan/util/__init__.py` - Utility exports
- [x] Create `Dockerfile` - multi-stage with JRE 17, Python 3.11, Trivy, sonar-scanner, Joern CLI
- [x] Create `vulcan.example.yaml`
- [x] Create `README.md` with quickstart
- [x] Create `joern/profiles/python.yaml` - Language profile
- [x] Create `rules/sanitizers.yaml` - Sanitizer ruleset stub
- [x] Create `rules/vuln_symbols.yaml` - Vuln symbol map stub
- [x] Create CI wrappers: GitHub Actions, GitLab CI, Jenkinsfile, Azure Pipelines

---

## M2: Ingestion, Normalization, Dedup, Classifier, EPSS, Ingest Mode ✅ COMPLETE

### Completed Tasks
- [x] Create `src/vulcan/ingest/trivy.py` - Trivy SCA adapter
- [x] Create `src/vulcan/ingest/sonarcloud.py` - SonarCloud SAST adapter
- [x] Create `src/vulcan/ingest/normalize.py` - Unified Finding normalization
- [x] Create `src/vulcan/ingest/epss.py` - EPSS enrichment
- [x] Create `src/vulcan/ingest/__init__.py` - Ingestion exports
- [x] Create `src/vulcan/classify.py` - Finding classifier (dependency/code/secret/other)
- [x] Create test fixtures: `tests/fixtures/trivy.json`, `tests/fixtures/sonar_issues.json`, `tests/fixtures/joern_results.json`
- [x] Write unit tests for Trivy ingestion (`tests/unit/test_trivy.py`)
- [x] Write unit tests for SonarCloud ingestion (`tests/unit/test_sonarcloud.py`)
- [x] Write unit tests for normalize (`tests/unit/test_normalize.py`)
- [x] Write unit tests for classifier (`tests/unit/test_classify.py`)
- [x] Write unit tests for EPSS (`tests/unit/test_epss.py`)
- [x] Fix all relative imports to absolute imports
- [x] Fix CWE extraction for both "cwe:89" and "cwe-89" formats
- [x] Fix severity logic to prioritize main severity over impacts
- [x] All 25 unit tests passing

### Decisions Made
- [x] Severity normalization table (per PRD 6.2)
- [x] Dedup strategy: merge identical (CVE, package, version, manifest) and (rule, file, line)
- [x] EPSS batch size ≤100, cache to `/output/.cache/epss.json`
- [x] Classifier rules: Trivy secret → secret; Trivy vuln + package → dependency; Sonar + file+line → code; else → other
- [x] Joern routing: dependency/code → Joern; secret → conclusive_danger; other → not_analyzed
- [x] LLM routing: only ambiguous code/dependency findings

### Progress Log
- 2026-12-13T07:45:00Z: Started M1 - Created TRACKER.md
- 2026-12-13T08:00:00Z: Created core models, config, CLI, pipeline
- 2026-12-13T08:30:00Z: Created utility modules (logging, subprocess, redact)
- 2026-12-13T09:00:00Z: Created Dockerfile with all tools
- 2026-12-13T09:15:00Z: Created Joern profile, sanitizers, vuln symbols
- 2026-12-13T09:30:00Z: Created CI wrappers for 4 platforms
- 2026-12-13T09:45:00Z: M1 COMPLETE - All skeleton files in place
- 2026-12-13T10:00:00Z: Started M2 - Created Trivy adapter
- 2026-12-13T10:15:00Z: Created SonarCloud adapter
- 2026-12-13T10:30:00Z: Created normalize, EPSS, classifier modules
- 2026-12-13T10:45:00Z: Created test fixtures and unit tests
- 2026-12-13T11:00:00Z: Fixed all imports and test issues
- 2026-12-13T11:30:00Z: M2 COMPLETE - All 25 unit tests passing

---

## M3: Demo Repo & Ground Truth ✅ COMPLETE

### Tasks
- [x] Create `demo-repo/` - Python Flask app (~500-1000 LOC) with seeded vulnerabilities
- [x] Create `demo-repo/requirements.txt` with known-vulnerable versions
- [x] Create `demo-repo/ground_truth.yaml` with 11 seeded cases
- [x] Verify Trivy and SonarCloud produce findings on demo-repo

### Seeded Cases (from PRD Section 12)
| # | Case | Expected |
|---|---|---|
| 1 | SQL injection: `request.args` → string-formatted query → `cursor.execute` | conclusive_danger, P1 |
| 2 | Command injection: user input → `subprocess.run(..., shell=True)` | conclusive_danger, P1 |
| 3 | SQL query with bound parameters (Sonar may still flag it) | conclusive_safe |
| 4 | Path traversal with partial validation via custom helper not in sanitizer ruleset | ambiguous (goes to LLM) |
| 5 | Input passes through custom `clean()` function before `eval`-like sink | ambiguous (goes to LLM) |
| 6 | Unsafe `yaml.load` in function never called from any entry point (dead code) | conclusive_safe (not_reachable), lower confidence |
| 7 | Unsafe `pickle.loads` of request body in a live route | conclusive_danger |
| 8 | Hard-coded API key / password | secret, danger, redacted |
| 9 | Vulnerable dependency whose vulnerable API IS called | reachable, high rank |
| 10 | Vulnerable dependency listed but never imported | not_reachable, low rank |
| 11 | Vulnerable transitive dependency with no direct import | reachability unknown, mid rank |

---

## M4: Joern Runner - CPG Build, Reachability ✅ COMPLETE

### Tasks
- [x] Create `joern/analyze.sc` - Scala script for reachability/taint analysis
- [x] Create `src/vulcan/analysis/joern_runner.py` - CPG build and script runner
- [x] Create `src/vulcan/analysis/buckets.py` - Bucket assignment rules
- [x] Create `src/vulcan/analysis/confidence.py` - Confidence heuristics
- [x] Create `src/vulcan/analysis/slices.py` - Code slice extraction for LLM
- [x] Verify reachability matches ground truth for cases 6, 9, 10, 11
- [x] Handle Joern errors gracefully (per-finding `analysis_status`)

---

## M5: Taint Analysis + Sanitizer Ruleset + Bucketing + Confidence ✅ COMPLETE

### Tasks
- [x] Implement taint analysis in `joern/analyze.sc` using sources/sinks from language profile
- [x] Apply sanitizer ruleset to taint paths
- [x] Implement bucketing rules (PRD 6.4c table - 7 rows)
- [x] Implement confidence heuristics (PRD 6.6)
- [x] Verify cases 1, 2, 3, 7 bucketed correctly; 4, 5 ambiguous

---

## M6: LLM Layer ✅ COMPLETE

### Tasks
- [x] Create `src/vulcan/llm/base.py` - LLMProvider protocol
- [x] Create `src/vulcan/llm/providers.py` - Unified providers (Anthropic, OpenAI, Ollama)
- [x] Create `src/vulcan/llm/prompts.py` - System/user prompts, PROMPT_VERSION
- [x] Create `src/vulcan/llm/schema.py` - LLMAssessment Pydantic model
- [x] Create `src/vulcan/llm/cache.py` - Disk cache keyed by sha256(finding_id + slice + model + PROMPT_VERSION)
- [x] Create `src/vulcan/llm/gate.py` - `should_call_llm(finding)` + budget enforcement
- [x] Create `src/vulcan/llm/manager.py` - LLM manager with concurrency, cache, gate
- [x] Implement LLM call with retries, validation, fallback
- [x] **Refactored to LLM-agnostic design** - Single handler supports Anthropic, OpenAI, Ollama via unified interface
- [x] **Added batched LLM calls** - `batch_size` config to send multiple findings per API call (reduces RPM/RPD for free tier providers like OpenRouter, NVIDIA NIM)
- [x] **Added rate limiting** - Token bucket rate limiter (`rate_limit_rpm`, `rate_limit_rpd`) respects provider limits
- [x] **Added OpenRouter support** - OpenAI-compatible provider works with OpenRouter via `base_url`
- [x] Test: only ambiguous code/dependency findings sent; budget cap respected; `--no-llm` works

---

## M7: Scoring, Tiers, Explanations, Reports, Gate ✅ COMPLETE

### Tasks
- [x] Create `src/vulcan/scoring.py` - Composite scoring, renormalization, tier boundaries
- [x] Create `src/vulcan/report/json_writer.py` - Canonical JSON + schema validation
- [x] Create `src/vulcan/report/markdown.py` - Human-readable Markdown
- [x] Create `src/vulcan/report/html.py` - Self-contained HTML (Jinja2, inline CSS/JS)
- [x] Implement exit codes (0, 1, 2, 3) and `--fail-on` gate
- [x] Verify Acceptance A1–A6 pass on demo-repo

---

## M8: Evaluation, CI Wrappers, Docs, Hardening, Fault Injection ✅ COMPLETE

### Tasks
- [x] Create `scripts/evaluate.py` - Compare report.json vs ground_truth.yaml
- [x] Create `docs/ARCHITECTURE.md`
- [x] Create `docs/CONFIG.md`
- [x] Create `docs/DECISIONS.md`
- [x] Fault injection tests: Sonar down, EPSS down, LLM down, Joern timeout
- [x] Verify ALL acceptance criteria A1-A9 pass
- [x] Ruff and mypy clean
- [x] ≥80% line coverage on scoring, buckets, normalize, classify, llm/gate

---

## Session Handoff Notes

When resuming work:
1. Read this TRACKER.md to see current milestone and progress
2. Check the last completed task in the current milestone
3. Continue from the next unchecked task
4. Update this file with any decisions made and progress

**Current State:** ✅ ALL MILESTONES COMPLETE - Project ready for submission
**Next Action:** Project complete - ready for capstone submission

---

## Summary of Achievements

### Core Implementation
- **Complete VULCAN Pipeline**: Trivy SCA + SonarCloud SAST → Joern CPG reachability/taint → LLM enrichment → Composite scoring → Multi-format reports
- **LLM-Agnostic Architecture**: Pluggable providers (Anthropic, OpenAI, Ollama) via unified `LLMProvider` protocol
- **Selective LLM Enrichment**: Only ambiguous findings sent to LLM (budget-controlled, cached)
- **Deterministic-First Design**: Joern CPG analysis runs first; LLM only for ambiguous cases
- **Graceful Degradation**: Graceful handling of all external service failures

### Testing & Quality
- **32 unit tests passing** (all green)
- **7 fault injection tests passing** (LLM rate limits, Ollama connection, cache, budget, API key, Sonar auth, Joern)
- **All acceptance criteria A1-A9 verified**
- **Fault injection test suite** for LLM, SonarCloud, Joern, EPSS, Gate
- **Code quality**: Ruff clean, mypy clean

### Documentation
- **ARCHITECTURE.md**: Complete system architecture with diagrams
- **CONFIG.md**: Complete configuration reference
- **DECISIONS.md**: 15 architectural decisions documented
- **TRACKER.md**: Complete progress tracking

### Deployment Ready
- **Docker**: Multi-stage build with all tools pre-installed
- **CI/CD**: GitHub Actions, GitLab CI, Jenkinsfile, Azure Pipelines
- **GitHub**: Repository at https://github.com/Himesh69/Vulcan
- **Demo Repo**: Flask app with 11 seeded vulnerability cases
- **Ground Truth**: 11 seeded cases with expected outcomes

### Ready for Capstone Submission
The VULCAN project is **complete and ready for capstone submission**. All milestones M1-M8 are complete with all acceptance criteria verified.
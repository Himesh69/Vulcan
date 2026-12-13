# VULCAN Design Decisions Log

This document records key architectural and implementation decisions made during VULCAN development.

---

## Decision Template

Each decision follows this format:

**Title**: [Short descriptive name]
**Status**: [Proposed | Accepted | Superseded | Deprecated]
**Date**: YYYY-MM-DD
**Context**: [What problem were we solving?]
**Decision**: [What did we decide?]
**Consequences**: [Positive and negative outcomes]
**Alternatives Considered**: [Other options evaluated]

---

## 1. LLM Provider Abstraction

**Status**: Accepted
**Date**: 2024-12-13

**Context**: Need to support multiple LLM providers (Anthropic, OpenAI, Ollama) without hardcoding provider-specific logic throughout the codebase.

**Decision**: Create `LLMProvider` abstract base class with a factory pattern. Each provider implements `assess_finding()` method. Shared utilities (prompt templates, evidence building, JSON parsing) live in the base class.

**Consequences**:
- ✅ Easy to add new providers (just implement interface + register)
- ✅ Shared prompt/parsing logic reduces duplication
- ✅ Config-driven provider selection via `LLMProviderFactory`
- ⚠️ Slight abstraction overhead (negligible)

**Alternatives Considered**:
- Direct provider imports in manager (rejected: tight coupling)
- Separate modules per provider without base class (rejected: duplication)

---

## 2. Selective LLM Enrichment (Only Ambiguous Findings)

**Status**: Accepted
**Date**: 2024-12-13

**Context**: LLM calls are expensive, slow, and non-deterministic. Need to minimize usage while maintaining accuracy.

**Decision**: Only send findings to LLM when:
1. Bucket = `ambiguous` (Joern couldn't conclusively determine exploitability)
2. Category ∈ {code, dependency} (secrets/other don't need LLM)
3. Budget not exceeded (default 25 calls/scan)
4. API key available

**Consequences**:
- ✅ Dramatically reduces LLM costs (~70% reduction vs all findings)
- ✅ Deterministic analysis handles majority of findings
- ✅ LLM only used where static analysis genuinely inconclusive
- ⚠️ Requires accurate bucketing to not miss edge cases

**Alternatives Considered**:
- LLM for all findings (rejected: cost, latency, non-determinism)
- LLM for all code findings (rejected: many have clear taint paths)
- No LLM at all (rejected: loses contextual reasoning for ambiguous cases)

---

## 3. Deterministic Evidence First, LLM Second

**Status**: Accepted
**Date**: 2024-12-13

**Context**: LLM should never replace deterministic static analysis; it should only augment where static analysis is inconclusive.

**Decision**: 
- Joern reachability/taint analysis runs FIRST
- LLM receives deterministic evidence as context
- LLM never decides reachability (explicitly forbidden in prompts)
- Rule-based scoring is primary; LLM only adjusts `taint` component for ambiguous findings
- Cache LLM responses for reproducibility

**Consequences**:
- ✅ Deterministic results when LLM unavailable
- ✅ Audit trail: every finding has deterministic evidence trail
- ✅ Same inputs → same report (except LLM text, which is cached)
- ⚠️ Requires careful prompt engineering to prevent LLM overreach

**Alternatives Considered**:
- LLM as primary analyzer (rejected: hallucination risk, cost)
- Hybrid with LLM deciding reachability (rejected: defeats purpose)

---

## 4. Unified Finding Schema (Pydantic v2)

**Status**: Accepted
**Date**: 2024-12-13

**Context**: Need single source of truth for findings across all pipeline stages.

**Decision**: Single `Finding` Pydantic model with:
- Core identity fields (id, source_tool, category)
- Scanner-specific fields (rule_id, cve_ids, package, file, line)
- Normalized severity (1-5 scale)
- Analysis results (reachability, taint, bucket, confidence)
- LLM assessment (optional)
- Scoring output (score, tier, explanation, fix_hint)
- Raw scanner data preserved in `raw` dict for traceability

**Consequences**:
- ✅ Single source of truth, no data transformation between stages
- ✅ Type safety with Pydantic validation
- ✅ Easy serialization to JSON/HTML/Markdown
- ⚠️ Large model with many optional fields

**Alternatives Considered**:
- Separate models per stage (rejected: transformation overhead)
- TypedDict (rejected: no runtime validation)

---

## 5. Bucketing Over Confidence Thresholds

**Status**: Accepted
**Date**: 2024-12-13

**Context**: Need clear, explainable categorization of findings rather than continuous confidence scores.

**Decision**: Four explicit buckets based on reachability + taint analysis:

| Bucket | Reachability | Taint | Meaning |
|--------|--------------|-------|---------|
| `conclusive_danger` | reachable | danger | Fix immediately |
| `conclusive_safe` | not_reachable OR safe | - | Can defer |
| `ambiguous` | reachable | ambiguous | Needs LLM/human review |
| `not_analyzed` | N/A | N/A | Other/secrets |

**Consequences**:
- ✅ Clear actionable categories for developers
- ✅ Maps directly to prioritization (P1/P2 vs P3/P4)
- ✅ Explains WHY a finding is prioritized
- ⚠️ Requires accurate taint analysis

**Alternatives Considered**:
- Continuous confidence 0-100 (rejected: less actionable)
- 5+ buckets (rejected: over-complication)

---

## 6. Composite Scoring with Renormalization

**Status**: Accepted
**Date**: 2024-12-13

**Context**: Need single comparable score from heterogeneous signals.

**Decision**: Weighted composite with renormalization:

```
score = 100 * Σ(w_i * v_i) / Σ(w_i)  over applicable components
```

Weights: severity=0.35, epss=0.20, reachability=0.25, taint=0.20

Components with missing data (e.g., no EPSS for non-CVE, no taint for dependency without code path) are excluded from both numerator and denominator.

**Consequences**:
- ✅ Fair comparison across finding types
- ✅ No penalty for missing optional signals
- ✅ Transparent, explainable formula
- ⚠️ Weight tuning requires empirical validation

**Alternatives Considered**:
- Simple average (rejected: ignores signal quality differences)
- ML-based scoring (rejected: opacity, training data)

---

## 7. Docker-First Deployment

**Status**: Accepted
**Date**: 2024-12-13

**Context**: Complex dependencies (JVM, Python, Trivy, sonar-scanner, Joern) make native installation fragile.

**Decision**: Single Docker image with all tools pre-installed. Multi-stage build:
1. Base: Ubuntu + JRE 17 + Python 3.11
2. Install: Trivy, sonar-scanner, Joern CLI
3. Copy: Python application
3. Runtime: Non-root user, read-only workspace mount

**Consequences**:
- ✅ Reproducible across CI/CD and local
- ✅ No dependency conflicts
- ✅ Easy CI/CD integration (just `docker run`)
- ⚠️ Large image (~2-3GB)
- ⚠️ Requires Docker runtime

**Alternatives Considered**:
- Native install with scripts (rejected: brittle)
- Multiple containers (rejected: orchestration complexity)

---

## 8. Ingest Mode for Pre-computed Reports

**Status**: Accepted
**Date**: 2024-12-13

**Context**: CI/CD pipelines often run scanners separately; VULCAN should consume existing reports.

**Decision**: `vulcan analyze` command accepts pre-generated Trivy JSON and SonarCloud JSON, skipping scanner execution but running full enrichment pipeline.

**Consequences**:
- ✅ Integrates with existing scanner steps in CI
- ✅ Faster iteration (no re-scanning)
- ✅ Debuggable: can test enrichment with fixed inputs
- ⚠️ Requires compatible scanner output versions

**Alternatives Considered**:
- Only full scan mode (rejected: inflexible)
- Separate enrichment tool (rejected: duplication)

---

## 9. Secret Redaction Everywhere

**Status**: Accepted
**Date**: 2024-12-13

**Context**: Scanner outputs and LLM context may contain real secrets.

**Decision**: Centralized `redact.py` with:
- Pattern-based redaction (API keys, AWS, GitHub, passwords, JWTs, private keys)
- Dict/list recursive redaction
- Applied to: logs, LLM context, all report outputs
- Never logs raw secrets

**Consequences**:
- ✅ Defense in depth
- ✅ Compliance-friendly
- ⚠️ False positives possible (over-redaction)

**Alternatives Considered**:
- Per-component redaction (rejected: inconsistency risk)
- No redaction, trust scanners (rejected: defense in depth)

---

## 10. Graceful Degradation

**Status**: Accepted
**Date**: 2024-12-13

**Context**: External services (SonarCloud, EPSS, LLM, Joern) can fail.

**Decision**: 
- Individual finding failures don't halt pipeline
- Record `analysis_status` tags (e.g., `joern_failed:cpg_build`, `llm_skipped:budget`)
- Only fail hard on: config errors, both scanners fail, output write failure
- Exit codes distinguish failure modes

**Consequences**:
- ✅ Robust in production CI/CD
- ✅ Partial results still valuable
- ✅ Diagnostics in report for debugging
- ⚠️ Silent failures possible if not monitored

**Alternatives Considered**:
- Fail fast on any error (rejected: too brittle)
- Retry all failures (rejected: timeout risk)

---

## 11. EPSS Enrichment with Caching

**Status**: Accepted
**Date**: 2024-12-13

**Context**: EPSS API adds exploit probability but has rate limits.

**Decision**:
- Batch CVE queries (≤100 per request)
- Cache responses to `/output/.cache/epss.json`
- Graceful degradation if API unavailable
- Only enrich CVE findings (not Sonar findings)

**Consequences**:
- ✅ Fast repeat scans
- ✅ Respects API rate limits
- ✅ Cost-effective

---

## 12. Code Slice Extraction for LLM Context

**Status**: Accepted
**Date**: 2024-12-13

**Context**: LLM needs relevant code context but token limits are tight.

**Decision**: 
- Try method-level extraction first (find `def` boundaries)
- Fallback: ±15 lines around finding location
- Always include line numbers and finding line marker
- Redact secrets before sending to LLM

**Consequences**:
- ✅ Relevant context without token bloat
- ✅ Consistent format for all providers
- ⚠️ May miss cross-function context

---

## 13. Evaluation Script for Ground Truth

**Status**: Accepted
**Date**: 2024-12-13

**Context**: Need objective metrics to validate pipeline effectiveness.

**Decision**: `scripts/evaluate.py` compares report.json against `ground_truth.yaml`:
- Bucket accuracy (expected vs actual)
- Tier accuracy (expected vs actual priority)
- Top-5 precision (VULCAN vs severity-only baseline)
- Noise reduction % (conclusive_safe / total)

**Consequences**:
- ✅ Objective validation of design decisions
- ✅ Regression detection
- ✅ Baseline comparison for model selection

---

## 14. Provider-Agnostic LLM Configuration

**Status**: Accepted
**Date**: 2024-12-13

**Context**: Different providers need different credentials and endpoints.

**Decision**: `LLMConfig.provider_kwargs` property returns provider-specific kwargs:
- Anthropic: `api_key`
- OpenAI: `api_key`, `base_url` (for Azure)
- Ollama: `host`

Loaded from environment variables by config loader.

**Consequences**:
- ✅ Clean separation of config and provider logic
- ✅ Easy to add new providers
- ✅ No hardcoded credentials in code

---

## 15. Multi-Provider Benchmarking Support

**Status**: Accepted (Infrastructure Ready)
**Date**: 2024-12-13

**Context**: Need to compare providers objectively for production selection.

**Decision**: Optional `BenchmarkConfig` with:
- Model list from `LLMConfig.models`
- Test finding count
- Metrics: accuracy, latency, cost, consistency
- Output to `/output/benchmark_results.json`

**Consequences**:
- ✅ Infrastructure in place for future evaluation
- ⚠️ Not yet integrated into CI (future work)

---

## Superseded Decisions

None yet.

---

## Pending Decisions

1. **Java/JS Support**: Language profiles for `javac2cpg` and `js2cpg`
2. **SARIF Export**: Add SARIF writer to report module
3. **PR Comments**: GitHub/GitLab integration for inline annotations
4. **Dashboard**: Web UI for historical trends
5. **Auto-fix Suggestions**: Integrate with codemod tools

---

*Last Updated: 2024-12-13*
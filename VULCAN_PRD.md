# VULCAN — Product Requirements Document (for a coding agent)

**Project:** VULCAN (Vulnerability Understanding and Contextual Analysis Network)
**Version:** 1.0 (MVP scope)
**Audience:** an autonomous coding agent that will build the tool end to end. Humans (team of 4, VVIT capstone, Team 08) review the result.

---

## 0. How to use this document (agent instructions)

1. Read the whole PRD before writing code. Sections 4–11 are the contract; sections 12–15 define how to prove it works.
2. Build in the order given in section 16 (milestones). Each milestone ends with passing tests. Do not start a milestone until the previous one is green.
3. Where this PRD says **MUST**, it is a hard requirement. **SHOULD** is a strong default. **MAY** is optional.
4. Where something is marked **[TEAM-LATER]**, build the plumbing and a minimal stub only. The team will fill in content later (for example the sanitizer ruleset).
5. If a requirement is ambiguous, pick the simplest option that satisfies the stated behaviour, write the decision in `docs/DECISIONS.md`, and continue. Do not stop to ask.
6. Never invent findings, CVE data, scores or report numbers. Everything in a report must trace back to a scanner, Joern, EPSS or the LLM response.
7. Core principle, enforce it in code and tests: **deterministic analysis establishes the evidence; the LLM only interprets that evidence. The LLM is never used to decide reachability.**

---

## 1. Product summary

Security scanners produce long, disconnected lists: SCA (dependency CVEs) and SAST (code issues). Most findings are not reachable, are already sanitized, or are never exposed to attacker input, yet all compete for developer time.

VULCAN is a **platform-agnostic Docker container** that runs inside any CI/CD system (or locally). It:

1. Runs **Trivy (SCA)** and **SonarCloud (SAST)** on a repository, in parallel.
2. Normalizes both outputs into one `Finding` schema with a 1–5 severity scale.
3. Uses **Joern (Code Property Graph)** to compute **reachability** and **source-to-sink taint / data-flow** evidence for each finding.
4. Sorts each finding into a bucket: **conclusive-safe**, **conclusive-danger**, or **ambiguous**.
5. Sends **only ambiguous findings** to an LLM (Claude API; Ollama locally) for contextual reasoning (Exploitability, Impact, Scope).
6. Computes a **rule-based composite score** (no ML/DL) and outputs a ranked report as **JSON + Markdown + static HTML**.

Plug and play means: mount the repo, set a few env vars, run one command, get a ranked report and an exit code. No CI-vendor-specific code in the core.

### Research grounding (keep wording consistent in docs/README)

- Base paper: VulStamp (Shen et al., arXiv:2506.11484): Joern PDG slicing + LLM intention reasoning. VULCAN applies that idea to scanner output in a CI/CD-deployable pipeline covering both dependency and first-party code.
- Supporting: Yamaguchi et al. CPG (IEEE S&P 2014) and taint-pattern inference (IEEE S&P 2015); Ponta et al. Eclipse Steady (EMSE 2020); EPSS (ACM DTRAP 2021); SecLLMHolmes (arXiv:2312.12575); Dozono et al. (arXiv:2408.06428); LLMxCPG (USENIX Security 2025).
- Required terminology in all docs and UI text: "Trivy SCA + SonarCloud SAST"; "reachability + deterministic data-flow analysis"; "LLM-assisted contextual reasoning" (never "intention analysis"); "severity-centric vulnerability ranking". Do not mention Grype. Do not claim scanners rank only by CVSS.

---

## 2. Goals and non-goals

### Goals

- G1. One tool, one report covering **both** SCA and SAST findings, ranked on a single scale.
- G2. Reduce noise using deterministic evidence (reachability, taint, sanitizers) before any LLM call.
- G3. Explain every ranking in plain language (why this priority, what evidence).
- G4. Run on a CPU-only laptop, near-zero cost (free tiers, Ollama for dev), with a 1–2 month build.
- G5. Platform agnostic: works the same from GitHub Actions, GitLab CI, Jenkins, Azure Pipelines or a local shell.
- G6. Language-extensible: Joern supports multiple languages. MVP implements **Python**; adding another language MUST be mostly config (language profile), not new code paths.

### Non-goals (MVP)

- No live PR comments, no web server, no auth, no multi-user, no database.
- No training of any ML/DL model. Scoring is rule-based and explainable.
- No auto-fix or patch generation (a short "suggested fix" text from existing scanner data or the LLM is fine).
- No replacement of Trivy or SonarCloud; VULCAN consumes their output.
- No dynamic analysis / running the target application.

---

## 3. Users and use cases

| User | Use case |
|---|---|
| Developer | Push code, open the HTML report from the CI artifact, fix the top P1/P2 items first. |
| Security reviewer | Read `report.md` / `report.json`, see evidence path (source → sink), accept or dispute LLM verdicts. |
| Team (capstone demo) | Run against the seeded demo repo, show noise reduction and ranking vs ground truth. |

Primary flows:

- F1. Full scan: `vulcan scan` in CI with source mounted.
- F2. Ingest mode: `vulcan analyze` with pre-made Trivy JSON and SonarCloud export (no scanner needed; used for tests, offline demos).
- F3. Offline / no-LLM: `--no-llm` runs everything except the LLM stage; ambiguous findings stay ambiguous and are scored by rules.

---

## 4. Architecture

### 4.1 Pipeline (seven stages)

```
[1] CI/CD trigger (any platform runs: docker run vulcan scan ...)
        |
[2] Parallel scanning (async)
        +--> Trivy SCA  (trivy fs --format json)  ----+
        +--> SonarCloud SAST (sonar-scanner + Web API) +
        |
[2b] Normalize -> unified Finding schema, severity 1-5, dedupe, EPSS enrichment (SCA CVEs)
        |
[3] Finding classifier -> Code | Dependency | Secret | Other
        |
        +-- Secret / Other -> skip Joern (see 6.3)
        |
[4] Joern analysis (one CPG per scan)
        |-- Reachability (call graph from entry points)
        |-- Taint / data-flow (sources -> sinks, sanitizer ruleset)
        v
    Buckets: CONCLUSIVE-SAFE | CONCLUSIVE-DANGER | AMBIGUOUS
        |
[5] Gate: only AMBIGUOUS -> LLM contextual reasoning (Exploitability / Impact / Scope)
        |
[6] Composite rule-based scoring + confidence + tier (P1..P4)
        |
[7] Merge + report: report.json, report.md, report.html (+ exit code gate)
```

### 4.2 Key design rules

- R1. Scanners are the **source of findings**. VULCAN never invents findings.
- R2. Stages are pure functions over typed models where possible. Side effects (subprocess, HTTP) live in thin adapter modules.
- R3. Every stage writes its intermediate output to `/output/work/*.json` so a failed run can be resumed and debugged (`--resume`).
- R4. Any external dependency failure (Sonar down, EPSS unreachable, LLM down, Joern error on one finding) MUST degrade gracefully: record the reason on the finding (`analysis_status`), continue, and still produce a report. Only fail hard on config errors or when **both** scanners fail.
- R5. Deterministic: same inputs → same `report.json` (except timestamps and LLM text; LLM responses are cached so reruns are stable).
- R6. Fallback: if the LLM is unavailable, the rule-based ranking is kept and the report says so.

### 4.3 Components and data flow

```
cli.py -> pipeline.py -> [ingest.trivy | ingest.sonarcloud] -> normalize.py
       -> classify.py -> enrich.epss -> analysis.joern_runner (analyze.sc)
       -> analysis.buckets -> llm.gate -> llm.provider -> scoring.py -> report.*
```

---

## 5. Technology stack

| Layer | Choice | Notes |
|---|---|---|
| Language (tool) | **Python 3.11+** | Orchestration, normalization, scoring, reports |
| CLI | **Typer** | `vulcan scan`, `vulcan analyze`, `vulcan report`, `vulcan version` |
| Models/validation | **Pydantic v2** | All schemas, strict validation of LLM JSON |
| Config | **PyYAML** + env vars | `vulcan.yaml`, env overrides (env wins) |
| HTTP | **httpx** (async) | Sonar Web API, EPSS API, Ollama |
| Async | `asyncio` | Parallel Trivy + SonarCloud; bounded concurrency for LLM |
| SCA scanner | **Trivy** (binary in image) | `trivy fs --scanners vuln,secret --format json` |
| SAST scanner | **SonarCloud** free tier | `sonar-scanner` CLI in image + Web API fetch |
| Code analysis | **Joern** (CLI, JVM 17) | `joern-parse` + `joern --script` (Scala) producing JSON |
| Exploit likelihood | **EPSS** (FIRST API) | Cache locally; optional offline CSV |
| LLM (prod) | **Claude API** (`anthropic` SDK) | Model name configurable, default to the latest Sonnet-class model |
| LLM (dev) | **Ollama** (HTTP) | Local model to avoid API cost |
| Reports | **Jinja2** | Static single-file HTML, no CDN, inline CSS/JS |
| Tests | **pytest**, `pytest-asyncio`, `respx` (HTTP mocks) | |
| Lint/format | **ruff**, **mypy** (strict on `models.py`, `scoring.py`) | |
| Packaging | **Docker** multi-stage | One image, entrypoint `vulcan` |

No numpy/sklearn/torch or any ML package in the scoring layer. The LLM is an external API, not a trained model in this repo.

---

## 6. Functional requirements

### 6.1 Stage 1 — CLI, config and container contract (platform agnostic)

**Container contract (MUST):**

- Mount source read-only at `/workspace`; mount a writable dir at `/output`.
- Run: `docker run --rm -v "$PWD":/workspace:ro -v "$PWD/vulcan-out":/output -e SONAR_TOKEN -e ANTHROPIC_API_KEY vulcan:latest scan`
- No dependency on any CI vendor's env vars. (Optional: read common ones like `GITHUB_SHA`, `CI_COMMIT_SHA` only to fill `meta.commit` if present.)
- Runs as a non-root user. Writes only to `/output` (and a temp dir).

**CLI (MUST):**

```
vulcan scan      [--path /workspace] [--output /output] [--config vulcan.yaml]
                 [--no-llm] [--llm-provider anthropic|ollama] [--max-llm-calls N]
                 [--fail-on P1|P2|P3|none] [--only sca|sast|both] [--resume]
vulcan analyze  --trivy-report FILE --sonar-report FILE [--path ...] [same flags]
vulcan report   --from /output/report.json     # re-render md/html from json
vulcan version
```

**Exit codes (MUST):** `0` success (gate passed or `--fail-on none`); `1` gate failed (a finding at or above the tier exists); `2` config/usage error; `3` both scanners failed or fatal pipeline error.

**Environment variables (MUST support):**

| Var | Purpose |
|---|---|
| `SONAR_TOKEN` | SonarCloud token |
| `SONAR_ORGANIZATION`, `SONAR_PROJECT_KEY` | SonarCloud project |
| `SONAR_HOST_URL` | default `https://sonarcloud.io` |
| `ANTHROPIC_API_KEY` | Claude API |
| `VULCAN_LLM_PROVIDER` | `anthropic` (default) or `ollama` |
| `VULCAN_LLM_MODEL` | model id |
| `OLLAMA_HOST` | default `http://host.docker.internal:11434` |
| `VULCAN_MAX_LLM_CALLS` | default 25 |

**`vulcan.yaml` (SHOULD)** controls: scanners on/off, language profile, entry-point patterns, exclude paths, scoring weights, tier thresholds, LLM settings, sanitizer ruleset path. Ship `vulcan.example.yaml`. Secrets MUST NOT be read from the yaml file; only from env.

**CI examples (SHOULD):** under `examples/ci/` provide thin wrappers (`github-actions.yml`, `gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml`) that only call `docker run`. They are documentation, not part of the core.

### 6.2 Stage 2 — Scanning and normalization

**Trivy (SCA):**
- Run `trivy fs --scanners vuln,secret --format json --output work/trivy.json /workspace` (respect excludes).
- Parse `Results[].Vulnerabilities[]` and `Results[].Secrets[]`.
- Extract: `VulnerabilityID` (CVE/GHSA), `PkgName`, `InstalledVersion`, `FixedVersion`, `Severity`, `CVSS` (prefer NVD V3 score, else vendor), `CWE IDs`, `Title`, `Description`, `Target` (manifest file), `PrimaryURL`.

**SonarCloud (SAST):**
- Run `sonar-scanner` with `-Dsonar.host.url`, `-Dsonar.token`, `-Dsonar.organization`, `-Dsonar.projectKey`, `-Dsonar.sources=.`, `-Dsonar.qualitygate.wait=false`. (The SonarCloud project MUST have Automatic Analysis disabled so CI analysis is allowed. Document this in README.)
- Read `.scannerwork/report-task.txt`, poll `/api/ce/task?id=<ceTaskId>` until `SUCCESS` (timeout default 600 s).
- Fetch results with pagination (`ps=500`):
  - `/api/issues/search?componentKeys=<key>&types=VULNERABILITY&resolved=false` (also include `branch`/`pullRequest` when provided)
  - `/api/hotspots/search?projectKey=<key>&status=TO_REVIEW`
- Extract: `rule`, `message`, `component` → file path, `line`/`textRange`, `severity` or `impacts[].severity`, tags, CWE (from rule tags/`/api/rules/show`, cache per rule), `flows` if present.
- If Sonar credentials are absent and `--sonar-report` is not given, SAST is skipped with a clear warning (not an error) unless `--only sast`.

**Unified `Finding` schema (MUST, Pydantic):**

```python
class Finding(BaseModel):
    id: str                        # stable hash(source_tool, rule_id/cve, file, line, package)
    source_tool: Literal["trivy", "sonarcloud"]
    category: Literal["dependency", "code", "secret", "other"]   # set in stage 3
    title: str
    description: str
    rule_id: str | None            # Sonar rule key or Trivy VulnerabilityID
    cve_ids: list[str] = []
    cwe_ids: list[str] = []
    file: str | None               # repo-relative path
    line_start: int | None
    line_end: int | None
    language: str | None
    package: PackageRef | None     # name, version, fixed_version, ecosystem
    raw_severity: str
    severity: int                  # 1..5 normalized
    cvss: float | None
    epss: float | None             # 0..1
    epss_percentile: float | None
    raw: dict                      # original scanner record, kept for traceability
    # --- filled by later stages ---
    reachability: Reachability | None
    taint: TaintResult | None
    bucket: Literal["conclusive_safe", "conclusive_danger", "ambiguous", "not_analyzed"] = "not_analyzed"
    confidence: int | None         # 0..100
    llm: LLMAssessment | None
    analysis_status: list[str] = []   # e.g. ["joern_ok", "llm_skipped:no_key"]
    score: float | None            # 0..100
    tier: Literal["P1", "P2", "P3", "P4"] | None
    explanation: str | None        # plain-language why
    fix_hint: str | None
```

**Severity normalization to 1–5 (MUST, configurable table):**

| Source value | Normalized |
|---|---|
| Trivy UNKNOWN / Sonar INFO | 1 |
| Trivy LOW / Sonar MINOR / impact LOW | 2 |
| Trivy MEDIUM / Sonar MAJOR / impact MEDIUM | 3 |
| Trivy HIGH / Sonar CRITICAL / impact HIGH | 4 |
| Trivy CRITICAL / Sonar BLOCKER | 5 |
| Hotspot `vulnerabilityProbability` LOW / MEDIUM / HIGH | 2 / 3 / 4 |

For SCA, if a CVSS score exists it MAY adjust within the band (document the rule), but the table above is the default.

**Dedup (MUST):** merge identical (CVE, package, version, manifest) across lockfiles; merge identical (rule, file, line) from Sonar issues+hotspots. Keep all source references in `raw`.

**EPSS enrichment (MUST for findings with CVE ids):** call `https://api.first.org/data/v1/epss?cve=CVE-A,CVE-B,...` in batches (≤100), cache to `/output/.cache/epss.json` with date; on failure set `epss=None` and add `epss_unavailable` to `analysis_status`. SHOULD support an offline EPSS CSV path via config.

### 6.3 Stage 3 — Finding classifier

Deterministic rules (MUST):

- Trivy secret result, or Sonar rule tagged secret/credentials (e.g. hard-coded credentials) → `secret`.
- Trivy vulnerability with a `package` → `dependency`.
- Sonar issue/hotspot with a file+line → `code`.
- Anything else (IaC misconfig, license, config) → `other`.

Routing:
- `dependency` and `code` → Joern stage.
- `secret` → skip Joern; bucket `conclusive_danger`, confidence 90; never sent to the LLM; the code/slice is NOT sent anywhere. Redact the secret value in all outputs (keep first/last 2 chars).
- `other` → skip Joern; bucket `not_analyzed`; ranked by severity (+EPSS if any).

### 6.4 Stage 4 — Joern reachability and taint analysis

Implementation approach (SHOULD): Python writes `work/findings_for_joern.json`, runs `joern-parse` once per scan (language frontend from the language profile; for Python the `pysrc2cpg` frontend), then runs `joern --script joern/analyze.sc --param ...` once. The Scala script reads the findings file, evaluates each, and writes `work/joern_results.json`. One JVM start per scan, not per finding. If scripting proves unreliable, fall back to Joern server mode with CPGQL over HTTP; record the decision in `docs/DECISIONS.md`.

**Language profile (MUST be data-driven):** `joern/profiles/<lang>.yaml` defines entry-point patterns, taint sources, taint sinks per CWE class, and per-language import/package-name mapping. MVP ships `python.yaml`. Example content:

```yaml
language: python
frontend: pysrc2cpg
entry_points:
  - decorator: "route|get|post|put|delete"      # Flask/FastAPI style
  - function: "main"
  - module_guard: "__main__"
sources:
  - call: "flask.request.*"          # args, form, json, headers, cookies, files
  - call: "input"
  - call: "sys.argv"
  - call: "os.environ.get"
sinks:
  sql_injection:     ["*.execute", "*.executemany", "*.raw"]
  command_injection: ["os.system", "subprocess.*(shell=True)", "os.popen"]
  code_injection:    ["eval", "exec"]
  deserialization:   ["pickle.loads", "pickle.load", "yaml.load", "marshal.loads"]
  path_traversal:    ["open", "os.path.join", "send_file"]
  ssrf:              ["requests.get", "requests.post", "urllib.request.urlopen"]
import_map: { "PyYAML": "yaml", "Pillow": "PIL", "beautifulsoup4": "bs4" }
```

**4a. Reachability**

For `code` findings:
- Map `file:line` to the enclosing method in the CPG.
- Compute whether that method is reachable from any entry point via the call graph (callers transitive closure). Record `entry_points` hit and the shortest `call_path`.
- Status: `reachable` | `not_reachable` | `unknown` (unknown when dynamic dispatch, reflection or missing call targets prevent a conclusion; be honest, do not guess).

For `dependency` findings:
- Package-level reachability: (1) is the package imported anywhere in application code (use `import_map` + name normalization), and (2) are its APIs actually called (call sites whose receiver/namespace resolves to the package).
- Optional symbol-level precision: if `rules/vuln_symbols.yaml` maps a CVE → vulnerable functions, check calls to those symbols and set `reachability.symbol_level=true`. Ship a small curated map for the demo repo CVEs. **[TEAM-LATER]** to extend.
- Status: `reachable` (vulnerable symbol called, or package API called when no symbol map), `not_reachable` (package not imported / never called), `unknown` (transitive dependency with no direct import).

**4b. Taint / data-flow (code findings, and dependency findings that have a symbol map)**

- Use sources/sinks from the language profile; find paths from any source to the flagged sink using Joern's `reachableByFlows` (or equivalent).
- Apply the **sanitizer ruleset** (`rules/sanitizers.yaml`) to paths: if a path passes through a configured sanitizer for the sink's vulnerability class, the path is sanitized. **[TEAM-LATER]** Ship schema + stub with a few defaults (parameterized queries via bound params, `shlex.quote`, `os.path.realpath` + prefix check, `html.escape`, `yaml.safe_load`).
- Output `TaintResult`: `status` (`danger` | `safe` | `ambiguous` | `not_applicable`), `source`, `sink`, `path` (list of `{file, line, code}`), `sanitizers_found`, `notes`.

**4c. Bucketing rules (MUST, deterministic, unit-tested)**

| Condition | Bucket |
|---|---|
| Reachable AND at least one unsanitized source→sink path | `conclusive_danger` |
| Path exists but ALL paths pass a known sanitizer for that class | `conclusive_safe` |
| `not_reachable` (method or package) | `conclusive_safe` (with lower confidence, see 6.6) |
| Reachable but no source→sink path found AND sink argument is constant | `conclusive_safe` |
| Reachable, sink present, but source unknown, partial path, sanitizer not in ruleset, sanitizer-like custom function, dynamic dispatch, or `unknown` reachability | `ambiguous` |
| Joern error/timeout for this finding | `ambiguous`, `analysis_status += joern_failed:<reason>` |

Ambiguity MUST be preserved honestly; do not force a conclusive answer.

### 6.5 Stage 5 — LLM contextual reasoning (ambiguous bucket only)

**Gate (MUST):** only `bucket == "ambiguous"` and `category in {code, dependency}`. Enforce with a single function `should_call_llm(finding)` covered by tests. Cap total calls by `max_llm_calls` (default 25); order by severity desc, then EPSS desc; findings beyond the cap stay ambiguous with `llm_skipped:budget`.

**Context sent (MUST, minimal):**
- Finding metadata (rule, CWE, title, severity, package/version, CVE).
- A bounded code slice from Joern around the sink (backward + forward slice; target ≤ 60 lines, ≤ 4 000 tokens), with the source→sink path if partial.
- Deterministic evidence summary: reachability status + call path, taint status, sanitizers found/not found.
- Never send secrets (redact), never send the whole repository, never send non-ambiguous findings.

**Prompt rules (MUST):** system prompt states the LLM must reason only from the provided evidence, must not assert reachability beyond what the evidence says, and must answer strict JSON. Version prompts (`PROMPT_VERSION`) and store in `llm/prompts.py`.

**Response schema (MUST, validated with Pydantic):**

```json
{
  "exploitability": "low|medium|high",
  "impact": "low|medium|high",
  "scope": "local|component|system",
  "verdict": "likely_exploitable|likely_safe|uncertain",
  "confidence": 0,
  "rationale": "2-4 plain-language sentences citing the evidence",
  "suggested_fix": "one short sentence"
}
```

- `temperature=0`; max 2 retries on invalid JSON; on final failure → keep ambiguous, `llm_failed:<reason>`.
- Provider abstraction `LLMProvider.assess(context) -> LLMAssessment` with `AnthropicProvider` and `OllamaProvider`. Select by config/env.
- Cache responses on disk keyed by `sha256(finding_id + slice + model + PROMPT_VERSION)`; reruns hit cache.
- Concurrency bounded (default 3). Per-call timeout 60 s.
- If no key / provider unreachable / `--no-llm`: skip stage, mark `llm_skipped:<reason>`, and print a visible notice that rule-based ranking is used.

The LLM verdict does not change the bucket. It adds `llm` data and feeds the score (6.6).

### 6.6 Stage 6 — Scoring, confidence and tiers (rule-based, configurable)

All weights and thresholds live in config with these defaults. Implement in `scoring.py` as pure functions.

**Component values (each 0..1):**

- `sev = (severity - 1) / 4`
- `epss = epss value` (only if CVE data exists; else component not applicable)
- `reach`: reachable = 1.0, unknown = 0.5, not_reachable = 0.1 (n/a for secret/other)
- `taint`: danger = 1.0; safe = 0.0; ambiguous = LLM-derived if available, else 0.5; not_applicable → component not applicable. LLM-derived value: `verdict` likely_exploitable 0.85, uncertain 0.5, likely_safe 0.15, blended with LLM confidence `c`: `0.5 + (v - 0.5) * (c / 100)`.

**Composite:** `score = 100 * Σ(w_i * v_i) / Σ(w_i)` over applicable components only (renormalize weights so SAST findings without EPSS and dependencies without taint are not penalized).
Default weights: `severity 0.35, epss 0.20, reachability 0.25, taint 0.20`.
Do **not** multiply CVSS by EPSS; the combination is additive over normalized components (EPSS is probability of exploitation, CVSS is impact severity).

**Overrides:** `secret` findings: score = max(computed, 85). `other`: severity (+EPSS) only.

**Tiers (defaults):** P1 ≥ 75, P2 50–74.99, P3 25–49.99, P4 < 25.

**Confidence (heuristic, 0–100):** conclusive_danger with full unsanitized path = 95 (90 if path incomplete but sink arg tainted); conclusive_safe via sanitizer = 90; conclusive_safe via constant argument = 92; conclusive_safe via not_reachable = 65 (static analysis can miss reflection/dynamic dispatch); ambiguous = LLM confidence if present, else 40; secret = 90; not_analyzed = null.

**Explanation (MUST):** generate `explanation` deterministically from evidence (template), e.g. "Reachable from `POST /search` and untrusted input `request.args['q']` flows to `cursor.execute` at `app/db.py:42` with no sanitizer. Severity 4/5." Append LLM rationale in a clearly labeled sub-field when present. Never present the LLM text as deterministic fact.

**Sorting:** score desc; ties by severity desc, then EPSS desc, then id for stability.

### 6.7 Stage 7 — Reports and gate

Write to `/output`:

- `report.json` — source of truth. Top-level: `meta` (tool version, run time, commit if known, scanners used, LLM provider/model, prompt version, config hash, flags), `summary`, `findings[]` (full `Finding` dicts), `warnings[]`.
- `report.md` — human readable: summary table, tier counts, top-N findings with evidence paths, a "filtered as conclusive-safe" section (so reviewers can audit suppressions), warnings.
- `report.html` — **single self-contained file** (inline CSS/JS, no CDN, works offline): summary cards, filter by tier/source/bucket/category, sortable table, expandable row showing evidence path, code slice, LLM rationale (labeled), raw scanner reference.
- `work/` — intermediate JSON for debugging.

**Summary metrics (MUST):** total findings by source; by category; by bucket; by tier; counts of LLM calls, cache hits, skipped; **noise reduction** = share of findings that are `conclusive_safe`; LLM call ratio = LLM calls / total findings; run duration per stage.

**Gate:** `--fail-on P1` → exit 1 if any P1 exists; `P2` → any P1 or P2; etc. Default `none`.

---

## 7. Repository layout (build this)

```
vulcan/
├─ Dockerfile
├─ pyproject.toml
├─ README.md
├─ vulcan.example.yaml
├─ docs/
│  ├─ DECISIONS.md            # agent writes assumptions here
│  ├─ ARCHITECTURE.md         # includes the text diagram from 4.1
│  └─ CONFIG.md
├─ src/vulcan/
│  ├─ cli.py  config.py  models.py  pipeline.py  scoring.py  classify.py
│  ├─ ingest/        trivy.py  sonarcloud.py  normalize.py  epss.py
│  ├─ analysis/      joern_runner.py  buckets.py  confidence.py  slices.py
│  ├─ llm/           base.py  anthropic_provider.py  ollama_provider.py
│  │                 prompts.py  schema.py  cache.py  gate.py
│  ├─ report/        json_writer.py  markdown.py  html.py  templates/report.html.j2
│  └─ util/          subprocess.py  redact.py  logging.py
├─ joern/
│  ├─ analyze.sc
│  └─ profiles/python.yaml
├─ rules/
│  ├─ sanitizers.yaml         # [TEAM-LATER] stub with defaults
│  └─ vuln_symbols.yaml       # [TEAM-LATER] small curated map for demo CVEs
├─ examples/ci/               # github-actions.yml gitlab-ci.yml Jenkinsfile azure-pipelines.yml
├─ tests/
│  ├─ unit/  integration/  fixtures/ (trivy.json, sonar_issues.json, joern_results.json, llm_*.json)
└─ demo-repo/                 # separate seeded app, see section 12
```

---

## 8. Docker image requirements

- Multi-stage build; final image based on a slim Debian/Ubuntu with **JRE 17**, **Python 3.11**, **Trivy** binary, **sonar-scanner CLI**, **Joern CLI** (pin versions via build args; record versions in `vulcan version`).
- Non-root user `vulcan`. `WORKDIR /workspace`. `ENTRYPOINT ["vulcan"]`.
- Trivy DB: download at runtime by default; support `TRIVY_CACHE_DIR` volume and `--offline` note in docs.
- Joern memory: set `JAVA_OPTS` default `-Xmx3g`, overridable (laptop friendly).
- Healthy default: image works with no network except Trivy DB, Sonar and (optionally) EPSS/LLM endpoints.
- `docker build` and `docker run ... version` MUST work in CI of this repo.

---

## 9. Non-functional requirements

- **Performance:** demo repo (~1k LOC) full scan under 10 minutes on a CPU-only 16 GB laptop, excluding first-time Trivy DB download.
- **Cost:** default config uses only free tiers; LLM calls capped; Ollama supported.
- **Security:** secrets only from env; never logged; redacted in reports; code sent to the LLM only for ambiguous findings, slices only; `--no-llm` guarantees no code leaves the machine except to SonarCloud (state this in README).
- **Reliability:** every external call has timeout + retry with backoff (max 3); partial failures produce a report with `warnings`.
- **Observability:** structured logs (stage, duration, counts); `--verbose`.
- **Determinism/reproducibility:** pinned tool versions; config hash and tool versions recorded in `report.json`.
- **Code quality:** type hints, ruff clean, mypy strict on `models.py` and `scoring.py`, ≥ 80% line coverage on `scoring`, `buckets`, `normalize`, `classify`, `llm/gate`.

---

## 10. Language extensibility

- All language-specific knowledge lives in `joern/profiles/<lang>.yaml` (frontend, entry points, sources, sinks, import map) plus optional sanitizer entries keyed by language.
- Adding Java/JavaScript later = new profile + sanitizer entries + a demo fixture; no change to `pipeline.py`, `scoring.py`, or the LLM layer.
- Language detection: by file extensions and manifests (`requirements.txt`, `pyproject.toml`, `package.json`, `pom.xml`, `go.mod`). MVP: if Python is detected, run the Python profile; other languages produce findings through scanners and are `not_analyzed` with a warning "no Joern profile for <lang>".
- **README MUST state clearly:** VULCAN's architecture is multi-language via Joern; the MVP *demo* is Python-only by scope choice.

---

## 11. Out of scope / [TEAM-LATER] items

- Authoring the full sanitizer ruleset (schema and stub only).
- Extending `vuln_symbols.yaml` beyond demo CVEs.
- Additional language profiles.
- PR comments, dashboards with servers, SARIF export (SARIF export MAY be added if time remains).

---

## 12. Demo repository (seeded ground truth)

Build a separate small **Python Flask** app (~500–1000 LOC), e.g. "notes + file service", in `demo-repo/` with a `requirements.txt` pinning **known-vulnerable** versions (choose real versions with real CVEs: e.g. old PyYAML, Jinja2, Flask/Werkzeug, requests, urllib3, Pillow; verify they appear in Trivy output) and a `ground_truth.yaml` listing each seeded issue with the expected bucket and tier.

Seed at least these cases:

| # | Case | Expected |
|---|---|---|
| 1 | SQL injection: `request.args` → string-formatted query → `cursor.execute` in a live route | conclusive_danger, P1 |
| 2 | Command injection: user input → `subprocess.run(..., shell=True)` in a live route | conclusive_danger, P1 |
| 3 | SQL query with bound parameters (Sonar may still flag it) | conclusive_safe |
| 4 | Path traversal with partial validation via a custom helper not in the sanitizer ruleset | ambiguous (goes to LLM) |
| 5 | Input passes through a custom `clean()` function of unclear behavior before `eval`-like sink | ambiguous (goes to LLM) |
| 6 | Unsafe `yaml.load` inside a function never called from any entry point (dead code) | conclusive_safe (not_reachable), lower confidence |
| 7 | Unsafe `pickle.loads` of request body in a live route | conclusive_danger |
| 8 | Hard-coded API key / password | secret, danger, redacted |
| 9 | Vulnerable dependency whose vulnerable API IS called (e.g. PyYAML `yaml.load` on user data) | reachable, high rank |
| 10 | Vulnerable dependency listed but never imported | not_reachable, low rank |
| 11 | Vulnerable transitive dependency with no direct import | reachability unknown, mid rank |

`ground_truth.yaml` format: `id`, `description`, `file`, `line`, `expected_bucket`, `expected_tier_max`/`min`. Used by the evaluation script (section 13).

---

## 13. Testing and acceptance

### Unit tests (MUST)

- Normalization: Trivy and Sonar fixtures → expected `Finding`s and severities for every row of the table in 6.2.
- Dedup behaviour.
- Classifier routing rules.
- Bucket rule table (6.4c), one test per row including Joern failure.
- Scoring: component values, weight renormalization when components are missing, no CVSS×EPSS multiplication, secret override, tier boundaries, sort stability.
- Confidence heuristic per case.
- LLM gate: only ambiguous code/dependency findings pass; budget cap; `--no-llm`.
- LLM response validation: invalid JSON, wrong enum, retries, final fallback.
- Redaction: secrets never appear in any output file or LLM payload.

### Integration tests (MUST)

- Ingest mode (`vulcan analyze`) on fixtures with a mocked LLM → deterministic `report.json` snapshot.
- Joern stage against `demo-repo` (marked `slow`, runs in CI container).
- Fault injection: Sonar down, EPSS down, LLM down, Joern timeout → report still produced, correct `analysis_status` and warnings.

### Evaluation script `scripts/evaluate.py` (MUST)

Compares `report.json` against `demo-repo/ground_truth.yaml` and prints: per-case pass/fail for bucket and tier; **noise reduction %**; **LLM call ratio**; **top-5 precision** (fraction of the top 5 ranked findings that are true exploitable seeds); comparison against a naive **severity-only** ranking (same findings sorted by raw severity) to show improvement. Output a Markdown table usable in the final review slides.

### Acceptance criteria (definition of done)

- A1. `docker run` against `demo-repo` produces `report.json`, `report.md`, `report.html` and the correct exit code.
- A2. Both Trivy (SCA) and SonarCloud (SAST) findings appear in one ranked list, tagged by source.
- A3. Seeded cases 1, 2, 7, 8, 9 are P1/P2; case 3, 6, 10 are conclusive_safe; cases 4, 5 are ambiguous and the only ones sent to the LLM.
- A4. LLM call ratio < 30% of total findings on the demo repo.
- A5. Running with `--no-llm` and with no `ANTHROPIC_API_KEY` still produces a complete ranked report and says so.
- A6. Re-running with the same inputs yields the same ranking (LLM results served from cache).
- A7. No secret values anywhere in outputs. `grep` test passes.
- A8. All unit tests pass; ruff and mypy clean.
- A9. Example CI wrappers are valid YAML/Groovy and only call `docker run`.

---

## 14. Risks and mitigations (build with these in mind)

| Risk | Mitigation |
|---|---|
| Joern scripting/version friction | Pin Joern version; keep `analyze.sc` small; provide server-mode fallback; fixtures for tests without Joern |
| SonarCloud setup (Automatic Analysis conflict, token scopes) | Document exact steps; `--sonar-report` ingest mode for offline work |
| Python dynamic features reduce reachability precision | Report `unknown` honestly; lower confidence; route to ambiguous |
| LLM nondeterminism (SecLLMHolmes) | temperature 0, strict JSON, cache, LLM only on ambiguous, never decides reachability, rule-based fallback |
| Laptop memory limits with Joern | `JAVA_OPTS -Xmx3g`, exclude tests/venv/node_modules, limit CPG to app sources |
| Scope creep | Section 2 non-goals and section 11 are binding |

---

## 15. Documentation deliverables (agent MUST produce)

- `README.md`: what it is, 5-minute quickstart (`docker run` one-liner), env vars, exit codes, outputs, privacy note, limitations.
- `docs/ARCHITECTURE.md`: diagram from 4.1, stage contracts, data model.
- `docs/CONFIG.md`: every config key with defaults.
- `docs/DECISIONS.md`: every assumption made.
- `examples/ci/*`: platform wrappers.

---

## 16. Build order (milestones)

| M | Deliverable | Done when |
|---|---|---|
| M1 | Repo skeleton, `models.py`, config, CLI shell, Dockerfile with all tools installed | `docker run vulcan version` prints tool versions |
| M2 | Trivy + SonarCloud ingestion, normalization, dedup, classifier, EPSS, ingest mode, fixtures | Unit tests green; unified Finding list from fixtures |
| M3 | Demo repo + `ground_truth.yaml` | Trivy and Sonar produce findings on it |
| M4 | Joern runner: CPG build, `analyze.sc`, reachability for code and dependency findings | Reachability matches ground truth for cases 6, 9, 10, 11 |
| M5 | Taint analysis + sanitizer ruleset stub + bucketing + confidence | Cases 1, 2, 3, 7 bucketed correctly; 4, 5 ambiguous |
| M6 | LLM layer: providers, prompts, gate, cache, budget, fallback | Only ambiguous sent; mocked + one real call tested |
| M7 | Scoring, tiers, explanations, JSON/MD/HTML reports, gate, exit codes | Acceptance A1–A6 pass |
| M8 | Evaluation script, CI wrappers, docs, hardening, fault-injection tests | All acceptance criteria pass |

---

## 17. Glossary

- **SCA:** Software Composition Analysis, finds known-vulnerable dependencies (Trivy).
- **SAST:** Static Application Security Testing, finds insecure code patterns (SonarCloud).
- **CPG:** Code Property Graph, merged AST + CFG + PDG (Joern).
- **Reachability:** whether vulnerable code/package is actually reachable from an application entry point.
- **Taint analysis:** tracking untrusted input (source) to a dangerous operation (sink), through or blocked by sanitizers.
- **EPSS:** Exploit Prediction Scoring System, probability a CVE is exploited in the wild.
- **Ambiguous bucket:** findings where deterministic evidence is insufficient; the only ones sent to the LLM.

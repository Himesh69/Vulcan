# Graph Report - vulcan_v1  (2026-12-16)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 933 nodes · 1993 edges · 36 communities (30 shown, 6 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 204 edges (avg confidence: 0.93)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `46641c53`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Community 0
- Community 1
- Community 2
- Community 3
- Community 4
- Community 5
- Community 6
- Community 7
- Community 8
- Community 9
- Community 10
- Community 11
- Community 12
- Community 13
- Community 14
- Community 15
- Community 16
- Community 17
- Community 18
- Community 19
- Community 20
- Community 21
- Community 22
- Community 23
- Community 24
- Community 25
- Community 26
- Community 27
- Community 28
- Community 29
- Community 30
- Community 31
- Community 32
- Community 33
- Community 34
- Community 35

## God Nodes (most connected - your core abstractions)
1. `Finding` - 79 edges
2. `SourceTool` - 43 edges
3. `FindingCategory` - 42 edges
4. `LLMAssessment` - 26 edges
5. `Pipeline` - 24 edges
6. `get_logger()` - 21 edges
7. `LLMGate` - 20 edges
8. `FindingBucket` - 20 edges
9. `scan()` - 19 edges
10. `analyze()` - 19 edges

## Surprising Connections (you probably didn't know these)
- `TestLLMFaultInjection` --uses--> `LLMCache`  [INFERRED]
  tests/fault_injection/test_faults.py → src/vulcan/llm/cache.py
- `TestGateFaultInjection` --uses--> `SourceTool`  [INFERRED]
  tests/fault_injection/test_faults.py → src/vulcan/models.py
- `TestLLMFaultInjection` --uses--> `SourceTool`  [INFERRED]
  tests/fault_injection/test_faults.py → src/vulcan/models.py
- `test_classify_sonar_code()` --uses--> `SourceTool`  [INFERRED]
  tests/unit/test_classify.py → src/vulcan/models.py
- `test_classify_sonar_secret()` --uses--> `SourceTool`  [INFERRED]
  tests/unit/test_classify.py → src/vulcan/models.py

## Import Cycles
- None detected.

## Communities (36 total, 6 thin omitted)

### Community 0 - "Community 0"
Cohesion: 0.05
Nodes (21): clean_input(), custom_path_validator(), dead_code_yaml_load(), eval_calc(), hash_data(), health(), index(), init_db() (+13 more)

### Community 1 - "Community 1"
Cohesion: 0.06
Nodes (12): JoernError, extract_code_slice(), extract_method_slice(), get_slice_for_llm(), get_logger(), log_stage(), setup_logging(), StageLogger (+4 more)

### Community 2 - "Community 2"
Cohesion: 0.08
Nodes (12): BenchmarkConfig, GateResult, LLMModelConfig, Location, ScanMeta, SourceSummary, SummaryMetrics, VulcanConfig (+4 more)

### Community 3 - "Community 3"
Cohesion: 0.05
Nodes (43): enable_sonarcloud, enable_trivy, epss, api_url, batch_size, cache_path, enabled, timeout_seconds (+35 more)

### Community 4 - "Community 4"
Cohesion: 0.05
Nodes (42): entry_points, async_function, class_method, decorator, function, module_guard, exclude_patterns, frontend (+34 more)

### Community 5 - "Community 5"
Cohesion: 0.11
Nodes (8): build_batch_user_prompt(), build_user_prompt(), AnthropicProvider, OllamaProvider, OpenAIProvider, Finding, LLMAssessment, TestLLMFaultInjection

### Community 6 - "Community 6"
Cohesion: 0.10
Nodes (11): enrich_epss_async(), enrich_findings_with_epss(), EPSSCache, fetch_epss_batch(), fetch_epss_sync(), EPSSConfig, test_enrich_findings_disabled(), test_enrich_findings_no_cves() (+3 more)

### Community 7 - "Community 7"
Cohesion: 0.06
Nodes (35): ANTHROPIC_API_KEY, SONAR_ORGANIZATION, SONAR_PROJECT_KEY, SONAR_TOKEN, VULCAN_FAIL_ON, VULCAN_MAX_LLM_CALLS, jobs, vulcan-scan (+27 more)

### Community 8 - "Community 8"
Cohesion: 0.09
Nodes (5): get_llm_candidates(), LLMGate, should_call_llm(), process_finding(), TestGateFaultInjection

### Community 9 - "Community 9"
Cohesion: 0.11
Nodes (14): normalize_sonar_hotspot(), normalize_sonar_issue(), _normalize_trivy_secret(), _normalize_trivy_vulnerability(), normalize_severity(), SourceTool, test_normalize_severity_sonarcloud(), test_normalize_severity_trivy() (+6 more)

### Community 10 - "Community 10"
Cohesion: 0.06
Nodes (32): evaluation, expected_buckets, expected_llm_calls, expected_tiers, noise_reduction_target, total_cases, bucket, ambiguous (+24 more)

### Community 11 - "Community 11"
Cohesion: 0.08
Nodes (3): LLMProvider, LLMProviderFactory, RateLimiter

### Community 12 - "Community 12"
Cohesion: 0.14
Nodes (11): dedupe_findings(), extract_trivy_findings(), normalize_trivy_finding(), parse_trivy_json(), run_trivy(), run_trivy_scan(), test_dedupe_findings(), test_extract_trivy_findings() (+3 more)

### Community 13 - "Community 13"
Cohesion: 0.13
Nodes (8): PriorityTier, Report, write_html_report(), read_json_report(), validate_report_schema(), write_json_report(), write_markdown_report(), write_text_report()

### Community 14 - "Community 14"
Cohesion: 0.07
Nodes (27): include, displayName, job, pool, steps, timeoutInMinutes, vmImage, pr (+19 more)

### Community 15 - "Community 15"
Cohesion: 0.11
Nodes (5): create_llm_cache(), enrich_findings_with_llm(), LLMManager, build_user_prompt(), LLMConfig

### Community 16 - "Community 16"
Cohesion: 0.11
Nodes (12): ScoringWeights, TierThresholds, apply_overrides(), assign_tier(), compute_finding_score(), generate_explanation(), generate_fix_hint(), normalize_epss_score() (+4 more)

### Community 17 - "Community 17"
Cohesion: 0.13
Nodes (10): classify_finding(), classify_findings(), route_for_joern(), route_for_llm(), FindingCategory, test_classify_sonar_code(), test_classify_sonar_secret(), test_classify_trivy_secret() (+2 more)

### Community 18 - "Community 18"
Cohesion: 0.12
Nodes (5): fetch_sonar_results(), run_sonar_scan(), run_sonar_scan_sync(), run_sonar_scanner(), SonarCloudClient

### Community 19 - "Community 19"
Cohesion: 0.13
Nodes (11): apply_joern_results(), build_cpg(), detect_language(), parse_joern_results(), prepare_findings_input(), run_joern_analysis(), run_joern_script(), select_frontend() (+3 more)

### Community 20 - "Community 20"
Cohesion: 0.19
Nodes (6): analyze(), init(), report(), scan(), version(), ExitCode

### Community 21 - "Community 21"
Cohesion: 0.20
Nodes (9): load_language_profile(), JoernConfig, LanguageProfile, LLMExploitability, LLMImpact, LLMScope, LLMVerdict, ReachabilityStatus (+1 more)

### Community 22 - "Community 22"
Cohesion: 0.15
Nodes (7): parse_ce_task_output(), redact_dict(), redact_finding_raw(), redact_for_llm(), redact_secrets(), safe_redact(), test_parse_ce_task_output()

### Community 23 - "Community 23"
Cohesion: 0.12
Nodes (8): _find_config_file(), _flatten_config(), load_config(), load_sanitizers(), _merge_dicts(), _parse_env_value(), _set_nested(), LLMProvider

### Community 24 - "Community 24"
Cohesion: 0.11
Nodes (17): expire_in, paths, reports, when, if, stages, DOCKER_TLS_CERTDIR, vulcan_scan (+9 more)

### Community 25 - "Community 25"
Cohesion: 0.20
Nodes (7): assign_bucket(), bucket_findings(), get_bucket_stats(), compute_confidence(), compute_confidences(), FindingBucket, TaintStatus

### Community 26 - "Community 26"
Cohesion: 0.12
Nodes (16): index, type, meta, combine_strategy, default_confidence, min_confidence, args, name (+8 more)

### Community 27 - "Community 27"
Cohesion: 0.12
Nodes (16): meta, note, source, updated, vuln_symbols, CVE-2020-14343, CVE-2020-1747, CVE-2020-28493 (+8 more)

### Community 29 - "Community 29"
Cohesion: 0.17
Nodes (4): _common_options(), main(), _print_scan_summary(), create_example_config()

### Community 32 - "Community 32"
Cohesion: 0.20
Nodes (3): apply_severity_overrides(), normalize_finding(), normalize_findings()

## Knowledge Gaps
- **1 isolated node(s):** `vulcan`
  These have ≤1 connection - possible missing edges. (Counts symbols only; 506 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **6 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Finding` connect `Community 5` to `Community 32`, `Community 1`, `Community 34`, `Community 2`, `Community 33`, `Community 6`, `Community 8`, `Community 9`, `Community 11`, `Community 12`, `Community 17`, `Community 18`, `Community 19`, `Community 21`, `Community 22`, `Community 23`, `Community 25`?**
  _High betweenness centrality (0.117) - this node is a cross-community bridge._
- **Are the 31 inferred relationships involving `Finding` (e.g. with `assign_bucket()` and `compute_confidence()`) actually correct?**
  _`Finding` has 31 INFERRED edges - model-reasoned connections that need verification._
- **What connects `vulcan` to the rest of the system?**
  _1 weakly-connected nodes found - possible missing edges._
- **Should `Community 0` be split into smaller, more focused modules?**
  _Cohesion score 0.05137844611528822 - nodes in this community are weakly interconnected._
- **Why does `SourceTool` connect `Community 9` to `Community 32`, `Community 33`, `Community 2`, `Community 5`, `Community 6`, `Community 8`, `Community 12`, `Community 17`, `Community 21`, `Community 22`, `Community 23`?**
  _High betweenness centrality (0.025) - this node is a cross-community bridge._
- **Are the 26 inferred relationships involving `SourceTool` (e.g. with `classify_finding()` and `normalize_finding()`) actually correct?**
  _`SourceTool` has 26 INFERRED edges - model-reasoned connections that need verification._
- **Should `Community 1` be split into smaller, more focused modules?**
  _Cohesion score 0.06009783368273934 - nodes in this community are weakly interconnected._
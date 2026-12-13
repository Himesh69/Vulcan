# VULCAN Configuration Reference

## Configuration Sources (Priority Order)

1. **Environment Variables** (highest priority)
2. **YAML Config File** (`vulcan.yaml` or `vulcan.yml`)
3. **Defaults** (lowest priority)

## Environment Variables

| Variable | Config Path | Description |
|----------|-------------|-------------|
| `SONAR_TOKEN` | `sonar_token` | SonarCloud authentication token |
| `SONAR_ORGANIZATION` | `sonar_organization` | SonarCloud organization key |
| `SONAR_PROJECT_KEY` | `sonar_project_key` | SonarCloud project key |
| `SONAR_HOST_URL` | `sonar_host_url` | SonarCloud API URL (default: https://sonarcloud.io) |
| `ANTHROPIC_API_KEY` | `llm.anthropic_api_key` | Anthropic API key |
| `OPENAI_API_KEY` | `llm.openai_api_key` | OpenAI API key |
| `OPENAI_BASE_URL` | `llm.openai_base_url` | OpenAI base URL (for Azure) |
| `VULCAN_LLM_PROVIDER` | `llm.provider` | LLM provider: `anthropic`, `openai`, `ollama` |
| `VULCAN_LLM_MODEL` | `llm.model` | Model name (e.g., `claude-3-5-sonnet-latest`, `gpt-4o`, `llama3.1`) |
| `VULCAN_MAX_LLM_CALLS` | `llm.max_calls` | Max LLM calls per scan (default: 25) |
| `OLLAMA_HOST` | `llm.ollama_host` | Ollama host URL (default: http://host.docker.internal:11434) |
| `TRIVY_CACHE_DIR` | `trivy_cache_dir` | Trivy cache directory |
| `TRIVY_DB_REPOSITORY` | `trivy_db_repository` | Trivy DB repository URL |
| `JOERN_MEMORY_MB` | `joern.memory_mb` | Joern heap memory in MB (default: 3072) |
| `JAVA_OPTS` | `joern.java_opts` | Additional JVM options for Joern |
| `VULCAN_CONFIG` | `config_path` | Explicit config file path |
| `VULCAN_OUTPUT_DIR` | `output_dir` | Output directory (default: /output) |
| `VULCAN_VERBOSE` | `verbose` | Enable debug logging (true/false) |
| `VULCAN_RESUME` | `resume` | Resume from checkpoint (true/false) |
| `VULCAN_FAIL_ON` | `fail_on` | Fail on tier: P1, P2, P3, P4 |

## YAML Configuration File

```yaml
# vulcan.yaml
version: 1

# Trivy SCA settings
trivy:
  cache_dir: "/tmp/trivy-cache"
  db_repository: "ghcr.io/aquasecurity/trivy-db:2"
  severity: ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
  timeout: 300
  skip_dirs: [".git", "node_modules", "venv", "__pycache__"]

# SonarCloud SAST settings
sonar:
  host_url: "https://sonarcloud.io"
  organization: "your-org"
  project_key: "your-project"
  timeout: 600
  polling_interval: 10

# Joern CPG settings
joern:
  memory_mb: 3072
  timeout_seconds: 300
  use_server_mode: false
  server_url: null
  java_opts: "-Xmx3g -Xms3g"

# EPSS enrichment
epss:
  enabled: true
  api_url: "https://api.first.org/data/v1/epss"
  batch_size: 100
  cache_path: "/output/.cache/epss.json"
  timeout_seconds: 30

# LLM settings
llm:
  provider: "anthropic"  # anthropic, openai, ollama
  model: "claude-3-5-sonnet-latest"
  max_calls: 25
  temperature: 0.0
  max_retries: 2
  timeout_seconds: 60
  concurrency: 3
  prompt_version: "1.0"
  ollama_host: "http://host.docker.internal:11434"
  
  # Multi-model benchmarking (optional)
  models:
    claude-sonnet:
      name: "Claude 3.5 Sonnet"
      provider: "anthropic"
      model: "claude-3-5-sonnet-latest"
      temperature: 0.0
    gpt-4o:
      name: "GPT-4o"
      provider: "openai"
      model: "gpt-4o"
      temperature: 0.0
    llama3:
      name: "Llama 3.1"
      provider: "ollama"
      model: "llama3.1"
      temperature: 0.0
      
  benchmark:
    enabled: false
    models: ["claude-sonnet", "gpt-4o"]
    test_findings: 50
    output_path: "/output/benchmark_results.json"
    compare_metrics: ["accuracy", "latency", "cost", "consistency"]

# Scoring settings
scoring:
  weights:
    severity: 0.35
    epss: 0.20
    reachability: 0.25
    taint: 0.20
  thresholds:
    p1_min: 75
    p2_min: 50
    p3_min: 25

# Output settings
output:
  formats: ["json", "markdown", "html"]
  directory: "/output"
  fail_on: null  # P1, P2, P3, P4 or null

# General
verbose: false
resume: false
```

## Language Profiles

Language profiles define Joern analysis parameters per language. Located in `joern/profiles/`.

### Python Profile (`joern/profiles/python.yaml`)

```yaml
language: "python"
frontend: "pysrc2cpg"

entry_points:
  - type: "function"
    decorators: ["app.route", "fastapi", "flask", "django"]
  - type: "function"
    name: "main"
  - type: "function"
    name: "__main__"

sources:
  - type: "parameter"
    name: "request"
    frameworks: ["flask", "fastapi", "django"]
  - type: "call"
    name: "input"
  - type: "call"
    name: "sys.argv"
  - type: "access"
    name: "os.environ"

sinks:
  "sql-injection":
    - "cursor.execute"
    - "cursor.executemany"
    - "connection.execute"
  "command-injection":
    - "subprocess.run"
    - "subprocess.Popen"
    - "os.system"
    - "os.popen"
  "code-injection":
    - "eval"
    - "exec"
    - "compile"
  "deserialization":
    - "pickle.loads"
    - "yaml.load"
    - "json.loads"
  "path-traversal":
    - "open"
    - "pathlib.Path.open"
  "ssrf":
    - "requests.get"
    - "urllib.request.urlopen"

import_map:
  "PyYAML": "yaml"
  "Pillow": "PIL"
  "requests": "requests"
  "flask": "flask"
```

## Severity Normalization

Maps scanner severities to unified 1-5 scale:

| Source | CRITICAL/BLOCKER | HIGH/CRITICAL | MEDIUM/MAJOR | LOW/MINOR | INFO/UNKNOWN |
|--------|------------------|---------------|--------------|-----------|--------------|
| Trivy  | 5                | 4             | 3            | 2         | 1            |
| Sonar  | 4-5              | 4             | 3            | 2         | 1            |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Gate failed (findings exceed `--fail-on` threshold) |
| 2 | Configuration error |
| 3 | Scanner failure (both Trivy and Sonar failed) |
| 4 | Output write error |
| 5 | Internal error |

## Docker Usage

```bash
# Basic scan
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/vulcan-out":/output \
  -e SONAR_TOKEN \
  -e ANTHROPIC_API_KEY \
  ghcr.io/himesh/vulcan:latest scan

# Ingest mode (pre-generated reports)
docker run --rm \
  -v "$PWD":/workspace:ro \
  -v "$PWD/vulcan-out":/output \
  -e SONAR_TOKEN \
  -e ANTHROPIC_API_KEY \
  ghcr.io/himesh/vulcan:latest analyze \
    --trivy-report trivy.json \
    --sonar-report sonar.json

# Re-render reports
docker run --rm \
  -v "$PWD/vulcan-out":/output \
  ghcr.io/himesh/vulcan:latest report \
    --from /output/report.json

# Version info
docker run --rm ghcr.io/himesh/vulcan:latest version
```

## CI/CD Integration

### GitHub Actions (`.github/workflows/vulcan.yml`)

```yaml
name: VULCAN Security Scan
on: [push, pull_request]
jobs:
  vulcan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run VULCAN
        run: |
          docker run --rm \
            -v "${{ github.workspace }}:/workspace:ro" \
            -v "${{ github.workspace }}/vulcan-out:/output" \
            -e SONAR_TOKEN \
            -e ANTHROPIC_API_KEY \
            ghcr.io/himesh/vulcan:latest scan
      - name: Upload reports
        uses: actions/upload-artifact@v4
        with:
          name: vulcan-reports
          path: vulcan-out/
```

### GitLab CI (`.gitlab-ci.yml`)

```yaml
vulcan_scan:
  image: docker:latest
  services:
    - docker:dind
  variables:
    DOCKER_TLS_CERTDIR: ""
  script:
    - docker run --rm -v "$CI_PROJECT_DIR:/workspace:ro" -v "$CI_PROJECT_DIR/vulcan-out:/output" -e SONAR_TOKEN -e ANTHROPIC_API_KEY ghcr.io/himesh/vulcan:latest scan
  artifacts:
    paths:
      - vulcan-out/
    expire_in: 1 week
```

## Secrets Management

- **Never** commit API keys to version control
- Use CI/CD secret variables (`SONAR_TOKEN`, `ANTHROPIC_API_KEY`)
- VULCAN redacts secrets from all outputs (logs, reports, LLM context)
- Supported secret patterns: API keys, AWS keys, GitHub tokens, passwords, JWTs, private keys, connection strings
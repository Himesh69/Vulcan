# VULCAN Test Setup on DWV Repository - Session Summary

**Date:** 2026-12-15  
**Repository:** https://github.com/Himesh69/DWV  
**Branch:** main  
**Latest Commit:** 57cca89

---

## What Was Done

### 1. Planted 4 Ambiguous Vulnerabilities for Testing Vulcan's LLM Gate

All in `backend/warranties/`:

| # | Type | File | Method | Trigger |
|---|------|------|--------|---------|
| 1 | Code Injection (eval) | `ocr_service.py` | `_safe_eval_warranty_text()` | POST `/api/warranties/scan_receipt/` |
| 2 | Command Injection (subprocess) | `ocr_service.py` | `_process_with_external_tool()` | POST `/api/warranties/scan_receipt/` |
| 3 | SQL Injection (raw SQL) | `views.py` | `public_warranty_view()` | GET `/api/warranty/{share_token}/` (public) |
| 4 | Path Traversal | `ocr_service.py` | `_resolve_receipt_storage_path()` | POST `/api/warranties/scan_receipt/` |

All use **custom sanitizers** marked `AMBIGUOUS` in comments — designed to trigger Vulcan's `ambiguous` bucket → LLM call.

**Documentation:** `VULCAN_TEST_VULNS.md` (removal instructions included)

### 2. GitHub Actions Workflow Created

**File:** `.github/workflows/vulcan-scan.yml`

- Uses Docker Hub image: `himesh723/vulcan:ddb1346`
- Runs on push/PR/manual dispatch
- Uploads reports as artifacts + SARIF to Security tab
- Comments PR with tier summary
- No gate (P1 failure step removed)

### 3. Vulcan Config (`vulcan.yaml`)

```yaml
llm:
  provider: openai
  model: "nvidia/nemotron-3-ultra-550b-a55b:free"
  max_calls: 25
```

Only `llm` section accepted by this Vulcan version.

### 4. Required GitHub Repository Secrets

| Secret | Status | Notes |
|--------|--------|-------|
| `OPENAI_API_KEY` | **Required** | Your OpenRouter API key |
| `OPENAI_BASE_URL` | Optional | Defaults to `https://openrouter.ai/api/v1` |
| `SONAR_TOKEN` | Not used | Causes config validation error in this image |
| `SONAR_PROJECT_KEY` | Not used | Same |
| `SONAR_ORGANIZATION` | Not used | Same |
| `ANTHROPIC_API_KEY` | Not used | Causes config validation error |

**Only `OPENAI_API_KEY` is needed** for the current image.

---

## Current State

### What Works
- ✅ Trivy SCA scan runs
- ✅ LLM enrichment runs (OpenRouter with Nemotron model)
- ✅ Reports generated: `report.json`, `report.md`, `report.html`, `report.sarif`
- ✅ SARIF uploaded to GitHub Security tab
- ✅ PR comments with tier summary

### What Doesn't Work (Image Limitation)
- ❌ SonarCloud SAST — `SONAR_TOKEN` env var rejected by config validation
- ❌ Joern reachability/taint — config fields not accepted
- ❌ Full `trivy`/`sonar`/`joern`/`epss`/`scoring`/`output` config sections rejected

**Root cause:** Vulcan image `ddb1346` uses a Pydantic config model that only accepts `llm` section + 3 env vars. All other config/env causes `extra_forbidden` validation errors.

### Last Successful Run
Only Trivy + LLM ran. Artifacts contain:
- `report.json` — findings (only SCA + LLM-enriched)
- `work/trivy.json` — raw Trivy output

---

## To Remove Test Vulnerabilities After Testing

```bash
cd /home/himesh/DWV
git checkout backend/warranties/ocr_service.py backend/warranties/views.py
# Optional: remove workflow and docs
git rm .github/workflows/vulcan-scan.yml VULCAN_TEST_VULNS.md vulcan.yaml
git commit -m "Remove VULCAN test vulnerabilities and pipeline"
git push
```

---

## To Enable Full Scan (SCA + SAST + Joern + LLM)

**Option 1: Build newer Vulcan image**
```bash
cd /path/to/vulcan/repo
docker build -t himesh723/vulcan:latest .
docker push himesh723/vulcan:latest
# Update workflow to use :latest
```

**Option 2: Use GHCR image if available**
```yaml
# In workflow, change image to:
# ghcr.io/himesh/vulcan:latest
```

**Option 3: Run locally with full config**
```bash
docker run --rm \
  -v $(pwd):/workspace:ro \
  -v $(pwd)/vulcan-output:/output \
  -e SONAR_TOKEN=xxx \
  -e SONAR_PROJECT_KEY=xxx \
  -e SONAR_ORGANIZATION=xxx \
  -e OPENAI_API_KEY=xxx \
  -e OPENAI_BASE_URL=https://openrouter.ai/api/v1 \
  -e LLM_PROVIDER=openai \
  ghcr.io/himesh/vulcan:latest \
  scan /workspace --output /output --config /workspace/vulcan-full.yaml
```

---

## Files Changed in This Session

| File | Description |
|------|-------------|
| `backend/warranties/ocr_service.py` | +4 ambiguous vulns |
| `backend/warranties/views.py` | +1 ambiguous SQLi |
| `.github/workflows/vulcan-scan.yml` | GitHub Actions pipeline |
| `vulcan.yaml` | Minimal LLM-only config |
| `VULCAN_TEST_VULNS.md` | Vulnerability documentation |
| `graphify-out/` | Graph analysis outputs (unrelated) |

---

## Next Steps for New Session

1. **Check GitHub Actions run** — verify LLM calls were made for the 4 planted vulns
2. **Review `report.json`** — confirm findings classified as `ambiguous` with LLM reasoning
3. **Remove test vulns** — use commands above when done
4. **For full scan** — build/push newer Vulcan image with complete config support
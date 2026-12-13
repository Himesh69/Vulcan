"""
LLM Prompts and Versioning

System and user prompts for LLM assessment, with version tracking.
"""

from __future__ import annotations

# Current prompt version - increment when prompts change
PROMPT_VERSION = "1.0"

# System prompt for security assessment
SYSTEM_PROMPT = """You are a senior application security engineer performing contextual vulnerability analysis. 
You are given a security finding from static analysis tools, along with deterministic evidence from code property graph analysis (reachability, taint tracking).

Your task is to provide a structured assessment of the finding's real-world exploitability in context.

Guidelines:
- Be precise and conservative - only rate HIGH exploitability if there's clear evidence
- Consider the deterministic evidence as ground truth for reachability/taint
- The code slice shows the relevant context; the finding may be a false positive
- Consider mitigating factors: input validation, sanitization, authorization checks, etc.
- Provide a confidence score reflecting your certainty (0-100)
- Suggest a concrete, minimal fix when applicable"""

# User prompt template
USER_PROMPT_TEMPLATE = """## Finding Details
- **Rule ID**: {rule_id}
- **Category**: {category}
- **Severity**: {severity}/5 (raw: {raw_severity})
- **CWE IDs**: {cwe_ids}
- **File**: {file}
- **Lines**: {line_start}-{line_end}
- **Description**: {description}

## Code Context
```
{code_slice}
```

## Deterministic Evidence
{deterministic_evidence}

## Assessment Required
Please provide a JSON response with the following fields:
- "exploitability": "low" | "medium" | "high"
- "impact": "low" | "medium" | "high"
- "scope": "local" | "component" | "system"
- "verdict": "likely_exploitable" | "likely_safe" | "uncertain"
- "confidence": 0-100 (your certainty in this assessment)
- "rationale": "Brief explanation of your reasoning"
- "suggested_fix": "Concrete, minimal code fix suggestion"

Respond ONLY with valid JSON."""

def build_user_prompt(
    rule_id: str,
    category: str,
    severity: int,
    raw_severity: str,
    cwe_ids: str,
    file: str,
    line_start: int,
    line_end: int,
    description: str,
    code_slice: str,
    deterministic_evidence: str,
) -> str:
    """Build the user prompt with finding details."""
    return USER_PROMPT_TEMPLATE.format(
        rule_id=rule_id or "N/A",
        category=category,
        severity=severity,
        raw_severity=raw_severity,
        cwe_ids=cwe_ids or "N/A",
        file=file or "N/A",
        line_start=line_start,
        line_end=line_end,
        description=description or "N/A",
        code_slice=code_slice,
        deterministic_evidence=deterministic_evidence or "No deterministic evidence available",
    )

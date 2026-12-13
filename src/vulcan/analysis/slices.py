"""
Code Slice Extraction for LLM

Extracts relevant code slices around findings for LLM contextual reasoning.
"""

from __future__ import annotations

from pathlib import Path

from vulcan.models import Finding
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


def extract_code_slice(
    finding: Finding,
    workspace: Path,
    context_lines: int = 10,
) -> str | None:
    """
    Extract code slice around finding location.
    
    Returns:
        Code snippet with context_lines before and after the finding location,
        or None if file not found or location invalid.
    """
    if not finding.file or not finding.line_start:
        return None

    file_path = workspace / finding.file
    if not file_path.exists():
        logger.warning("File not found for slice extraction", file=finding.file)
        return None

    try:
        lines = file_path.read_text().splitlines()
    except Exception as e:
        logger.warning("Failed to read file for slice", file=finding.file, error=str(e))
        return None

    if not lines:
        return None

    # Convert to 0-based indexing
    start_idx = max(0, finding.line_start - 1 - context_lines)
    end_idx = min(len(lines), finding.line_start - 1 + context_lines + 1)

    slice_lines = lines[start_idx:end_idx]

    # Add line numbers
    numbered = []
    for i, line in enumerate(slice_lines, start=start_idx + 1):
        marker = ">>> " if i == finding.line_start else "    "
        numbered.append(f"{marker}{i:4d}: {line}")

    return "\n".join(numbered)


def extract_method_slice(
    finding: Finding,
    workspace: Path,
) -> str | None:
    """
    Extract the entire method containing the finding.
    
    Uses simple heuristic: find method boundaries by indentation.
    """
    if not finding.file or not finding.line_start:
        return None

    file_path = workspace / finding.file
    if not file_path.exists():
        return None

    try:
        lines = file_path.read_text().splitlines()
    except Exception:
        return None

    if not lines:
        return None

    target_idx = finding.line_start - 1
    if target_idx >= len(lines):
        return None

    # Find method start (def line with less indentation)
    target_indent = len(lines[target_idx]) - len(lines[target_idx].lstrip())

    method_start = target_idx
    for i in range(target_idx, -1, -1):
        stripped = lines[i].strip()
        if stripped.startswith("def ") or stripped.startswith("async def "):
            method_start = i
            break
        if stripped and len(lines[i]) - len(lines[i].lstrip()) < target_indent:
            # Found less indented line, stop
            break

    # Find method end (next def/class or end of file)
    method_end = len(lines)
    for i in range(target_idx + 1, len(lines)):
        stripped = lines[i].strip()
        if stripped.startswith("def ") or stripped.startswith("async def ") or stripped.startswith("class "):
            method_end = i
            break

    slice_lines = lines[method_start:method_end]

    # Add line numbers
    numbered = []
    for i, line in enumerate(slice_lines, start=method_start + 1):
        marker = ">>> " if i == finding.line_start else "    "
        numbered.append(f"{marker}{i:4d}: {line}")

    return "\n".join(numbered)


def get_slice_for_llm(
    finding: Finding,
    workspace: Path,
    prefer_method: bool = True,
) -> str:
    """
    Get best available code slice for LLM context.
    
    Tries method slice first, falls back to context window.
    """
    if prefer_method:
        method_slice = extract_method_slice(finding, workspace)
        if method_slice:
            return method_slice

    context_slice = extract_code_slice(finding, workspace, context_lines=15)
    if context_slice:
        return context_slice

    # Fallback: just return file info
    return f"File: {finding.file}, Line: {finding.line_start} (slice extraction failed)"

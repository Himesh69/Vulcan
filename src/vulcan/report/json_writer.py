"""
JSON Report Writer

Canonical JSON output with schema validation.
"""

from __future__ import annotations

import json
from pathlib import Path

from vulcan.models import PriorityTier, Report
from vulcan.util.logging import get_logger

logger = get_logger(__name__)


def write_json_report(report: Report, output_path: Path) -> None:
    """
    Write canonical JSON report.
    
    Args:
        report: Report object to write
        output_path: Path to write JSON file
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.to_json())
    logger.info(f"JSON report written: {output_path}")


def validate_report_schema(report: Report) -> bool:
    """
    Validate report against expected schema.
    
    Returns:
        True if valid, False otherwise
    """
    try:
        # Pydantic validation happens on model creation
        # This is a sanity check
        data = report.model_dump()

        required_fields = ["meta", "sources", "summary", "findings"]
        for field in required_fields:
            if field not in data:
                logger.error(f"Missing required field in report: {field}")
                return False

        return True
    except Exception as e:
        logger.error(f"Report schema validation failed: {e}")
        return False


def read_json_report(file_path: Path) -> Report | None:
    """Read and validate a JSON report file."""
    try:
        content = file_path.read_text()
        return Report.model_validate_json(content)
    except Exception as e:
        logger.error(f"Failed to read JSON report: {e}")
        return None


def write_sarif_report(report: Report, output_path: Path) -> None:
    """Write a SARIF 2.1.0 report compatible with GitHub Code Scanning."""
    tier_to_level = {
        PriorityTier.P1: "error",
        PriorityTier.P2: "error",
        PriorityTier.P3: "warning",
        PriorityTier.P4: "note",
    }

    rules: dict[str, dict] = {}
    results: list[dict] = []

    for f in report.findings:
        rule_id = f.rule_id or (f.cve_ids[0] if f.cve_ids else f.id)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.title[:128] if f.title else rule_id,
                "shortDescription": {"text": f.title or rule_id},
            }

        level = tier_to_level.get(f.tier, "warning") if f.tier else "warning"
        uri = (f.file or "requirements.txt").lstrip("/")
        start_line = max(1, f.line_start or 1)

        region: dict = {"startLine": start_line}
        if f.line_end and f.line_end >= start_line:
            region["endLine"] = f.line_end

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{f.title} (score={f.score:.1f}, bucket={f.bucket.value})"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": region,
                    }
                }
            ],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VULCAN",
                        "version": report.meta.vulcan_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sarif, indent=2))
    logger.info(f"SARIF report written: {output_path}")

"""
JSON Report Writer

Canonical JSON output with schema validation.
"""

from __future__ import annotations

from pathlib import Path

from vulcan.models import Report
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

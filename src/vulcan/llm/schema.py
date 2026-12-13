"""
LLM Schema

Pydantic models for LLM assessment output.
"""

from __future__ import annotations

# The LLMAssessment model is already defined in vulcan.models
# This module re-exports it and provides any additional schema utilities
from vulcan.models import (
    LLMAssessment,
)

__all__ = ["LLMAssessment"]

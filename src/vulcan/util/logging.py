"""
VULCAN Logging Utilities

Structured logging with stage tracking, no secrets in logs.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

# structlog is optional - gracefully degrade if not available
try:
    import structlog
    HAS_STRUCTLOG = True
except ImportError:
    HAS_STRUCTLOG = False
    structlog = None

from rich.logging import RichHandler

# Global logger instance
_logger: Any = None


def setup_logging(verbose: bool = False, log_file: Path | None = None) -> None:
    """
    Configure structured logging for VULCAN.

    Args:
        verbose: Enable DEBUG level logging
        log_file: Optional file to write logs to
    """
    global _logger

    level = logging.DEBUG if verbose else logging.INFO

    # Configure stdlib logging
    handlers: list[logging.Handler] = [
        RichHandler(
            rich_tracebacks=True,
            tracebacks_show_locals=False,
            show_time=True,
            show_level=True,
            show_path=False,
        )
    ]

    if log_file:
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=handlers,
    )

    # Configure structlog if available
    if HAS_STRUCTLOG:
        structlog.configure(
            processors=[
                structlog.stdlib.filter_by_level,
                structlog.stdlib.add_logger_name,
                structlog.stdlib.add_log_level,
                structlog.stdlib.PositionalArgumentsFormatter(),
                structlog.processors.TimeStamper(fmt="iso"),
                structlog.processors.StackInfoRenderer(),
                structlog.processors.format_exc_info,
                structlog.processors.UnicodeDecoder(),
                structlog.processors.JSONRenderer() if not verbose else structlog.dev.ConsoleRenderer(),
            ],
            context_class=dict,
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=True,
        )
        _logger = structlog.get_logger("vulcan")
    else:
        # Fallback to standard logging
        _logger = logging.getLogger("vulcan")


def get_logger(name: str = "vulcan") -> Any:
    """Get a logger instance."""
    global _logger
    if _logger is None:
        setup_logging()
    if HAS_STRUCTLOG:
        return structlog.get_logger(name)
    return logging.getLogger(name)


class StageLogger:
    """Context manager for logging pipeline stages."""

    def __init__(self, logger: Any, stage: str, **kwargs: Any):
        self.logger = logger
        self.stage = stage
        self.kwargs = kwargs
        self.start_time: float | None = None

    def __enter__(self) -> Any:
        self.start_time = time.perf_counter()
        self._log(f"Starting stage: {self.stage}", level="info")
        return self.logger

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        duration = time.perf_counter() - self.start_time if self.start_time else 0.0
        if exc_type:
            self._log(
                f"Stage failed: {self.stage}",
                level="error",
                duration=duration,
                error=str(exc_val),
            )
        else:
            self._log(
                f"Stage completed: {self.stage}",
                level="info",
                duration=duration,
            )

    def _log(self, message: str, level: str, **extra: Any) -> None:
        """Log with both structlog and stdlib support."""
        kwargs = {**self.kwargs, **extra}
        if HAS_STRUCTLOG and hasattr(self.logger, level):
            getattr(self.logger, level)(message, **kwargs)
        else:
            log_func = getattr(self.logger, level, self.logger.info)
            log_func(message, extra=kwargs)


def log_stage(logger: Any, stage: str, **kwargs: Any) -> StageLogger:
    """Create a stage logger context manager."""
    return StageLogger(logger, stage, **kwargs)

"""Structured logging utilities with JSON and human-readable formatters."""

from __future__ import annotations

import json
import logging
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line structured JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        request_id = request_id_ctx.get()
        if request_id:
            payload["request_id"] = request_id

        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload.update(extra_fields)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str)


class TextLogFormatter(logging.Formatter):
    """Formats log records as concise structured key-value text lines."""

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.now(timezone.utc).isoformat()
        request_id = request_id_ctx.get() or "-"
        base = f"{timestamp} | {record.levelname:<8} | {request_id} | {record.name} | {record.getMessage()}"
        if record.exc_info:
            return f"{base}\n{self.formatException(record.exc_info)}"
        return base


def configure_logging(level: str = "INFO", log_format: str = "json") -> None:
    """Configure root and application loggers consistently."""
    root_logger = logging.getLogger()
    root_logger.setLevel(level.upper())

    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        JsonLogFormatter() if log_format == "json" else TextLogFormatter()
    )
    root_logger.addHandler(handler)

    # Keep noisy third-party loggers aligned with configured level.
    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access", "fastapi"):
        third_party = logging.getLogger(logger_name)
        third_party.handlers = []
        third_party.propagate = True

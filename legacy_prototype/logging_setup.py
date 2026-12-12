"""Structured JSON logging configuration for AgentAction Gateway."""

import contextvars
import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any

# Request ID context variable shared across async tasks
request_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar(
    "request_id", default="system"
)

SENSITIVE_KEYS = {
    "authorization",
    "bearer",
    "token",
    "secret",
    "private_key",
    "public_key",
    "api_key",
    "password",
    "signature",
    "access_token",
    "approval_token",
}


def sanitize_value(key: str, val: Any) -> Any:
    """Mask sensitive string or dictionary values in log data."""
    if any(s in key.lower() for s in SENSITIVE_KEYS):
        return "[REDACTED]"
    if isinstance(val, dict):
        return {k: sanitize_value(k, v) for k, v in val.items()}
    if isinstance(val, list):
        return [sanitize_value(key, item) for item in val]
    return val


class JSONFormatter(logging.Formatter):
    """Formats log records as structured, single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": request_id_ctx.get(),
        }

        # Include structured extra attributes if attached to record
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            for k, v in record.extra_fields.items():
                log_entry[k] = sanitize_value(k, v)

        if record.exc_info and record.exc_info[0]:
            log_entry["exception_type"] = record.exc_info[0].__name__
            log_entry["exception_message"] = str(record.exc_info[1])

        return json.dumps(log_entry, default=str)


def setup_logging(log_level: str = "INFO") -> logging.Logger:
    """Configure root logger to emit structured JSON to stdout."""
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)

    # Remove existing handlers to avoid duplicate log entries
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(numeric_level)
    handler.setFormatter(JSONFormatter())
    root_logger.addHandler(handler)

    # Quiet external noisy loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

    gateway_logger = logging.getLogger("agent_action_gateway")
    gateway_logger.setLevel(numeric_level)
    return gateway_logger


def get_logger(name: str = "agent_action_gateway") -> logging.Logger:
    """Obtain a structured logger for a given module."""
    return logging.getLogger(name)

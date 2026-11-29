"""Secret redaction utilities for logs, payloads, and persisted state."""

from __future__ import annotations

import re
from typing import Any

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # T3 Code / generic webhook token URLs: /hooks/.../<token>
    (
        re.compile(r"(https?://[^\s'\"<>]+/hooks/[^\s'\"<>]+)", re.IGNORECASE),
        "[REDACTED_WEBHOOK_URL]",
    ),
    # Authorization / Bearer headers
    (
        re.compile(r"(Bearer\s+)[A-Za-z0-9._\-~+/=]{8,}", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    # GitHub / OpenAI / Anthropic / common API token prefixes
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_\-]{16,})\b"),
        "[REDACTED_TOKEN]",
    ),
    # Key=value or JSON-style secret assignments
    (
        re.compile(
            r"""((?:api[_-]?key|access[_-]?token|auth[_-]?token|webhook[_-]?(?:url|secret)|signing[_-]?secret|password|secret)\s*[:=]\s*['"]?)([^\s'",;}{]{6,})""",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)

_SENSITIVE_KEY_SUBSTRINGS = (
    "secret",
    "token",
    "password",
    "authorization",
    "webhook_url",
    "api_key",
    "apikey",
    "cookie",
)


def redact_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub known secret patterns and explicit secret literals from text."""
    if not text:
        return text
    result = text
    for literal in extra_secrets:
        if literal and len(literal) >= 6:
            result = result.replace(literal, "[REDACTED]")
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def mask_secret_preview(value: str | None) -> str:
    """Return a safe masked preview for CLI display."""
    if not value:
        return "<unset>"
    if len(value) <= 10:
        return "***"
    return f"{value[:6]}...{value[-4:]}"


def sanitize_mapping(data: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively redact sensitive keys and secret-like string values."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if any(sub in key_lower for sub in _SENSITIVE_KEY_SUBSTRINGS):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = sanitize_mapping(v, extra_secrets=extra_secrets)
        return sanitized
    if isinstance(data, list):
        return [sanitize_mapping(item, extra_secrets=extra_secrets) for item in data]
    if isinstance(data, str):
        return redact_text(data, extra_secrets=extra_secrets)
    return data

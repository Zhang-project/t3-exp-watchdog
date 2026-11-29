"""HMAC-SHA256 signed webhook delivery with exponential backoff and local hook fallback."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from . import __version__
from .config import WebhookCredentials
from .redact import redact_text


@dataclass(frozen=True)
class DeliveryResult:
    ok: bool
    status_code: int | None
    attempts: int
    retryable: bool
    error: str | None = None
    response_preview: str | None = None


def compute_signature(
    body_bytes: bytes,
    secret: str,
    *,
    encoding: str = "hex",
    prefix: str = "sha256=",
) -> str:
    """Compute HMAC-SHA256 signature header value over exact UTF-8 request body bytes."""
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).digest()
    if encoding == "hex":
        encoded = digest.hex()
    elif encoding == "base64":
        encoded = base64.b64encode(digest).decode("ascii")
    else:
        raise ValueError(f"Unsupported signature encoding: {encoding!r}")
    return f"{prefix}{encoded}"


def send_webhook_once(
    credentials: WebhookCredentials,
    payload: dict[str, Any],
    *,
    timeout_seconds: float = 15.0,
) -> DeliveryResult:
    """Send a single signed JSON POST request to the configured webhook URL."""
    if not credentials.url:
        return DeliveryResult(
            ok=False,
            status_code=None,
            attempts=0,
            retryable=False,
            error="Webhook URL is not configured.",
        )

    body_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": f"t3-exp-watchdog/{__version__}",
        "X-Watchdog-Event": str(payload.get("event_type", "unknown")),
        "X-Watchdog-Delivery": str(payload.get("event_id", "")),
        "X-Watchdog-Run-Id": str(payload.get("run_id", "")),
    }
    if credentials.secret:
        headers[credentials.signature_header] = compute_signature(
            body_bytes,
            credentials.secret,
            encoding=credentials.signature_encoding,
            prefix=credentials.signature_prefix,
        )

    req = urllib.request.Request(
        credentials.url,
        data=body_bytes,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            status = int(getattr(resp, "status", 200))
            raw_body = resp.read(512).decode("utf-8", errors="replace")
            preview = redact_text(raw_body, extra_secrets=credentials.secret_literals())
            if 200 <= status < 300:
                return DeliveryResult(
                    ok=True,
                    status_code=status,
                    attempts=1,
                    retryable=False,
                    response_preview=preview,
                )
            retryable = status in (408, 425, 429) or status >= 500
            return DeliveryResult(
                ok=False,
                status_code=status,
                attempts=1,
                retryable=retryable,
                error=f"HTTP {status}",
                response_preview=preview,
            )
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            raw_body = exc.read(512).decode("utf-8", errors="replace")
        except Exception:
            raw_body = ""
        preview = redact_text(raw_body, extra_secrets=credentials.secret_literals())
        retryable = status in (408, 425, 429) or status >= 500
        return DeliveryResult(
            ok=False,
            status_code=status,
            attempts=1,
            retryable=retryable,
            error=f"HTTP {status}: {exc.reason}",
            response_preview=preview,
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        err_msg = redact_text(str(exc), extra_secrets=credentials.secret_literals())
        return DeliveryResult(
            ok=False,
            status_code=None,
            attempts=1,
            retryable=True,
            error=f"Network error: {err_msg}",
        )


def deliver_webhook_with_retry(
    credentials: WebhookCredentials,
    payload: dict[str, Any],
    *,
    timeout_seconds: float = 15.0,
    max_retry_seconds: float = 3600.0,
    backoff_schedule: Sequence[float] = (5.0, 15.0, 30.0, 60.0, 120.0, 300.0),
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    stop_check: Callable[[], bool] | None = None,
    on_attempt: Callable[[int, DeliveryResult], None] | None = None,
) -> DeliveryResult:
    """Deliver a webhook event with exponential backoff while preserving event_id idempotency."""
    start = monotonic_fn()
    attempt = 0
    last_result = DeliveryResult(
        ok=False,
        status_code=None,
        attempts=0,
        retryable=False,
        error="No delivery attempt made.",
    )

    while True:
        if stop_check and stop_check():
            return DeliveryResult(
                ok=False,
                status_code=last_result.status_code,
                attempts=attempt,
                retryable=False,
                error="Delivery cancelled before completion.",
                response_preview=last_result.response_preview,
            )

        attempt += 1
        res = send_webhook_once(credentials, payload, timeout_seconds=timeout_seconds)
        last_result = DeliveryResult(
            ok=res.ok,
            status_code=res.status_code,
            attempts=attempt,
            retryable=res.retryable,
            error=res.error,
            response_preview=res.response_preview,
        )
        if on_attempt is not None:
            on_attempt(attempt, last_result)

        if last_result.ok or not last_result.retryable:
            return last_result

        elapsed = monotonic_fn() - start
        if elapsed >= max_retry_seconds:
            return last_result

        delay = backoff_schedule[min(attempt - 1, len(backoff_schedule) - 1)]
        remaining = max_retry_seconds - elapsed
        sleep_fn(min(delay, max(0.0, remaining)))


def run_local_event_hook(
    argv: Sequence[str],
    payload: dict[str, Any],
    *,
    timeout_seconds: float = 30.0,
) -> tuple[bool, str]:
    """Run an optional local command hook (argv only, never shell=True) with JSON on stdin."""
    if not argv:
        return True, ""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    try:
        proc = subprocess.run(
            list(argv),
            input=body,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout_seconds,
            check=False,
        )
        output = proc.stdout.decode("utf-8", errors="replace")[:500]
        return proc.returncode == 0, output
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)

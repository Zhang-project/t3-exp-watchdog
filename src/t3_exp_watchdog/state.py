"""Atomic, secret-free JSON state persistence for watchdog runs."""

from __future__ import annotations

import datetime as dt
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from .redact import sanitize_mapping

SCHEMA_VERSION = 1
TERMINAL_STATUSES = frozenset(
    {
        "dispatched",
        "completed_silent",
        "circuit_breaker_tripped",
        "stopped",
        "terminated_externally",
        "error",
    }
)


def stop_marker_path(state_path: str | Path) -> Path:
    return Path(state_path).expanduser().resolve().with_suffix(".stop_requested")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


class StateStore:
    """Durable JSON state file with atomic writes and secret redaction."""

    def __init__(self, path: str | Path, extra_secrets: tuple[str, ...] = ()) -> None:
        self.path = Path(path).expanduser().resolve()
        self.extra_secrets = extra_secrets

    def load(self) -> dict[str, Any]:
        if not self.path.is_file():
            raise FileNotFoundError(f"State file not found: {self.path}")
        raw = self.path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError(f"Corrupted state file (not a JSON object): {self.path}")
        return data

    def save(self, state: dict[str, Any]) -> dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = dict(state)
        payload["schema_version"] = SCHEMA_VERSION
        payload["updated_at"] = utc_now_iso()
        clean = sanitize_mapping(payload, extra_secrets=self.extra_secrets)
        serialized = json.dumps(clean, indent=2, ensure_ascii=False) + "\n"

        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)

            # Retry briefly on Windows in case a status reader momentarily holds the file
            last_exc: OSError | None = None
            for attempt in range(6):
                try:
                    os.replace(tmp_path, self.path)
                    last_exc = None
                    break
                except PermissionError as exc:
                    last_exc = exc
                    time.sleep(0.05 * (attempt + 1))
            if last_exc is not None:
                raise last_exc
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
        return clean

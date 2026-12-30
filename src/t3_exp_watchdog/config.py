"""Configuration models and local secret/credentials resolution."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_STATE_DIR = Path.home() / ".t3-watchdog" / "runs"
DEFAULT_CREDENTIALS_FILE = Path.home() / ".t3-watchdog" / "credentials.json"

DEFAULT_ERROR_PATTERNS: tuple[str, ...] = (
    r"CUDA out of memory",
    r"OutOfMemoryError",
    r"Traceback \(most recent call last\):",
    r"RuntimeError:",
    r"CUDA error:",
    r"NCCL error",
    r"\bNaN\b.*loss|loss.*\bNaN\b",
)


@dataclass(frozen=True)
class WebhookCredentials:
    """Runtime-only webhook credentials; never persisted into monitor state files."""

    url: str | None = None
    secret: str | None = None
    signature_header: str = "x-hub-signature-256"
    signature_prefix: str = "sha256="
    signature_encoding: str = "hex"  # "hex" or "base64"

    def secret_literals(self) -> tuple[str, ...]:
        items = []
        if self.url:
            items.append(self.url)
        if self.secret:
            items.append(self.secret)
        return tuple(items)


@dataclass
class WatchConfig:
    """Non-secret monitoring specification for one experiment run."""

    run_id: str
    # Target: either command (wrap mode) or pid (attach mode), or file-only mode
    command: list[str] | None = None
    cwd: str | None = None
    pid: int | None = None
    # Files to watch
    log_file: str | None = None
    watch_paths: list[str] = field(default_factory=list)
    done_files: list[str] = field(default_factory=list)
    error_files: list[str] = field(default_factory=list)
    # Detection parameters
    poll_seconds: float = 30.0
    stall_minutes: float | None = 30.0
    stall_grace_minutes: float = 10.0
    gpu_idle_minutes: float | None = None
    gpu_util_threshold: int = 5
    gpu_indices: list[int] | None = None
    # Host & target-tree resource guards (RAM / CPU / threads / Linux cgroup hard fences)
    resource_poll_seconds: float | None = None
    resource_sustain_seconds: float = 10.0
    kill_sustain_seconds: float = 5.0
    max_ram_percent: float | None = None
    min_ram_avail_gib: float | None = None
    kill_ram_percent: float | None = None
    kill_min_ram_avail_gib: float | None = None
    max_cpu_percent: float | None = None
    cpu_high_minutes: float = 5.0
    kill_cpu_minutes: float | None = None
    max_threads: int | None = None
    kill_threads: int | None = None
    thread_limit: int | None = None
    target_memory_high: str | None = None
    target_memory_max: str | None = None
    target_memory_swap_max: str | None = None
    target_cpu_quota: str | None = None
    target_tasks_max: int | None = None
    error_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_ERROR_PATTERNS))
    disable_default_error_patterns: bool = False
    # Wakeup & circuit breaker policy
    wake_on_success: bool = True
    wake_on_error_pattern: bool = True
    stop_on_alert: bool = False
    max_wakes: int = 3
    cooldown_seconds: float = 1800.0
    webhook_timeout_seconds: float = 15.0
    webhook_retry_minutes: float = 60.0
    log_tail_lines: int = 40
    max_log_tail_chars: int = 4000
    # Optional local fallback hook command (argv list; receives event JSON on stdin)
    on_event_cmd: list[str] | None = None
    # State & metadata (no secrets!)
    isolation: str = "auto"  # "auto", "systemd", "none"
    launch_id: str | None = None
    state_file: str | None = None
    credentials_file: str | None = None
    profile: str = "default"
    metadata: dict[str, Any] = field(default_factory=dict)

    def resolved_state_file(self) -> Path:
        if self.state_file:
            return Path(self.state_file).expanduser().resolve()
        safe_id = "".join(c if c.isalnum() or c in "-_." else "_" for c in self.run_id)
        return (DEFAULT_STATE_DIR / f"{safe_id}.state.json").resolve()

    def active_error_patterns(self) -> list[str]:
        if self.disable_default_error_patterns and not self.error_patterns:
            return []
        return list(self.error_patterns)

    def has_resource_guards(self) -> bool:
        return any(
            x is not None
            for x in (
                self.max_ram_percent,
                self.min_ram_avail_gib,
                self.kill_ram_percent,
                self.kill_min_ram_avail_gib,
                self.max_cpu_percent,
                self.max_threads,
                self.kill_threads,
            )
        )

    def has_target_cgroup_limits(self) -> bool:
        return any(
            x is not None
            for x in (
                self.target_memory_high,
                self.target_memory_max,
                self.target_memory_swap_max,
                self.target_cpu_quota,
                self.target_tasks_max,
            )
        )

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "command": self.command,
            "cwd": self.cwd,
            "pid": self.pid,
            "log_file": self.log_file,
            "watch_paths": list(self.watch_paths),
            "done_files": list(self.done_files),
            "error_files": list(self.error_files),
            "poll_seconds": self.poll_seconds,
            "stall_minutes": self.stall_minutes,
            "stall_grace_minutes": self.stall_grace_minutes,
            "gpu_idle_minutes": self.gpu_idle_minutes,
            "gpu_util_threshold": self.gpu_util_threshold,
            "gpu_indices": self.gpu_indices,
            "resource_poll_seconds": self.resource_poll_seconds,
            "resource_sustain_seconds": self.resource_sustain_seconds,
            "kill_sustain_seconds": self.kill_sustain_seconds,
            "max_ram_percent": self.max_ram_percent,
            "min_ram_avail_gib": self.min_ram_avail_gib,
            "kill_ram_percent": self.kill_ram_percent,
            "kill_min_ram_avail_gib": self.kill_min_ram_avail_gib,
            "max_cpu_percent": self.max_cpu_percent,
            "cpu_high_minutes": self.cpu_high_minutes,
            "kill_cpu_minutes": self.kill_cpu_minutes,
            "max_threads": self.max_threads,
            "kill_threads": self.kill_threads,
            "thread_limit": self.thread_limit,
            "target_memory_high": self.target_memory_high,
            "target_memory_max": self.target_memory_max,
            "target_memory_swap_max": self.target_memory_swap_max,
            "target_cpu_quota": self.target_cpu_quota,
            "target_tasks_max": self.target_tasks_max,
            "error_patterns": list(self.error_patterns),
            "disable_default_error_patterns": self.disable_default_error_patterns,
            "wake_on_success": self.wake_on_success,
            "wake_on_error_pattern": self.wake_on_error_pattern,
            "stop_on_alert": self.stop_on_alert,
            "max_wakes": self.max_wakes,
            "cooldown_seconds": self.cooldown_seconds,
            "webhook_timeout_seconds": self.webhook_timeout_seconds,
            "webhook_retry_minutes": self.webhook_retry_minutes,
            "log_tail_lines": self.log_tail_lines,
            "max_log_tail_chars": self.max_log_tail_chars,
            "on_event_cmd": self.on_event_cmd,
            "isolation": self.isolation,
            "launch_id": self.launch_id,
            "state_file": str(self.resolved_state_file()),
            "credentials_file": self.credentials_file,
            "profile": self.profile,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WatchConfig:
        if not isinstance(data, dict):
            raise ValueError("Config JSON must be an object.")
        run_id = str(data.get("run_id", "")).strip()
        if not run_id:
            raise ValueError("Config requires a non-empty 'run_id'.")

        disable_defaults = bool(data.get("disable_default_error_patterns", False))
        if "error_patterns" in data:
            patterns = [str(p) for p in data["error_patterns"]]
        elif disable_defaults:
            patterns = []
        else:
            patterns = list(DEFAULT_ERROR_PATTERNS)

        return cls(
            run_id=run_id,
            command=[str(x) for x in data["command"]] if data.get("command") else None,
            cwd=str(data["cwd"]) if data.get("cwd") else None,
            pid=int(data["pid"]) if data.get("pid") is not None else None,
            log_file=str(data["log_file"]) if data.get("log_file") else None,
            watch_paths=[str(p) for p in data.get("watch_paths", [])],
            done_files=[str(p) for p in data.get("done_files", [])],
            error_files=[str(p) for p in data.get("error_files", [])],
            poll_seconds=float(data.get("poll_seconds", 30.0)),
            stall_minutes=(
                float(data["stall_minutes"])
                if data.get("stall_minutes") is not None
                else None
            ),
            stall_grace_minutes=float(data.get("stall_grace_minutes", 10.0)),
            gpu_idle_minutes=(
                float(data["gpu_idle_minutes"])
                if data.get("gpu_idle_minutes") is not None
                else None
            ),
            gpu_util_threshold=int(data.get("gpu_util_threshold", 5)),
            gpu_indices=(
                [int(i) for i in data["gpu_indices"]]
                if data.get("gpu_indices") is not None
                else None
            ),
            resource_poll_seconds=(
                float(data["resource_poll_seconds"])
                if data.get("resource_poll_seconds") is not None
                else None
            ),
            resource_sustain_seconds=float(data.get("resource_sustain_seconds", 10.0)),
            kill_sustain_seconds=float(data.get("kill_sustain_seconds", 5.0)),
            max_ram_percent=(
                float(data["max_ram_percent"])
                if data.get("max_ram_percent") is not None
                else None
            ),
            min_ram_avail_gib=(
                float(data["min_ram_avail_gib"])
                if data.get("min_ram_avail_gib") is not None
                else None
            ),
            kill_ram_percent=(
                float(data["kill_ram_percent"])
                if data.get("kill_ram_percent") is not None
                else None
            ),
            kill_min_ram_avail_gib=(
                float(data["kill_min_ram_avail_gib"])
                if data.get("kill_min_ram_avail_gib") is not None
                else None
            ),
            max_cpu_percent=(
                float(data["max_cpu_percent"])
                if data.get("max_cpu_percent") is not None
                else None
            ),
            cpu_high_minutes=float(data.get("cpu_high_minutes", 5.0)),
            kill_cpu_minutes=(
                float(data["kill_cpu_minutes"])
                if data.get("kill_cpu_minutes") is not None
                else None
            ),
            max_threads=(
                int(data["max_threads"]) if data.get("max_threads") is not None else None
            ),
            kill_threads=(
                int(data["kill_threads"]) if data.get("kill_threads") is not None else None
            ),
            thread_limit=(
                int(data["thread_limit"]) if data.get("thread_limit") is not None else None
            ),
            target_memory_high=(
                str(data["target_memory_high"]) if data.get("target_memory_high") else None
            ),
            target_memory_max=(
                str(data["target_memory_max"]) if data.get("target_memory_max") else None
            ),
            target_memory_swap_max=(
                str(data["target_memory_swap_max"])
                if data.get("target_memory_swap_max")
                else None
            ),
            target_cpu_quota=(
                str(data["target_cpu_quota"]) if data.get("target_cpu_quota") else None
            ),
            target_tasks_max=(
                int(data["target_tasks_max"])
                if data.get("target_tasks_max") is not None
                else None
            ),
            error_patterns=patterns,
            disable_default_error_patterns=disable_defaults,
            wake_on_success=bool(data.get("wake_on_success", True)),
            wake_on_error_pattern=bool(data.get("wake_on_error_pattern", True)),
            stop_on_alert=bool(data.get("stop_on_alert", False)),
            max_wakes=int(data.get("max_wakes", 3)),
            cooldown_seconds=float(data.get("cooldown_seconds", 1800.0)),
            webhook_timeout_seconds=float(data.get("webhook_timeout_seconds", 15.0)),
            webhook_retry_minutes=float(data.get("webhook_retry_minutes", 60.0)),
            log_tail_lines=int(data.get("log_tail_lines", 40)),
            max_log_tail_chars=int(data.get("max_log_tail_chars", 4000)),
            on_event_cmd=(
                [str(x) for x in data["on_event_cmd"]]
                if data.get("on_event_cmd")
                else None
            ),
            isolation=str(data.get("isolation", "auto")),
            launch_id=str(data["launch_id"]) if data.get("launch_id") else None,
            state_file=str(data["state_file"]) if data.get("state_file") else None,
            credentials_file=(
                str(data["credentials_file"]) if data.get("credentials_file") else None
            ),
            profile=str(data.get("profile", "default")),
            metadata=dict(data.get("metadata", {})),
        )


def _restrict_file_permissions(path: Path) -> None:
    """Restrict permissions to owner-only on POSIX (best-effort on Windows)."""
    if os.name == "posix":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def save_webhook_credentials(
    *,
    url: str,
    secret: str | None = None,
    signature_header: str = "x-hub-signature-256",
    signature_prefix: str = "sha256=",
    signature_encoding: str = "hex",
    profile: str = "default",
    credentials_file: Path | None = None,
) -> Path:
    """Save webhook credentials to the local private credentials file."""
    target = (credentials_file or DEFAULT_CREDENTIALS_FILE).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(target.parent, 0o700)

    store: dict[str, Any] = {"profiles": {}}
    if target.is_file():
        try:
            existing = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(existing, dict) and isinstance(existing.get("profiles"), dict):
                store = existing
        except (OSError, json.JSONDecodeError):
            pass

    store["profiles"][profile] = {
        "url": url,
        "secret": secret or "",
        "signature_header": signature_header,
        "signature_prefix": signature_prefix,
        "signature_encoding": signature_encoding,
    }
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(store, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _restrict_file_permissions(tmp)
    os.replace(tmp, target)
    _restrict_file_permissions(target)
    return target


def load_webhook_credentials(
    *,
    url_override: str | None = None,
    secret_override: str | None = None,
    signature_header_override: str | None = None,
    signature_prefix_override: str | None = None,
    signature_encoding_override: str | None = None,
    profile: str = "default",
    credentials_file: str | Path | None = None,
) -> WebhookCredentials:
    """Resolve webhook URL and secret from CLI overrides > env vars > local credentials file."""
    file_data: dict[str, Any] = {}
    cred_path = (
        Path(credentials_file).expanduser().resolve()
        if credentials_file
        else Path(os.environ.get("T3_WATCHDOG_CREDENTIALS_FILE", str(DEFAULT_CREDENTIALS_FILE)))
        .expanduser()
        .resolve()
    )
    if cred_path.is_file():
        try:
            raw = json.loads(cred_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if isinstance(raw.get("profiles"), dict):
                    file_data = dict(raw["profiles"].get(profile, {}))
                else:
                    file_data = raw
        except (OSError, json.JSONDecodeError):
            file_data = {}

    url = url_override or os.environ.get("T3_WATCHDOG_WEBHOOK_URL") or file_data.get("url") or None
    secret = (
        secret_override
        or os.environ.get("T3_WATCHDOG_WEBHOOK_SECRET")
        or file_data.get("secret")
        or None
    )
    header = (
        signature_header_override
        or os.environ.get("T3_WATCHDOG_SIGNATURE_HEADER")
        or file_data.get("signature_header")
        or "x-hub-signature-256"
    )
    prefix = (
        signature_prefix_override
        if signature_prefix_override is not None
        else (
            os.environ.get("T3_WATCHDOG_SIGNATURE_PREFIX")
            if "T3_WATCHDOG_SIGNATURE_PREFIX" in os.environ
            else file_data.get("signature_prefix", "sha256=")
        )
    )
    encoding = (
        signature_encoding_override
        or os.environ.get("T3_WATCHDOG_SIGNATURE_ENCODING")
        or file_data.get("signature_encoding")
        or "hex"
    )
    if encoding not in ("hex", "base64"):
        raise ValueError(f"Unsupported signature encoding: {encoding!r} (expected 'hex' or 'base64')")

    return WebhookCredentials(
        url=url,
        secret=secret,
        signature_header=header,
        signature_prefix=prefix,
        signature_encoding=encoding,
    )

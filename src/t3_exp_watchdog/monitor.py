"""Core zero-token experiment monitoring loop with circuit-breaker webhook wakeups."""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .config import WatchConfig, WebhookCredentials
from .detectors import (
    GpuReading,
    IncrementalLogScanner,
    PathActivityTracker,
    find_matching_files,
    query_gpu_readings,
    read_log_tail,
)
from .proc import get_process_status, is_same_process_alive, read_process_cgroup
from .redact import redact_text
from .state import StateStore, stop_marker_path, utc_now_iso
from .webhook import (
    DeliveryResult,
    deliver_webhook_with_retry,
    run_local_event_hook,
    send_webhook_once,
)


@dataclass(frozen=True)
class WatchEvent:
    event_type: str
    severity: str  # "info", "warning", "error"
    terminal: bool
    reason: str
    exit_code: int | None = None
    matched_files: tuple[str, ...] = ()
    matched_pattern: str | None = None
    matched_line: str | None = None
    gpu_readings: tuple[dict[str, Any], ...] = ()


class ExperimentWatchdog:
    """Monitors a process/log/files/GPUs at 0 LLM tokens and wakes T3 Code only on events."""

    def __init__(
        self,
        config: WatchConfig,
        credentials: WebhookCredentials,
        *,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        gpu_query_fn: Callable[[list[int] | None], list[GpuReading] | None] = query_gpu_readings,
        backoff_schedule: tuple[float, ...] = (5.0, 15.0, 30.0, 60.0, 120.0, 300.0),
    ) -> None:
        self.config = config
        self.credentials = credentials
        self.sleep_fn = sleep_fn
        self.monotonic_fn = monotonic_fn
        self.gpu_query_fn = gpu_query_fn
        self.backoff_schedule = backoff_schedule

        self.state_store = StateStore(
            config.resolved_state_file(),
            extra_secrets=credentials.secret_literals(),
        )
        self.stop_requested = False
        self._stop_signal: int | None = None
        self._child: subprocess.Popen[bytes] | None = None
        self._child_log_handle = None
        self._event_seq = 0
        self._state: dict[str, Any] = {}

    def request_stop(self) -> None:
        self.stop_requested = True

    def _install_signal_handlers(self) -> None:
        def _handle(signum: int, _frame: Any) -> None:
            self._stop_signal = signum
            self.stop_requested = True

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _handle)
                except (ValueError, OSError):
                    pass

    def _launch_wrapped_command(self) -> tuple[int, str | None]:
        assert self.config.command is not None
        stdout_target: Any = subprocess.DEVNULL
        stderr_target: Any = subprocess.DEVNULL
        if self.config.log_file:
            lp = Path(self.config.log_file).expanduser().resolve()
            lp.parent.mkdir(parents=True, exist_ok=True)
            self._child_log_handle = open(lp, "ab")
            stdout_target = self._child_log_handle
            stderr_target = subprocess.STDOUT

        kwargs: dict[str, Any] = {
            "cwd": self.config.cwd,
            "stdin": subprocess.DEVNULL,
            "stdout": stdout_target,
            "stderr": stderr_target,
            "close_fds": True,
        }
        # Spawn wrapped command in its own process group/session so stopping the watchdog
        # NEVER kills the user's running experiment.
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        else:
            kwargs["start_new_session"] = True

        self._child = subprocess.Popen(list(self.config.command), **kwargs)
        status = get_process_status(self._child.pid)
        return int(self._child.pid), status.start_id

    def _close_child_log(self) -> None:
        if self._child_log_handle is not None:
            try:
                self._child_log_handle.close()
            except OSError:
                pass
            self._child_log_handle = None

    def _build_payload(self, event: WatchEvent, event_id: str, elapsed_seconds: float) -> dict[str, Any]:
        log_tail = read_log_tail(
            self.config.log_file,
            max_lines=self.config.log_tail_lines,
            max_chars=self.config.max_log_tail_chars,
        )
        redacted_tail = redact_text(log_tail, extra_secrets=self.credentials.secret_literals())
        redacted_reason = redact_text(event.reason, extra_secrets=self.credentials.secret_literals())
        redacted_line = (
            redact_text(event.matched_line, extra_secrets=self.credentials.secret_literals())
            if event.matched_line
            else None
        )

        summary = f"[{event.event_type.upper()}] {self.config.run_id}: {redacted_reason}"
        return {
            "schema_version": 1,
            "event_id": event_id,
            "run_id": self.config.run_id,
            "event_type": event.event_type,
            "severity": event.severity,
            "terminal": event.terminal,
            "reason": redacted_reason,
            "summary": summary,
            "exit_code": event.exit_code,
            "elapsed_seconds": round(elapsed_seconds, 1),
            "host": socket.gethostname(),
            "platform": sys.platform,
            "target_pid": self._state.get("target_pid"),
            "watchdog_pid": self._state.get("watchdog_pid"),
            "log_path": str(Path(self.config.log_file).expanduser().resolve())
            if self.config.log_file
            else None,
            "state_file": str(self.state_store.path),
            "matched_files": list(event.matched_files),
            "matched_pattern": event.matched_pattern,
            "matched_line": redacted_line,
            "gpu_readings": list(event.gpu_readings),
            "log_tail": redacted_tail,
            "wakes_sent_before": int(self._state.get("wakes_sent", 0)),
            "max_wakes": self.config.max_wakes,
            "metadata": dict(self.config.metadata),
            "timestamp": utc_now_iso(),
        }

    def _dispatch_event(
        self,
        event: WatchEvent,
        *,
        now_monotonic: float,
        start_monotonic: float,
    ) -> tuple[bool, str]:
        """Apply cooldown & circuit breaker, persist pending event, and deliver wakeup."""
        wakes_sent = int(self._state.get("wakes_sent", 0))
        last_by_type: dict[str, float] = self._state.setdefault("last_wake_monotonic_by_type", {})

        # Non-terminal alert cooldown check
        if not event.terminal:
            prev_ts = last_by_type.get(event.event_type)
            if prev_ts is not None and (now_monotonic - prev_ts) < self.config.cooldown_seconds:
                return False, "cooldown_suppressed"

        # Circuit breaker check
        if wakes_sent >= self.config.max_wakes:
            self._state["circuit_breaker_tripped"] = True
            self._state["events"].append(
                {
                    "timestamp": utc_now_iso(),
                    "event_type": event.event_type,
                    "reason": event.reason,
                    "delivery": "suppressed_circuit_breaker",
                }
            )
            if event.terminal:
                self._state["status"] = "circuit_breaker_tripped"
            self.state_store.save(self._state)
            return False, "circuit_breaker_tripped"

        self._event_seq += 1
        event_id = f"{self.config.run_id}:{event.event_type}:{self._event_seq}:{uuid.uuid4().hex[:8]}"
        payload = self._build_payload(event, event_id, now_monotonic - start_monotonic)

        # Persist pending event BEFORE calling external webhook (durable state)
        self._state["pending_event"] = {
            "event_id": event_id,
            "event_type": event.event_type,
            "severity": event.severity,
            "reason": payload["reason"],
            "created_at": payload["timestamp"],
        }
        self._state["status"] = "retrying_webhook"
        self.state_store.save(self._state)

        webhook_ok = True
        delivery_record: dict[str, Any] = {
            "timestamp": utc_now_iso(),
            "event_id": event_id,
            "event_type": event.event_type,
            "severity": event.severity,
            "reason": payload["reason"],
            "exit_code": event.exit_code,
        }

        if self.credentials.url:
            def _on_attempt(attempt: int, res: DeliveryResult) -> None:
                self._state["last_delivery_attempt"] = {
                    "event_id": event_id,
                    "attempt": attempt,
                    "ok": res.ok,
                    "status_code": res.status_code,
                    "error": res.error,
                    "at": utc_now_iso(),
                }
                self.state_store.save(self._state)

            res = deliver_webhook_with_retry(
                self.credentials,
                payload,
                timeout_seconds=self.config.webhook_timeout_seconds,
                max_retry_seconds=self.config.webhook_retry_minutes * 60.0,
                backoff_schedule=self.backoff_schedule,
                sleep_fn=self.sleep_fn,
                monotonic_fn=self.monotonic_fn,
                stop_check=lambda: self.stop_requested,
                on_attempt=_on_attempt,
            )
            webhook_ok = res.ok
            delivery_record["webhook"] = {
                "ok": res.ok,
                "status_code": res.status_code,
                "attempts": res.attempts,
                "error": res.error,
            }
        else:
            delivery_record["webhook"] = {"ok": False, "skipped": True, "reason": "no_webhook_url"}
            webhook_ok = False

        local_ok = False
        if self.config.on_event_cmd:
            local_ok, hook_out = run_local_event_hook(self.config.on_event_cmd, payload)
            delivery_record["local_hook"] = {"ok": local_ok, "output_preview": hook_out}

        delivered = webhook_ok or local_ok
        self._state["pending_event"] = None
        self._state["events"].append(delivery_record)

        if delivered:
            self._state["wakes_sent"] = wakes_sent + 1
            last_by_type[event.event_type] = now_monotonic
            if event.terminal or self.config.stop_on_alert:
                self._state["status"] = "dispatched"
            else:
                self._state["status"] = "watching"
            self.state_store.save(self._state)
            return True, "dispatched"

        # Delivery failed (non-retryable or retry window exhausted)
        if event.terminal or self.config.stop_on_alert:
            self._state["status"] = "error"
        else:
            self._state["status"] = "watching"
        self.state_store.save(self._state)
        return False, "delivery_failed"

    def run(self) -> dict[str, Any]:
        """Run the monitoring loop until completion, terminal failure, stop, or circuit breaker."""
        self._install_signal_handlers()
        start_monotonic = self.monotonic_fn()
        my_pid = os.getpid()
        my_status = get_process_status(my_pid)
        stop_marker = stop_marker_path(self.state_store.path)
        if stop_marker.is_file():
            try:
                stop_marker.unlink()
            except OSError:
                pass

        target_pid: int | None = None
        target_start_id: str | None = None

        self._state = {
            "run_id": self.config.run_id,
            "launch_id": self.config.launch_id,
            "status": "starting",
            "created_at": utc_now_iso(),
            "host": socket.gethostname(),
            "watchdog_pid": my_pid,
            "watchdog_start_id": my_status.start_id,
            "watchdog_cgroup": read_process_cgroup(my_pid),
            "target_pid": None,
            "target_start_id": None,
            "target_cgroup": None,
            "mode": (
                "wrap"
                if self.config.command
                else ("attach" if self.config.pid is not None else "files")
            ),
            "config": self.config.to_public_dict(),
            "webhook_configured": bool(self.credentials.url),
            "wakes_sent": 0,
            "max_wakes": self.config.max_wakes,
            "circuit_breaker_tripped": False,
            "pending_event": None,
            "last_wake_monotonic_by_type": {},
            "events": [],
        }
        self.state_store.save(self._state)

        try:
            if self.config.command:
                target_pid, target_start_id = self._launch_wrapped_command()
            elif self.config.pid is not None:
                target_pid = int(self.config.pid)
                pstat = get_process_status(target_pid)
                target_start_id = pstat.start_id

            self._state["target_pid"] = target_pid
            self._state["target_start_id"] = target_start_id
            self._state["target_cgroup"] = (
                read_process_cgroup(target_pid) if target_pid is not None else None
            )
            self._state["status"] = "watching"
            self.state_store.save(self._state)

            patterns = (
                [] if self.config.disable_default_error_patterns and not self.config.error_patterns
                else self.config.active_error_patterns()
            )
            scanner = IncrementalLogScanner(self.config.log_file, patterns)
            if self._state["mode"] == "attach":
                # Avoid firing on ancient errors from before attaching
                scanner.skip_existing()

            watched_paths: list[str] = []
            if self.config.log_file:
                watched_paths.append(self.config.log_file)
            watched_paths.extend(self.config.watch_paths)
            activity_tracker = PathActivityTracker(watched_paths, start_monotonic)

            gpu_idle_since: float | None = None
            grace_seconds = max(0.0, self.config.stall_grace_minutes * 60.0)

            while not self.stop_requested:
                now = self.monotonic_fn()
                elapsed = now - start_monotonic

                # 1. Check explicit error receipt files first
                err_files = find_matching_files(self.config.error_files)
                if err_files:
                    ev = WatchEvent(
                        event_type="error_file",
                        severity="error",
                        terminal=True,
                        reason=f"Error receipt file detected: {Path(err_files[0]).name}",
                        matched_files=tuple(err_files),
                    )
                    self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                    return self._state

                # 2. Check wrapped child process exit
                if self._child is not None:
                    rc = self._child.poll()
                    if rc is not None:
                        self._close_child_log()
                        final_hits = scanner.scan_new_lines()
                        done_matches = find_matching_files(self.config.done_files)
                        err_matches = find_matching_files(self.config.error_files)

                        if rc != 0:
                            pat, line = final_hits[0] if final_hits else (None, None)
                            ev = WatchEvent(
                                event_type="failed",
                                severity="error",
                                terminal=True,
                                reason=f"Wrapped process exited with non-zero code {rc}.",
                                exit_code=int(rc),
                                matched_files=tuple(err_matches),
                                matched_pattern=pat,
                                matched_line=line,
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                            return self._state

                        if err_matches:
                            ev = WatchEvent(
                                event_type="error_file",
                                severity="error",
                                terminal=True,
                                reason="Process exited 0, but an error receipt file was created.",
                                exit_code=0,
                                matched_files=tuple(err_matches),
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                            return self._state

                        if self.config.done_files and not done_matches:
                            ev = WatchEvent(
                                event_type="failed",
                                severity="error",
                                terminal=True,
                                reason="Process exited 0, but expected done_file was not found.",
                                exit_code=0,
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                            return self._state

                        if self.config.wake_on_success:
                            ev = WatchEvent(
                                event_type="completed",
                                severity="info",
                                terminal=True,
                                reason="Experiment process completed successfully (exit code 0).",
                                exit_code=0,
                                matched_files=tuple(done_matches),
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                            return self._state

                        self._state["status"] = "completed_silent"
                        self._state["events"].append(
                            {
                                "timestamp": utc_now_iso(),
                                "event_type": "completed",
                                "exit_code": 0,
                                "delivery": "silent_by_config",
                            }
                        )
                        self.state_store.save(self._state)
                        return self._state

                # 3. Check attached external PID exit
                elif target_pid is not None:
                    if not is_same_process_alive(target_pid, target_start_id):
                        final_hits = scanner.scan_new_lines()
                        done_matches = find_matching_files(self.config.done_files)
                        err_matches = find_matching_files(self.config.error_files)

                        if err_matches:
                            ev = WatchEvent(
                                event_type="error_file",
                                severity="error",
                                terminal=True,
                                reason=f"Watched PID {target_pid} exited with error receipt file.",
                                matched_files=tuple(err_matches),
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                            return self._state

                        if done_matches:
                            if self.config.wake_on_success:
                                ev = WatchEvent(
                                    event_type="completed",
                                    severity="info",
                                    terminal=True,
                                    reason=f"Watched PID {target_pid} finished and done receipt exists.",
                                    matched_files=tuple(done_matches),
                                )
                                self._dispatch_event(
                                    ev, now_monotonic=now, start_monotonic=start_monotonic
                                )
                            else:
                                self._state["status"] = "completed_silent"
                                self.state_store.save(self._state)
                            return self._state

                        if final_hits:
                            pat, line = final_hits[0]
                            ev = WatchEvent(
                                event_type="failed",
                                severity="error",
                                terminal=True,
                                reason=f"Watched PID {target_pid} exited after error pattern in log.",
                                matched_pattern=pat,
                                matched_line=line,
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                            return self._state

                        if self.config.done_files:
                            ev = WatchEvent(
                                event_type="exited_unexpectedly",
                                severity="error",
                                terminal=True,
                                reason=(
                                    f"Watched PID {target_pid} exited without creating expected done_file."
                                ),
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                            return self._state

                        if self.config.wake_on_success:
                            ev = WatchEvent(
                                event_type="completed",
                                severity="info",
                                terminal=True,
                                reason=f"Watched external PID {target_pid} exited (no errors detected).",
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                        else:
                            self._state["status"] = "completed_silent"
                            self.state_store.save(self._state)
                        return self._state

                # 4. In file-only mode (or attach mode while PID still finishing), check done_files
                if self._child is None and self.config.done_files:
                    done_matches = find_matching_files(self.config.done_files)
                    if done_matches and target_pid is None:
                        if self.config.wake_on_success:
                            ev = WatchEvent(
                                event_type="completed",
                                severity="info",
                                terminal=True,
                                reason=f"Done sentinel file detected: {Path(done_matches[0]).name}",
                                matched_files=tuple(done_matches),
                            )
                            self._dispatch_event(ev, now_monotonic=now, start_monotonic=start_monotonic)
                        else:
                            self._state["status"] = "completed_silent"
                            self.state_store.save(self._state)
                        return self._state

                # 5. Live anomaly checks while job is still running
                hits = scanner.scan_new_lines()
                if hits and self.config.wake_on_error_pattern:
                    pat, line = hits[0]
                    ev = WatchEvent(
                        event_type="error_pattern",
                        severity="error",
                        terminal=False,
                        reason=f"Error pattern matched in log: {pat}",
                        matched_pattern=pat,
                        matched_line=line,
                    )
                    dispatched, outcome = self._dispatch_event(
                        ev, now_monotonic=now, start_monotonic=start_monotonic
                    )
                    if self.config.stop_on_alert and (dispatched or outcome == "delivery_failed"):
                        return self._state

                # 6. Log/file stall check
                if self.config.stall_minutes is not None and watched_paths:
                    idle_seconds = activity_tracker.poll(now)
                    stall_threshold = self.config.stall_minutes * 60.0
                    if elapsed >= grace_seconds and idle_seconds >= stall_threshold:
                        ev = WatchEvent(
                            event_type="stalled",
                            severity="warning",
                            terminal=False,
                            reason=(
                                f"No log/file activity for {idle_seconds / 60.0:.1f} min "
                                f"(threshold: {self.config.stall_minutes:.1f} min)."
                            ),
                        )
                        dispatched, outcome = self._dispatch_event(
                            ev, now_monotonic=now, start_monotonic=start_monotonic
                        )
                        if self.config.stop_on_alert and (dispatched or outcome == "delivery_failed"):
                            return self._state

                # 7. Optional GPU idle check
                if self.config.gpu_idle_minutes is not None:
                    readings = self.gpu_query_fn(self.config.gpu_indices)
                    if readings:
                        all_idle = all(
                            r.utilization_percent <= self.config.gpu_util_threshold for r in readings
                        )
                        if all_idle:
                            if gpu_idle_since is None:
                                gpu_idle_since = now
                            gpu_idle_seconds = now - gpu_idle_since
                            if (
                                elapsed >= grace_seconds
                                and gpu_idle_seconds >= self.config.gpu_idle_minutes * 60.0
                            ):
                                gpu_dicts = tuple(
                                    {
                                        "index": r.index,
                                        "utilization_percent": r.utilization_percent,
                                        "memory_used_mb": r.memory_used_mb,
                                        "memory_total_mb": r.memory_total_mb,
                                    }
                                    for r in readings
                                )
                                ev = WatchEvent(
                                    event_type="gpu_idle",
                                    severity="warning",
                                    terminal=False,
                                    reason=(
                                        f"Watched GPU(s) stayed <= {self.config.gpu_util_threshold}% "
                                        f"for {gpu_idle_seconds / 60.0:.1f} min."
                                    ),
                                    gpu_readings=gpu_dicts,
                                )
                                dispatched, outcome = self._dispatch_event(
                                    ev, now_monotonic=now, start_monotonic=start_monotonic
                                )
                                if self.config.stop_on_alert and (
                                    dispatched or outcome == "delivery_failed"
                                ):
                                    return self._state
                        else:
                            gpu_idle_since = None

                # Sleep in small chunks when poll_seconds is large so stop requests respond promptly
                remaining_sleep = max(0.05, self.config.poll_seconds)
                while remaining_sleep > 0 and not self.stop_requested:
                    step = min(remaining_sleep, 1.0)
                    self.sleep_fn(step)
                    remaining_sleep -= step
                    if self._child is not None and self._child.poll() is not None:
                        break

            # Distinguish explicit `t3-watchdog stop` from unexpected external SIGTERM/SIGINT
            intentional_stop = stop_marker.is_file()
            if intentional_stop:
                try:
                    stop_marker.unlink()
                except OSError:
                    pass

            if not intentional_stop and self._stop_signal is not None:
                sig_num = int(self._stop_signal)
                self._state["termination_signal"] = sig_num
                now = self.monotonic_fn()
                ev = WatchEvent(
                    event_type="watchdog_terminated",
                    severity="error",
                    terminal=True,
                    reason=(
                        f"Watchdog received unexpected signal {sig_num} without 't3-watchdog stop' "
                        "(possible systemd/session cgroup reaper or host preemption)."
                    ),
                )
                wakes_sent = int(self._state.get("wakes_sent", 0))
                if wakes_sent < self.config.max_wakes and (
                    self.credentials.url or self.config.on_event_cmd
                ):
                    self._event_seq += 1
                    event_id = (
                        f"{self.config.run_id}:{ev.event_type}:{self._event_seq}:{uuid.uuid4().hex[:8]}"
                    )
                    payload = self._build_payload(ev, event_id, now - start_monotonic)
                    delivery_record: dict[str, Any] = {
                        "timestamp": utc_now_iso(),
                        "event_id": event_id,
                        "event_type": ev.event_type,
                        "severity": ev.severity,
                        "reason": payload["reason"],
                        "termination_signal": sig_num,
                    }
                    webhook_ok = False
                    if self.credentials.url:
                        res = send_webhook_once(
                            self.credentials,
                            payload,
                            timeout_seconds=min(3.0, self.config.webhook_timeout_seconds),
                        )
                        webhook_ok = res.ok
                        delivery_record["webhook"] = {
                            "ok": res.ok,
                            "status_code": res.status_code,
                            "attempts": res.attempts,
                            "error": res.error,
                        }
                    local_ok = False
                    if self.config.on_event_cmd:
                        local_ok, hook_out = run_local_event_hook(self.config.on_event_cmd, payload)
                        delivery_record["local_hook"] = {"ok": local_ok, "output_preview": hook_out}
                    self._state["events"].append(delivery_record)
                    if webhook_ok or local_ok:
                        self._state["wakes_sent"] = wakes_sent + 1
                self._state["status"] = "terminated_externally"
                self.state_store.save(self._state)
                return self._state

            # Stopped cleanly by explicit request
            self._state["status"] = "stopped"
            self.state_store.save(self._state)
            return self._state
        finally:
            self._close_child_log()

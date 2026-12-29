"""Cross-platform process inspection, PID-reuse guards, and detached spawning."""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import signal
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


@dataclass(frozen=True)
class ProcessStatus:
    alive: bool
    start_id: str | None = None


@dataclass(frozen=True)
class DetachedSpawnResult:
    pid: int
    isolation_mode: str  # "windows_detached" | "systemd_user_scope" | "setsid"
    systemd_unit: str | None = None
    fallback_reason: str | None = None


if sys.platform == "win32":
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _PROCESS_TERMINATE = 0x0001
    _STILL_ACTIVE = 259
    _ERROR_ACCESS_DENIED = 5

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    _kernel32.OpenProcess.restype = ctypes.c_void_p
    _kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    _kernel32.GetExitCodeProcess.restype = ctypes.c_int
    _kernel32.GetProcessTimes.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
    ]
    _kernel32.GetProcessTimes.restype = ctypes.c_int
    _kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _kernel32.TerminateProcess.restype = ctypes.c_int
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _kernel32.CloseHandle.restype = ctypes.c_int


def get_process_status(pid: int) -> ProcessStatus:
    """Return whether a PID is alive plus an immutable start-time identifier when available."""
    if pid <= 0:
        return ProcessStatus(alive=False, start_id=None)

    if sys.platform == "win32":
        handle = _kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
        if not handle:
            err = ctypes.get_last_error()
            if err == _ERROR_ACCESS_DENIED:
                return ProcessStatus(alive=True, start_id=None)
            return ProcessStatus(alive=False, start_id=None)
        try:
            exit_code = ctypes.c_uint32(0)
            if not _kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return ProcessStatus(alive=False, start_id=None)
            if exit_code.value != _STILL_ACTIVE:
                return ProcessStatus(alive=False, start_id=None)

            creation = _FILETIME()
            exited = _FILETIME()
            kernel = _FILETIME()
            user = _FILETIME()
            start_id: str | None = None
            if _kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exited),
                ctypes.byref(kernel),
                ctypes.byref(user),
            ):
                ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
                start_id = str(ticks)
            return ProcessStatus(alive=True, start_id=start_id)
        finally:
            _kernel32.CloseHandle(handle)

    # POSIX: prefer /proc/<pid>/stat on Linux to reject zombies and detect PID reuse
    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.is_file():
        try:
            text = proc_stat.read_text(encoding="utf-8", errors="replace")
            closing = text.rfind(")")
            if closing != -1:
                fields = text[closing + 2 :].split()
                if len(fields) >= 20:
                    if fields[0] == "Z":
                        return ProcessStatus(alive=False, start_id=None)
                    return ProcessStatus(alive=True, start_id=fields[19])
        except OSError:
            return ProcessStatus(alive=False, start_id=None)

    # Generic POSIX fallback (e.g., macOS)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return ProcessStatus(alive=False, start_id=None)
    except PermissionError:
        return ProcessStatus(alive=True, start_id=None)
    return ProcessStatus(alive=True, start_id=None)


def is_same_process_alive(pid: int, expected_start_id: str | None) -> bool:
    """Return True only if PID is alive and matches expected_start_id (guards PID reuse)."""
    status = get_process_status(pid)
    if not status.alive:
        return False
    if expected_start_id and status.start_id and status.start_id != expected_start_id:
        return False
    return True


def terminate_process(pid: int, expected_start_id: str | None = None) -> bool:
    """Terminate a process safely after checking PID identity. Returns True if signaled."""
    if not is_same_process_alive(pid, expected_start_id):
        return False

    if sys.platform == "win32":
        handle = _kernel32.OpenProcess(_PROCESS_TERMINATE, 0, int(pid))
        if not handle:
            return False
        try:
            return bool(_kernel32.TerminateProcess(handle, 1))
        finally:
            _kernel32.CloseHandle(handle)

    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except OSError:
        return False


def read_process_cgroup(pid: int) -> str | None:
    """Return the Linux cgroup path for PID (unified v2 preferred), or None when unavailable."""
    if not sys.platform.startswith("linux") or pid <= 0:
        return None
    cgroup_file = Path(f"/proc/{pid}/cgroup")
    if not cgroup_file.is_file():
        return None
    try:
        lines = [line.strip() for line in cgroup_file.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    except OSError:
        return None
    if not lines:
        return None
    for line in lines:
        if line.startswith("0::"):
            return line[3:] or "/"
    # Fallback for cgroup v1 hierarchies
    return ";".join(lines)


def build_systemd_unit_name(unit_hint: str | None = None) -> str:
    """Build a valid, unique systemd transient scope unit name."""
    raw = (unit_hint or "run").strip()
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-.")
    if not safe:
        safe = "run"
    safe = safe[:40].rstrip("-.") or "run"
    suffix = uuid.uuid4().hex[:8]
    return f"t3-watchdog-{safe}-{suffix}.scope"


def probe_systemd_user_scope(
    *,
    env: dict[str, str] | None = None,
    timeout: float = 3.0,
) -> tuple[bool, str | None]:
    """Check whether `systemd-run --user --scope` can create an isolated cgroup right now."""
    if not sys.platform.startswith("linux"):
        return False, "not_linux"
    systemd_run = shutil.which("systemd-run")
    if not systemd_run:
        return False, "systemd_run_not_found"
    true_bin = shutil.which("true")
    probe_target = [true_bin] if true_bin else [sys.executable, "-c", "pass"]
    cmd = [
        systemd_run,
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "--property=KillMode=process",
        "--",
        *probe_target,
    ]
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"systemd_probe_error: {exc}"
    if res.returncode == 0:
        return True, None
    detail = (res.stderr or "").strip().splitlines()
    snippet = detail[-1][:160] if detail else f"exit_code={res.returncode}"
    return False, f"systemd_user_unavailable: {snippet}"


def spawn_detached_info(
    argv: Sequence[str],
    *,
    cwd: str | Path | None = None,
    log_path: str | Path | None = None,
    env: dict[str, str] | None = None,
    isolation: str = "auto",
    unit_hint: str | None = None,
) -> DetachedSpawnResult:
    """Spawn a detached background process, using a transient systemd user scope on Linux when available.

    On Linux systems running inside transient session scopes (such as T3 Code's `t3code-codex-*.scope`),
    plain `setsid()` does not escape the parent cgroup and background processes get reaped with SIGTERM
    shortly after the turn exits. Launching via `systemd-run --user --scope --collect --property=KillMode=process`
    moves the watchdog and its wrapped experiment into an independent cgroup while preserving environment
    variables and open log descriptors without exposing secrets on the command line.
    """
    if isolation not in ("auto", "systemd", "none"):
        raise ValueError(f"Unsupported isolation mode: {isolation!r} (expected 'auto', 'systemd', or 'none')")

    stdout_target: int | object = subprocess.DEVNULL
    log_handle = None
    if log_path is not None:
        lp = Path(log_path).expanduser().resolve()
        lp.parent.mkdir(parents=True, exist_ok=True)
        log_handle = open(lp, "ab")
        stdout_target = log_handle

    spawn_argv = list(argv)
    isolation_mode = "setsid"
    systemd_unit: str | None = None
    fallback_reason: str | None = None

    kwargs: dict[str, object] = {
        "cwd": str(cwd) if cwd else None,
        "stdin": subprocess.DEVNULL,
        "stdout": stdout_target,
        "stderr": subprocess.STDOUT if log_handle is not None else subprocess.DEVNULL,
        "close_fds": True,
        "env": env,
    }

    if sys.platform == "win32":
        if isolation == "systemd":
            if log_handle is not None:
                log_handle.close()
            raise RuntimeError("Requested isolation='systemd' is only supported on Linux.")
        creationflags = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        kwargs["creationflags"] = creationflags
        isolation_mode = "windows_detached"
    else:
        kwargs["start_new_session"] = True
        if isolation in ("auto", "systemd"):
            if sys.platform.startswith("linux"):
                ok, reason = probe_systemd_user_scope(env=env)
                if ok:
                    systemd_run = shutil.which("systemd-run")
                    if systemd_run:
                        systemd_unit = build_systemd_unit_name(unit_hint)
                        spawn_argv = [
                            systemd_run,
                            "--user",
                            "--scope",
                            "--quiet",
                            "--collect",
                            "--unit",
                            systemd_unit,
                            "--property=KillMode=process",
                            "--",
                            *spawn_argv,
                        ]
                        isolation_mode = "systemd_user_scope"
                    else:
                        fallback_reason = "systemd_run_not_found"
                else:
                    fallback_reason = reason
                if isolation == "systemd" and isolation_mode != "systemd_user_scope":
                    if log_handle is not None:
                        log_handle.close()
                    raise RuntimeError(
                        f"Requested isolation='systemd' failed: {fallback_reason or 'unavailable'}"
                    )
            elif isolation == "systemd":
                if log_handle is not None:
                    log_handle.close()
                raise RuntimeError("Requested isolation='systemd' is only supported on Linux.")

    try:
        proc = subprocess.Popen(spawn_argv, **kwargs)  # type: ignore[arg-type]
        return DetachedSpawnResult(
            pid=int(proc.pid),
            isolation_mode=isolation_mode,
            systemd_unit=systemd_unit,
            fallback_reason=fallback_reason,
        )
    finally:
        if log_handle is not None:
            log_handle.close()


def spawn_detached(
    argv: Sequence[str],
    *,
    cwd: str | Path | None = None,
    log_path: str | Path | None = None,
    env: dict[str, str] | None = None,
    isolation: str = "auto",
    unit_hint: str | None = None,
) -> int:
    """Spawn a detached background process that survives the parent shell exiting."""
    return spawn_detached_info(
        argv,
        cwd=cwd,
        log_path=log_path,
        env=env,
        isolation=isolation,
        unit_hint=unit_hint,
    ).pid

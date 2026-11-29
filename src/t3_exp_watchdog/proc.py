"""Cross-platform process inspection, PID-reuse guards, and detached spawning."""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


@dataclass(frozen=True)
class ProcessStatus:
    alive: bool
    start_id: str | None = None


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


def spawn_detached(
    argv: Sequence[str],
    *,
    cwd: str | Path | None = None,
    log_path: str | Path | None = None,
    env: dict[str, str] | None = None,
) -> int:
    """Spawn a detached background process that survives the parent shell exiting."""
    stdout_target: int | object = subprocess.DEVNULL
    log_handle = None
    if log_path is not None:
        lp = Path(log_path).expanduser().resolve()
        lp.parent.mkdir(parents=True, exist_ok=True)
        log_handle = open(lp, "ab")
        stdout_target = log_handle

    kwargs: dict[str, object] = {
        "cwd": str(cwd) if cwd else None,
        "stdin": subprocess.DEVNULL,
        "stdout": stdout_target,
        "stderr": subprocess.STDOUT if log_handle is not None else subprocess.DEVNULL,
        "close_fds": True,
        "env": env,
    }
    if sys.platform == "win32":
        creationflags = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
        kwargs["creationflags"] = creationflags
    else:
        kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(list(argv), **kwargs)  # type: ignore[arg-type]
        return int(proc.pid)
    finally:
        if log_handle is not None:
            log_handle.close()

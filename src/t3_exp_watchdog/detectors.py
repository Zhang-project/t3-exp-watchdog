"""Experiment health detectors: log scanning, stall detection, sentinel files, GPU idle, and host/tree resources."""

from __future__ import annotations

import ctypes
import glob
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence


def read_log_tail(
    path: str | Path | None,
    *,
    max_lines: int = 40,
    max_chars: int = 4000,
    max_bytes: int = 65536,
) -> str:
    """Efficiently read the tail of a log file without loading large files into RAM."""
    if not path:
        return ""
    p = Path(path).expanduser()
    if not p.is_file():
        return ""
    try:
        size = p.stat().st_size
        with open(p, "rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
            raw = fh.read()
    except OSError:
        return ""

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    joined = "\n".join(lines)
    if len(joined) > max_chars:
        joined = "...(truncated)\n" + joined[-(max_chars - 15) :]
    return joined


def find_matching_files(patterns: Sequence[str]) -> list[str]:
    """Resolve exact file paths or glob patterns into existing file paths."""
    matched: list[str] = []
    seen: set[str] = set()
    for raw in patterns:
        if not raw:
            continue
        expanded = os.path.expanduser(raw)
        if any(ch in expanded for ch in "*?[]"):
            candidates = sorted(glob.glob(expanded))
        else:
            candidates = [expanded] if Path(expanded).exists() else []
        for item in candidates:
            p = Path(item)
            if p.exists():
                resolved = str(p.resolve())
                if resolved not in seen:
                    seen.add(resolved)
                    matched.append(resolved)
    return matched


class IncrementalLogScanner:
    """Reads only newly appended log bytes and scans for compiled error patterns."""

    def __init__(
        self,
        log_path: str | Path | None,
        patterns: Sequence[str],
        *,
        max_chunk_bytes: int = 512 * 1024,
    ) -> None:
        self.log_path = Path(log_path).expanduser() if log_path else None
        self.compiled: list[re.Pattern[str]] = [
            re.compile(pat, re.IGNORECASE) for pat in patterns if pat
        ]
        self.max_chunk_bytes = max_chunk_bytes
        self.offset = 0
        self._carry = ""

    def skip_existing(self) -> None:
        """Start scanning from current EOF (useful when attaching to an old log)."""
        if self.log_path and self.log_path.is_file():
            try:
                self.offset = self.log_path.stat().st_size
            except OSError:
                self.offset = 0

    def scan_new_lines(self) -> list[tuple[str, str]]:
        """Return list of (pattern, matched_line) for newly appended lines."""
        if not self.log_path or not self.compiled or not self.log_path.is_file():
            return []
        try:
            size = self.log_path.stat().st_size
            if size < self.offset:
                # Log file was truncated or rotated
                self.offset = 0
                self._carry = ""
            if size == self.offset:
                return []
            with open(self.log_path, "rb") as fh:
                fh.seek(self.offset)
                chunk = fh.read(self.max_chunk_bytes)
                self.offset += len(chunk)
        except OSError:
            return []

        text = self._carry + chunk.decode("utf-8", errors="replace")
        lines = text.splitlines(keepends=False)
        if not text.endswith(("\n", "\r")):
            self._carry = lines.pop() if lines else text
        else:
            self._carry = ""

        hits: list[tuple[str, str]] = []
        for line in lines:
            for pat in self.compiled:
                if pat.search(line):
                    hits.append((pat.pattern, line.strip()[:300]))
                    break
        return hits


class PathActivityTracker:
    """Tracks file/directory modification activity to detect stalled/hung runs."""

    def __init__(self, paths: Sequence[str | Path], start_monotonic: float) -> None:
        self.paths = [Path(p).expanduser() for p in paths if p]
        self._last_signature: dict[str, tuple[int, int]] = {}
        self.last_activity_monotonic = start_monotonic
        self.saw_any_activity = False
        # Capture baseline snapshot
        self._snapshot(update_activity=False, now_monotonic=start_monotonic)

    def _stat_path(self, path: Path) -> tuple[int, int] | None:
        if not path.exists():
            return None
        try:
            if path.is_file():
                st = path.stat()
                return (st.st_size, st.st_mtime_ns)
            if path.is_dir():
                total_size = 0
                max_mtime = path.stat().st_mtime_ns
                count = 0
                for entry in os.scandir(path):
                    count += 1
                    if count > 2000:
                        break
                    try:
                        est = entry.stat()
                    except OSError:
                        continue
                    total_size += est.st_size
                    if est.st_mtime_ns > max_mtime:
                        max_mtime = est.st_mtime_ns
                return (total_size + count, max_mtime)
        except OSError:
            return None
        return None

    def _snapshot(self, *, update_activity: bool, now_monotonic: float) -> bool:
        changed = False
        for p in self.paths:
            key = str(p)
            sig = self._stat_path(p)
            if sig is None:
                continue
            prev = self._last_signature.get(key)
            if prev is None:
                self._last_signature[key] = sig
                if update_activity:
                    changed = True
            elif sig != prev:
                self._last_signature[key] = sig
                changed = True
        if changed and update_activity:
            self.last_activity_monotonic = now_monotonic
            self.saw_any_activity = True
        return changed

    def poll(self, now_monotonic: float) -> float:
        """Poll watched paths and return idle duration in seconds since last change."""
        self._snapshot(update_activity=True, now_monotonic=now_monotonic)
        return max(0.0, now_monotonic - self.last_activity_monotonic)


@dataclass(frozen=True)
class GpuReading:
    index: int
    utilization_percent: int
    memory_used_mb: int
    memory_total_mb: int


def query_gpu_readings(
    gpu_indices: Sequence[int] | None = None,
    *,
    timeout_seconds: float = 5.0,
) -> list[GpuReading] | None:
    """Query NVIDIA GPU utilization via nvidia-smi. Returns None if unavailable."""
    exe = shutil.which("nvidia-smi")
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [
                exe,
                "--query-gpu=index,utilization.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None

    selected = set(gpu_indices) if gpu_indices is not None else None
    readings: list[GpuReading] = []
    for raw_line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        parts = [p.strip() for p in raw_line.split(",")]
        if len(parts) < 4:
            continue
        try:
            idx = int(parts[0])
            util = int(float(parts[1]))
            mem_used = int(float(parts[2]))
            mem_total = int(float(parts[3]))
        except ValueError:
            continue
        if selected is not None and idx not in selected:
            continue
        readings.append(
            GpuReading(
                index=idx,
                utilization_percent=util,
                memory_used_mb=mem_used,
                memory_total_mb=mem_total,
            )
        )
    return readings if readings else None


@dataclass(frozen=True)
class SystemReading:
    """Snapshot of host RAM/CPU health and target process-tree threads/RSS."""

    host_mem_total_mb: float | None = None
    host_mem_used_mb: float | None = None
    host_mem_avail_mb: float | None = None
    host_mem_percent: float | None = None
    host_cpu_percent: float | None = None
    host_load1: float | None = None
    cpu_count: int | None = None
    target_tree_pids: int | None = None
    target_tree_threads: int | None = None
    target_tree_rss_mb: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host_mem_total_gib": (
                round(self.host_mem_total_mb / 1024.0, 2)
                if self.host_mem_total_mb is not None
                else None
            ),
            "host_mem_used_gib": (
                round(self.host_mem_used_mb / 1024.0, 2)
                if self.host_mem_used_mb is not None
                else None
            ),
            "host_mem_avail_gib": (
                round(self.host_mem_avail_mb / 1024.0, 2)
                if self.host_mem_avail_mb is not None
                else None
            ),
            "host_mem_percent": (
                round(self.host_mem_percent, 1) if self.host_mem_percent is not None else None
            ),
            "host_cpu_percent": (
                round(self.host_cpu_percent, 1) if self.host_cpu_percent is not None else None
            ),
            "host_load1": round(self.host_load1, 2) if self.host_load1 is not None else None,
            "cpu_count": self.cpu_count,
            "target_tree_pids": self.target_tree_pids,
            "target_tree_threads": self.target_tree_threads,
            "target_tree_rss_gib": (
                round(self.target_tree_rss_mb / 1024.0, 2)
                if self.target_tree_rss_mb is not None
                else None
            ),
        }


def _read_linux_meminfo() -> tuple[float, float, float, float] | None:
    """Return (total_mb, used_mb, avail_mb, used_percent) from /proc/meminfo."""
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return None
    vals: dict[str, int] = {}
    try:
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) != 2:
                continue
            key = parts[0].strip()
            fields = parts[1].strip().split()
            if not fields:
                continue
            try:
                vals[key] = int(fields[0])
            except ValueError:
                continue
    except OSError:
        return None
    total_kb = vals.get("MemTotal")
    if not total_kb or total_kb <= 0:
        return None
    if "MemAvailable" in vals:
        avail_kb = vals["MemAvailable"]
    else:
        avail_kb = vals.get("MemFree", 0) + vals.get("Buffers", 0) + vals.get("Cached", 0)
    avail_kb = max(0, min(total_kb, avail_kb))
    used_kb = max(0, total_kb - avail_kb)
    total_mb = total_kb / 1024.0
    used_mb = used_kb / 1024.0
    avail_mb = avail_kb / 1024.0
    pct = (used_kb / total_kb) * 100.0
    return total_mb, used_mb, avail_mb, pct


def _read_linux_cpu_ticks() -> tuple[int, int] | None:
    """Return (idle_ticks, total_ticks) from /proc/stat."""
    stat_file = Path("/proc/stat")
    if not stat_file.is_file():
        return None
    try:
        first = stat_file.read_text(encoding="utf-8", errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return None
    parts = first.split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    try:
        nums = [int(x) for x in parts[1:]]
    except ValueError:
        return None
    idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
    total = sum(nums)
    return idle, total


def _read_linux_process_tree(root_pid: int) -> tuple[int, int, float] | None:
    """Return (pid_count, total_threads, total_rss_mb) for root_pid and all descendants."""
    if root_pid <= 0:
        return None
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return None

    children_by_ppid: dict[int, list[int]] = {}
    root_seen = False
    try:
        entries = list(os.scandir(proc_root))
    except OSError:
        return None

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            text = (proc_root / entry.name / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        closing = text.rfind(")")
        if closing == -1:
            continue
        fields = text[closing + 2 :].split()
        if len(fields) < 2:
            continue
        if fields[0] == "Z":
            continue
        try:
            ppid = int(fields[1])
        except ValueError:
            continue
        if pid == root_pid:
            root_seen = True
        children_by_ppid.setdefault(ppid, []).append(pid)

    if not root_seen:
        return None

    tree_pids: list[int] = []
    stack = [root_pid]
    visited: set[int] = set()
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        tree_pids.append(cur)
        for child in children_by_ppid.get(cur, ()):
            if child not in visited:
                stack.append(child)

    total_threads = 0
    total_rss_kb = 0
    alive_count = 0
    for pid in tree_pids:
        status_path = proc_root / str(pid) / "status"
        try:
            text = status_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        alive_count += 1
        threads_val = 1
        for line in text.splitlines():
            if line.startswith("Threads:"):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        threads_val = int(parts[1])
                    except ValueError:
                        pass
            elif line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        total_rss_kb += int(parts[1])
                    except ValueError:
                        pass
        total_threads += max(1, threads_val)

    if alive_count == 0:
        return None
    return alive_count, total_threads, total_rss_kb / 1024.0


if sys.platform == "win32":

    class _MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_uint32),
            ("dwMemoryLoad", ctypes.c_uint32),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("ullAvailExtendedVirtual", ctypes.c_uint64),
        ]

    class _WIN_FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_uint32),
            ("cntUsage", ctypes.c_uint32),
            ("th32ProcessID", ctypes.c_uint32),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", ctypes.c_uint32),
            ("cntThreads", ctypes.c_uint32),
            ("th32ParentProcessID", ctypes.c_uint32),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_uint32),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    _win_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _win_k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MEMORYSTATUSEX)]
    _win_k32.GlobalMemoryStatusEx.restype = ctypes.c_int
    _win_k32.GetSystemTimes.argtypes = [
        ctypes.POINTER(_WIN_FILETIME),
        ctypes.POINTER(_WIN_FILETIME),
        ctypes.POINTER(_WIN_FILETIME),
    ]
    _win_k32.GetSystemTimes.restype = ctypes.c_int
    _win_k32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    _win_k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    _win_k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    _win_k32.Process32FirstW.restype = ctypes.c_int
    _win_k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    _win_k32.Process32NextW.restype = ctypes.c_int
    _win_k32.CloseHandle.argtypes = [ctypes.c_void_p]
    _win_k32.CloseHandle.restype = ctypes.c_int


def _read_windows_memory() -> tuple[float, float, float, float] | None:
    if sys.platform != "win32":
        return None
    st = _MEMORYSTATUSEX()
    st.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
    if not _win_k32.GlobalMemoryStatusEx(ctypes.byref(st)):
        return None
    total = float(st.ullTotalPhys)
    avail = float(st.ullAvailPhys)
    if total <= 0:
        return None
    used = max(0.0, total - avail)
    return (
        total / (1024.0 * 1024.0),
        used / (1024.0 * 1024.0),
        avail / (1024.0 * 1024.0),
        (used / total) * 100.0,
    )


def _read_windows_cpu_ticks() -> tuple[int, int] | None:
    if sys.platform != "win32":
        return None
    idle = _WIN_FILETIME()
    kernel = _WIN_FILETIME()
    user = _WIN_FILETIME()
    if not _win_k32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
        return None
    idle_t = (idle.dwHighDateTime << 32) | idle.dwLowDateTime
    kernel_t = (kernel.dwHighDateTime << 32) | kernel.dwLowDateTime
    user_t = (user.dwHighDateTime << 32) | user.dwLowDateTime
    # On Windows, kernel_t already includes idle_t.
    return idle_t, kernel_t + user_t


def _read_windows_process_tree(root_pid: int) -> tuple[int, int, float | None] | None:
    if sys.platform != "win32" or root_pid <= 0:
        return None
    snap = _win_k32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return None
    children_by_ppid: dict[int, list[int]] = {}
    threads_by_pid: dict[int, int] = {}
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _win_k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            ppid = int(entry.th32ParentProcessID)
            threads_by_pid[pid] = int(entry.cntThreads)
            children_by_ppid.setdefault(ppid, []).append(pid)
            ok = _win_k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _win_k32.CloseHandle(snap)

    if root_pid not in threads_by_pid:
        return None

    stack = [root_pid]
    visited: set[int] = set()
    total_threads = 0
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        total_threads += max(1, threads_by_pid.get(cur, 1))
        for child in children_by_ppid.get(cur, ()):
            if child not in visited:
                stack.append(child)
    return len(visited), total_threads, None


class SystemResourceSampler:
    """Zero-dependency stateful host RAM/CPU and target process-tree resource sampler."""

    def __init__(self) -> None:
        self._prev_cpu: tuple[int, int] | None = None

    def _sample_cpu_percent(self) -> float | None:
        ticks = (
            _read_linux_cpu_ticks()
            if sys.platform.startswith("linux")
            else (_read_windows_cpu_ticks() if sys.platform == "win32" else None)
        )
        if ticks is None:
            return None
        prev = self._prev_cpu
        self._prev_cpu = ticks
        if prev is None:
            return None
        d_idle = ticks[0] - prev[0]
        d_total = ticks[1] - prev[1]
        if d_total <= 0:
            return None
        busy = max(0.0, min(float(d_total), float(d_total - d_idle)))
        return (busy / float(d_total)) * 100.0

    def sample(self, target_pid: int | None = None) -> SystemReading | None:
        mem = (
            _read_linux_meminfo()
            if sys.platform.startswith("linux")
            else (_read_windows_memory() if sys.platform == "win32" else None)
        )
        cpu_pct = self._sample_cpu_percent()
        load1: float | None = None
        if hasattr(os, "getloadavg"):
            try:
                load1 = float(os.getloadavg()[0])
            except OSError:
                load1 = None
        tree: tuple[int, int, float | None] | None = None
        if target_pid is not None and target_pid > 0:
            if sys.platform.startswith("linux"):
                tree = _read_linux_process_tree(target_pid)
            elif sys.platform == "win32":
                tree = _read_windows_process_tree(target_pid)

        if mem is None and cpu_pct is None and load1 is None and tree is None:
            return None

        return SystemReading(
            host_mem_total_mb=mem[0] if mem else None,
            host_mem_used_mb=mem[1] if mem else None,
            host_mem_avail_mb=mem[2] if mem else None,
            host_mem_percent=mem[3] if mem else None,
            host_cpu_percent=cpu_pct,
            host_load1=load1,
            cpu_count=os.cpu_count(),
            target_tree_pids=tree[0] if tree else None,
            target_tree_threads=tree[1] if tree else None,
            target_tree_rss_mb=tree[2] if tree else None,
        )

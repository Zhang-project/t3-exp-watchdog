"""Experiment health detectors: log scanning, stall detection, sentinel files, and GPU idle."""

from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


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

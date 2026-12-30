"""Unit tests for host RAM/CPU/thread resource guards, env thread caps, and Linux cgroup fencing."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from t3_exp_watchdog.cli import _build_watch_config, build_parser
from t3_exp_watchdog.config import WatchConfig, WebhookCredentials
from t3_exp_watchdog.detectors import SystemReading, SystemResourceSampler
from t3_exp_watchdog.monitor import ExperimentWatchdog
from t3_exp_watchdog.proc import build_target_scope_command


class _CaptureServer:
    def __init__(self) -> None:
        self.events: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                outer.events.append(json.loads(raw.decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _CaptureServer:
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"


class TestResourceGuard(unittest.TestCase):
    def test_live_system_resource_sampler_returns_memory_and_threads(self) -> None:
        sampler = SystemResourceSampler()
        r1 = sampler.sample(os.getpid())
        r2 = sampler.sample(os.getpid())
        self.assertIsNotNone(r1)
        self.assertIsNotNone(r2)
        assert r2 is not None
        self.assertIsNotNone(r2.host_mem_total_mb)
        self.assertGreater(r2.host_mem_total_mb or 0.0, 128.0)
        self.assertIsNotNone(r2.host_mem_percent)
        self.assertIsNotNone(r2.target_tree_threads)
        self.assertGreaterEqual(r2.target_tree_threads or 0, 1)

    def test_cli_parses_all_resource_guard_and_cgroup_flags(self) -> None:
        parser = build_parser()
        help_text = parser.format_help()
        self.assertIn("t3-watchdog", help_text)
        args = parser.parse_args(
            [
                "start",
                "--run-id",
                "guard-test",
                "--resource-poll-seconds",
                "5",
                "--max-ram-percent",
                "80",
                "--min-ram-avail-gib",
                "12",
                "--kill-ram-percent",
                "88",
                "--kill-min-ram-avail-gib",
                "8",
                "--max-cpu-percent",
                "92",
                "--cpu-high-minutes",
                "3",
                "--kill-cpu-minutes",
                "15",
                "--max-threads",
                "192",
                "--kill-threads",
                "300",
                "--thread-limit",
                "6",
                "--target-memory-high",
                "44G",
                "--target-memory-max",
                "50G",
                "--target-memory-swap-max",
                "2G",
                "--target-cpu-quota",
                "1400%",
                "--target-tasks-max",
                "256",
                "--",
                sys.executable,
                "-c",
                "print(1)",
            ]
        )
        cfg = _build_watch_config(args)
        self.assertTrue(cfg.has_resource_guards())
        self.assertTrue(cfg.has_target_cgroup_limits())
        self.assertEqual(cfg.thread_limit, 6)
        self.assertEqual(cfg.target_memory_max, "50G")
        self.assertEqual(cfg.target_cpu_quota, "1400%")
        self.assertEqual(cfg.target_tasks_max, 256)
        roundtrip = WatchConfig.from_dict(cfg.to_public_dict())
        self.assertEqual(roundtrip.kill_min_ram_avail_gib, 8.0)
        self.assertEqual(roundtrip.kill_threads, 300)
        self.assertEqual(roundtrip.target_memory_swap_max, "2G")

    def test_build_target_scope_command_on_linux(self) -> None:
        with (
            mock.patch("t3_exp_watchdog.proc.sys.platform", "linux"),
            mock.patch("t3_exp_watchdog.proc.probe_systemd_user_scope", return_value=(True, None)),
            mock.patch("t3_exp_watchdog.proc.shutil.which", return_value="/usr/bin/systemd-run"),
        ):
            argv, unit, fallback = build_target_scope_command(
                ["python", "-u", "train.py"],
                unit_hint="exp2167",
                memory_high="44G",
                memory_max="50G",
                memory_swap_max="2G",
                cpu_quota="1400%",
                tasks_max=256,
            )
        self.assertIsNone(fallback)
        self.assertIsNotNone(unit)
        assert unit is not None
        self.assertTrue(unit.startswith("t3-watchdog-exp-exp2167-"))
        self.assertIn("--property=OOMPolicy=kill", argv)
        self.assertIn("--property=MemoryHigh=44G", argv)
        self.assertIn("--property=MemoryMax=50G", argv)
        self.assertIn("--property=MemorySwapMax=2G", argv)
        self.assertIn("--property=CPUQuota=1400%", argv)
        self.assertIn("--property=TasksMax=256", argv)
        self.assertEqual(argv[-4:], ["--", "python", "-u", "train.py"])

    def test_thread_limit_env_injected_into_wrapped_child(self) -> None:
        with tempfile.TemporaryDirectory() as td, _CaptureServer() as srv:
            out_file = Path(td) / "env.json"
            state_file = Path(td) / "state.json"
            script = (
                "import json, os, pathlib; "
                "keys=['OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS']; "
                f"pathlib.Path({str(out_file)!r}).write_text(json.dumps({{k: os.environ.get(k) for k in keys}}))"
            )
            cfg = WatchConfig(
                run_id="env-cap",
                command=[sys.executable, "-c", script],
                state_file=str(state_file),
                poll_seconds=0.1,
                thread_limit=4,
            )
            wd = ExperimentWatchdog(cfg, WebhookCredentials(url=srv.url))
            state = wd.run()
            self.assertEqual(state["status"], "dispatched")
            captured = json.loads(out_file.read_text(encoding="utf-8"))
            for val in captured.values():
                self.assertEqual(val, "4")

    def test_hard_ram_kill_terminates_wrapped_child_and_wakes_webhook(self) -> None:
        with tempfile.TemporaryDirectory() as td, _CaptureServer() as srv:
            state_file = Path(td) / "state.json"
            cfg = WatchConfig(
                run_id="ram-kill",
                command=[sys.executable, "-c", "import time; time.sleep(60)"],
                state_file=str(state_file),
                poll_seconds=0.2,
                resource_poll_seconds=0.1,
                kill_sustain_seconds=0.0,
                kill_min_ram_avail_gib=8.0,
            )
            fake_reading = SystemReading(
                host_mem_total_mb=65536.0,
                host_mem_used_mb=59392.0,
                host_mem_avail_mb=6144.0,  # 6.0 GiB <= 8.0 GiB floor
                host_mem_percent=90.6,
                host_cpu_percent=55.0,
                target_tree_pids=2,
                target_tree_threads=12,
                target_tree_rss_mb=40960.0,
            )
            wd = ExperimentWatchdog(
                cfg,
                WebhookCredentials(url=srv.url),
                system_query_fn=lambda _pid: fake_reading,
            )
            state = wd.run()
            self.assertEqual(state["status"], "dispatched")
            self.assertEqual(len(srv.events), 1)
            ev = srv.events[0]
            self.assertEqual(ev["event_type"], "resource_guard_killed")
            self.assertTrue(ev["terminal"])
            self.assertEqual(ev["system_readings"]["host_mem_avail_gib"], 6.0)
            self.assertIn("host freeze/OOM", ev["reason"])

    def test_hard_thread_kill_terminates_wrapped_child_and_wakes_webhook(self) -> None:
        with tempfile.TemporaryDirectory() as td, _CaptureServer() as srv:
            state_file = Path(td) / "state.json"
            cfg = WatchConfig(
                run_id="thread-kill",
                command=[sys.executable, "-c", "import time; time.sleep(60)"],
                state_file=str(state_file),
                poll_seconds=0.2,
                resource_poll_seconds=0.1,
                kill_sustain_seconds=0.0,
                kill_threads=256,
            )
            fake_reading = SystemReading(
                host_mem_total_mb=65536.0,
                host_mem_used_mb=20480.0,
                host_mem_avail_mb=45056.0,
                host_mem_percent=31.2,
                host_cpu_percent=95.0,
                target_tree_pids=10,
                target_tree_threads=310,
                target_tree_rss_mb=12288.0,
            )
            wd = ExperimentWatchdog(
                cfg,
                WebhookCredentials(url=srv.url),
                system_query_fn=lambda _pid: fake_reading,
            )
            state = wd.run()
            self.assertEqual(state["status"], "dispatched")
            self.assertEqual(len(srv.events), 1)
            ev = srv.events[0]
            self.assertEqual(ev["event_type"], "resource_guard_killed")
            self.assertEqual(ev["system_readings"]["target_tree_threads"], 310)
            self.assertIn("thread explosion", ev["reason"])

    def test_cpu_high_warning_fires_and_stops_on_alert(self) -> None:
        with tempfile.TemporaryDirectory() as td, _CaptureServer() as srv:
            state_file = Path(td) / "state.json"
            now = [1000.0]

            def fake_mono() -> float:
                return now[0]

            def fake_sleep(sec: float) -> None:
                now[0] += max(sec, 60.0)

            cfg = WatchConfig(
                run_id="cpu-warn",
                state_file=str(state_file),
                log_file=str(Path(td) / "train.log"),
                poll_seconds=30.0,
                resource_poll_seconds=5.0,
                max_cpu_percent=90.0,
                cpu_high_minutes=2.0,
                stop_on_alert=True,
                stall_minutes=None,
            )
            fake_reading = SystemReading(
                host_mem_total_mb=65536.0,
                host_mem_used_mb=16384.0,
                host_mem_avail_mb=49152.0,
                host_mem_percent=25.0,
                host_cpu_percent=96.5,
                target_tree_pids=1,
                target_tree_threads=32,
            )
            wd = ExperimentWatchdog(
                cfg,
                WebhookCredentials(url=srv.url),
                sleep_fn=fake_sleep,
                monotonic_fn=fake_mono,
                system_query_fn=lambda _pid: fake_reading,
            )
            state = wd.run()
            self.assertEqual(state["status"], "dispatched")
            self.assertEqual(len(srv.events), 1)
            self.assertEqual(srv.events[0]["event_type"], "cpu_high")
            self.assertEqual(srv.events[0]["system_readings"]["host_cpu_percent"], 96.5)


if __name__ == "__main__":
    unittest.main()

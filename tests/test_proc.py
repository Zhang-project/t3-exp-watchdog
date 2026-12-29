from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from t3_exp_watchdog import proc as proc_mod
from t3_exp_watchdog.proc import (
    build_systemd_unit_name,
    get_process_status,
    is_same_process_alive,
    spawn_detached,
    spawn_detached_info,
    terminate_process,
)


class TestProc(unittest.TestCase):
    def test_current_process_is_alive_with_identity(self) -> None:
        pid = os.getpid()
        status = get_process_status(pid)
        self.assertTrue(status.alive)
        self.assertIsNotNone(status.start_id)
        self.assertTrue(is_same_process_alive(pid, status.start_id))
        self.assertFalse(is_same_process_alive(pid, "wrong-start-id"))

    def test_child_process_lifecycle_and_terminate(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            status = get_process_status(proc.pid)
            self.assertTrue(status.alive)
            self.assertTrue(is_same_process_alive(proc.pid, status.start_id))

            self.assertTrue(terminate_process(proc.pid, status.start_id))
            proc.wait(timeout=5)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and get_process_status(proc.pid).alive:
                time.sleep(0.05)
            self.assertFalse(get_process_status(proc.pid).alive)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_spawn_detached_writes_marker_and_exits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            marker = tmp_path / "detached_ok.txt"
            log_path = tmp_path / "detached.log"
            code = (
                f"from pathlib import Path; "
                f"Path({str(marker)!r}).write_text('ok', encoding='utf-8'); "
                f"print('hello detached')"
            )
            pid = spawn_detached([sys.executable, "-c", code], cwd=tmp_path, log_path=log_path)
            self.assertGreater(pid, 0)

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not marker.is_file():
                time.sleep(0.05)

            self.assertEqual(marker.read_text(encoding="utf-8"), "ok")
            # Wait briefly for detached child to flush and exit before temp dir cleanup
            deadline2 = time.monotonic() + 3.0
            while time.monotonic() < deadline2 and get_process_status(pid).alive:
                time.sleep(0.05)
            self.assertIn("hello detached", log_path.read_text(encoding="utf-8"))

    def test_build_systemd_unit_name_sanitizes_hint(self) -> None:
        unit = build_systemd_unit_name("2159/fit run:测试@01")
        self.assertTrue(unit.startswith("t3-watchdog-2159-fit-run-01-"))
        self.assertTrue(unit.endswith(".scope"))
        self.assertRegex(unit, r"^[A-Za-z0-9._-]+\.scope$")

    def test_linux_spawn_detached_uses_systemd_user_scope_when_available(self) -> None:
        captured: dict[str, object] = {}

        class _FakePopen:
            def __init__(self, argv: list[str], **kwargs: object) -> None:
                captured["argv"] = argv
                captured["kwargs"] = kwargs
                self.pid = 43210

        with (
            mock.patch.object(proc_mod.sys, "platform", "linux"),
            mock.patch.object(proc_mod, "probe_systemd_user_scope", return_value=(True, None)),
            mock.patch.object(proc_mod.shutil, "which", return_value="/usr/bin/systemd-run"),
            mock.patch.object(proc_mod.subprocess, "Popen", _FakePopen),
        ):
            res = spawn_detached_info(
                ["python3", "-m", "t3_exp_watchdog", "run"],
                isolation="auto",
                unit_hint="exp-2159",
            )

        self.assertEqual(res.pid, 43210)
        self.assertEqual(res.isolation_mode, "systemd_user_scope")
        self.assertIsNotNone(res.systemd_unit)
        self.assertTrue(str(res.systemd_unit).startswith("t3-watchdog-exp-2159-"))
        self.assertIsNone(res.fallback_reason)
        argv = captured["argv"]
        self.assertIsInstance(argv, list)
        assert isinstance(argv, list)
        self.assertEqual(argv[:6], ["/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--collect", "--unit"])
        self.assertIn("--property=KillMode=process", argv)
        self.assertEqual(argv[-5:], ["--", "python3", "-m", "t3_exp_watchdog", "run"])
        kwargs = captured["kwargs"]
        assert isinstance(kwargs, dict)
        self.assertTrue(kwargs.get("start_new_session"))

    def test_linux_spawn_detached_auto_falls_back_to_setsid_and_strict_raises(self) -> None:
        captured: dict[str, object] = {}

        class _FakePopen:
            def __init__(self, argv: list[str], **kwargs: object) -> None:
                captured["argv"] = argv
                captured["kwargs"] = kwargs
                self.pid = 54321

        with (
            mock.patch.object(proc_mod.sys, "platform", "linux"),
            mock.patch.object(
                proc_mod,
                "probe_systemd_user_scope",
                return_value=(False, "systemd_user_unavailable: Failed to connect to bus"),
            ),
            mock.patch.object(proc_mod.subprocess, "Popen", _FakePopen),
        ):
            res = spawn_detached_info(["python3", "-V"], isolation="auto", unit_hint="exp-fallback")
            self.assertEqual(res.pid, 54321)
            self.assertEqual(res.isolation_mode, "setsid")
            self.assertIsNone(res.systemd_unit)
            self.assertIn("systemd_user_unavailable", res.fallback_reason or "")
            self.assertEqual(captured["argv"], ["python3", "-V"])

            with self.assertRaises(RuntimeError):
                spawn_detached_info(["python3", "-V"], isolation="systemd", unit_hint="exp-strict")


if __name__ == "__main__":
    unittest.main()

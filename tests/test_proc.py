from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from t3_exp_watchdog.proc import (
    get_process_status,
    is_same_process_alive,
    spawn_detached,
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


if __name__ == "__main__":
    unittest.main()

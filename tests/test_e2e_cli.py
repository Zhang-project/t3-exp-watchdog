from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from t3_exp_watchdog.proc import get_process_status


class _WebhookCatcher:
    def __init__(self, secret: str) -> None:
        self.secret = secret
        self.events: list[dict[str, Any]] = []
        self.signature_ok: list[bool] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                got_sig = self.headers.get("x-hub-signature-256", "")
                exp_sig = "sha256=" + hmac.new(
                    parent.secret.encode("utf-8"), raw, hashlib.sha256
                ).hexdigest()
                with parent._lock:
                    parent.signature_ok.append(hmac.compare_digest(got_sig, exp_sig))
                    parent.events.append(json.loads(raw.decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}/v1/hooks/ep/hk/tok"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> _WebhookCatcher:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=3)

    def wait_for_events(self, count: int, timeout: float = 10.0) -> list[dict[str, Any]]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if len(self.events) >= count:
                    return list(self.events)
            time.sleep(0.05)
        with self._lock:
            return list(self.events)


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return subprocess.run(
        [sys.executable, "-m", "t3_exp_watchdog", *args],
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=20,
        check=False,
        env=env,
    )


def _wait_pid_exit(pid: int | None, timeout: float = 5.0) -> None:
    if not pid:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and get_process_status(pid).alive:
        time.sleep(0.05)


class TestE2ECli(unittest.TestCase):
    def test_e2e_detached_wrap_crash_wakes_webhook(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret = "e2e-crash-secret-01"
            creds_file = tmp_path / "creds.json"
            state_file = tmp_path / "crash.state.json"
            log_file = tmp_path / "crash.log"

            with _WebhookCatcher(secret) as catcher:
                init_res = _run_cli(
                    "init-webhook",
                    "--url",
                    catcher.url,
                    "--secret",
                    secret,
                    "--credentials-file",
                    str(creds_file),
                )
                self.assertEqual(init_res.returncode, 0, init_res.stderr)

                start_res = _run_cli(
                    "start",
                    "--run-id",
                    "e2e-crash",
                    "--credentials-file",
                    str(creds_file),
                    "--state-file",
                    str(state_file),
                    "--log-file",
                    str(log_file),
                    "--poll-seconds",
                    "0.1",
                    "--stall-minutes",
                    "0",
                    "--",
                    sys.executable,
                    "-c",
                    "import sys, time; print('starting batch'); sys.stdout.flush(); time.sleep(0.4); print('RuntimeError: CUDA out of memory'); sys.exit(2)",
                )
                self.assertEqual(start_res.returncode, 0, f"stdout={start_res.stdout}\nstderr={start_res.stderr}")
                receipt = json.loads(start_res.stdout)
                self.assertTrue(receipt["ok"])
                self.assertIn(receipt["isolation_mode"], ("windows_detached", "systemd_user_scope", "setsid"))

                events = catcher.wait_for_events(1, timeout=10.0)
                self.assertGreaterEqual(len(events), 1)
                self.assertTrue(all(catcher.signature_ok))
                event_types = {e["event_type"] for e in events}
                self.assertTrue("failed" in event_types or "error_pattern" in event_types)

                deadline = time.monotonic() + 5.0
                st: dict[str, Any] = {}
                while time.monotonic() < deadline:
                    st_res = _run_cli("status", str(state_file))
                    st = json.loads(st_res.stdout)
                    if st["status"] == "dispatched":
                        break
                    time.sleep(0.1)
                self.assertEqual(st["status"], "dispatched")
                _wait_pid_exit(receipt.get("watchdog_pid"))
                self.assertNotIn(secret, state_file.read_text(encoding="utf-8"))

    def test_e2e_detached_wrap_success_and_stall_and_stop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret = "e2e-ok-secret-02"
            creds_file = tmp_path / "creds.json"
            ok_state = tmp_path / "ok.state.json"
            ok_log = tmp_path / "ok.log"
            done_file = tmp_path / "DONE.json"

            with _WebhookCatcher(secret) as catcher:
                self.assertEqual(
                    _run_cli(
                        "init-webhook",
                        "--url",
                        catcher.url,
                        "--secret",
                        secret,
                        "--credentials-file",
                        str(creds_file),
                    ).returncode,
                    0,
                )

                # 1. Test normal completion with done_file
                res_ok = _run_cli(
                    "start",
                    "--run-id",
                    "e2e-ok",
                    "--credentials-file",
                    str(creds_file),
                    "--state-file",
                    str(ok_state),
                    "--log-file",
                    str(ok_log),
                    "--done-file",
                    str(done_file),
                    "--poll-seconds",
                    "0.1",
                    "--",
                    sys.executable,
                    "-c",
                    f"from pathlib import Path; import time; time.sleep(0.3); Path({str(done_file)!r}).write_text('{{}}'); print('all done')",
                )
                self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
                ok_receipt = json.loads(res_ok.stdout)
                events = catcher.wait_for_events(1, timeout=10.0)
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["event_type"], "completed")
                self.assertEqual(events[0]["exit_code"], 0)
                self.assertTrue(all(catcher.signature_ok))
                _wait_pid_exit(ok_receipt.get("watchdog_pid"))

                # 2. Test stall detection on a hung process + verify `stop` leaves experiment untouched
                hang_state = tmp_path / "hang.state.json"
                hang_log = tmp_path / "hang.log"
                hung_child = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                hang_wd_pid = None
                try:
                    hang_log.write_text("started\n", encoding="utf-8")
                    res_hang = _run_cli(
                        "start",
                        "--run-id",
                        "e2e-hang",
                        "--credentials-file",
                        str(creds_file),
                        "--state-file",
                        str(hang_state),
                        "--log-file",
                        str(hang_log),
                        "--pid",
                        str(hung_child.pid),
                        "--poll-seconds",
                        "0.1",
                        "--stall-minutes",
                        "0.01",
                        "--stall-grace-minutes",
                        "0",
                        "--cooldown-seconds",
                        "60",
                    )
                    self.assertEqual(res_hang.returncode, 0, res_hang.stderr)
                    hang_wd_pid = json.loads(res_hang.stdout).get("watchdog_pid")
                    events2 = catcher.wait_for_events(2, timeout=10.0)
                    self.assertEqual(len(events2), 2)
                    self.assertEqual(events2[1]["event_type"], "stalled")

                    stop_res = _run_cli("stop", str(hang_state))
                    self.assertEqual(stop_res.returncode, 0, stop_res.stderr)
                    _wait_pid_exit(hang_wd_pid)
                    self.assertIsNone(hung_child.poll())
                finally:
                    if hung_child.poll() is None:
                        hung_child.kill()
                        hung_child.wait(timeout=5)
                    _wait_pid_exit(hang_wd_pid)

    def test_e2e_test_webhook_and_error_receipt_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret = "e2e-receipt-secret-03"
            creds_file = tmp_path / "creds.json"
            state_file = tmp_path / "receipt.state.json"
            err_receipt = tmp_path / "run_stop_receipt.json"

            with _WebhookCatcher(secret) as catcher:
                self.assertEqual(
                    _run_cli(
                        "init-webhook",
                        "--url",
                        catcher.url,
                        "--secret",
                        secret,
                        "--credentials-file",
                        str(creds_file),
                    ).returncode,
                    0,
                )

                ping_res = _run_cli(
                    "test-webhook",
                    "--credentials-file",
                    str(creds_file),
                    "--run-id",
                    "ping-check",
                )
                self.assertEqual(ping_res.returncode, 0, ping_res.stderr)
                self.assertTrue(json.loads(ping_res.stdout)["ok"])

                start_res = _run_cli(
                    "start",
                    "--run-id",
                    "e2e-receipt",
                    "--credentials-file",
                    str(creds_file),
                    "--state-file",
                    str(state_file),
                    "--error-file",
                    str(tmp_path / "*stop_receipt.json"),
                    "--poll-seconds",
                    "0.1",
                    "--stall-minutes",
                    "0",
                )
                self.assertEqual(start_res.returncode, 0, start_res.stderr)
                wd_pid = json.loads(start_res.stdout).get("watchdog_pid")

                time.sleep(0.2)
                err_receipt.write_text('{"status":"STOPPED","reason":"budget_gate"}', encoding="utf-8")

                events = catcher.wait_for_events(2, timeout=10.0)
                self.assertEqual(len(events), 2)
                self.assertEqual(events[0]["event_type"], "test_ping")
                self.assertEqual(events[1]["event_type"], "error_file")
                self.assertTrue(all(catcher.signature_ok))
                _wait_pid_exit(wd_pid)

    def test_unexpected_external_signal_sends_watchdog_terminated_alert(self) -> None:
        from t3_exp_watchdog.config import WatchConfig, WebhookCredentials
        from t3_exp_watchdog.monitor import ExperimentWatchdog

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret = "e2e-ext-sig-secret-04"
            state_file = tmp_path / "ext_sig.state.json"

            with _WebhookCatcher(secret) as catcher:
                cfg = WatchConfig(
                    run_id="ext-sig-run",
                    state_file=str(state_file),
                    poll_seconds=0.05,
                    stall_minutes=None,
                )
                creds = WebhookCredentials(url=catcher.url, secret=secret)
                wd = ExperimentWatchdog(cfg, creds)

                def _simulate_external_sigterm() -> None:
                    time.sleep(0.15)
                    wd._stop_signal = 15
                    wd.stop_requested = True

                t = threading.Thread(target=_simulate_external_sigterm, daemon=True)
                t.start()
                final_state = wd.run()
                t.join(timeout=3)

                self.assertEqual(final_state["status"], "terminated_externally")
                self.assertEqual(final_state["termination_signal"], 15)
                events = catcher.wait_for_events(1, timeout=5.0)
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]["event_type"], "watchdog_terminated")
                self.assertTrue(all(catcher.signature_ok))


if __name__ == "__main__":
    unittest.main()

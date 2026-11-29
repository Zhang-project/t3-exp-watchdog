from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from t3_exp_watchdog.config import WatchConfig, WebhookCredentials
from t3_exp_watchdog.monitor import ExperimentWatchdog, WatchEvent
from t3_exp_watchdog.redact import redact_text
from t3_exp_watchdog.webhook import compute_signature, deliver_webhook_with_retry


class _RecordingServer:
    def __init__(self, *, fail_first: int = 0, fail_status: int = 503) -> None:
        self.received: list[dict[str, Any]] = []
        self.fail_first = fail_first
        self.fail_status = fail_status
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                with parent._lock:
                    attempt_num = len(parent.received) + 1
                    parent.received.append(
                        {
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "raw_body": raw_body,
                            "json": json.loads(raw_body.decode("utf-8")),
                        }
                    )
                    should_fail = attempt_num <= parent.fail_first

                if should_fail:
                    self.send_response(parent.fail_status)
                    self.end_headers()
                    self.wfile.write(b"temporary unavailable")
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"accepted":true}')

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/v1/hooks/test-endpoint/hook123/secret-token-xyz"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _RecordingServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3)


class TestWebhook(unittest.TestCase):
    def test_hmac_signature_and_retry_idempotency(self) -> None:
        secret = "super-secret-signing-key-2026"
        with _RecordingServer(fail_first=2, fail_status=503) as srv:
            creds = WebhookCredentials(
                url=srv.url,
                secret=secret,
                signature_header="x-hub-signature-256",
                signature_prefix="sha256=",
                signature_encoding="hex",
            )
            payload = {
                "event_id": "run-1:failed:1:abcd1234",
                "run_id": "run-1",
                "event_type": "failed",
                "reason": "exit code 1",
            }
            res = deliver_webhook_with_retry(
                creds,
                payload,
                timeout_seconds=5.0,
                max_retry_seconds=30.0,
                backoff_schedule=(0.01, 0.01),
                sleep_fn=lambda _s: None,
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.attempts, 3)
            self.assertEqual(res.status_code, 200)
            self.assertEqual(len(srv.received), 3)

            for req in srv.received:
                self.assertEqual(req["headers"]["x-watchdog-delivery"], "run-1:failed:1:abcd1234")
                self.assertEqual(req["headers"]["x-watchdog-event"], "failed")
                expected_sig = "sha256=" + hmac.new(
                    secret.encode("utf-8"), req["raw_body"], hashlib.sha256
                ).hexdigest()
                self.assertEqual(req["headers"]["x-hub-signature-256"], expected_sig)
                self.assertEqual(compute_signature(req["raw_body"], secret), expected_sig)

    def test_secret_redaction_and_circuit_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            secret = "my-top-secret-hmac-value-999"
            log_file = tmp_path / "leaky.log"
            log_file.write_text(
                "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456\n"
                "token=gho_1234567890abcdefghijklmnop\n"
                f"leaked_secret={secret}\n",
                encoding="utf-8",
            )

            with _RecordingServer() as srv:
                creds = WebhookCredentials(url=srv.url, secret=secret)
                cfg = WatchConfig(
                    run_id="breaker-test",
                    log_file=str(log_file),
                    max_wakes=2,
                    cooldown_seconds=0.0,
                    state_file=str(tmp_path / "breaker.state.json"),
                )
                wd = ExperimentWatchdog(cfg, creds, sleep_fn=lambda _s: None)
                wd._state = {
                    "run_id": cfg.run_id,
                    "status": "watching",
                    "wakes_sent": 0,
                    "max_wakes": 2,
                    "circuit_breaker_tripped": False,
                    "last_wake_monotonic_by_type": {},
                    "events": [],
                }

                ev = WatchEvent(event_type="stalled", severity="warning", terminal=False, reason="no logs")
                self.assertEqual(wd._dispatch_event(ev, now_monotonic=10.0, start_monotonic=0.0), (True, "dispatched"))
                self.assertEqual(wd._dispatch_event(ev, now_monotonic=20.0, start_monotonic=0.0), (True, "dispatched"))
                self.assertEqual(
                    wd._dispatch_event(ev, now_monotonic=30.0, start_monotonic=0.0),
                    (False, "circuit_breaker_tripped"),
                )
                self.assertEqual(len(srv.received), 2)

                sent_tail = srv.received[0]["json"]["log_tail"]
                self.assertNotIn(secret, sent_tail)
                self.assertNotIn("gho_1234567890", sent_tail)
                self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", sent_tail)

                state_text = (tmp_path / "breaker.state.json").read_text(encoding="utf-8")
                self.assertNotIn(secret, state_text)
                self.assertNotIn(srv.url, state_text)
                self.assertNotIn("secret-token-xyz", state_text)

        self.assertIn("[REDACTED_WEBHOOK_URL]", redact_text("POST https://example.com/v1/hooks/abc/tok123"))


if __name__ == "__main__":
    unittest.main()

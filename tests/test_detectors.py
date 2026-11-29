from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from t3_exp_watchdog.config import WatchConfig, WebhookCredentials
from t3_exp_watchdog.detectors import (
    GpuReading,
    IncrementalLogScanner,
    PathActivityTracker,
    find_matching_files,
    read_log_tail,
)
from t3_exp_watchdog.monitor import ExperimentWatchdog


class TestDetectors(unittest.TestCase):
    def test_incremental_log_scanner_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "train.log"
            log_file.write_text("step 1 ok\n", encoding="utf-8")

            scanner = IncrementalLogScanner(log_file, [r"CUDA out of memory", r"NaN"])
            self.assertEqual(scanner.scan_new_lines(), [])

            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write("step 2 ok\nRuntimeError: CUDA out of memory at batch 4\n")
            hits = scanner.scan_new_lines()
            self.assertEqual(len(hits), 1)
            self.assertIn("CUDA out of memory", hits[0][1])

            # No duplicate hits on repeated scan
            self.assertEqual(scanner.scan_new_lines(), [])

            # Truncation/rotation resets offset
            log_file.write_text("loss became NaN\n", encoding="utf-8")
            hits2 = scanner.scan_new_lines()
            self.assertEqual(len(hits2), 1)
            self.assertIn("NaN", hits2[0][1])

    def test_read_log_tail_limits_lines_and_chars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "big.log"
            log_file.write_text("\n".join(f"line-{i:04d}" for i in range(200)) + "\n", encoding="utf-8")
            tail = read_log_tail(log_file, max_lines=10, max_chars=200)
            lines = tail.splitlines()
            self.assertEqual(len(lines), 10)
            self.assertEqual(lines[-1], "line-0199")
            self.assertEqual(lines[0], "line-0190")

    def test_find_matching_files_supports_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "run_stop_receipt.json").write_text("{}", encoding="utf-8")
            matches = find_matching_files([str(tmp_path / "*stop_receipt.json")])
            self.assertEqual(len(matches), 1)
            self.assertTrue(matches[0].endswith("run_stop_receipt.json"))

    def test_path_activity_tracker_detects_idle_and_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "run.log"
            log_file.write_text("init\n", encoding="utf-8")

            tracker = PathActivityTracker([log_file], start_monotonic=100.0)
            self.assertEqual(tracker.poll(120.0), 20.0)

            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write("progress\n")
            self.assertEqual(tracker.poll(130.0), 0.0)
            self.assertEqual(tracker.poll(165.0), 35.0)

    def test_gpu_idle_detector_fires_and_stops_on_alert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            hook_out = tmp_path / "hook_events.jsonl"
            hook_script = tmp_path / "capture_hook.py"
            hook_script.write_text(
                "import sys; from pathlib import Path\n"
                f"Path({str(hook_out)!r}).open('a', encoding='utf-8').write(sys.stdin.read() + '\\n')\n",
                encoding="utf-8",
            )

            fake_now = [0.0]

            def fake_monotonic() -> float:
                return fake_now[0]

            def fake_sleep(sec: float) -> None:
                fake_now[0] += sec

            def fake_gpu(_indices):
                return [
                    GpuReading(index=0, utilization_percent=0, memory_used_mb=512, memory_total_mb=16384)
                ]

            cfg = WatchConfig(
                run_id="gpu-idle-test",
                done_files=[str(tmp_path / "NEVER_CREATED.done")],
                poll_seconds=10.0,
                stall_minutes=None,
                stall_grace_minutes=0.0,
                gpu_idle_minutes=0.5,
                gpu_util_threshold=5,
                stop_on_alert=True,
                max_wakes=3,
                state_file=str(tmp_path / "gpu.state.json"),
                on_event_cmd=[sys.executable, str(hook_script)],
            )
            wd = ExperimentWatchdog(
                cfg,
                WebhookCredentials(),
                sleep_fn=fake_sleep,
                monotonic_fn=fake_monotonic,
                gpu_query_fn=fake_gpu,
            )
            final_state = wd.run()
            self.assertEqual(final_state["status"], "dispatched")
            self.assertEqual(final_state["wakes_sent"], 1)

            captured = [
                json.loads(line)
                for line in hook_out.read_text(encoding="utf-8").splitlines()
                if line
            ]
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0]["event_type"], "gpu_idle")
            self.assertEqual(captured[0]["gpu_readings"][0]["utilization_percent"], 0)


if __name__ == "__main__":
    unittest.main()

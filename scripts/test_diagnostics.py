"""F-4 regression checks: real bounded probes and deterministic failure injection."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import diagnostics
import processes


class DiagnosticTests(unittest.TestCase):
    def test_unknown_identity_and_pid_reuse_are_distinct(self):
        with patch.object(processes, "identity", side_effect=PermissionError()):
            self.assertEqual(diagnostics.observe(100, "old")["state"], "unknown")
        with patch.object(processes, "identity", return_value="new"):
            row = diagnostics.observe(100, "old")
            self.assertEqual(row["state"], "exited")
            self.assertEqual(row["error"], "pid_reused")

    def test_timeout_preserves_observed_identity_without_collecting_private_fields(self):
        row = {"pid": 123, "created": "win32:1", "observed_at": "now", "name": "sk-credential-value.exe", "state": "alive", "argv": "sensitive command", "env": "sensitive environment"}
        partial = json.dumps({"observation": row}).encode() + b"\n"
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("probe", 1, output=partial)):
            records, observations, error = diagnostics.bounded_probe({123: "win32:1"})
        self.assertEqual(error, "probe_timeout")
        self.assertEqual(records[123], "win32:1")
        output = json.dumps(observations)
        self.assertIn("[REDACTED]", output)
        self.assertNotIn("sensitive", output)
        self.assertNotIn("argv", output)
        self.assertNotIn("env", output)

    def test_atomic_snapshot_is_written_even_when_probe_fails(self):
        diag = diagnostics.ProcessDiagnostics()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "timeout/process-snapshot.json"
            with patch.object(subprocess, "run", side_effect=OSError("untrusted failure text")):
                diag.save(path, {123: "win32:1"}, "execution_failed")
            payload = json.loads(path.read_text())
            self.assertEqual(payload["observations"][0]["state"], "unknown")
            self.assertNotIn("untrusted failure", path.read_text())
            self.assertFalse(path.with_suffix(".tmp").exists())

    def test_real_owned_child_is_observed_then_reaped_by_identity(self):
        with subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"], creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0) as child:
            identity = processes.identity(child.pid)
            records = {child.pid: identity}
            started = time.monotonic()
            _, observations, error = diagnostics.bounded_probe(records)
            self.assertIsNone(error)
            self.assertLess(time.monotonic() - started, 5)
            row = next(item for item in observations if item["pid"] == child.pid)
            self.assertEqual(row["state"], "alive")
            self.assertNotEqual(row["name"], "unknown")
            diagnostics.bounded_probe(records, mode="cleanup")
            child.wait(timeout=5)
            _, observations, error = diagnostics.bounded_probe(records)
            self.assertIsNone(error)
            self.assertEqual(next(item for item in observations if item["pid"] == child.pid)["state"], "exited")

    def test_timeout_empty_response_retains_known_root_as_unknown(self):
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("probe", 1)):
            records, observations, error = diagnostics.bounded_probe({}, root=123)
        self.assertIn(123, records)
        self.assertEqual(observations[0]["state"], "unknown")
        self.assertEqual(error, "probe_timeout")

    def test_transient_observation_timeout_repolls_without_restarting_the_owned_job(self):
        diag = diagnostics.ProcessDiagnostics()
        unknown = {"pid": 123, "created": "win32:1", "state": "unknown", "name": "unknown"}
        exited = {"pid": 123, "created": "win32:1", "state": "exited", "name": "unknown"}
        with patch.object(diagnostics, "bounded_probe", side_effect=[({123: "win32:1"}, [unknown], "probe_timeout"), ({123: "win32:1"}, [exited], None)]) as probe:
            result = diag.capture(None, {123: "win32:1"})
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(result[0]["state"], "exited")
        self.assertEqual(diag.history[0]["state"], "unknown")

    def test_snapshot_inventory_does_not_repeat_for_each_absent_pid(self):
        if os.name != "nt":
            self.skipTest("Windows OpenProcess absence checks")
        kernel = type("Kernel", (), {"OpenProcess": staticmethod(lambda *args: None)})()
        with patch.object(processes, "_windows", return_value=kernel), patch.object(diagnostics.ctypes, "get_last_error", return_value=87), patch.object(processes, "_identity_pid_snapshot", set()), patch.object(processes, "_parents", side_effect=AssertionError("unbounded repeated inventory")):
            for pid in range(1000, 2000):
                self.assertIsNone(processes.identity(pid))

    def test_pid_exiting_after_inventory_requires_fresh_absence_confirmation(self):
        if os.name != "nt":
            self.skipTest("Windows OpenProcess absence checks")
        kernel = type("Kernel", (), {"OpenProcess": staticmethod(lambda *args: None)})()
        with patch.object(processes,"_windows",return_value=kernel), patch.object(diagnostics.ctypes,"get_last_error",return_value=87), patch.object(processes,"_identity_pid_snapshot",{123}), patch.object(processes,"_parents",return_value={}) as inventory:
            self.assertIsNone(processes.identity(123))
            self.assertEqual(inventory.call_count,1)

    def test_unknown_observation_retains_numeric_error_without_error_text(self):
        with patch.object(processes,"identity",side_effect=OSError(8,"private text")):
            row=diagnostics.observe(123,"win32:1")
        self.assertEqual(row["state"],"unknown")
        self.assertEqual(row["error_code"],8)
        self.assertNotIn("private text",json.dumps(row))


if __name__ == "__main__":
    unittest.main()

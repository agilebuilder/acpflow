"""Regression checks for process ownership and PID reuse; no Agent required."""
import types
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

import processes


class ProcessOwnershipTests(unittest.TestCase):
    def capture(self, child_birth):
        def identity(pid):
            if pid == 101:
                return "win32:2000"
            raise PermissionError("protected candidate")

        with patch.object(processes, "os", types.SimpleNamespace(name="nt")), \
                patch.object(processes, "identity", side_effect=identity), \
                patch.object(processes, "_parents", return_value={102: 101}), \
                patch.object(processes, "_windows_cim_birth", return_value=child_birth):
            records = {}
            processes.capture_descendants(101, records)
            return records

    def test_protected_orphan_with_reused_parent_number_is_not_owned(self):
        self.assertEqual(self.capture(1000), {})

    def test_unreadable_genuine_child_is_rejected(self):
        with self.assertRaises(PermissionError):
            self.capture(3000)

    def test_unreadable_child_without_creation_evidence_is_rejected(self):
        with self.assertRaises(PermissionError):
            self.capture(None)

    def test_timestamp_precision_cannot_exclude_a_possible_child(self):
        with self.assertRaises(PermissionError):
            self.capture(1995)

    def test_protected_reused_pid_is_a_different_generation(self):
        with patch.object(processes, "os", types.SimpleNamespace(name="nt")), \
                patch.object(processes, "identity", side_effect=PermissionError), \
                patch.object(processes, "_windows_cim_birth", return_value=3000):
            self.assertFalse(processes.alive(102, "win32:2000"))

    def test_denied_matching_generation_is_never_treated_as_exited(self):
        with patch.object(processes, "os", types.SimpleNamespace(name="nt")), \
                patch.object(processes, "identity", side_effect=PermissionError), \
                patch.object(processes, "_windows_cim_birth", return_value=2000):
            for expected in ("win32:2000", "win32:2009", None):
                with self.subTest(expected=expected), self.assertRaises(PermissionError):
                    processes.alive(102, expected)

    def test_readable_pid_reuse_is_not_reported_as_owned(self):
        with patch.object(processes, "identity", return_value="win32:3000"):
            self.assertFalse(processes.alive(102, "win32:2000"))
            self.assertTrue(processes.alive(102, "win32:3000"))

    def test_completion_query_failure_is_not_reported_as_exit(self):
        kernel = types.SimpleNamespace(OpenProcess=lambda *args: 42,
                                       WaitForSingleObject=lambda *args: 0xFFFFFFFF,
                                       CloseHandle=lambda *args: None)
        with patch.object(processes, "os", types.SimpleNamespace(name="nt")), \
                patch.object(processes, "_windows", return_value=kernel):
            with self.assertRaises(OSError):
                processes.identity(102)

    @unittest.skipUnless(os.name == "nt", "Windows process completion semantics")
    def test_exit_259_is_complete_while_parent_handle_is_retained(self):
        command = [sys.executable, "-c", "import sys;sys.stdin.buffer.read(1);raise SystemExit(259)"]
        with subprocess.Popen(command, stdin=subprocess.PIPE) as child:
            created = processes.identity(child.pid)
            self.assertIsNotNone(created)
            child.stdin.write(b"x")
            child.stdin.flush()
            self.assertEqual(child.wait(timeout=5), 259)
            self.assertFalse(processes.alive(child.pid, created))
            self.assertFalse(processes.alive(child.pid))


if __name__ == "__main__":
    unittest.main()

"""Acceptance entry-point regressions; these tests never start an Agent."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

from acceptance import Acceptance


class AcceptanceOptionsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.binary = self.root / "unused.bin"
        self.runtime = self.root / "runtime.yaml"
        self.binary.write_bytes(b"not executed")
        self.runtime.write_text("runtimes: {}", encoding="utf-8")
        self.index = 0

    def cli(self, flags, optimization=None, environment=None):
        self.index += 1
        out = self.root / str(self.index)
        env = os.environ.copy()
        env.pop("PYTHONOPTIMIZE", None)
        if environment is not None:
            env["PYTHONOPTIMIZE"] = environment
        command = [sys.executable]
        if optimization:
            command.append(optimization)
        command.extend([str(Path(__file__).with_name("acceptance.py")), "stability",
                        "--binary", str(self.binary), "--runtimes", str(self.runtime),
                        "--out", str(out), *flags])
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(out.exists(), "invalid execution must not create output or start a process")
        return result.stderr

    def test_optimization_flags_and_inherited_environment_are_rejected(self):
        for flag, environment in (("-O", None), ("-OO", None), (None, "1")):
            with self.subTest(flag=flag, environment=environment):
                error = self.cli(["--count=1"], flag, environment)
                self.assertIn("optimization", error)

    def test_invalid_counts_are_rejected_before_side_effects(self):
        for value in ("0", "-1", "not-an-integer"):
            with self.subTest(value=value):
                self.assertIn("--count", self.cli(["--count=" + value]))

    def test_invalid_deadlines_are_rejected_before_side_effects(self):
        for value in ("nan", "inf", "-inf", "0", "-1", "not-a-number"):
            with self.subTest(value=value):
                self.assertIn("--timeout", self.cli(["--count=1", "--timeout=" + value]))

    def test_direct_construction_cannot_bypass_deadline_validation(self):
        for timeout in (float("nan"), float("inf"), -float("inf"), 0, -1):
            out = self.root / "direct"
            args = types.SimpleNamespace(binary=self.binary, runtimes=self.runtime,
                                         out=out, timeout=timeout, mode="stability")
            with self.subTest(timeout=timeout), self.assertRaisesRegex(ValueError, "--timeout"):
                Acceptance(args)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()

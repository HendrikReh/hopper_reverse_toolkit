"""Subprocess compatibility tests for the checkout launcher."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.phase0.test_baseline import ARCHIVE, ROOT, STATE


def run(*args, code=0):
    proc = subprocess.run(
        [sys.executable, "-B", "-S", *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=25,
    )
    if proc.returncode != code:
        raise AssertionError((proc.returncode, proc.stderr))
    return proc


class Launcher(unittest.TestCase):
    def test_analysis_parity(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"
            args = [STATE, "0x1000014cc", "--arch", "arm64e"]
            legacy = run("hopper_toolkit.py", *args, "--kind", "decision", "--out-json", path)
            self.assertEqual(legacy.stdout, run("hrt", "explain", "decision", *args).stdout)
            stored = json.loads(run("hrt", "report", "show", path).stdout)
            for cmd in (["explain", "decision"], ["inspect"]):
                result = json.loads(run("hrt", *cmd, *args, "--format", "json").stdout)
                self.assertEqual(stored, result)
            self.assertEqual(len(result["steps"]), 33)

    def test_groups_and_failures(self):
        self.assertIn("hrt ", run("hrt", "--version").stdout)
        self.assertIn("serve", run("hrt", "mcp", "--help").stdout)
        self.assertIn("flowchart", run("hrt", "graph", ARCHIVE / "decision.json").stdout)
        for args in (["inspect", "PRIVATE_PATH", "0"], ["explain", "PRIVATE_KIND", "foo", "-1"]):
            error = run("hrt", *args, code=2)
            self.assertFalse(error.stdout)
            self.assertIn("recovery", json.loads(error.stderr))
            self.assertNotIn("PRIVATE", error.stderr)
        with tempfile.TemporaryDirectory() as temp:
            case = Path(temp) / "case"
            run("hrt", "workspace", "init", case, "--binary", STATE)
            ids = json.loads(run("hrt", "workspace", "add", case, ARCHIVE / "decision.json").stdout)
            self.assertEqual(
                json.loads(run("hrt", "doctor", case).stdout)["selected"], ids["report_ids"][0]
            )
            self.assertFalse(
                json.loads(
                    run(
                        "hrt", "install", "--check", "--directory", Path(temp) / "scripts", code=1
                    ).stdout
                )["installed"]
            )

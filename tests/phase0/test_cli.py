"""Subprocess compatibility tests for the checkout launcher."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from _apple import VERSION
from adapters.cli import commands
from src.hopper_core.reports import report_digest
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
        self.assertEqual(run("hrt", "--version").stdout.strip(), f"hrt {VERSION}")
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


class InProcess(unittest.TestCase):
    def invoke(self, *args, code=0):
        out = io.StringIO()
        with (
            patch.object(sys, "argv", ["hrt", *map(str, args)]),
            redirect_stdout(out),
            redirect_stderr(io.StringIO()),
        ):
            if code:
                with self.assertRaises(SystemExit) as error:
                    commands.main()
                self.assertEqual(error.exception.code, code)
            else:
                commands.main()
        return out.getvalue()

    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case = root / "case"
            log = root / "log"
            report = ARCHIVE / "decision.json"
            source = json.loads(self.invoke("report", "show", report))
            self.invoke("workspace", "init", case, "--binary", STATE)
            ids = json.loads(self.invoke("--diagnostics", log, "workspace", "add", case, report))
            self.assertEqual(ids["report_ids"], [source["report_id"]])
            self.assertEqual(
                json.loads(self.invoke("doctor", case, "--review-diagnostics", log))["selected"],
                source["report_id"],
            )
            self.assertTrue(json.loads(self.invoke("workspace", "verify", case))["healthy"])
            self.assertIn("flowchart", self.invoke("graph", report))
            self.assertIn("changed", json.loads(self.invoke("report", "compare", report, report)))
            self.assertTrue(json.loads(self.invoke("report", "search", report)))
            self.invoke("install", "--directory", root / "scripts", "--check", code=1)
            self.invoke("install", "--directory", root / "scripts")
            self.invoke("--diagnostics", log, "doctor", case, "--approve", "bad", code=2)
            self.invoke("--diagnostics", case, "doctor", case, code=2)
            self.invoke("inspect", STATE, "-1", code=2)
            self.invoke("explain", "value", STATE, "0", code=2)
            saved = root / "live.json"
            args = [STATE, "0x1000014cc", "--arch", "arm64e"]
            # Schema 1 includes the producer version in the report digest.
            expected = {
                **json.loads(report.read_bytes()),
                "version": VERSION,
                "analysis_version": "1",
                "provider": "hopper.arm64",
                "budgets": {
                    "steps": 256,
                    "paths": 16,
                    "function_bytes": 16384,
                    "caller_scan_bytes": 4194304,
                    "trace_nodes": 4096,
                    "alternatives": 16,
                },
                "options": {},
            }
            inspected = json.loads(
                self.invoke("inspect", *args, "--format", "json", "--out-json", saved)
            )
            self.assertEqual(json.loads(saved.read_bytes()), expected)
            self.assertEqual(inspected, {**source, "report_id": report_digest(expected)})
            self.assertTrue(self.invoke("explain", "decision", *args))
            result = json.loads(self.invoke("report", "verify", saved, "--binary", STATE))
            self.assertEqual(result["status"], "verified")
            self.assertEqual(result["checks"]["reproduction"], "reproduced")
            self.assertTrue(result["checks"]["image_match"])
            self.assertIsNone(result["checks"]["integrity"])
            self.assertEqual(result["checks"]["authenticity"], "unknown")

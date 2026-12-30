"""Exercise package services through all three local consumers."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import _services as services
import hopper_mcp as mcp
import hopper_review as review
import investigations
from src.hopper_core.limits import UnsupportedPattern
from src.hopper_core.providers import (
    PROVIDERS,
    Operation,
    UnsupportedOperation,
    for_report,
    resolve,
)
from tests.phase0.test_baseline import ROOT, STATE, read


class Providers(unittest.TestCase):
    def test_static_contract(self):
        kinds = {
            "call",
            "function",
            "branch",
            "decision",
            "memory",
            "value",
            "authentication",
            "object",
            "crash",
        }
        self.assertEqual(set(PROVIDERS), kinds)
        for kind, provider in PROVIDERS.items():
            with self.subTest(kind=kind):
                self.assertEqual(provider.schemas, (1,))
                for operation in Operation:
                    report = {"tool": provider.tool, "kind": kind, "schema_version": 1}
                    self.assertIs(for_report(report, operation), provider)
                for source in provider.inputs:
                    self.assertIs(resolve(kind, "analyze", source=source), provider)
                for invalid in (
                    resolve(kind, "execute"),
                    resolve(kind, "verify", schema=2),
                    resolve(kind, "analyze", source="workspace_plugin"),
                ):
                    self.assertIsInstance(invalid, UnsupportedOperation)
        self.assertIsInstance(resolve("crash", "analyze", source="site"), UnsupportedOperation)
        self.assertIsInstance(resolve("extension", "verify"), UnsupportedOperation)
        with self.assertRaises(UnsupportedPattern):
            for_report({"tool": "hopper_crash.py", "kind": "decision"}, Operation.VERIFY)

    def test_shared_contract(self):
        self.assertIs(investigations.verify, services.verify_record)
        self.assertIs(review.compare, services.compare)
        self.assertIs(mcp.initialize, services.initialize)
        for name in ("dispatch", "plain", "swift", "object", "crash", "decision-2.2.0"):
            record = read(name)
            report = services.primary_report(record)
            proof = services.cited_steps(record)
            self.assertEqual(mcp.cited_steps(record), proof)
            self.assertEqual(mcp.summarize(report, proof), services.summarize(report, proof))

    def test_isolated_bridge_ignores_workspace_python(self):
        with tempfile.TemporaryDirectory() as folder:
            ws = services.initialize(Path(folder) / "case", [STATE])
            rid = ws.share(read("decision"))
            for name in ("_services", "hopper_mcp", "provider", "sitecustomize"):
                (ws.root / f"{name}.py").write_text("raise RuntimeError('unexpected import')")
            code = """import runpy, sys
runpy.run_path(sys.argv[1],run_name='__main__')
assert 'hopper_mcp' not in sys.modules and 'mcp' not in sys.modules
"""
            request = {"workspace": str(ws.root), "operation": "detail", "report": rid}
            reply = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-c", code, str(ROOT / "investigations.py")],
                check=False,
                cwd=ws.root,
                input=json.dumps(request),
                text=True,
                capture_output=True,
            )
            self.assertEqual(reply.returncode, 0, reply.stderr)
            self.assertIn("evidence_id", reply.stdout)

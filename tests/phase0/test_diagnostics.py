"""Local diagnostics never include raw operation inputs, outputs or exceptions."""

import asyncio
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_mcp as mcp
from src.hopper_core.diagnostics import LocalLog
from src.hopper_core.operations import RequestBudget
from tests.phase0.test_baseline import STATE, read
from tests.phase0.test_cli import run


class Diagnostics(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "PRIVATE_filename"
        self.log = LocalLog(Path(temp.name) / "events")
        self.ws = mcp.initialize(self.root, [STATE])
        record = read("decision")
        record.update(
            symbol="PRIVATE_symbol",
            registers={"x0": "PRIVATE_register"},
            summary="PRIVATE_instruction",
        )
        rid = self.ws.share(record)
        (self.root / "notes" / (rid + ".md")).write_text("PRIVATE_note")

    def test_explicit_capture_review_and_export(self):
        run("hrt", "doctor", self.root)
        self.assertFalse(self.log.path.exists())
        log_args = ["hrt", "--diagnostics", self.log.directory]
        run(*log_args, "workspace", "add", self.root, self.root / "reports")
        run(*log_args, "report", "show", self.root / "PRIVATE_missing", code=2)
        doctor = ["hrt", "doctor", self.root, "--review-diagnostics", self.log.directory]
        review = json.loads(run(*doctor).stdout)
        self.assertNotIn("PRIVATE_", json.dumps(review))
        events = review["diagnostics"]
        self.assertEqual(events["events"][0]["locks"], 1)
        self.assertEqual(events["events"][1]["event"], "failure")
        self.assertNotIn("PRIVATE_", self.log.path.read_text())
        self.assertEqual(self.log.path.stat().st_mode & 0o077, 0)
        out = self.root.parent / "review.json"
        export = [*doctor, "--approve", events["digest"], "--export", out]
        self.assertFalse(out.exists())
        run(*export)
        self.assertEqual(json.loads(out.read_bytes()), events["events"])
        self.assertTrue(self.log.append("restart", RequestBudget(1)))
        run(*export[:-1], out.with_suffix(".later"), code=2)
        self.assertFalse(out.with_suffix(".later").exists())

    def test_unsafe_log_destinations_and_injected_fields(self):
        with self.assertRaises(ValueError):
            LocalLog(self.root / "events", self.root)
        self.log.directory.mkdir()
        target = self.root / "manifest.json"
        original = target.read_bytes()
        self.log.path.symlink_to(target)
        self.assertFalse(self.log.append("open", RequestBudget(1)))
        self.assertEqual(target.read_bytes(), original)
        self.log.path.unlink()
        self.assertTrue(self.log.append("open", RequestBudget(1)))
        row = json.loads(self.log.path.read_bytes())
        row["PRIVATE_note"] = "PRIVATE_value"
        self.log.path.write_text(json.dumps(row))
        with self.assertRaises(ValueError):
            self.log.review()

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "MCP SDK")
    def test_transport(self):
        from mcp import Client

        session = mcp.Session(self.root, [])

        async def run_client():
            async with Client(mcp.build_server(session, diagnostics=self.log)) as client:
                await client.call_tool("hrt_inspect", {"detail": "full"})
                with patch.object(session, "verify", side_effect=ValueError("PRIVATE_exception")):
                    error = await client.call_tool("hrt_verify")
                    self.assertTrue(error.is_error)
                    self.assertNotIn("PRIVATE_", str(error.content))

        asyncio.run(run_client())
        events = self.log.review()["events"]
        self.assertEqual(events[0]["misses"], 1)
        self.assertEqual(events[1]["event"], "failure")
        self.assertNotIn("PRIVATE_", self.log.path.read_text())

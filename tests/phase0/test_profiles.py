"""Check launch-time authority through both the adapter and the real transport."""

import asyncio
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_mcp as mcp
from tests.phase0.test_baseline import ROOT, STATE, read

SDK = importlib.util.find_spec("mcp") is not None


class Profiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "PRIVATE_MARKER"
        self.ws = mcp.initialize(self.root, [STATE])
        self.first = self.ws.share(read("decision"))
        self.second = self.ws.share(read("plain"))
        (self.root / "notes" / (self.first + ".md")).write_text("PRIVATE_NOTE")

    def test_setup_preserves_approved_scope(self):
        for flags in (
            ["--report", self.first],
            ["--saved-only"],
            ["--binary", str(STATE)],
            ["--profile", "verification", "--report", self.first, "--binary", str(STATE)],
        ):
            data = subprocess.check_output(
                [sys.executable, "-B", "-S", "hrt", "mcp", "setup", self.root, *flags], cwd=ROOT
            )
            config = json.loads(data)
            self.assertEqual(config["command"], sys.executable)
            launch = config["args"]
            actual = launch[launch.index("serve") + 2 :]
            # The generator groups repeated binary and report flags by capability.
            self.assertEqual(len(actual), len(flags))
            if flags == ["--saved-only"]:
                self.assertEqual(actual, flags)
            else:
                self.assertCountEqual(
                    list(zip(actual[::2], actual[1::2], strict=True)),
                    list(zip(flags[::2], flags[1::2], strict=True)),
                )
            self.assertNotIn(self.second, config["args"])

    def test_verification_does_not_grant_analysis(self):
        session = mcp.Session(self.root, [STATE], profile="verification", pinned=[self.first])
        self.assertEqual(session.verify()["status"], "verified")
        self.assertEqual(session.context()["mode"], "verification")
        self.assertEqual(len(session.context()["images"]), 1)
        with patch.object(session.ws, "load", side_effect=AssertionError):
            for op in (session.analyze, session.inspect, session.evidence, session.verify):
                with self.assertRaises(ValueError):
                    op(self.second)
            with self.assertRaises(ValueError):
                session.compare(self.first, self.second)
            with self.assertRaises(ValueError):
                session.search("")
        self.ws.select(self.second)
        self.assertEqual(session.inspect()["report_id"], self.first)
        with self.assertRaises(ValueError):
            mcp.Session(self.root, [STATE], pinned=[self.first])
        with self.assertRaises(ValueError):
            mcp.Session(self.root, [], pinned=["0" * 64])

    @unittest.skipUnless(SDK, "MCP SDK")
    def test_probe_profiles(self):
        for flags in (
            ["--report", self.first],
            ["--saved-only"],
            ["--profile", "verification", "--report", self.first, "--binary", STATE],
        ):
            with self.subTest(flags=flags):
                result = subprocess.run(
                    [sys.executable, "-B", "hopper_mcp.py", "probe", self.root, *flags],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=45,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("12 read-only tools", result.stdout)
                self.assertEqual("Reproduction" in result.stdout, "--binary" in flags)
                self.assertNotIn("PRIVATE_", result.stdout + result.stderr)

    @unittest.skipUnless(SDK, "MCP SDK")
    def test_error_projection(self):
        from mcp import Client

        async def run():
            session = mcp.Session(self.root, [], pinned=[self.first])
            async with Client(mcp.build_server(session)) as client:
                for args in (
                    {"report_id": self.second},
                    {"PRIVATE_NAME": "PRIVATE_VALUE"},
                    {"detail": "PRIVATE_VALUE"},
                ):
                    reply = await client.call_tool("hrt_inspect", args)
                    self.assertTrue(reply.is_error)
                    self.assertNotIn("PRIVATE_", str(reply.content))
                    self.assertNotIn(self.second, str(reply.content))
                reply = await client.call_tool("hrt_inspect", {"detail": "full"})
                self.assertFalse(reply.is_error, reply.content)
                self.assertNotIn("PRIVATE_", json.dumps(reply.structured_content))

        asyncio.run(run())

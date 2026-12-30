"""Exercise the actual MCP command parser and its scope checks in-process."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from tests.phase0.test_baseline import ARCHIVE, STATE, mcp, read
from tests.phase0.test_profiles import SDK


class Commands(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "case"
        self.invoke("init", "--binary", STATE)
        self.before, self.after = self.invoke(
            "add", ARCHIVE / "decision.json", ARCHIVE / "plain.json"
        ).splitlines()

    def invoke(self, command, *args, failure=False):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out):
            argv = [command, str(self.root), *map(str, args)]
            if failure:
                with redirect_stderr(err), self.assertRaises(SystemExit) as exc:
                    mcp.main(argv)
                self.assertEqual(exc.exception.code, 2)
                return err.getvalue()
            mcp.main(argv)
        return out.getvalue()

    def test_setup_and_persistence(self):
        self.assertIn("Supply --report", self.invoke("setup", failure=True))
        self.assertIn(
            "separately", self.invoke("setup", "--saved-only", "--binary", STATE, failure=True)
        )
        flags = [
            "--profile",
            "verification",
            "--binary",
            str(STATE),
            "--report",
            self.before,
            "--allow",
            "strings",
        ]
        launch = json.loads(self.invoke("setup", *flags))
        self.assertCountEqual(launch["args"][launch["args"].index("serve") + 2 :], flags)
        saved = json.loads(self.invoke("setup", "--saved-only"))
        self.assertEqual(saved["args"][-1], "--saved-only")
        index = Path(self.invoke("index").strip())
        self.assertEqual(index, self.root / "index.html")
        self.assertIn(self.before, index.read_text())
        delta = json.loads(
            Path(self.invoke("compare", self.before, self.after).strip()).read_bytes()
        )
        self.assertTrue(delta["relocated"])

    def test_reject_out_of_scope_requests(self):
        for opts in ({"pinned": []}, {"grants": ["unknown"]}):
            with self.assertRaises(ValueError):
                mcp.Session(self.root, [], **opts)
        session = mcp.Session(self.root, [STATE])
        saved = mcp.Session(self.root, [])
        key = read("decision")["image"]["sha256"]
        for action, args in [
            (session.check_image, ("0" * 64,)),
            (session.inspect, (self.before, "0x1")),
            (session.inspect, (self.before, None, None, "other")),
            (session.search, ("x" * 257,)),
            (saved.verify, (self.before,)),
            (session.analyze, ("invalid", "0x1", key)),
            (session.analyze, ("decision", None, key)),
            (session.analyze, ("value", "0x1", key, None, "x31")),
        ]:
            with self.subTest(operation=action.__name__, args=args), self.assertRaises(ValueError):
                action(*args)
        self.assertEqual(session.search(arch="arm64")["total"], 1)
        self.assertEqual(session.search("absent string")["total"], 0)
        session.paths.pop(key)
        with self.assertRaisesRegex(ValueError, "unavailable"):
            session.check_image(key)
        self.assertEqual(session.search()["total"], 1)
        scoped = mcp.Session(self.root, [], pinned=[self.before, self.after])
        self.assertEqual(scoped.context()["report_id"], self.before)

    @unittest.skipUnless(SDK, "MCP SDK")
    def test_doctor_and_server(self):
        self.assertIn("verified", self.invoke("doctor", "--binary", STATE))
        self.assertIn('"mode": "saved-only"', self.invoke("doctor", "--saved-only"))
        with patch.object(mcp, "build_server") as build:
            self.invoke("serve", "--saved-only", "--diagnostics", self.root.parent / "logs")
            build.return_value.run.assert_called_once_with(transport="stdio")
        with patch.object(mcp, "build_server", side_effect=ImportError):
            self.assertIn("optional SDK", self.invoke("serve", "--saved-only", failure=True))

    @unittest.skipUnless(SDK, "MCP SDK")
    def test_probe_rejects_mismatched_authority_and_tool_errors(self):
        with patch("mcp.Client") as factory:
            client = factory.return_value.__aenter__.return_value
            client.list_tools = AsyncMock(return_value=SimpleNamespace(tools=[]))
            self.assertIn("catalog", self.invoke("probe", "--saved-only", failure=True))
            client.list_tools.return_value.tools = [
                SimpleNamespace(
                    name="hrt_get_context", annotations=SimpleNamespace(read_only_hint=True)
                )
            ]
            result = SimpleNamespace(is_error=True, structured_content=None)
            client.call_tool = AsyncMock(return_value=result)
            self.assertIn("failed", self.invoke("probe", "--saved-only", failure=True))
            result.is_error = False
            result.structured_content = {"report_ids": [self.after], "mode": "selection"}
            self.assertIn("authority", self.invoke("probe", "--report", self.before, failure=True))
            self.assertIn("Share a report", self.invoke("probe", "--saved-only"))

    @unittest.skipUnless(SDK, "MCP SDK")
    def test_probe_real_server(self):
        self.assertIn("Saved report only", self.invoke("probe", "--report", self.before))
        self.assertIn("Reproduction", self.invoke("probe", "--binary", STATE))

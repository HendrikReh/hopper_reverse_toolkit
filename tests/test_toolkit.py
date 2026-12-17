"""End-to-end routing, batch output and manual menu actions."""

import importlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_review as review
from tests.test_decisions import BASE, STATE
from tests.test_dispatch_menu import START, Menu
from tests.test_value_flow import RET, program


class Toolkit(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path("hopper_toolkit.py").exists())
        self.tool = importlib.import_module("hopper_toolkit")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.out = self.folder / "review"

    def inspect(self, off, kind):
        with self.tool.AnalysisContext(STATE, "arm64e") as ctx:
            mode, report, message, steps = self.tool.inspect_site(ctx, BASE + off)
            self.assertEqual(mode, kind)
            self.assertTrue(message)
            self.assertTrue(steps)
            self.assertEqual(report["image"]["architecture"], "arm64e")

    def test_register(self):
        with self.tool.AnalysisContext(STATE, "arm64e") as ctx:
            _, r, _, _ = self.tool.inspect_site(ctx, BASE + 0x14A4, "value", register="x0")
            self.assertEqual(r["result"]["value"], 5)

    def test_auto_menu(self):
        menu = Menu(
            self.folder / "sample",
            program([0xD2800060, 0xF100041F, 0x9A9FC000, RET]),
            START + 4,
            ["Save Report…", "Close"],
        )
        with patch.object(self.tool, "Document", menu):
            self.tool.run_in_hopper()
        self.assertEqual(json.loads(menu.output.read_text())["kind"], "decision")
        self.assertEqual(menu.visited, [])
        self.assertLessEqual(max(len(btn) for _, btn in menu.sheets), 6)

    def test_cancel(self):
        menu = Menu(self.folder / "sample", program([0xF9400020, RET]), START, ["Close"])
        with patch.object(self.tool, "Document", menu):
            self.tool.run_in_hopper()
        self.assertFalse(menu.output.exists())

    def test_caller_menu(self):
        menu = Menu(
            self.folder / "sample",
            program([0xD2800060, 0x94000002, RET, 0x91000800, RET], (0, 3)),
            START + 4,
            ["Explain Result…", "Back", "Close"],
        )
        with patch.object(self.tool, "Document", menu):
            self.tool.run_in_hopper()
        self.assertIn("5 [candidate]", menu.sheets[1][0])

    def test_standalone(self):
        import subprocess
        import sys

        solo = self.folder / "standalone.py"
        solo.write_bytes(Path("hopper_toolkit.py").read_bytes())
        p = subprocess.run(
            [sys.executable, "-I", str(solo), str(STATE), hex(BASE + 0x1314), "--arch", "arm64e"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("surcharge", p.stdout)

    def test_batch(self):
        review.batch(STATE, [BASE + o for o in (0x14CC, 0xF58, 0x1314)], "arm64e", self.out)
        self.assertIn("surcharge", (self.out / "index.html").read_text())
        self.assertEqual(len(review.search([self.out])), 3)
        self.assertEqual(len(review.verify(STATE, [self.out])), 3)

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            review.batch(STATE, [BASE + 0xF58] * 2, "arm64e", self.out)
        self.assertFalse(self.out.exists())

    def test_no_overwrite(self):
        self.out.mkdir()
        with self.assertRaises(ValueError):
            review.batch(STATE, [BASE + 0xF58], "arm64e", self.out)
        self.assertFalse(list(self.out.iterdir()))

    def test_failed_batch(self):
        with self.assertRaises(ValueError):
            review.batch(STATE, [BASE + 0xF58, 1], "arm64e", self.out)
        self.assertFalse(self.out.exists())

    def test_limit(self):
        with self.assertRaises(ValueError):
            review.batch(STATE, list(range(129)), "arm64e", self.out)

    def test_explicit_mode(self):
        with self.tool.AnalysisContext(STATE, "arm64e") as ctx:
            mode, r, _, _ = self.tool.inspect_site(ctx, BASE + 0x14A4, "function")
            self.assertEqual(mode, "function")
            self.assertTrue(r["calls"])

    def test_capture_store_header(self):
        for arch, off in [("arm64", 0x12B8), ("arm64e", 0x13D8)]:
            with self.tool.AnalysisContext(STATE, arch) as ctx:
                _, r, message, _ = self.tool.inspect_site(ctx, BASE + off)
                self.assertIn("str 8 bytes", message.splitlines()[1])
                self.assertEqual([p["outputs"]["x19"] for p in r["paths"]], [2, 9])

    def test_indirect_is_not_proven_consumption(self):
        path = self.folder / "indirect"
        path.write_bytes(program([0x52800040, 0x94000002, RET, 0xD63F0100, RET], (0, 3)))
        with self.tool.AnalysisContext(path) as ctx:
            f = ctx.flow()
            self.assertFalse(
                any(s["kind"] == "argument" for s in self.tool.follow_across_calls(f, BASE + 512))
            )

    def test_nested_overwrite_ends_return(self):
        path = self.folder / "nested"
        path.write_bytes(
            program(
                [
                    0x94000003,
                    0x91000400,
                    RET,
                    0x52800040,
                    0x94000003,
                    0x52800080,
                    RET,
                    0x91000400,
                    RET,
                ],
                (0, 3, 7),
            )
        )
        with self.tool.AnalysisContext(path) as ctx:
            f = ctx.flow()
            self.assertFalse(
                any(
                    s["kind"] == "caller" for s in self.tool.follow_across_calls(f, BASE + 512 + 12)
                )
            )

    def test_explicit_decision_requires_consumer(self):
        path = self.folder / "comparison"
        path.write_bytes(program([0xF100041F, RET]))
        with self.tool.AnalysisContext(path) as ctx:
            with self.assertRaises(ValueError):
                self.tool.inspect_site(ctx, BASE + 512, "decision")
            self.assertEqual(self.tool.inspect_site(ctx, BASE + 512)[0], "function")


for name, off, kind in [
    ("compare", 0x14CC, "decision"),
    ("selection", 0x14D0, "decision"),
    ("call", 0xF58, "call"),
    ("read", 0x1314, "memory"),
    ("write", 0xC90, "memory"),
    ("arithmetic", 0x117C, "function"),
    ("indirect", 0x11F8, "call"),
]:
    setattr(Toolkit, "test_" + name, lambda self, o=off, k=kind: self.inspect(o, k))

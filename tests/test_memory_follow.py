import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_explain_branch as branch
import hopper_explain_call as h
from tests.test_decisions import BASE, STATE
from tests.test_dispatch_menu import START, Menu
from tests.test_value_flow import RET, SITE, program


class Follow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "test"

    def track(self, words, entries=(0,), reg=0, source=0):
        self.path.write_bytes(program(words, entries))
        with h.AnalysisContext(self.path) as ctx:
            self.assertTrue(hasattr(h, "follow_across_calls"))
            return [s["kind"] for s in h.follow_across_calls(ctx.flow(), SITE + source * 4, reg)]

    def test_argument(self):
        self.assertIn(
            "argument", self.track([0x52800040, 0x94000002, RET, 0x91000400, RET], (0, 3))
        )

    def test_forward(self):
        self.assertIn(
            "arithmetic",
            self.track([0x52800040, 0x94000002, RET, 0x94000002, RET, 0x91000400, RET], (0, 3, 5)),
        )

    def test_tail_forward(self):
        self.assertIn(
            "tail",
            self.track([0x52800040, 0x94000002, RET, 0x14000001, 0x91000400, RET], (0, 3, 4)),
        )

    def test_overwritten(self):
        self.assertNotIn(
            "argument", self.track([0x52800040, 0x94000002, RET, 0x52800060, RET], (0, 3))
        )

    def test_not_just_a_ret(self):
        self.assertNotIn("argument", self.track([0x52800040, 0x94000002, RET, RET], (0, 3)))

    def test_spill(self):
        self.assertIn("reload", self.track([0x52800040, 0xF90007E0, 0x52800060, 0xF94007E0, RET]))

    def test_overlapping_store(self):
        self.assertNotIn(
            "reload", self.track([0x52800040, 0xF90007E0, 0xB9000FE1, 0xF94007E0, RET])
        )

    def test_caller_use(self):
        self.assertIn(
            "arithmetic",
            self.track([0x94000003, 0x91000400, RET, 0x52800040, RET], (0, 3), source=3),
        )

    def test_recursion(self):
        self.assertLess(len(self.track([0x52800040, 0x97FFFFFF, RET])), 10)

    def test_why_unknown(self):
        self.assertTrue(hasattr(h, "why_unknown"))
        reason = h.why_unknown(
            {
                "site": "0x100",
                "result": {
                    "reason": "Unresolved memory load",
                    "evidence": [{"address": "0xf8", "instruction": "load 8 bytes"}],
                },
            }
        )
        self.assertIn("0xf8", reason)
        self.assertIn("Find Stores", reason)

    def test_decision_sheet(self):
        self.assertTrue(hasattr(h, "why_unknown"))
        menu = Menu(
            self.path,
            program([0xD2800060, 0xF100041F, 0x9A9FC000, RET]),
            START + 4,
            ["Explain Decision…", "Compare Paths…", "Back", "Back", "Close"],
        )
        with patch.object(branch, "Document", menu):
            branch.run_in_hopper()
        self.assertIn("Compare Decisions", menu.sheets[2][0])

    def test_dispatch_rejects_overwrite(self):
        self.assertTrue(hasattr(h, "follow_across_calls"))
        for arch, off in (("arm64", 0x10C4), ("arm64e", 0x1174)):
            with h.AnalysisContext(STATE.parent / "DispatchUniversal", arch) as ctx:
                steps = h.follow_across_calls(ctx.flow(), BASE + off)
                self.assertFalse(
                    any(
                        s["kind"] == "argument" and s["address"] == hex(BASE + off + 12)
                        for s in steps
                    )
                )


class Memory(unittest.TestCase):
    def test_layout(self):
        self.assertTrue(Path("hopper_explain_memory.py").is_file())
        import hopper_explain_memory as m

        for arch, off in (("arm64", 0x1214), ("arm64e", 0x1314)):
            report = m.explain_memory(STATE, BASE + off, arch)
            self.assertEqual(
                [(i["name"], i["offset"], i["value"]) for i in report["fields"]],
                [("fee", 16, 9), ("surcharge", 24, 4)],
            )
            self.assertTrue(report["stores"])

    def test_ledger(self):
        self.assertTrue(Path("hopper_explain_memory.py").is_file())
        import hopper_explain_memory as m

        for arch, off in (("arm64", 0x158C), ("arm64e", 0x16D4)):
            r = m.explain_memory(STATE, BASE + off, arch)
            self.assertFalse(r["fields"])
            self.assertEqual(
                {tuple(row["outputs"].values()) for row in r["paths"]}, {(3, 4), (5, 8)}
            )

    def test_unresolved(self):
        self.assertTrue(Path("hopper_explain_memory.py").is_file())
        import hopper_explain_memory as m

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "memory"
            path.write_bytes(program([0xF9400040, RET]))
            self.assertEqual(m.explain_memory(path, SITE)["status"], "unknown")
            with self.assertRaises(ValueError):
                m.explain_memory(path, SITE + 4)

    def test_standalone(self):
        self.assertTrue(Path("hopper_explain_memory.py").is_file())
        exec(Path("hopper_explain_memory.py").read_text(), {"__name__": "test"})  # noqa: S102 - checked-in menu entry point

    def access(self, w, expected):
        self.assertTrue(hasattr(h, "memory_access"))
        self.assertEqual(h.memory_access(w), expected)


for name, w, expected in [
    ("ldr", 0xF9400420, ("ldr", 1, 8, 8, (0,))),
    ("ldrb", 0x39400420, ("ldr", 1, 1, 1, (0,))),
    ("strh", 0x79000420, ("str", 1, 2, 2, (0,))),
    ("str", 0xB9000420, ("str", 1, 4, 4, (0,))),
    ("ldp", 0xA9412688, ("ldp", 20, 16, 8, (8, 9))),
    ("stp", 0xA9000660, ("stp", 19, 0, 8, (0, 1))),
    ("pre", 0xA9BF7BFD, ("stp", 31, -16, 8, (29, 30))),
    ("post", 0xA8C17BFD, ("ldp", 31, 0, 8, (29, 30))),
    ("unscaled", 0xF85F8020, ("ldr", 1, -8, 8, (0,))),
    ("signed", 0xB9800020, None),
    ("simd", 0x3DC00020, None),
    ("register_offset", 0xF8626820, None),
    ("duplicate", 0xA9400020, None),
    ("ret", RET, None),
    ("branch", 0x14000000, None),
    ("add", 0x91000400, None),
]:
    setattr(Memory, "test_" + name, lambda self, w=w, expected=expected: self.access(w, expected))

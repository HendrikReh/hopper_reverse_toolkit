"""StateUniversal arithmetic and exact evidence for each decision, in both slices."""

import unittest
from pathlib import Path

import hopper_explain_branch as h
from tests.test_value_flow import BASE

STATE = Path(__file__).resolve().parents[1] / "examples/StateUniversal"
CASES = {
    "quote": (0xBE0, 0xC84, [(3, 4, 2), (5, 8, 9)]),
    "total": (0xC0C, 0xCB0, [(14,), (49,)]),
    "optional": (0xDEC, 0xE9C, [(0,), (6,)]),
    "discount": (0xE48, 0xEF8, [(8,), (14,), (43,), (49,)]),
    "pair": (0xE78, 0xF28, [(2, 3), (7, 9)]),
    "subtotal": (0x1380, 0x14C0, [(27,), (43,)]),
    "invoice": (0xEA8, 0xF58, [(45,)]),
    "ledger": (0xF30, 0xFE0, [(10,), (31,)]),
}


class Scenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = {}
        for i, arch in enumerate(("arm64", "arm64e")):
            with h.AnalysisContext(STATE, arch) as ctx:
                for name, case in CASES.items():
                    cls.results[arch, name] = ctx.explain(BASE + case[i])["result_flow"]

    def check(self, arch, name, aspect):
        flow = self.results[arch, name]
        rows = flow.get("callee_results", [])
        self.assertTrue(rows, flow["limitations"])
        if aspect == "values":
            self.assertEqual(sorted(tuple(r["outputs"].values()) for r in rows), CASES[name][2])
        if aspect == "proof":
            for row in rows:
                self.assertEqual(row["status"], "candidate")
                self.assertTrue(row["evidence"])
                self.assertTrue(all(len(s["bytes"]) == 8 for s in row["evidence"]))
                self.assertTrue(
                    all(
                        g["source"] in [s["address"] for s in row["evidence"]]
                        for g in row["guards"]
                    )
                )
        if aspect == "guards":
            n = {"invoice": 0, "discount": 2}.get(name, 1)
            for row in rows:
                self.assertEqual(len(row["guards"]), n)
                self.assertEqual(len({(g["source"], g["bit"]) for g in row["guards"]}), n)
        if aspect == "scope":
            self.assertFalse(flow["alternatives"])
            self.assertTrue(all("x0" in r["outputs"] for r in rows))

    def test_branch_from_comparison(self):
        for arch, off in (("arm64", 0x138C), ("arm64e", 0x14CC)):
            for delta in [0, 4, 16]:
                with h.AnalysisContext(STATE, arch) as ctx:
                    self.assertTrue(hasattr(h, "decision_report"))
                    d = h.decision_report(ctx, BASE + off + delta)
                    self.assertIn("31", d["expression"])
                    self.assertEqual(
                        {tuple(r["outputs"].values()) for r in d["paths"]}, {(2, 3), (7, 9)}
                    )
                    self.assertEqual(len(d["effects"]), 2)
                    self.assertTrue(d["inputs"])

    def test_discount_paths(self):
        with h.AnalysisContext(STATE, "arm64e") as ctx:
            self.assertTrue(hasattr(h, "decision_report"))
            d = h.decision_report(ctx, BASE + 0x1464)
            self.assertEqual(sorted(r["outputs"]["x0"] for r in d["paths"]), [8, 14, 43, 49])


for arch in ("arm64", "arm64e"):
    for name in CASES:
        for aspect in ("values", "proof", "guards", "scope"):
            setattr(
                Scenarios,
                f"test_{name}_{arch}_{aspect}",
                lambda self, a=arch, n=name, p=aspect: self.check(a, n, p),
            )

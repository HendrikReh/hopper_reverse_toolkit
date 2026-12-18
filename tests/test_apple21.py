"""Cross-slice identity, pointer authentication and Swift layout evidence."""

import copy
import unittest

import hopper_review as review
import hopper_toolkit as h
from tests.test_decisions import BASE, STATE


def report(offset, kind="auto", arch="arm64e"):
    with h.AnalysisContext(STATE, arch) as ctx:
        return h.inspect_site(ctx, BASE + offset, kind)[1]


class Comparison(unittest.TestCase):
    def setUp(self):
        self.left = report(0x1464)
        self.right = report(0x1330, arch="arm64")

    def test_reversed_producers(self):
        rows = self.right["paths"]
        a, b = [g["source"] for g in rows[0]["guards"]]
        for row in rows:
            for g in row["guards"]:
                g["source"] = b if g["source"] == a else a
                g.pop("candidate_label", None)
            for s in row["evidence"]:
                s["address"] = {a: b, b: a}.get(s["address"], s["address"])
            row["guards"].reverse()
        self.assertFalse(review.compare(self.left, self.right)["changed"])

    def test_interchangeable(self):
        for r in (self.left, self.right):
            for row in r["paths"]:
                row["evidence"] = []
                row["outcome"] = False
                row["outputs"] = {"x0": 1}
                for g in row["guards"]:
                    g.pop("candidate_label", None)
        result = review.compare(self.left, self.right)
        self.assertTrue(result["ambiguous"])
        self.assertTrue(result["changed"])

    def test_renamed_temporaries(self):
        self.right["expression"] = self.right["expression"].replace("w8", "w13")
        self.assertFalse(review.compare(self.left, self.right)["changed"])

    def test_call_movement(self):
        diff = review.compare(report(0x11F8), report(0x1120, arch="arm64"))
        self.assertFalse(diff["changed"])
        self.assertTrue(diff["relocated"])
        self.assertEqual(diff["call_instructions"], ["blraa", "blr"])

    def test_argument_register_identity(self):
        self.left["expression"] = "x10 - x0"
        self.right["expression"] = "x10 - x10"
        self.assertTrue(review.compare(self.left, self.right)["changed"])

    def test_predicate(self):
        self.right["expression"] = self.right["expression"].replace("#1", "#2")
        self.assertTrue(review.compare(self.left, self.right)["changed"])

    def test_calculations(self):
        a = report(0x11F8)
        row = a["result_flow"]["alternatives"][0]
        row["calculation"] = "x8 << 3"
        b = copy.deepcopy(a)
        row = b["result_flow"]["alternatives"][0]
        row["calculation"] = "8 × x9"
        self.assertFalse(review.compare(a, b)["changed"])
        row["calculation"] = "8 + x9"
        self.assertTrue(review.compare(a, b)["changed"])

    def test_distinct_registers(self):
        self.left["expression"] = "x10 - x10"
        self.right["expression"] = "x10 - x9"
        self.assertTrue(review.compare(self.left, self.right)["changed"])


class Authentication(unittest.TestCase):
    def test_signing(self):
        r = report(0x13E8)
        self.assertEqual(r["kind"], "authentication")
        self.assertEqual(r["key"], "ia")
        self.assertEqual(r["modifier"], "x17")
        self.assertEqual(r["modifier_value"], "0x489b")
        self.assertEqual(r["origin"], "0x10000140c")
        self.assertIsNone(r["runtime_success"])
        self.assertGreater(len(r["evidence"]), 3)
        with review.AnalysisContext(STATE, "arm64e") as ctx:
            review.verify_one(ctx, r, r)

    def test_call_preserved(self):
        self.assertEqual(report(0x1438)["kind"], "indirect")
        r = report(0x1438, "authentication")
        self.assertEqual(r["mnemonic"], "blraa")
        self.assertEqual(r["pointer"], "x8")
        self.assertIsNone(r["origin"])
        self.assertIsNone(r["runtime_success"])

    def test_return(self):
        for off, op in [(0x13AC, "pacibsp"), (0x13F8, "retab")]:
            r = report(off)
            self.assertEqual((r["key"], r["modifier"], r["mnemonic"]), ("ib", "sp", op))

    def test_plain(self):
        with self.assertRaises(ValueError):
            report(0x1304, "authentication", "arm64")

    def test_zero_and_data(self):
        for word, key, mod in [
            (0xDAC123E0, "ia", "zero"),
            (0xDAC11C20, "db", "x1"),
            (0xD63F0C1F, "ib", "zero"),
            (0xD50323BF, "ia", "sp"),
        ]:
            spec = h.authentication_instruction(word)
            self.assertEqual((spec["key"], spec["modifier"]), (key, mod))


class Swift(unittest.TestCase):
    def test_inheritance(self):
        r = report(0x1314)
        self.assertEqual([x["inherited"] for x in r["layout"]], [True, False])
        self.assertTrue(all(x["basis"] == "metadata" for x in r["layout"]))
        self.assertTrue(all(x["status"] == "candidate" for x in r["layout"]))

    def test_struct(self):
        r = report(0x11F8)
        self.assertTrue(
            all(
                x["type_kind"] == "struct"
                for row in r["result_flow"]["alternatives"]
                for x in row["fields"]
            )
        )

    def test_no_invented_names(self):
        self.assertFalse(report(0x16D4)["layout"])
        for off in (0x1454, 0x1464):
            t = report(off)["representation"]
            self.assertEqual(t["tag"], "w1")
            self.assertEqual(t["payload"], "x0")
            self.assertEqual(t["status"], "candidate")
            self.assertNotIn("case", t)
        self.assertNotIn("representation", report(0x14CC))

    def test_capture(self):
        for off, arch, body in (
            (0x13D8, "arm64e", "0x10000140c"),
            (0x12B8, "arm64", "0x1000012e0"),
        ):
            r = report(off, arch=arch)
            self.assertEqual(r["capture"]["body"], body)
            self.assertEqual(r["capture"]["offset"], 16)
            self.assertIsNone(r["capture"]["runtime_target"])
            self.assertFalse(r["fields"])
            self.assertTrue(any(step["address"] == body for step in r["evidence"]))

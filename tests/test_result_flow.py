"""Independent arithmetic and expected outcomes for the result explorer."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import hopper_explain_call as calls
import hopper_explain_function as functions
import hopper_explain_value as values
from tests.test_dispatch import BASE, CASES, SAMPLE
from tests.test_value_flow import RET, SITE, program

OUTCOMES = {
    "swift_protocol": [(192, 193), (1548, 1549)],
    "swift_class": [(8, 9), (15, 16)],
    "swift_closure": [(4, 5), (10, 11)],
    "c_callback": [(6, 7)],
    "cpp_virtual": [(12, 13)],
    "objc": [(192, 193), (1536, 1537)],
}


def site(arch, kind):
    if kind == "objc":
        return BASE + (0x15B4 if arch == "arm64e" else 0x1480)
    return BASE + CASES[arch][kind][0]


@unittest.skipUnless(shutil.which("xcrun"), "Apple tools")
class SampleResults(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reports = {}
        for arch in CASES:
            with functions.AnalysisContext(SAMPLE, arch) as ctx:
                for kind in OUTCOMES:
                    address = site(arch, kind)
                    f = functions.function_report(ctx, address)
                    call = next(c for c in f["calls"] if c["call_site"] == hex(address))
                    cls.reports[arch, kind] = f, call

    def rows(self, arch, kind):
        r = self.reports[arch, kind][1]
        self.assertIn("result_flow", r)
        return r["result_flow"]["alternatives"]

    def test_outer_scope(self):
        for arch in CASES:
            for kind, n in [("c_callback", 9), ("cpp_virtual", 15)]:
                self.assertEqual(self.rows(arch, kind)[0]["outer_result"], n)

    def test_matching_fields(self):
        for arch in CASES:
            for kind, names in [
                ("swift_protocol", {("scale", 0, 64), ("margin", 0, 12)}),
                ("swift_class", {("offset", 16, 5), ("offset", 16, 10)}),
            ]:
                fields = [f for r in self.rows(arch, kind) for f in r["fields"]]
                self.assertEqual({(f["name"], f["offset"], f["value"]) for f in fields}, names)
                for f in fields:
                    self.assertTrue(f["evidence"])
                    self.assertTrue(f["owner"])

    def test_shared_body_distinct_role(self):
        for arch in CASES:
            methods = self.rows(arch, "swift_class")
            for c in self.rows(arch, "swift_closure"):
                self.assertIn(c["body"], [v["body"] for v in methods])
                self.assertNotIn("Renderer", c["calculation"])
                self.assertIn("capture", c["calculation"].lower())

    def test_scope_by_boolean_provenance(self):
        for arch in CASES:
            seen = {}
            for kind in ("swift_protocol", "swift_class", "swift_closure"):
                for r in self.rows(arch, kind):
                    guard = r["condition"]
                    seen.setdefault((guard["source"], guard["bit"], guard["value"]), {})[kind] = r[
                        "value"
                    ]
            self.assertEqual(len(seen), 2)
            self.assertEqual(
                {tuple(row.values()) for row in seen.values()}, {(193, 9, 5), (1549, 16, 11)}
            )

    def test_preserve_old_preview_results(self):
        for arch, off in [("arm64", 0xFB8), ("arm64e", 0x1090)]:
            p = SAMPLE.parent / "PreviewUniversal"
            f = functions.explain_function(p, BASE + off, arch)
            self.assertEqual([o["value"] for o in f["possibilities"]], [193, 1537])
            self.assertEqual(
                [o["value"] for o in f["calls"][0]["result_flow"]["alternatives"]], [193, 1537]
            )

    def test_caller_scope(self):
        for pc, n in [(0x163C, 25), (0x165C, 57)]:
            r = calls.explain(SAMPLE, BASE + 0x161C, "arm64e", caller=BASE + pc)
            self.assertEqual(r.get("selected_caller"), hex(BASE + pc))
            self.assertEqual([x["value"] for x in r["result_flow"]["alternatives"]], [n])

    def test_loop_is_inconclusive(self):
        r = calls.explain(SAMPLE, BASE + 0x168C, "arm64e")
        self.assertFalse(r["result_flow"]["alternatives"])
        self.assertTrue(r["result_flow"]["limitations"])

    def test_two_callers_without_selection(self):
        r = calls.explain(SAMPLE, BASE + 0x161C, "arm64e")["result_flow"]
        self.assertEqual(
            {(x["caller"], x["value"]) for x in r["alternatives"]},
            {(hex(BASE + 0x163C), 25), (hex(BASE + 0x165C), 57)},
        )


def check_example(arch, kind, mode):
    def check(self):
        f, call = self.reports[arch, kind]
        if mode == "function":
            self.assertEqual(
                sorted(v["value"] for v in f["possibilities"]), [p[1] for p in OUTCOMES[kind]]
            )
            self.assertNotIn("value", f["returns"][0]["result"])
            self.assertIn(str(OUTCOMES[kind][0][1]), functions.describe_function(f))
        elif mode == "calculation":
            rows = self.rows(arch, kind)
            self.assertEqual(
                sorted((v["method_result"], v["value"]) for v in rows),
                OUTCOMES[kind],
                call["result_flow"]["limitations"],
            )
            self.assertTrue(all(v["argument"] == 3 and v["calculation"] for v in rows))
        else:
            self.assertIsNone(call["dispatch"]["runtime_target"])
            self.assertTrue(self.rows(arch, kind))
            for row in self.rows(arch, kind):
                self.assertEqual(row["status"], "candidate")
                self.assertIn(call["call_site"], [s["address"] for s in row["evidence"]])
                self.assertTrue(any(s.get("bytes") for s in row["evidence"]))
                self.assertIn(
                    row["body"], [c["implementation"] for c in call["dispatch"]["candidates"]]
                )
                json.dumps(row)

    return check


for architecture in CASES:
    for mechanism in OUTCOMES:
        for check in ("function", "calculation", "proof"):
            setattr(
                SampleResults,
                f"test_{architecture}_{mechanism}_{check}",
                check_example(architecture, mechanism, check),
            )


class LocalCode(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.binary = Path(tmp.name) / "Arithmetic"

    def analyze(self, body, suffix=(0x91000400, RET), n=3):
        start = 2 + len(suffix)
        self.binary.write_bytes(
            program([0xD2800000 | n << 5, 0x94000000 | (start - 1), *suffix, *body], (0, start))
        )
        return calls.explain(self.binary, SITE + 4)["result_flow"]

    def test_recursion_stops(self):
        r = self.analyze([0x94000000, RET])
        self.assertEqual(r["alternatives"], [])
        self.assertIn("recurs", str(r["limitations"]).lower())

    def test_unknown_memory(self):
        r = self.analyze([0xF9400000, RET])
        self.assertFalse(r["alternatives"])
        self.assertTrue(r["limitations"])

    def test_overwritten_return_is_not_a_result(self):
        r = self.analyze([0x91000400, RET], [0x528000A0, RET])
        self.assertFalse(r["alternatives"])
        self.assertTrue(r["limitations"])

    def test_unsupported_callee(self):
        self.assertFalse(self.analyze([0xFFFFFFFF, RET])["alternatives"])

    def test_three_boundaries(self):
        code = [
            0xD2800060,
            0x94000003,
            0x91000400,
            RET,
            0x94000003,
            0x91000800,
            RET,
            0x94000003,
            0x91000C00,
            RET,
            0x91001000,
            RET,
        ]
        self.binary.write_bytes(program(code, (0, 4, 7, 10)))
        r = calls.explain(self.binary, SITE + 4)["result_flow"]
        self.assertEqual([a["value"] for a in r["alternatives"]], [13])

    def test_fourth_boundary_is_partial(self):
        code = (
            [0xD2800060, 0x94000003, 0x91000400, RET]
            + [0x94000003, 0x91000800, RET] * 3
            + [0x91001000, RET]
        )
        self.binary.write_bytes(program(code, (0, 4, 7, 10, 13)))
        r = calls.explain(self.binary, SITE + 4)["result_flow"]
        self.assertFalse(r["alternatives"])
        self.assertIn("depth", str(r["limitations"]).lower())

    def test_compare_and_select(self):
        for n, expected in [(3, 4), (1, 1)]:
            r = self.analyze([0xF100081F, 0x9A9FC000, RET], n=n)
            self.assertEqual(r["alternatives"][0]["value"], expected)

    def test_follow_multiply_add(self):
        r = self.analyze([RET], [0x9B000000, RET])
        self.assertEqual([v["kind"] for v in r["uses"]], ["arithmetic", "return"])

    def test_negative_shift(self):
        row = self.analyze([0xD1001400, 0x9341FC00, RET], n=3)["alternatives"][0]
        self.assertEqual(row["method_result"], 2**64 - 1)
        self.assertEqual(row["value"], 0)
        self.assertIn("asr", row["calculation"])

    def test_csel_proof(self):
        row = self.analyze([0xF100081F, 0x9A9FC000, RET])["alternatives"][0]
        self.assertIn("gt", row["calculation"])

    def test_forward_uses_survive_unresolved_predecessor_loop(self):
        self.binary.write_bytes(program([0xD503201F, 0xB5000001, 0x91000400, RET]))
        report = values.explain_value(self.binary, SITE + 8, "x0")
        self.assertEqual(report["result"]["status"], "unknown")
        self.assertEqual([u["kind"] for u in report["uses"]], ["arithmetic", "return"])

    def test_follow_store(self):
        r = self.analyze([RET], [0xF90007E0, RET])
        self.assertEqual([v["kind"] for v in r["uses"]], ["store", "return"])

    def test_follow_move_into_argument(self):
        r = self.analyze([RET], [0xAA0003E1, 0x94000002, RET])
        self.assertIn("argument", [v["kind"] for v in r["uses"]])

    def test_follow_branch(self):
        r = self.analyze([RET], [0xF100041F, 0x54000040, RET, RET])
        self.assertEqual([v["kind"] for v in r["uses"]], ["comparison", "branch"])

    def test_follow_value(self):
        self.binary.write_bytes(program([0xD2800068, 0xAA0803E0, RET]))
        v = values.explain_value(self.binary, SITE, "x8", after=True)
        self.assertEqual([i["kind"] for i in v["uses"]], ["copy", "return"])

    def test_no_follow_after_overwrite(self):
        r = self.analyze([RET], [0xD2800060, RET])
        self.assertEqual(r["uses"], [])


def arithmetic_case(op, n, want):
    def verify(self):
        row = self.analyze([op, RET], n=n)["alternatives"][0]
        self.assertEqual(row["method_result"], want)
        self.assertEqual(row["value"], want + 1)
        self.assertTrue(row["calculation"])

    return verify


for name, op, n, expected in (
    ("add32_register", 0x0B000000, 3, 6),
    ("sub32_register", 0x4B000000, 3, 0),
    ("sub64_register", 0xCB000000, 3, 0),
    ("mul32_register", 0x1B007C00, 4, 16),
    ("madd32", 0x1B000000, 4, 20),
    ("madd64", 0x9B000000, 4, 20),
    ("add", 0x91001400, 3, 8),
    ("sub", 0xD1000400, 2, 1),
    ("mul", 0x9B007C00, 4, 16),
    ("shift_add", 0x8B000800, 3, 15),
    ("lsl", 0xD37EF400, 4, 16),
    ("lsr", 0xD342FC00, 12, 3),
    ("wrap32", 0x51000400, 0, 0xFFFFFFFF),
    ("zero", 0xD1000C00, 3, 0),
    ("and", 0x92400000, 6, 0),
    ("xor", 0xD2400000, 4, 5),
    ("subtract32", 0x51000800, 5, 3),
    ("add32", 0x11001000, 7, 11),
):
    setattr(LocalCode, "test_" + name, arithmetic_case(op, n, expected))

"""StateUniversal captures more than one field and prints several dependent results."""

import shutil
import unittest
from unittest.mock import patch

import hopper_explain_call as calls
from hopper_explain_call import AnalysisContext
from tests.test_dispatch import BASE, SAMPLE

STATE = SAMPLE.parent / "StateUniversal"


@unittest.skipUnless(shutil.which("xcrun"), "Apple tools")
class StateResults(unittest.TestCase):
    def results(self, arch, off):
        with AnalysisContext(STATE, arch) as ctx:
            return ctx.explain(BASE + off)["result_flow"]

    def test_compare_paths_without_cartesian_product(self):
        for arch, off in (("arm64", 0x1408), ("arm64e", 0x1504)):
            with AnalysisContext(SAMPLE, arch) as ctx:
                self.assertTrue(hasattr(calls, "compare_paths"))
                comparison = calls.compare_paths(ctx, ctx.explain(BASE + off))
                self.assertEqual(len(comparison), 2)
                for i, expected in enumerate([(193, 9, 5), (1549, 16, 11)]):
                    found = {item["kind"]: item["value"] for item in comparison[i]["results"]}
                    self.assertEqual(
                        tuple(found[x] for x in ("swift_protocol", "swift_class", "swift_closure")),
                        expected,
                    )

    def test_boxed_or_short_storage_rejects_standard_price(self):
        for slot, raw in ((0x4120, 0x20007), (0x4110, 8), (0x4118, 8)):
            with self.subTest(slot=slot), AnalysisContext(STATE, "arm64e") as ctx:
                original = ctx.text.read_data

                def altered(address, size, sections, slot=slot, raw=raw, original=original):
                    if address == BASE + slot:
                        return raw.to_bytes(size, "little")
                    return original(address, size, sections)

                with patch.object(ctx.text, "read_data", altered):
                    r = ctx.explain(BASE + 0x11F8)
                self.assertEqual([x["value"] for x in r["result_flow"]["alternatives"]], [57])
                self.assertEqual(len(r["dispatch"]["candidates"]), 2)
                self.assertIn("storage", str(r["result_flow"]["limitations"]))

    def test_guard_records_original_producer(self):
        for r in self.results("arm64e", 0x11F8)["alternatives"]:
            evidence = {step["address"] for step in r["evidence"]}
            self.assertIn(r["condition"]["source"], evidence)
            self.assertIn(hex(BASE + 0xC28), evidence)
            self.assertIn(hex(BASE + 0xCD4), evidence)

    def test_shared_rush_flag(self):
        for arch, off in (("arm64", 0x1120), ("arm64e", 0x11F8)):
            with AnalysisContext(STATE, arch) as ctx:
                paths = calls.compare_paths(ctx, ctx.explain(BASE + off))
                self.assertEqual(
                    [[r["value"] for r in p["results"]] for p in paths], [[15, 6, 12], [57, 19, 22]]
                )

    def test_direct_and_uses(self):
        for arch, off, branch in (("arm64e", 0x14A4, 0x14C0), ("arm64", 0x1368, 0x1380)):
            self.assertEqual([a["value"] for a in self.results(arch, off)["alternatives"]], [45])
            self.assertEqual(
                [u["kind"] for u in self.results(arch, branch)["uses"]],
                ["comparison", "selection", "selection", "return"],
            )

    def test_runtime_callback(self):
        for arch, off in (("arm64e", 0x16F4), ("arm64", 0x15A8)):
            self.assertEqual(self.results(arch, off)["alternatives"], [])

    def test_escaping_closure(self):
        for arch, off in (("arm64e", 0x1438), ("arm64", 0x1304)):
            self.assertEqual(self.results(arch, off)["alternatives"], [])


def outcome(arch, off, expected, fieldnames):
    def verify(self):
        r = self.results(arch, off)
        self.assertEqual(sorted(v["value"] for v in r["alternatives"]), expected, r["limitations"])
        for row in r["alternatives"]:
            self.assertEqual(row["condition"]["value"], expected.index(row["value"]))
            self.assertEqual(
                {f["name"] for f in row["fields"]}, fieldnames[row["condition"]["value"]]
            )

    return verify


for arch, protocol, cls, capture in (
    ("arm64e", 0x11F8, 0x1364, 0x1398),
    ("arm64", 0x1120, 0x1250, 0x127C),
):
    setattr(
        StateResults,
        "test_protocol_" + arch,
        outcome(arch, protocol, [15, 57], [{"price", "fee"}, {"price", "extraUnits"}]),
    )
    setattr(
        StateResults,
        "test_class_" + arch,
        outcome(arch, cls, [6, 19], [{"fee"}, {"fee", "surcharge"}]),
    )
    setattr(
        StateResults,
        "test_closure_" + arch,
        outcome(arch, capture, [12, 22], [{"capture"}, {"capture"}]),
    )

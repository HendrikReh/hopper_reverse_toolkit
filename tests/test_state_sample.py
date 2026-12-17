"""Cross-check the stripped StateUniversal exercise with the compiler and its source."""

import hashlib
import platform
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from _swift_metadata import swift_metadata
from hopper_explain_branch import explain_branch
from hopper_explain_call import AnalysisContext, indirect_call

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "StateUniversal"
BUILD = SAMPLE.parent / "state" / "build.sh"
ARCHES = ("arm64", "arm64e")
BASE = 0x100000000


class StateSampleTests(unittest.TestCase):
    def test_stripped_fields_and_pricing_alternatives(self):
        for arch in ARCHES:
            with self.subTest(arch=arch), AnalysisContext(SAMPLE, arch) as ctx:
                report = swift_metadata(ctx.text)
                self.assertFalse(report["partial"], report["warnings"])
                fields = {
                    row["name"]: [field["name"] for field in row["fields"]]
                    for row in report["types"]
                }
                self.assertEqual(fields["StateDemo.Quote"], ["units", "price", "fee"])
                self.assertEqual(fields["StateDemo.Courier"], ["fee"])
                self.assertEqual(fields["StateDemo.PriorityCourier"], ["surcharge"])
                self.assertEqual(fields["StateDemo.Discount"], ["amount", "none"])
                self.assertEqual(
                    {(row["type"], row["protocol"]) for row in report["conformances"]},
                    {
                        ("StateDemo.Standard", "StateDemo.Pricing"),
                        ("StateDemo.Express", "StateDemo.Pricing"),
                    },
                )

    def test_address_card(self):
        self.assertEqual(
            hashlib.sha256(SAMPLE.read_bytes()).hexdigest(),
            "d4d3c712da64f3e28685348f8071e58c138a2fcb728ca7b843124591a3d24720",
        )
        for arch, invoice_call, subtotal_call, band_call, zone, lane in (
            ("arm64", 0x1368, 0x134C, 0x1380, 0x1390, 0x139C),
            ("arm64e", 0x14A4, 0x1484, 0x14C0, 0x14D0, 0x14DC),
        ):
            with self.subTest(arch=arch), AnalysisContext(SAMPLE, arch) as ctx:
                outer = ctx.explain(BASE + invoice_call)
                inner = ctx.explain(BASE + subtotal_call)
                self.assertEqual(outer["flow"]["inputs"]["x0"]["value"], 5)
                self.assertEqual(outer["flow"]["return_use"]["immediate"], 2)
                self.assertEqual(inner["flow"]["return_use"]["immediate"], 3)
                self.assertEqual(outer["target"], hex(ctx.flow().entry(BASE + subtotal_call)))
                self.assertEqual(ctx.explain(BASE + band_call)["target"], outer["target"])
                for site, reg in ((zone, "x0"), (lane, "x1")):
                    branch = explain_branch(SAMPLE, BASE + site, arch)
                    self.assertEqual(branch["destination"], reg)
                    self.assertIn(
                        hex(BASE + band_call), {item["address"] for item in branch["evidence"]}
                    )


@unittest.skipUnless(
    sys.platform == "darwin" and Path("/usr/bin/xcrun").exists(),
    "Requires Apple command line tools",
)
class RebuiltStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        subprocess.run([BUILD, cls.work], check=True, stdout=subprocess.PIPE)

    def test_stripped_calls_against_unstripped_symbols(self):
        for arch in ARCHES:
            with self.subTest(arch=arch), AnalysisContext(self.work / SAMPLE.name, arch) as ctx:
                symbols = subprocess.check_output(["xcrun", "nm", "-n", self.work / arch])
                names = subprocess.check_output(
                    ["xcrun", "swift-demangle", "--compact"], input=symbols
                ).decode()
                starts = {
                    name: int(addr, 16)
                    for addr, name in re.findall(
                        r"(?m)^([a-f0-9]+) [tT] (?:StateDemo\.)?(\w+)(?:\(|$)", names
                    )
                }
                for caller, callee in (
                    ("invoice", "subtotal"),
                    ("subtotal", "rate"),
                    ("band", "subtotal"),
                ):
                    targets = [
                        ctx.explain(pc)["target"]
                        for pc in ctx.flow().words(starts[caller])
                        if ctx.transfer(pc)["mnemonic"] == "bl"
                    ]
                    self.assertEqual(targets, [hex(starts[callee])])

                for wrapper, expected in (
                    (
                        "viaPricing",
                        (
                            r"protocol witness for .* in conformance StateDemo\.Standard :",
                            r"protocol witness for .* in conformance StateDemo\.Express :",
                        ),
                    ),
                    (
                        "viaCourier",
                        (r"StateDemo\.Courier\.charge\(", r"StateDemo\.PriorityCourier\.charge\("),
                    ),
                    ("viaCapture", (r"partial apply forwarder for closure .* in StateDemo$",)),
                    ("viaEscaping", (r"partial apply forwarder .* StateDemo\.makeAdjustment\(",)),
                    ("_via_callback", (r"_pack$", r"_insure$")),
                ):
                    with self.subTest(wrapper=wrapper):
                        words = ctx.flow().words(starts[wrapper])
                        calls = [pc for pc, word in words.items() if indirect_call(word)]
                        self.assertEqual(len(calls), 1)
                        dispatch = ctx.explain(calls[0])["dispatch"]
                        self.assertIsNone(dispatch["runtime_target"])
                        candidates = {int(c["implementation"], 16) for c in dispatch["candidates"]}
                        addresses = {
                            int(addr, 16)
                            for pattern in expected
                            for addr in re.findall(rf"(?m)^([a-f0-9]+) [tT] {pattern}", names)
                        }
                        self.assertEqual(len(addresses), len(expected))
                        if wrapper in ("viaEscaping", "_via_callback"):
                            # An escaped context or a tail call may hide the code pointer.
                            self.assertLessEqual(candidates, addresses)
                        else:
                            self.assertEqual(candidates, addresses)

    @unittest.skipUnless(platform.machine() == "arm64", "Requires an Apple silicon host")
    def test_rebuilt_output(self):
        # Run only locally compiled code. Each line can be checked by hand.
        for flags, expected in (
            ([], "14 15 6\n12 10\n0 14\n45 2 3\n10 7\n"),
            (["--coupon"], "14 15 6\n12 10\n6 8\n45 2 3\n10 7\n"),
            (["--rush"], "49 57 19\n22 21\n0 49\n45 7 9\n31 15\n"),
            (["--rush", "--coupon"], "49 57 19\n22 21\n6 43\n45 7 9\n31 15\n"),
        ):
            with self.subTest(flags=flags):
                output = subprocess.check_output([self.work / SAMPLE.name, *flags], text=True)
                self.assertEqual(output, expected)

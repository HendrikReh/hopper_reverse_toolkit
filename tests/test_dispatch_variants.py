"""Discover compiler-generated dispatch sites independently of the stripped analyzer."""

import re
import subprocess
import sys
import tempfile
import unittest
from itertools import pairwise
from pathlib import Path

from _swift_metadata import swift_metadata
from hopper_explain_call import AnalysisContext

SOURCE = Path(__file__).resolve().parents[1] / "examples" / "dispatch" / "variants"


def compiler_key(work, arch):
    """Use names for function bounds and otool on the paired stripped file for calls."""
    symbols = subprocess.check_output(["xcrun", "nm", "-n", work / arch])
    names = subprocess.check_output(
        ["xcrun", "swift-demangle", "--compact"], input=symbols
    ).decode()
    text = [
        (int(address, 16), name)
        for address, name in re.findall(r"(?m)^([a-f0-9]+) [tT] (.+)$", names)
    ]
    asm = subprocess.check_output(
        ["xcrun", "otool", "-tvV", work / (arch + ".stripped")], text=True
    )
    indirect = [
        int(address, 16) for address in re.findall(r"(?m)^([a-f0-9]+)\s+blr\w*\s+x\d+", asm)
    ]
    sites = {}
    for (start, name), (end, _) in pairwise(text):
        match = re.match(r"DispatchVariants\.(via\w+)[(<]", name)
        if name == "_via_multiple" or match:
            key = match[1] if match else "via_multiple"
            sites[key] = [addr for addr in indirect if start <= addr < end]
    return names, sites


@unittest.skipUnless(
    sys.platform == "darwin" and Path("/usr/bin/xcrun").exists(),
    "Requires Apple command line tools",
)
class DispatchVariantsTests(unittest.TestCase):
    def test_stripped_variants_against_compiler_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            build = subprocess.run(
                ["/bin/sh", SOURCE / "build.sh", work], capture_output=True, text=True, check=False
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            for arch in ("arm64", "arm64e"):
                with self.subTest(arch=arch):
                    names, sites = compiler_key(work, arch)
                    self.assertEqual(
                        {wrapper: len(calls) for wrapper, calls in sites.items()},
                        {
                            "viaRendering": 1,
                            "viaOther": 1,
                            "viaInherited": 1,
                            "viaGeneric": 1,
                            "viaAssociated": 1,
                            "viaNested": 2,
                            "via_multiple": 1,
                        },
                    )
                    self.assertIn("__ZTI6Duplex", names)
                    self.assertRegex(names, r"__ZThn\d+_NK6Duplex4drawEl")
                    with AnalysisContext(work / (arch + ".stripped"), arch) as ctx:
                        metadata = swift_metadata(ctx.text)
                        self.verify_conformances(names, metadata)
                        for wrapper, addresses in sites.items():
                            for site in addresses:
                                with self.subTest(wrapper=wrapper, site=hex(site)):
                                    report = ctx.explain(site)
                                    self.assertEqual(report["kind"], "indirect")
                                    self.assertIsNone(report["target"])
                                    self.assertTrue(report["flow"]["target_register"])
                                    dispatch = report["dispatch"]
                                    self.assertIsNone(dispatch["runtime_target"])
                                    roles = {
                                        c["type"] for c in dispatch["candidates"] if c.get("type")
                                    }
                                    if wrapper == "viaRendering":
                                        self.assertEqual(
                                            roles,
                                            {"DispatchVariants.Preview", "DispatchVariants.Poster"},
                                        )
                                    elif wrapper == "viaOther":
                                        self.assertEqual(roles, {"DispatchVariants.Unrelated"})
                                    elif wrapper == "via_multiple":
                                        self.assertEqual(dispatch["candidates"], [])
                                        self.assertIn(
                                            "secondary", " ".join(dispatch["limitations"]).lower()
                                        )
                                    elif wrapper in (
                                        "viaGeneric",
                                        "viaInherited",
                                        "viaAssociated",
                                        "viaNested",
                                    ):
                                        self.assertEqual(dispatch["candidates"], [])
                                        self.assertTrue(dispatch["limitations"])
                                        if wrapper == "viaGeneric":
                                            self.assertIn(
                                                "generic", " ".join(dispatch["limitations"]).lower()
                                            )

    def verify_conformances(self, names, metadata):
        conformances = {(row["type"], row["protocol"]): row for row in metadata["conformances"]}
        for item, protocol in (
            ("Poster", "Rendering"),
            ("Preview", "Rendering"),
            ("Preview", "Captioning"),
            ("Preview", "Scaling"),
            ("Unrelated", "Rendering"),
        ):
            key = "DispatchVariants." + item, "DispatchVariants." + protocol
            self.assertIn(key, conformances)
            row = conformances[key]
            relation = re.escape(f"{key[0]} : {key[1]}")
            for field, symbol in (
                ("address", "protocol conformance descriptor"),
                ("witness_table", "protocol witness table"),
            ):
                address = int(row[field], 16)
                self.assertRegex(names, rf"(?m)^0*{address:x} \w {symbol} for {relation}\b")

"""Build the same Swift source twice, then analyze stripped slices without using symbol names."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hopper_explain_call import explain, proposal
from hopper_export_metadata import apple_imports


def xcrun(*args):
    return subprocess.run(
        ["/usr/bin/xcrun", *args], check=True, stdout=subprocess.PIPE, text=True
    ).stdout


@unittest.skipUnless(
    sys.platform == "darwin" and Path("/usr/bin/xcrun").exists(),
    "Requires macOS with Apple command line tools",
)
class CompiledCase(unittest.TestCase):
    def test_stripped_swift_dispatch(self):
        fixture = Path(__file__).parent / "fixtures" / "Preview.swift"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fat = root / "Universal Preview"
            stripped = []
            sites = {}
            for arch in ("arm64", "arm64e"):
                executable = root / arch
                xcrun(
                    "swiftc",
                    "-module-cache-path",
                    root / "cache",
                    "-O",
                    "-g",
                    "-target",
                    f"{arch}-apple-macosx15.0",
                    "-module-name",
                    "Preview",
                    fixture,
                    "-o",
                    executable,
                )
                thin = root / (arch + ".stripped")
                xcrun("strip", "-S", "-x", "-o", thin, executable)
                stripped.append(thin)
                # Use the symbol key and otool solely to choose the cursor and grade the answer.
                symbols = xcrun("nm", "-n", executable)
                stub = re.search(r"(?m)^([0-9a-f]+) \w _objc_msgSend\$renderPage:$", symbols)
                self.assertIsNotNone(stub)
                branch = re.search(
                    rf"(?m)^([0-9a-f]+)\s+bl\s+0x{int(stub[1], 16):x}\b",
                    xcrun("otool", "-tvV", thin),
                )
                self.assertIsNotNone(branch)
                sites[arch] = int(branch[1], 16)
            xcrun("lipo", "-create", *stripped, "-output", fat)
            with self.assertRaisesRegex(ValueError, "one matching"):
                explain(fat, sites["arm64"])
            for arch, thin in zip(sites, stripped):
                with self.subTest(arch=arch):
                    report = explain(fat, sites[arch], arch)
                    self.assertEqual(report["warnings"], [])
                    self.assertEqual(report["kind"], "objc")
                    self.assertEqual(report["selector"], "renderPage:")
                    self.assertIsNone(report["receiver"])
                    self.assertEqual(report["import"]["symbol"], "_objc_msgSend")
                    self.assertEqual(
                        report["import"]["binding"],
                        "auth-bind" if arch == "arm64e" else "bind",
                    )
                    self.assertEqual(
                        report["stub"]["branch"],
                        "braa x16, x17" if arch == "arm64e" else "br x16",
                    )
                    self.assertEqual(
                        {m["display_class"] for m in report["candidates"]},
                        {"Preview.ThumbnailRenderer", "Preview.PosterRenderer"},
                    )
                    self.assertTrue(all(m["tail_target"] for m in report["candidates"]))
                    self.assertEqual(
                        proposal(report)["inline_comments"][0]["comment"],
                        "Sends renderPage:",
                    )
                    self.assertEqual(
                        explain(thin, sites[arch])["image"]["sha256"],
                        report["image"]["sha256"],
                    )
                    warnings = []

                    class Document:
                        def getExecutableFilePath(self):
                            return str(fat)

                    libs, imports = apple_imports(Document(), report["image"], warnings)
                    self.assertFalse(warnings)
                    self.assertIn("Foundation", {lib["framework"] for lib in libs})
                    self.assertTrue(any("Swift." in i.get("demangled", "") for i in imports))

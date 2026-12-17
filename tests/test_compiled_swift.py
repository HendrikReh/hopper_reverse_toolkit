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

    def test_indirect_callback_register(self):
        fixture = Path(__file__).parent / "fixtures" / "Callback.c"
        self.assertTrue(fixture.exists())
        with tempfile.TemporaryDirectory() as tmp:
            for arch in ("arm64", "arm64e"):
                with self.subTest(arch=arch):
                    binary = Path(tmp) / arch
                    xcrun(
                        "clang",
                        "-O1",
                        "-target",
                        f"{arch}-apple-macosx15.0",
                        fixture,
                        "-o",
                        binary,
                    )
                    disassembly = xcrun("otool", "-tvV", binary)
                    call = re.search(r"(?m)^([a-f0-9]+)\s+(blr\w*)\s+(x\d+)", disassembly)
                    self.assertIsNotNone(call)
                    report = explain(binary, int(call[1], 16))
                    self.assertEqual(report["mnemonic"], call[2])
                    self.assertEqual(report["flow"]["target_register"], call[3])
                    self.assertIsNone(report["target"])
                    self.assertEqual(report["flow"]["return_use"]["immediate"], 1)
                    arg = report["flow"]["inputs"][call[3]]
                    callback = int(
                        re.search(r"(?m)^_double_page:\n([a-f0-9]+)", disassembly)[1],
                        16,
                    )
                    if arch == "arm64e":
                        self.assertEqual(arg.get("unsigned_origin"), hex(callback))
                        self.assertNotIn("value", arg)
                        self.assertEqual(arg["status"], "candidate")
                    else:
                        self.assertEqual(arg["value"], callback)
                    with self.assertRaises(ValueError):
                        proposal(report)

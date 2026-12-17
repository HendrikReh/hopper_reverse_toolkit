"""Swift reflection in stripped executables. No running sample or disassembler required."""

import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from _apple import select_image
from _swift_metadata import swift_metadata
from hopper_explain_call import AnalysisContext, Text, explain, indirect_call

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "DispatchUniversal"


def read_swift(path, arch, slide=0):
    image, header = select_image(path, arch)
    image["image_base"] = hex(int(image["preferred_base"], 16) + slide)
    with path.open("rb") as stream:
        return swift_metadata(Text(stream, image, header))


class SwiftMetadataTests(unittest.TestCase):
    def test_stripped_dispatch(self):
        for arch in ("arm64", "arm64e"):
            with self.subTest(arch=arch):
                report = read_swift(SAMPLE, arch)
                json.dumps(report)
                self.assertFalse(report["partial"], report["warnings"])
                types = {row["name"]: row for row in report["types"]}
                for name, kind, fields in (
                    ("DispatchDemo.Thumbnail", "struct", ["scale"]),
                    ("DispatchDemo.Page", "enum", ["number", "cover"]),
                    ("DispatchDemo.Renderer", "class", ["offset"]),
                ):
                    self.assertEqual(types[name]["kind"], kind)
                    self.assertEqual([f["name"] for f in types[name]["fields"]], fields)
                (protocol,) = report["protocols"]
                self.assertEqual(protocol["name"], "DispatchDemo.Rendering")
                self.assertEqual(protocol["requirement_count"], 1)
                self.assertEqual(
                    {c["type"] for c in report["conformances"]},
                    {"DispatchDemo.Thumbnail", "DispatchDemo.Poster"},
                )
                for c in report["conformances"]:
                    self.assertEqual(c["type_address"], types[c["type"]]["address"])
                    self.assertEqual(c["protocol_address"], protocol["address"])
                    self.assertEqual(c["protocol"], protocol["name"])
                    self.assertEqual(c["witness_table_status"], "candidate")
                    self.assertIn(c["witness_table"], {"0x100004038", "0x100004048"})

    def test_rebased_metadata(self):
        original = read_swift(SAMPLE, "arm64")
        rebased = read_swift(SAMPLE, "arm64", 0x10000)
        for group in ("types", "protocols", "conformances"):
            for old, new in zip(original[group], rebased[group], strict=True):
                for key in ("address", "protocol_address", "type_address", "witness_table"):
                    if old.get(key):
                        self.assertEqual(int(new[key], 16), int(old[key], 16) + 0x10000)

    def test_witness_must_fit_a_known_data_range(self):
        image, header = select_image(SAMPLE, "arm64")
        text = Text(io.BytesIO(SAMPLE.read_bytes()), image, header)
        text.data_ranges = [(0x100004038, 0x100004040), (0x100004048, 0x10000404F)]
        report = swift_metadata(text)
        self.assertTrue(report["partial"])
        first, second = report["conformances"]
        self.assertEqual(first["witness_table"], "0x100004038")
        self.assertIsNone(second["witness_table"])

    def test_bad_conformance_references_keep_unaffected_data(self):
        image, header = select_image(SAMPLE, "arm64")
        data = bytearray(SAMPLE.read_bytes())
        text = Text(io.BytesIO(data), image, header)
        row = swift_metadata(text)["conformances"][0]
        offset = text.location(int(row["address"], 16))[1]
        # An indirect protocol reference, an unsupported type and an invalid witness.
        data[offset] |= 1
        struct.pack_into("<iI", data, offset + 8, 0x7FFFFFF8, 8)
        text.file = io.BytesIO(data)
        report = swift_metadata(text)
        self.assertTrue(report["partial"])
        bad, good = report["conformances"]
        self.assertIsNone(bad["protocol"])
        self.assertIsNone(bad["type"])
        self.assertIsNone(bad["witness_table"])
        self.assertEqual(bad["witness_table_status"], "unknown")
        self.assertEqual(good["type"], "DispatchDemo.Poster")
        self.assertEqual(len(report["types"]), 7)


class MalformedSwiftTests(unittest.TestCase):
    def setUp(self):
        # Synthetic sections with backward relative references to a module and names.
        self.data = bytearray(256)
        self.text = Text.__new__(Text)
        self.text.document = None
        self.text.image = {"slice_offset": 0}
        self.text.slide = 0
        self.text.sections = [
            (0, 32, 0, "__cstring"),
            (32, 128, 32, "__const"),
            (128, 168, 128, "__swift5_fieldmd"),
            (168, 172, 168, "__swift5_types"),
        ]
        self.data[:14] = b"Demo\x00One\x00name\x00"
        struct.pack_into("<IIi", self.data, 32, 0, 0, -40)
        struct.pack_into("<IiiiIII", self.data, 48, 17, -20, -51, 0, 64, 1, 0)
        struct.pack_into("<iiHHI", self.data, 128, 0, 0, 0, 12, 1)
        struct.pack_into("<Iii", self.data, 144, 0, 0, -143)
        struct.pack_into("<ii", self.data, 168, -120, 0)

    def scan(self):
        self.text.file = io.BytesIO(self.data)
        return swift_metadata(self.text)

    def test_bad_entry_preserves_other_records(self):
        self.text.sections[-1] = (168, 176, 168, "__swift5_types")
        for offset in (0, -119, 1234567):
            struct.pack_into("<i", self.data, 172, offset)
            result = self.scan()
            self.assertTrue(result["partial"])
            self.assertTrue(result["warnings"])
            self.assertEqual(len(result["types"]), 1)
            item = result["types"][0]
            self.assertEqual(item["name"], "Demo.One")
            self.assertEqual(item["fields"][0]["name"], "name")

    def test_bad_fields_preserve_type(self):
        original = self.data.copy()
        for offset, fmt, value in ((138, "H", 1), (140, "I", 0xFFFFFFFF), (152, "i", 2000)):
            with self.subTest(offset=offset):
                self.data[:] = original
                struct.pack_into("<" + fmt, self.data, offset, value)
                result = self.scan()
                self.assertTrue(result["partial"])
                self.assertEqual(result["types"][0]["fields"], [])

    def test_parent_cycle_and_missing_terminator(self):
        struct.pack_into("<i", self.data, 52, -4)
        self.assertTrue(self.scan()["partial"])
        struct.pack_into("<i", self.data, 52, -20)
        self.data[5:32] = b"x" * 27
        self.assertFalse(self.scan()["types"])

    def test_bounded_index_and_warnings(self):
        self.text.sections[-1] = (168, 1 << 40, 168, "__swift5_types")
        report = self.scan()
        self.assertTrue(report["partial"])
        self.assertLessEqual(len(report["warnings"]), 32)
        self.assertIn("limit", report["warnings"][0])
        self.assertEqual(report["types"][0]["name"], "Demo.One")

    def test_empty_sections(self):
        self.text.sections.clear()
        report = self.scan()
        self.assertFalse(report["partial"])
        for key in ("types", "protocols", "conformances", "warnings"):
            self.assertEqual(report[key], [])


class DispatchTests(unittest.TestCase):
    def test_address_card(self):
        self.assertEqual(
            hashlib.sha256(SAMPLE.read_bytes()).hexdigest(),
            "31e729d6c5c8bba1891e98d4f9c32e87c3b2b3a4d78a5303ca7cf8d61491f658",
        )
        for arch, indirect, message, direct, loop in (
            ("arm64", [0x1408, 0x1460, 0x14A8, 0x16E8, 0x1734], 0x1480, 0x14DC, 0x1540),
            ("arm64e", [0x1504, 0x1590, 0x15E4, 0x1848, 0x18B4], 0x15B4, 0x161C, 0x168C),
        ):
            with self.subTest(arch=arch), SAMPLE.open("rb") as stream:
                text = Text(stream, *select_image(SAMPLE, arch))
                base = int(text.image["preferred_base"], 16)
                for offset in indirect:
                    word = int.from_bytes(text.read(base + offset, 4), "little")
                    self.assertIsNotNone(indirect_call(word))
                report = explain(SAMPLE, base + message, arch)
                self.assertEqual(report["stub"]["section"], "__objc_stubs")
                report = explain(SAMPLE, base + direct, arch)
                arg = report["flow"]["inputs"]["x0"]
                self.assertEqual(arg["status"], "conflicting")
                self.assertEqual({alt["value"] for alt in arg["alternatives"]}, {3, 7})
                repeated = explain(SAMPLE, base + loop, arch)
                self.assertEqual(report["target"], repeated["target"])
                self.assertEqual(repeated["flow"]["inputs"]["x0"]["status"], "unknown")

    @unittest.skipUnless(
        sys.platform == "darwin" and Path("/usr/bin/xcrun").exists(),
        "Requires Apple command line tools",
    )
    def test_rebuilt_metadata_against_unstripped_symbols(self):
        with tempfile.TemporaryDirectory() as work:
            build = SAMPLE.parent / "dispatch" / "build.sh"
            subprocess.run([build, work], check=True, stdout=subprocess.PIPE)
            for arch in ("arm64", "arm64e"):
                with self.subTest(arch=arch):
                    symbols = subprocess.check_output(
                        ["/usr/bin/xcrun", "nm", "-n", Path(work) / arch]
                    )
                    names = subprocess.check_output(
                        ["/usr/bin/xcrun", "swift-demangle", "--compact"], input=symbols
                    ).decode()
                    report = read_swift(Path(work) / SAMPLE.name, arch)
                    self.assertFalse(report["partial"], report["warnings"])
                    self.assertEqual(len(report["conformances"]), 2)
                    for c in report["conformances"]:
                        label = f"{c['type']} : {c['protocol']}"
                        for key, prefix in (
                            ("address", "protocol conformance descriptor"),
                            ("witness_table", "protocol witness table"),
                        ):
                            address = int(c[key], 16)
                            self.assertRegex(
                                names, rf"(?m)^0*{address:x} \w {prefix} for {re.escape(label)}\b"
                            )

                    # Map stripped callers to independent compiler names. The same
                    # address can have several names, so keep every matching alias.
                    entries = [
                        (int(addr, 16), name)
                        for addr, name in re.findall(r"(?m)^([a-f0-9]+) [tT] (.+)$", names)
                    ]
                    with AnalysisContext(Path(work) / SAMPLE.name, arch) as ctx:
                        for wrapper, patterns in (
                            (
                                "DispatchDemo.viaProtocol(",
                                (
                                    "protocol witness for .* in conformance DispatchDemo.Thumbnail :",
                                    "protocol witness for .* in conformance DispatchDemo.Poster :",
                                ),
                            ),
                            (
                                "DispatchDemo.viaClass(",
                                (
                                    r"DispatchDemo.Renderer.draw\(",
                                    r"DispatchDemo.BorderRenderer.draw\(",
                                ),
                            ),
                            ("DispatchDemo.viaClosure(", ("partial apply forwarder for closure",)),
                            ("_via_callback", ("_double_page$",)),
                            ("__Z11via_virtual", ("__ZNK5Paper4draw",)),
                        ):
                            start = next(addr for addr, n in entries if n.startswith(wrapper))
                            calls = [
                                pc for pc, w in ctx.flow().words(start).items() if indirect_call(w)
                            ]
                            self.assertEqual(len(calls), 1)
                            dispatch = ctx.explain(calls[0])["dispatch"]
                            actual = {int(c["implementation"], 16) for c in dispatch["candidates"]}
                            expected = {
                                addr for addr, n in entries if any(re.match(p, n) for p in patterns)
                            }
                            self.assertEqual(len(expected), len(patterns))
                            self.assertEqual(actual, expected)
                            self.assertIsNone(dispatch["runtime_target"])

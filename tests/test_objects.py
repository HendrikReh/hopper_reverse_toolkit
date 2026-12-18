"""Mach-O objects have section-relative references and no linked image UUID."""

import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

import hopper_mcp as mcp
import hopper_review as review
import hopper_toolkit as h
import investigations as app


def sample(subtype=0):
    # __text contains a BL with a zero immediate. Only its relocation names _add.
    head = struct.pack("<8I", 0xFEEDFACF, 0x100000C, subtype, 1, 2, 176, 0, 0)
    segment = struct.pack("<II16s4Q4I", 0x19, 152, b"", 0, 4, 208, 4, 7, 7, 1, 0)
    section = struct.pack(
        "<16s16sQQ8I", b"__text", b"__TEXT", 0, 4, 208, 2, 212, 1, 0x80000400, 0, 0, 0
    )
    names = b"\0_total\0_add\0"
    tab = struct.pack("<6I", 2, 24, 220, 2, 252, len(names))
    symbols = struct.pack("<IBBHQ", 1, 15, 1, 0, 0) + struct.pack("<IBBHQ", 8, 1, 0, 0, 0)
    return (
        head
        + segment
        + section
        + tab
        + struct.pack("<III", 0x94000000, 0, 0x2D000001)
        + symbols
        + names
    )


class Objects(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "Review"
        self.path = self.root.with_name("total.o")
        self.path.write_bytes(sample())

    def test_import(self):
        ws = mcp.initialize(self.root, [self.path])
        rid = ws.selected()
        r = ws.load(rid)
        self.assertEqual(r["image"]["sha256"], hashlib.sha256(sample()).hexdigest())
        self.assertIsNone(r["image"]["uuid"])
        self.assertEqual(r["site"], "0xd0")
        self.assertEqual(r["kind"], "object")
        self.assertEqual(r["relocations"][0]["target"], "_add")
        self.assertIn("undefined", str(r["relocations"]))
        saved = mcp.Session(self.root, [])
        self.assertEqual(saved.search("_total")["total"], 1)
        self.assertEqual(saved.inspect()["findings"][2]["refs"], [2])
        self.assertEqual(saved.evidence()["steps"][0]["bytes"], "0x00000094")
        self.assertIn("BRANCH26", saved.evidence()["steps"][0]["instruction"])
        self.assertIn("_add", (self.root / "index.html").read_text())
        self.assertEqual(saved.context()["address_space"], "slice file offsets")
        with self.assertRaises(ValueError):
            h.select_image(self.path, "arm64")
        live = mcp.Session(self.root, [self.path])
        with self.assertRaisesRegex(ValueError, "linked"):
            live.analyze("call")
        self.assertEqual(live.verify()["status"], "verified")
        self.assertEqual(review.verify(self.path, [self.root / "reports"])[0]["status"], "verified")
        request = {
            "workspace": self.root,
            "report": rid,
            "binary": self.path,
            "operation": "verify",
        }
        self.assertEqual(app.execute(request)["status"], "verified")
        self.path.write_bytes(sample() + b"\0")
        self.assertEqual(app.execute(request)["status"], "stale")
        with self.assertRaisesRegex(ValueError, "Stale"):
            live.context()
        self.assertTrue(saved.inspect()["limitations"])

    def test_universal(self):
        a, b = sample(), sample(2)
        fat = struct.pack(">II", 0xCAFEBABE, 2)
        for offset, subtype in [(4096, 0), (8192, 2)]:
            fat += struct.pack(">5I", 0x100000C, subtype, offset, len(a), 12)
        self.path.write_bytes(fat.ljust(4096, b"\0") + a.ljust(4096, b"\0") + b)
        ws = mcp.initialize(self.root, [self.path])
        records = list(ws.records())
        self.assertEqual({r["image"]["architecture"] for _, r in records}, {"arm64", "arm64e"})
        self.assertFalse(review.compare(records[0][1], records[1][1])["changed"])

    def test_zero_fill(self):
        data = bytearray(sample())
        struct.pack_into("<I", data, 168, 1)
        struct.pack_into("<II", data, 160, 0, 0)
        struct.pack_into("<I", data, 152, 0)
        self.path.write_bytes(data)
        ws = mcp.initialize(self.root, [self.path])
        section = ws.load(ws.selected())["sections"][0]
        self.assertIn("zero fill", section["instruction"])
        self.assertEqual(section["address"], hex(104))

    def test_bad_tables(self):
        for offset in (20, 96, 152, 160, 164, 192, 196, 200, 204, 212, 216, 220):
            with self.subTest(offset=offset):
                data = bytearray(sample())
                struct.pack_into("<I", data, offset, 0xFFFFFFFF)
                self.path.write_bytes(data)
                with self.assertRaises(ValueError):
                    mcp.initialize(self.root, [self.path])
                self.assertFalse(self.root.exists())

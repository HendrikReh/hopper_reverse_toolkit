"""Round-trip both historical producers without modifying the corpus."""

import json
import unittest
from dataclasses import FrozenInstanceError, replace

from src.hopper_core.codec import decode, read_report
from src.hopper_core.domain import Address, Mapping, Space
from tests.phase0.test_baseline import ARCHIVE, read


class CodecTests(unittest.TestCase):
    def test_roundtrip(self):
        for name, expected in json.loads((ARCHIVE / "expected.json").read_bytes()).items():
            path = ARCHIVE / name
            raw = path.read_bytes()
            result = read_report(path)
            self.assertEqual((result.report_id, result.original), (expected["id"], raw))
            self.assertIsNone(result.versions.analysis)
            self.assertEqual(result.versions.schema, 1)
            result.record().clear()
            self.assertEqual(result.record(), json.loads(raw))
            self.assertEqual(path.read_bytes(), raw)
            with self.assertRaises(FrozenInstanceError):
                result.image.slice_size = 1
        decision = read_report(ARCHIVE / "decision-2.2.0.json")
        self.assertEqual(
            [dict(x.outputs) for x in decision.outcomes], [{"x0": 2, "x1": 3}, {"x0": 7, "x1": 9}]
        )
        dispatch = read_report(ARCHIVE / "dispatch.json")
        self.assertEqual(dispatch.selected, dispatch.candidates[0])
        self.assertEqual(
            len(read_report(ARCHIVE / "crash.json").findings), len(read("crash")["findings"])
        )

    def test_mapping(self):
        image = read_report(ARCHIVE / "call.json").image
        span = Mapping(image, 0x300000000, 8192, 0x800, 0x100, 16)
        doc = Address(0x30000080C, Space.DOCUMENT)
        for expected in [
            Address(0x10000080C, Space.PREFERRED),
            Address(0x10C, Space.SLICE),
            Address(0x210C, Space.CONTAINER),
        ]:
            self.assertEqual(span.convert(doc, expected.space, 4), expected)
            self.assertEqual(span.convert(expected, doc.space, 4), doc)
        for offset in (0xFF, 0x10D, 0x110):
            with self.assertRaises(ValueError):
                span.convert(Address(offset, Space.SLICE), Space.DOCUMENT, 4)
        obj = replace(span, image=read_report(ARCHIVE / "object.json").image, file_offset=0)
        with self.assertRaises(ValueError):
            obj.convert(Address(0, Space.SLICE), Space.PREFERRED)
        with self.assertRaises(ValueError):
            replace(span, container_offset=2**64 - 1)

    def test_versions_and_invalid_input(self):
        saved = read("call")
        raw = json.dumps({**saved, "analysis_version": "2.0"}).encode()
        self.assertEqual(decode(raw, workspace="hopper-workspace-1").versions.analysis, "2.0")
        with self.assertRaises(ValueError):
            decode(raw, workspace="hopper-workspace-2")
        for patch in (
            {"schema_version": True},
            {"schema_version": 2},
            {"file_offset": True},
            {"offset": "0x1"},
            {"image": {**saved["image"], "slice_size": 1}},
        ):
            with self.assertRaises(ValueError):
                decode(json.dumps({**saved, **patch}).encode())
        for data in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1.0}', b"[]"):
            with self.assertRaises(ValueError):
                decode(data)

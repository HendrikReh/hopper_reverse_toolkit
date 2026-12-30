"""Replay archived reports without regenerating the expected data."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import hopper_mcp as mcp
import hopper_review as review
import investigations as app
from tests import test_crash, test_objects

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "tests/fixtures/compatibility"
STATE = ROOT / "examples/StateUniversal"


def read(name):
    return review.read(ARCHIVE / f"{name}.json", preserve=True)


class ArchivedReports(unittest.TestCase):
    def test_bytes_ids_and_original_citations(self):
        manifest = json.loads((ARCHIVE / "expected.json").read_bytes())
        self.assertEqual(
            set(manifest), {p.name for p in ARCHIVE.glob("*.json")} - {"expected.json"}
        )
        for name, expected in manifest.items():
            with self.subTest(name=name):
                path = ARCHIVE / name
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected["sha256"])
                record = read(path.stem)
                self.assertEqual(mcp.report_digest(record), expected["id"])
                steps = mcp.steps(record)
                self.assertEqual(len(steps), expected["count"])
                self.assertEqual(steps[:4], expected["refs"])

    def test_findings(self):
        for name in ("decision-2.2.0", "plain", "decision"):
            outcomes = [p["outputs"] for p in read(name)["paths"]]
            self.assertEqual(outcomes, [{"x0": 2, "x1": 3}, {"x0": 7, "x1": 9}])
        self.assertEqual(read("call")["call_site"], "0x1000014c0")
        self.assertEqual([f["name"] for f in read("swift")["fields"]], ["fee", "surcharge"])
        saved = read("dispatch")
        self.assertEqual(saved["candidate"]["implementation"], saved["destination"]["site"])
        rows = saved["call"]["result_flow"]["alternatives"]
        self.assertEqual(
            [(r["class"], r["value"]) for r in rows],
            [("StateDemo.Standard", 15), ("StateDemo.Express", 57)],
        )
        self.assertEqual(read("object")["relocations"][0]["target"], "_add")
        self.assertEqual(len(read("crash")["confirmed"]), 2)

    def test_temporary_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = mcp.initialize(Path(tmp) / "case", [STATE])
            before, after = [ws.share(read(name)) for name in ("plain", "decision")]
            session = mcp.Session(ws.root, [])
            comparison = session.compare(before, after)
            self.assertTrue(comparison["relocated"])
            self.assertFalse(comparison["same_slice"] or comparison["changed"])
            native = app.execute({"operation": "detail", "workspace": ws.root, "report": after})
            self.assertEqual(native["steps"], session.evidence(after, limit=64)["steps"])

    def test_synthetic_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "Shop"
            binary.write_bytes(
                test_crash.program(test_crash.WORDS, (test_crash.LOAD, test_crash.MAIN))
            )
            self.assertEqual(app.verify(read("crash"), binary)["status"], "verified")
            obj = Path(tmp) / "total.o"
            obj.write_bytes(test_objects.sample())
            self.assertEqual(app.verify(read("object"), obj)["status"], "verified")

    @unittest.skipUnless(shutil.which("xcrun"), "Apple tools required for live linked-image replay")
    def test_reproduce_linked_images(self):
        for name in ("decision-2.2.0", "call", "decision", "plain", "swift", "dispatch"):
            with self.subTest(name=name):
                source = read(name)
                if name == "call":
                    sorted_copy = json.loads(json.dumps(source, sort_keys=True))
                    self.assertEqual(app.verify(sorted_copy, STATE)["status"], "verified")
                result = app.verify(source, STATE)
                self.assertEqual(result["status"], "verified", result)

"""Exercise offline review using reports produced by the real explainers."""

import importlib
import json
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

import hopper_explain_branch as branch
import hopper_explain_call as call
from tests.test_decisions import BASE, STATE


class Review(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path("hopper_review.py").exists())
        self.tool = importlib.import_module("hopper_review")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.decision = branch.explain_decision(STATE, BASE + 0x14CC, "arm64e")
        self.d = self.save("decision", self.decision)
        self.call = call.make_investigation(call.explain(STATE, BASE + 0xF58, "arm64e"))
        self.c = self.save("call", self.call)

    def save(self, name, report):
        path = self.folder / (name + ".json")
        path.write_text(json.dumps(report))
        return path

    def test_decision_mermaid(self):
        graph = self.tool.graph(self.tool.read(self.d), "mermaid")
        self.assertIn("flowchart", graph)
        self.assertIn("0x1000014cc", graph)
        self.assertIn("x1 = 9", graph)
        self.assertNotIn("x0 = 7, x1 = 3", graph)

    def test_xml(self):
        raw = self.tool.graph(self.tool.read(self.c), "graphml")
        xml = ElementTree.fromstring(raw)
        self.assertTrue(xml.findall(".//{*}edge"))
        for s in ["45", "candidate", "evidence", "unresolved", "0x100000f58"]:
            self.assertIn(s, raw)

    def test_hostile_text(self):
        self.decision["warnings"] = ['"]\nclick n0 "https://example.com" <script>']
        graph = self.tool.graph(self.decision, "mermaid")
        self.assertNotIn("\nclick", graph)
        self.assertNotIn("<script>", graph)

    def test_reject_duplicate(self):
        self.d.write_text('{"kind":"call","kind":"decision"}')
        with self.assertRaises(ValueError):
            self.tool.read(self.d)

    def test_reject_malformed(self):
        with self.assertRaises(ValueError):
            self.tool.read(self.save("bad", {"kind": "decision"}))

    def test_value(self):
        import hopper_explain_value as v

        r = v.explain_value(STATE, BASE + 0x14A4, "x0", "arm64e")
        self.assertIn("x0", self.tool.graph(self.tool.read(self.save("value", r)), "mermaid"))

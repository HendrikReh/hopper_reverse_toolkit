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

    def test_search_many(self):
        self.assertTrue(hasattr(self.tool, "search"))
        hits = self.tool.search([self.c, self.d], query="X1 = 9", arch="arm64e")
        self.assertEqual([x["site"] for x in hits], ["0x1000014cc"])

    def test_search_instructions(self):
        self.assertTrue(hasattr(self.tool, "search"))
        hits = self.tool.search([self.folder], address=BASE + 0x14D0)
        self.assertEqual([x["kind"] for x in hits], ["decision"])

    def test_search_exact(self):
        self.assertTrue(hasattr(self.tool, "search"))
        self.assertFalse(self.tool.search([self.d], address=BASE + 0x14))

    def test_search_arch(self):
        self.assertTrue(hasattr(self.tool, "search"))
        self.assertFalse(self.tool.search([self.folder], arch="arm64"))

    def test_search_deduplicates(self):
        self.assertTrue(hasattr(self.tool, "search"))
        self.assertEqual(len(self.tool.search([self.c, self.folder])), 2)

    def test_search_limits(self):
        self.assertTrue(hasattr(self.tool, "search"))
        hits = self.tool.search([self.folder], unresolved=True)
        self.assertTrue(hits)
        self.assertTrue(all(x["unresolved"] for x in hits))

    def test_search_malformed(self):
        self.assertTrue(hasattr(self.tool, "search"))
        self.save("bad", {})
        with self.assertRaisesRegex(ValueError, "bad.json"):
            self.tool.search([self.folder])

    def test_diff_slice(self):
        self.assertTrue(hasattr(self.tool, "compare"))
        plain = branch.explain_decision(STATE, BASE + 0x138C, "arm64")
        d = self.tool.compare(self.decision, plain)
        self.assertFalse(d["changed"])
        self.assertTrue(d["relocated"])
        self.assertFalse(d["same_slice"])

    def test_diff_values(self):
        self.assertTrue(hasattr(self.tool, "compare"))
        changed = json.loads(self.d.read_text())
        changed["paths"][0]["outputs"]["x1"] = 11
        d = self.tool.compare(self.decision, changed)
        self.assertTrue(d["changed"])
        self.assertIn("11", str(d["added"]))
        self.assertEqual(len(d["removed"]), 1)

    def test_diff_reordered(self):
        self.assertTrue(hasattr(self.tool, "compare"))
        changed = json.loads(self.d.read_text())
        changed["paths"].reverse()
        self.assertFalse(self.tool.compare(self.decision, changed)["changed"])

    def test_diff_independent_bits(self):
        self.assertTrue(hasattr(self.tool, "compare"))
        d = branch.explain_decision(STATE, BASE + 0x1464, "arm64e")
        m = json.loads(json.dumps(d))
        m["paths"][0]["guards"][0]["value"] = 1
        self.assertTrue(self.tool.compare(d, m)["changed"])

    def test_diff_wrong_tool(self):
        self.assertTrue(hasattr(self.tool, "compare"))
        with self.assertRaises(ValueError):
            self.tool.compare(self.decision, self.call["call"])

    def test_diff_warnings(self):
        self.assertTrue(hasattr(self.tool, "compare"))
        changed = json.loads(self.d.read_text())
        changed["warnings"].append("No proof")
        self.assertTrue(self.tool.compare(self.decision, changed)["changed"])

    def test_diff_calls(self):
        self.assertTrue(hasattr(self.tool, "compare"))
        r = self.call["call"]
        self.assertFalse(self.tool.compare(r, r)["changed"])

    def test_verify_pair(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        rows = self.tool.verify(STATE, [self.c, self.d])
        self.assertEqual([row["status"] for row in rows], ["verified", "verified"])

    def test_verify_wrong_slice(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        self.decision["image"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "sha256"):
            self.tool.verify(STATE, [self.save("fake", self.decision)])

    def test_verify_wrong_bytes(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        self.decision["bytes"] = "00000000"
        with self.assertRaisesRegex(ValueError, "bytes"):
            self.tool.verify(STATE, [self.save("fake", self.decision)])

    def test_verify_changed_value(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        self.decision["paths"][0]["outputs"]["x0"] = 7
        with self.assertRaisesRegex(ValueError, "evidence"):
            self.tool.verify(STATE, [self.save("fake", self.decision)])

    def test_verify_changed_step(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        self.decision["evidence"][0]["instruction"] = "edited"
        with self.assertRaisesRegex(ValueError, "evidence"):
            self.tool.verify(STATE, [self.save("fake", self.decision)])

    def test_verify_incomplete(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        self.decision["analysis_state"] = "incomplete"
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.tool.verify(STATE, [self.save("fake", self.decision)])

    def test_verify_memory(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        import hopper_explain_memory as m

        saved = self.save("memory", m.explain_memory(STATE, BASE + 0x1314, "arm64e"))
        self.assertEqual(self.tool.verify(STATE, [saved])[0]["status"], "verified")

    def test_verify_value_after(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        import hopper_explain_value as v

        saved = self.save(
            "value", v.explain_value(STATE, BASE + 0x14A0, "x0", "arm64e", after=True)
        )
        self.assertEqual(self.tool.verify(STATE, [saved])[0]["status"], "verified")

    def test_verify_function(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        import hopper_explain_function as f

        saved = self.save("function", f.explain_function(STATE, BASE + 0x14A4, "arm64e"))
        self.assertEqual(self.tool.verify(STATE, [saved])[0]["status"], "verified")

    def test_verify_branch(self):
        self.assertTrue(hasattr(self.tool, "verify"))
        saved = self.save("branch", branch.explain_branch(STATE, BASE + 0x14D0, "arm64e"))
        self.assertEqual(self.tool.verify(STATE, [saved])[0]["status"], "verified")

    def test_verify_selected_value(self):
        import hopper_explain_value as v

        binary = STATE.parent / "DispatchUniversal"
        value = v.explain_value(binary, BASE + 0x161C, "x0", "arm64e", caller=BASE + 0x165C)
        self.assertEqual(value.get("selected_caller"), hex(BASE + 0x165C))
        self.tool.verify(binary, [self.save("selected", value)])

    def test_verify_selected_branch(self):
        b = branch.explain_branch(STATE, BASE + 0x14D0, "arm64e", caller=BASE + 0xF28)
        self.assertEqual(b.get("selected_caller"), hex(BASE + 0xF28))
        self.tool.verify(STATE, [self.save("selected", b)])

    def test_page(self):
        self.assertTrue(hasattr(self.tool, "page"))
        html = self.tool.page([self.c, self.d])
        for term in [
            "0x1000014cc",
            "0x100000f58",
            "x1 = 9",
            "<details",
            "0x1000014d0",
            "arm64e",
            "<title>",
            "Content-Security-Policy",
            "<label",
            "aria-live",
        ]:
            self.assertIn(term, html)
        self.assertNotIn(str(self.folder), html)
        self.assertNotIn("https://", html)

    def test_escaped(self):
        self.assertTrue(hasattr(self.tool, "page"))
        self.decision["expression"] = "</script><img src=x>"
        html = self.tool.page([self.save("hostile", self.decision)])
        self.assertNotIn("<img", html)
        self.assertIn("&lt;img", html)

    def test_report_contains_unknowns(self):
        self.assertTrue(hasattr(self.tool, "page"))
        self.assertIn("Unresolved", self.tool.page([self.c]))

    def test_print(self):
        self.assertTrue(hasattr(self.tool, "page"))
        self.assertIn("@media print", self.tool.page([self.d]))

    def test_destination_collision(self):
        self.assertTrue(hasattr(self.tool, "page"))
        with self.assertRaises(ValueError):
            self.tool.page([self.folder], self.c)

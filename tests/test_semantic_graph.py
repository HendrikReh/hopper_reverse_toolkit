"""Semantic graph views must not turn dispatch possibilities into physical calls."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

import hopper_explain_call as analysis
from enrich_hopper_exports import enrich
from export_graphml import render_graphml
from generate_mermaid import render_callflow_diagram
from tests.test_apple import BASE, SITE, universal


def sample_graph():
    return {
        "nodes": [{"id": "0x10", "name": "main"}, {"id": "0x30", "name": "method"}],
        "edges": [
            {"source": "0x10", "call_site": "0x14", "call_type": 2, "target": "0x20"},
            {"source": "0x10", "call_site": "0x14", "call_type": 3, "target": "0x30"},
            {"source": "0x10", "call_site": "0x18", "call_type": 2, "target": "0x20"},
            {"source": "0x10", "call_site": "0x1c", "call_type": 1, "target": None},
        ],
    }


def edge_data(xml):
    edges = ElementTree.fromstring(xml).findall(".//{*}edge")
    return [dict(e.attrib, **{d.get("key"): d.text for d in e}) for e in edges]


class SemanticGraphTests(unittest.TestCase):
    def test_stub_and_objc_references_do_not_change_degrees(self):
        sections = [{"name": "__objc_stubs", "start": "0x20", "length": 16}]
        data = enrich({"segments": [{"sections": sections}]}, sample_graph())
        self.assertEqual([e["kind"] for e in data["calls"]], ["stub", "stub", "unresolved"])
        self.assertEqual(data["functions"][1]["in_degree"], 0)
        self.assertEqual(len(data["calls"][0]["references"]), 2)
        candidates = [e for e in data["logical_calls"] if e["confidence"] == "candidate"]
        self.assertEqual([(e["kind"], e["target"]) for e in candidates], [("objc", "0x30")])

    def test_graphml_keeps_sites_and_evidence_and_supports_raw_graphs(self):
        for graph in [sample_graph(), enrich({}, sample_graph())]:
            physical = edge_data(render_graphml(graph, view="physical"))
            self.assertEqual([e["call_site"] for e in physical], ["0x14", "0x18", "0x1c"])
            self.assertEqual(physical[-1]["kind"], "unresolved")
            self.assertTrue(json.loads(physical[0]["evidence"]))
            logical = edge_data(render_graphml(graph, view="logical"))
            method = next(e for e in logical if e["target"] == "0x30")
            self.assertEqual(method["confidence"], "candidate")
            self.assertEqual(method["kind"], "objc")
            self.assertEqual(method["call_site"], "0x14")

    def test_mermaid_shows_candidates_only_in_logical_view(self):
        data = enrich({}, sample_graph())
        args = {"calls": data["calls"], "logical_calls": data["logical_calls"]}
        physical = render_callflow_diagram(data["functions"], view="physical", **args)
        logical = render_callflow_diagram(data["functions"], view="logical", **args)
        self.assertNotIn("-.->", physical)
        self.assertIn("-.->", logical)
        self.assertIn("candidate", logical)
        self.assertIn("0x14", logical)
        self.assertIn("unresolved", logical)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "universal"
        self.path.write_bytes(universal())
        image, _ = analysis.select_image(self.path, "arm64e")
        self.metadata = {"image": dict(image, image_base=hex(BASE + 4096))}
        self.graph = {
            "image": image,
            "nodes": [{"id": hex(SITE)}],
            "edges": [
                {
                    "source": hex(SITE),
                    "call_site": hex(SITE),
                    "target": hex(SITE + 8),
                    "call_type": 2,
                },
                {"source": hex(SITE), "call_site": hex(SITE + 4), "target": None},
            ],
        }
        ctx = patch.object(analysis, "AnalysisContext", create=True)
        self.addCleanup(ctx.stop)
        self.context = ctx.start()
        self.analyzer = self.context.return_value.__enter__.return_value
        self.analyzer.image = image
        self.analyzer.text.location.return_value = ("__text", 0, 4)

    def test_binary_requires_identity_and_rejects_mismatches_before_analysis(self):
        with self.assertRaises(ValueError):
            enrich({}, sample_graph(), binary=self.path)
        for key in ["sha256", "uuid"]:
            self.analyzer.image = dict(self.graph["image"], **{key: "wrong"})
            with self.assertRaisesRegex(ValueError, key):
                enrich(self.metadata, self.graph, binary=self.path)
        self.analyzer.transfer.assert_not_called()

    def test_register_candidate_rebases_without_resolving_physical_target(self):
        self.analyzer.transfer.side_effect = [
            {"kind": "call", "mnemonic": "bl", "target": hex(SITE + 8), "bytes": "02000094"},
            {"kind": "call", "mnemonic": "blr", "target": None, "bytes": "00023fd6"},
        ]
        self.analyzer.explain.return_value = {
            "kind": "indirect",
            "flow": {
                "target_register": "x16",
                "inputs": {"x16": {"unsigned_origin": hex(SITE + 8), "status": "candidate"}},
            },
        }
        data = enrich(self.metadata, self.graph, binary=self.path)
        self.context.assert_called_once_with(self.path, arch="arm64e")
        self.analyzer.explain.assert_called_once_with(SITE + 4)
        self.assertIsNone(data["calls"][1]["target"])
        self.assertEqual(data["calls"][0]["kind"], "direct")
        indirect = [e for e in data["logical_calls"] if e["call_site"] == hex(SITE + 4100)]
        self.assertEqual({e["target"] for e in indirect}, {None, hex(SITE + 4104)})
        self.assertNotIn("confirmed", [e["confidence"] for e in indirect])

    def test_selector_thunk_is_still_a_candidate_after_forwarding(self):
        self.graph["edges"].pop()
        self.analyzer.text.location.return_value = ("__objc_stubs", 0, 4)
        self.analyzer.transfer.return_value = {
            "kind": "call",
            "mnemonic": "bl",
            "target": hex(SITE + 8),
            "bytes": "02000094",
        }
        self.analyzer.explain.return_value = {
            "kind": "objc",
            "selector": "render:",
            "stub": {"section": "__objc_stubs"},
            "candidates": [{"entry": hex(SITE + 16), "tail_target": hex(SITE + 32)}],
        }
        data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual(data["calls"][0]["target"], hex(SITE + 4104))
        edge = next(e for e in data["logical_calls"] if e["kind"] == "objc")
        self.assertEqual(edge["target"], hex(SITE + 4128))
        self.assertEqual(edge["confidence"], "candidate")
        self.assertIn(hex(SITE + 4112), json.dumps(edge["evidence"]))
        self.assertIn("render:", json.dumps(edge["evidence"]))

    def test_preserves_tail_and_hopper_target_when_bytes_disagree(self):
        self.analyzer.transfer.side_effect = [
            {"kind": "tail", "mnemonic": "b", "target": hex(SITE + 8), "bytes": "02000014"},
            {"kind": "branch", "mnemonic": "b", "target": hex(SITE), "bytes": "ffffff17"},
        ]
        data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual(data["calls"][0]["kind"], "tail")
        self.assertNotEqual(data["calls"][1]["kind"], "tail")
        self.analyzer.transfer.side_effect = None
        self.analyzer.transfer.return_value = {
            "kind": "call",
            "mnemonic": "bl",
            "target": hex(SITE + 12),
            "bytes": "03000094",
        }
        data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual(data["calls"][0]["target"], hex(SITE + 4104))
        self.assertNotEqual(data["calls"][0]["confidence"], "confirmed")
        self.assertTrue(data["warnings"])

    def test_import_and_forwarding_preserve_physical_destination(self):
        self.graph["nodes"].append({"id": hex(SITE + 8)})
        self.graph["edges"].pop()
        call = {"kind": "call", "mnemonic": "bl", "target": hex(SITE + 8), "bytes": "02000094"}
        tail = {"kind": "tail", "mnemonic": "b", "target": hex(SITE + 16), "bytes": "02000014"}
        self.analyzer.transfer.side_effect = [call, tail, call]
        data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual(data["calls"][0]["target"], hex(SITE + 4104))
        self.assertEqual(data["logical_calls"][0]["kind"], "forward")
        self.assertEqual(data["logical_calls"][0]["target"], hex(SITE + 4112))
        self.analyzer.text.location.return_value = ("__stubs", 0, 4)
        self.analyzer.explain.return_value = {"import": {"library": "libA", "symbol": "_foo"}}
        data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual(data["calls"][0]["kind"], "stub")
        self.assertEqual(data["logical_calls"][0]["target"], "import:libA/_foo")
        self.assertEqual(data["logical_calls"][0]["evidence"]["via"], hex(SITE + 4104))

    @patch("_semantic_graph.MAX_EXPLANATIONS", 1)
    def test_explanation_budget_keeps_unresolved_sites(self):
        self.graph["edges"][0]["target"] = None
        self.analyzer.transfer.return_value = {
            "kind": "call",
            "mnemonic": "blr",
            "target": None,
            "bytes": "00023fd6",
        }
        self.analyzer.explain.return_value = {
            "flow": {
                "target_register": "x16",
                "inputs": {"x16": {"value": SITE + 1, "status": "confirmed"}},
            }
        }
        data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual([edge["target"] for edge in data["logical_calls"]], [None, None])
        self.assertEqual(self.analyzer.explain.call_count, 1)
        self.assertIn("limited", data["warnings"][0])

    def test_malformed_evidence_has_a_clear_error_instead_of_crashing(self):
        functions = [{"address": "0x10"}]
        edge = {
            "source": "0x10",
            "target": None,
            "confidence": "unknown",
            "evidence": "invalid",
        }
        with self.assertRaisesRegex(TypeError, "evidence"):
            render_callflow_diagram(functions, calls=[edge], view="physical")

    def test_register_call_with_a_hopper_hint_is_still_checked(self):
        self.graph["edges"].pop()
        self.analyzer.transfer.return_value = {
            "kind": "call",
            "mnemonic": "blr",
            "target": None,
            "bytes": "00023fd6",
        }
        self.analyzer.explain.return_value = {
            "flow": {
                "target_register": "x16",
                "inputs": {"x16": {"value": SITE + 8, "status": "confirmed"}},
            }
        }
        data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual(data["calls"][0]["target"], hex(SITE + 4104))
        self.assertEqual(data["calls"][0]["kind"], "indirect")
        self.assertEqual([e["confidence"] for e in data["logical_calls"]], ["unknown", "candidate"])

    def test_discovery_at_detail_limit(self):
        from unittest.mock import Mock
        from _semantic_graph import analyze_sites

        ctx = Mock()
        ctx.text.location.return_value = ("__text", 0)
        flow = ctx.flow.return_value
        flow.entry.return_value = 16
        flow.words.return_value = {16: 0xD63F0200}
        ctx.transfer.return_value = {"kind": "call", "mnemonic": "blr", "bytes": "00023fd6"}
        ctx.explain.return_value = {}
        for count in (8191, 8192, 8193):
            with self.subTest(count=count):
                calls = [{"source": "0x10", "target": None, "discovered": True}
                         for _ in range(count)]
                data = {"image": {"image_base": "0x0", "preferred_base": "0x0"},
                        "calls": calls, "functions": [{"address": "0x10",
                        "basic_blocks": [{"start": "0x10", "end": "0x14"}]}]}
                logical = list(analyze_sites(data, ctx))
                self.assertEqual(len(data["calls"]), count)
                if count >= 8192:
                    self.assertIn({"limit": "sites", "maximum": 8192, "coverage": "truncated",
                                   "reason": "limit_exceeded"}, data["truncations"])
                self.assertEqual(logical[0]["evidence"]["source"], "Hopper")
                self.assertNotIn("discovered", logical[0]["evidence"])
                for site in (data["discovered_calls"][0], logical[-1]):
                    self.assertEqual(site["kind"], "indirect")
                    self.assertEqual(site["evidence"], {"source": "binary", "mnemonic": "blr",
                                                       "bytes": "00023fd6", "discovered": True})
                self.assertEqual(any("8192" in w for w in data["warnings"]), count >= 8192)

    def test_empty_graph_and_site_limit(self):
        self.assertEqual(edge_data(render_graphml({"nodes": []}, view="physical")), [])
        self.analyzer.transfer.return_value = {
            "kind": "call",
            "mnemonic": "bl",
            "target": hex(SITE + 8),
            "bytes": "02000094",
        }
        with patch("_semantic_graph.MAX_SITES", 1):
            data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual(len(data["logical_calls"]), 2)
        self.analyzer.transfer.assert_called_once_with(SITE)
        self.assertIn("limited", data["warnings"][0])

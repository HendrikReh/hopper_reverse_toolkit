"""Simulated dispatch reports on real indirect call instructions."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from _apple import select_image
from enrich_hopper_exports import enrich
from export_graphml import render_graphml
from generate_mermaid import render_callflow_diagram
from tests.test_apple import BASE, SITE
from tests.test_semantic_graph import edge_data
from tests.test_value_flow import RET, program


class DispatchGraphTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fixture"
        # blr x16, blr x16, ret, b +4, ret
        self.path.write_bytes(program([0xD63F0200, 0xD63F0200, RET, 0x14000001, RET], (0, 3, 4)))
        image, _ = select_image(self.path, "arm64")
        self.metadata = {"image": dict(image, image_base=hex(BASE + 0x1000))}
        self.graph = {
            "image": image,
            "nodes": [{"id": hex(SITE)}, {"id": hex(SITE + 16)}],
            "edges": [{"source": hex(SITE), "call_site": hex(SITE), "target": None}],
        }
        self.candidate = {
            "type": "Demo.Poster",
            "implementation": "0x100000210",
            "entry": "0x10000020c",
            "confidence": "candidate",
            "witness_table": "0x100004040",
            "evidence": [{"address": "0x10000020c", "instruction": "b +4"}],
        }
        self.dispatch = {
            "kind": "swift_protocol",
            "runtime_target": None,
            "protocol": "Demo.Drawing",
            "requirement_index": 0,
            "slot_offset": 8,
            "candidates": [self.candidate],
            "evidence": [{"address": "0x100000200", "instruction": "blr x16"}],
            "limitations": ["Other conformers are possible"],
        }

    def project(self, *dispatches):
        reports = [
            {
                "flow": {"target_register": "x16", "inputs": {"x16": {"value": SITE + 8}}},
                "dispatch": dispatch,
            }
            for dispatch in dispatches
        ]
        with patch("hopper_explain_call.AnalysisContext.explain", side_effect=reports):
            return enrich(self.metadata, self.graph, binary=self.path)

    def test_rebase_the_whole_path_and_keep_the_unknown_alternative(self):
        data = self.project(self.dispatch)
        self.assertIsNone(data["calls"][0]["target"])
        self.assertEqual(data["functions"][1]["in_degree"], 0)
        edges = data["logical_calls"]
        self.assertEqual([e["target"] for e in edges], [None, "0x100001210"])
        unknown, candidate = edges
        self.assertEqual(unknown["confidence"], "unknown")
        self.assertEqual(unknown["dispatch_kind"], "swift_protocol")
        self.assertEqual(candidate["kind"], "swift_protocol")
        self.assertEqual(candidate["confidence"], "candidate")
        self.assertEqual(candidate["call_site"], "0x100001200")
        evidence = candidate["evidence"]
        self.assertEqual(evidence["dispatch"], unknown["evidence"]["dispatch"])
        self.assertEqual(evidence["dispatch"]["protocol"], "Demo.Drawing")
        self.assertEqual(evidence["dispatch"]["requirement_index"], 0)
        self.assertEqual(evidence["dispatch"]["slot_offset"], 8)
        self.assertEqual(evidence["dispatch"]["evidence"][0]["address"], "0x100001200")
        self.assertEqual(evidence["candidate"]["entry"], "0x10000120c")
        self.assertEqual(evidence["candidate"]["implementation"], "0x100001210")
        self.assertEqual(evidence["candidate"]["witness_table"], "0x100005040")
        self.assertEqual(evidence["candidate"]["evidence"][0]["address"], "0x10000120c")
        self.assertEqual(self.candidate["entry"], "0x10000020c")

    def test_unsupported_dispatch_does_not_promote_hints_or_register_values(self):
        self.graph["edges"][0]["target"] = hex(SITE + 16)
        for kind in ("swift_class", "swift_closure", "c_callback", "cpp_virtual", "indirect"):
            with self.subTest(kind=kind):
                data = self.project(dict(self.dispatch, kind=kind, candidates=[]))
                self.assertEqual(data["calls"][0]["target"], "0x100001210")
                self.assertEqual([edge["target"] for edge in data["logical_calls"]], [None])
                edge = data["logical_calls"][0]
                self.assertEqual(edge["dispatch_kind"], kind)
                self.assertIn("Other conformers", json.dumps(edge["evidence"]))

    def test_distinct_types_and_sites_can_share_an_implementation(self):
        self.graph["edges"].append({"source": hex(SITE), "call_site": hex(SITE + 4)})
        self.dispatch["candidates"].append(dict(self.candidate, type="Demo.Thumbnail"))
        data = self.project(self.dispatch, self.dispatch)
        edges = [e for e in data["logical_calls"] if e["target"] == "0x100001210"]
        self.assertEqual(len(edges), 4)
        self.assertEqual(
            {(e["call_site"], e["evidence"]["candidate"]["type"]) for e in edges},
            {
                ("0x100001200", "Demo.Poster"),
                ("0x100001200", "Demo.Thumbnail"),
                ("0x100001204", "Demo.Poster"),
                ("0x100001204", "Demo.Thumbnail"),
            },
        )

    def test_objc_report_merges_legacy_and_typed_proof_without_duplicate_methods(self):
        self.graph["edges"][0].update(call_type=3, target=hex(SITE + 12))
        report = {
            "selector": "draw:",
            "candidates": [
                {"entry": "0x10000020c", "tail_target": "0x100000210", "display_class": "Poster"}
            ],
            "dispatch": dict(self.dispatch, kind="objc"),
        }
        with patch("hopper_explain_call.AnalysisContext.explain", return_value=report):
            data = enrich(self.metadata, self.graph, binary=self.path)
        self.assertEqual(data["calls"][0]["references"][0]["target"], "0x10000120c")
        self.assertEqual([edge["target"] for edge in data["logical_calls"]], [None, "0x100001210"])
        evidence = data["logical_calls"][1]["evidence"]
        self.assertEqual(data["calls"][0]["evidence"].get("selector"), "draw:")
        self.assertEqual(evidence["class"], "Poster")
        self.assertEqual(evidence["method_entry"], "0x10000120c")
        self.assertEqual(evidence["selector"], "draw:")
        self.assertIn("candidate", evidence)
        self.assertEqual(evidence["candidate"]["evidence"][0]["address"], "0x10000120c")

    def test_unknown_candidate_is_never_an_endpoint_and_limit_has_a_warning(self):
        self.dispatch["candidates"] = [
            dict(self.candidate, confidence="unknown"),
            self.candidate,
            dict(self.candidate, type="Demo.Thumbnail"),
        ]
        with patch("_semantic_graph.MAX_METHODS", 2):
            data = self.project(self.dispatch)
        self.assertEqual([edge["target"] for edge in data["logical_calls"]], [None, "0x100001210"])
        self.assertTrue(any("limited" in warning for warning in data["warnings"]))

    def test_candidates_without_types_and_nested_addresses(self):
        for kind in ("swift_class", "swift_closure", "c_callback", "cpp_virtual", "objc"):
            with self.subTest(kind=kind):
                item = {
                    "implementation": "0x100000210",
                    "confidence": "candidate",
                    "caller": "0x100000204",
                    "evidence": [{"address": "0x100000200", "target": "0x100000210"}],
                }
                report = dict(
                    self.dispatch, kind=kind, candidates=[item], slot_address="0x100004000"
                )
                data = self.project(report)
                self.assertEqual(
                    [edge["kind"] for edge in data["logical_calls"]], ["unresolved", kind]
                )
                proof = data["logical_calls"][1]["evidence"]
                self.assertEqual(proof["dispatch"]["slot_address"], "0x100005000")
                self.assertEqual(proof["candidate"]["caller"], "0x100001204")
                self.assertEqual(proof["candidate"]["evidence"][0]["target"], "0x100001210")

    def test_graphs_label_same_target_by_call_site_and_role(self):
        self.graph["edges"].append({"source": hex(SITE), "call_site": hex(SITE + 4)})
        data = self.project(self.dispatch, dict(self.dispatch, kind="swift_class"))
        data["functions"].append({"address": "0x10", "in_degree": 100})
        data["logical_calls"].append(
            {
                "source": "0x10",
                "target": "0x20",
                "kind": "forward",
                "confidence": "confirmed",
                "evidence": {"via": "0x18"},
            }
        )
        xml = render_graphml(data, "logical")
        edges = [e for e in edge_data(xml) if e["target"] == "0x100001210"]
        self.assertEqual(len(edges), 2)
        self.assertEqual([edge.get("role") for edge in edges], ["protocol witness", "class method"])
        self.assertEqual(json.loads(edges[0]["evidence"])["candidate"]["entry"], "0x10000120c")
        diagram = render_callflow_diagram(
            data["functions"], 1, logical_calls=data["logical_calls"], view="logical"
        )
        self.assertEqual(diagram.count("-.->"), 2)
        for label in (
            "0x100001200",
            "0x100001204",
            "Demo.Drawing",
            "Demo.Poster",
            "requirement 0",
            "slot +8",
            "0x10000120c",
            "protocol witness",
            "class method",
        ):
            self.assertIn(label, diagram)

    def test_cli_filters_compose_before_ranking_and_preserve_unresolved_alternatives(self):
        self.graph["edges"].append({"source": hex(SITE), "call_site": hex(SITE + 4)})
        data = self.project(self.dispatch, dict(self.dispatch, kind="swift_class"))
        data["functions"].extend({"address": str(i), "in_degree": 100} for i in range(12))
        candidate = data["logical_calls"][1]
        for index in range(12):
            data["logical_calls"].insert(0, dict(candidate, source=str(index)))
        tmp = self.path.parent
        source = tmp / "data.json"
        source.write_text(json.dumps(data))
        flags = ["--dispatch-kind", "swift_protocol", "--source", "0x100001200"]
        for confidence, count in ((None, 2), ("candidate", 1), ("unknown", 1)):
            with self.subTest(confidence=confidence):
                args = [*flags, "--confidence", confidence] if confidence else flags
                for script, extra in (
                    ("export_graphml.py", ["calls.xml"]),
                    ("generate_mermaid.py", []),
                ):
                    run = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            Path(__file__).resolve().parents[1] / script,
                            source,
                            *extra,
                            *args,
                        ],
                        cwd=tmp,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(run.returncode, 0, run.stderr)
                xml = (tmp / "calls.xml").read_text()
                diagram = (tmp / "callflow.mmd").read_text()
                edges = edge_data(xml)
                self.assertEqual(len(edges), count)
                self.assertEqual({e["dispatch_kind"] for e in edges}, {"swift_protocol"})
                self.assertEqual({e["source"] for e in edges}, {"0x100001200"})
                self.assertNotIn('<node id="10">', xml)
                self.assertNotIn("fn_10[", diagram)
                self.assertEqual(diagram.count("fn_0x100001200 "), count)
                self.assertNotIn("swift_class", diagram)
                self.assertEqual("unresolved" in diagram, confidence != "candidate")
                self.assertEqual("-.->" in diagram, confidence != "unknown")
                self.assertEqual("0x100001210" in xml, confidence != "unknown")

    def test_forward_and_import_symbolic_endpoints_remain_distinct(self):
        self.path.write_bytes(program([0x94000003, RET, RET, 0x14000001, RET], (0, 3, 4)))
        image, _ = select_image(self.path, "arm64")
        self.graph["image"] = self.metadata["image"] = image
        self.graph["edges"][0].update(target=hex(SITE + 12), call_type=2)
        self.graph["nodes"].append({"id": hex(SITE + 12)})
        data = enrich(self.metadata, self.graph, binary=self.path)
        (edge,) = data["logical_calls"]
        self.assertEqual(edge.get("role"), "forwarding thunk")
        self.assertEqual(edge["target"], "0x100000210")
        self.assertEqual(edge["evidence"]["via"], "0x10000020c")
        data["logical_calls"].append(
            {
                "source": "0x100000200",
                "call_site": "0x100000204",
                "kind": "import",
                "target": "import:Demo/_draw",
                "confidence": "confirmed",
                "evidence": {},
            }
        )
        xml = render_graphml(data, "logical")
        self.assertEqual(
            [e["target"] for e in edge_data(xml)], ["0x100000210", "import:Demo/_draw"]
        )
        diagram = render_callflow_diagram(
            data["functions"], logical_calls=data["logical_calls"], view="logical"
        )
        self.assertIn("forwarding thunk", diagram)
        self.assertIn("import:Demo/_draw", diagram)

    def test_old_logical_kind_filter_keeps_only_the_matching_unresolved_site(self):
        src = {"source": "0x10", "call_site": "0x14", "evidence": {}}
        unknown = dict(src, target=None, kind="unresolved", confidence="unknown")
        edges = [
            unknown,
            dict(src, kind="objc", confidence="candidate", target="0x30"),
            dict(unknown, call_site="0x18"),
            dict(unknown, source="0x20"),
        ]
        data = {"logical_calls": edges}
        xml = render_graphml(data, dispatch_kind="objc", confidence="unknown")
        self.assertEqual(
            [(e["source"], e["call_site"]) for e in edge_data(xml)], [("0x10", "0x14")]
        )

    def test_symbolic_evidence_and_untrusted_labels(self):
        self.candidate["type"] = 'Demo|"\n%%'
        self.candidate["evidence"][0]["target"] = "import:Demo/_draw"
        data = self.project(self.dispatch)
        xml = render_graphml(data, "logical")
        self.assertIn("import:Demo/_draw", xml)
        diagram = render_callflow_diagram(
            data["functions"], logical_calls=data["logical_calls"], view="logical"
        )
        self.assertNotIn("Demo|", diagram)
        self.assertNotIn("%%", diagram)
        self.assertIn("Demo", diagram)

    def test_malformed_nested_proof_has_a_clear_error(self):
        data = self.project(self.dispatch)
        data["logical_calls"][0]["evidence"]["dispatch"] = "broken"
        with self.assertRaisesRegex(TypeError, "dispatch"):
            render_callflow_diagram(
                data["functions"], logical_calls=data["logical_calls"], view="logical"
            )

"""Reproducibility, bounded expansion and separation of semantic dimensions."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

import hopper_mcp as mcp
from src.hopper_core.claims import Coverage, Origin, coverage, origin, unknown, verification
from src.hopper_core.evidence import Dependencies, Kind, Node, finding_graph
from src.hopper_core.identity import Predicate, dispatch_id
from src.hopper_core.reports import report_digest
from tests.phase0.test_baseline import ROOT, STATE, read


class EvidenceTests(unittest.TestCase):
    def test_permutation_and_process(self):
        report = read("dispatch")
        proof = mcp.cited_steps(report)
        self.assertEqual(len(proof), len({s["evidence_id"] for s in proof}))
        code = """import json,sys,hopper_mcp as m
print(json.dumps(m.cited_steps(json.load(sys.stdin))))"""
        for seed in ("1", "128"):
            raw = json.dumps(report, sort_keys=seed == "128")
            output = subprocess.check_output(
                [sys.executable, "-B", "-S", "-c", code],
                cwd=ROOT,
                input=raw,
                text=True,
                env={**os.environ, "PYTHONHASHSEED": seed},
            )
            self.assertEqual(json.loads(output), proof)

    def test_resolution(self):
        with tempfile.TemporaryDirectory() as temp:
            ws = mcp.initialize(Path(temp) / "case", [STATE])
            rid = ws.share(read("decision"))
            session = mcp.Session(ws.root, [])
            step = session.evidence(rid)["steps"][0]
            key = step["evidence_id"]
            self.assertEqual(session.evidence(rid, offset=1, evidence_id=key)["citation"], step)
            with self.assertRaises(ValueError):
                session.evidence(rid, evidence_id=key, original_bytes="00")
            self.assertEqual(session.evidence(rid, legacy_ref=1)["legacy"]["status"], "ambiguous")

    def test_dependency_queries(self):
        report = read("decision")
        proof = mcp.cited_steps(report)
        findings = mcp.summarize(report, proof)[0]
        nodes = finding_graph(proof, findings)
        graph = Dependencies(nodes)
        premise = next(n for n in nodes if n.kind == Kind.ASSUMPTION)
        affected = graph.resolve(premise.id, affected=True)
        self.assertEqual(len(affected), 2)
        for claim in affected:
            self.assertIn(premise, graph.resolve(claim.id))
            self.assertTrue(any(x.kind == Kind.EVIDENCE for x in graph.resolve(claim.id)))
        self.assertEqual(nodes, finding_graph(proof, [{**r, "accepted": True} for r in findings]))

    def test_invalid_graph(self):
        ids = [report_digest(i) for i in range(66)]

        def chain(n):
            return tuple(Node(ids[i], Kind.CLAIM, (ids[i - 1],) if i else ()) for i in range(n))

        self.assertEqual(len(Dependencies(chain(65)).resolve(ids[64])), 64)
        for nodes in [
            chain(66),
            chain(2)[1:],
            chain(1) * 2,
            (Node(ids[0], Kind.CLAIM, (ids[0],)),),
            chain(1) * 65537,
        ]:
            with self.assertRaises(ValueError):
                Dependencies(nodes)

    def test_dimensions(self):
        partial = {
            "result_flow": {"alternatives": [{"value": 7}], "limitations": ["opaque call"]},
            "scope": "test",
            "complete": True,
        }
        self.assertEqual(coverage(partial), Coverage.PARTIAL)
        self.assertEqual(coverage({**partial, "truncations": ["quota"]}), Coverage.TRUNCATED)
        self.assertEqual(coverage({}), Coverage.UNAVAILABLE)
        self.assertEqual(
            coverage(
                {"scope": "single site", "complete": True, "findings": [{"status": "confirmed"}]}
            ),
            Coverage.COMPLETE,
        )
        self.assertEqual(origin("recorded"), Origin.RECORDED)
        self.assertEqual(origin("new-status"), Origin.UNKNOWN)
        checks = verification("verified", integrity=True)
        self.assertEqual((checks.reproduction, checks.authenticity), ("reproduced", "unknown"))
        self.assertIn(
            "callee", unknown("opaque_call", ("return",), (2,), "known receiver").next_evidence
        )

    def test_bound_predicates(self):
        p = Predicate("site", "cmp", ("x0.2",), "frame-1", flag_producer="nzcv.1")
        self.assertTrue(p.equivalent(replace(p)))
        for change in (
            {"definitions": ("x0.3",)},
            {"flag_producer": "nzcv.2"},
            {"lifetime": "frame-2"},
        ):
            self.assertFalse(p.equivalent(replace(p, **change)))
        self.assertIsNone(p.equivalent(replace(p, producer=None)))
        bit = replace(p, bit=0, flag_producer=None)
        self.assertFalse(bit.equivalent(replace(bit, bit=1)))

    def test_candidate_context(self):
        report = read("dispatch")
        c = report["candidate"]

        def key(choice, site=1, mechanism="swift_protocol"):
            return dispatch_id(report["call"]["image"]["sha256"], site, mechanism, choice)

        for field in (
            "caller",
            "entry",
            "type",
            "slot_address",
            "witness_table",
            "protocol",
            "context",
        ):
            self.assertNotEqual(key(c), key({**c, field: "different"}))
        self.assertEqual(key(c), key({**c, "evidence": []}))
        self.assertNotEqual(key(c), key(c, site=2))
        self.assertNotEqual(key(c), key(c, mechanism="objc"))

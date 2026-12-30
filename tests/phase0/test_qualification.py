"""Controlled faults must fail the corresponding release checks."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _services
import _workspace
from src.hopper_core import disclosure, evidence
from tests.phase0 import test_evidence, test_policy
from tests.phase0.test_baseline import ROOT, STATE, mcp, read
from tools.engineering.benchmark import workspace_case
from tools.engineering.gates import check_corpus, check_coverage, check_work


class Mutations(unittest.TestCase):
    def test_evidence_and_policy(self):
        permutation = test_evidence.EvidenceTests(
            "test_permutation_and_process"
        ).test_permutation_and_process
        policy = test_policy.Views("test_matrix").test_matrix
        comparison = test_policy.Views("test_comparability").test_comparability
        for test in (permutation, policy, comparison):
            test()
        with patch.object(evidence.Evidence, "id", "0" * 64), self.assertRaises(AssertionError):
            permutation()
        with (
            patch.object(
                test_policy, "project", lambda record, *args: disclosure.project(record, "local")
            ),
            self.assertRaises(AssertionError),
        ):
            policy()
        original = _services.comparability

        def suppress(*args):
            return {**original(*args), "attribution": "same_contract"}

        with patch.object(_services, "comparability", suppress), self.assertRaises(AssertionError):
            comparison()

    def test_partial_transaction(self):
        publish = _workspace.Workspace.share_many

        def partial(ws, reports):
            publish(ws, reports[:1])
            raise OSError("interrupted publication")

        def verify(folder, fault):
            ws = mcp.initialize(folder, [STATE])
            before = ws.generation
            with fault, self.assertRaises(OSError):
                ws.share_many([read("decision"), read("plain")])
            self.assertEqual(_workspace.Workspace(folder).generation, before)

        with tempfile.TemporaryDirectory() as tmp:
            verify(
                Path(tmp) / "good",
                patch.object(_workspace.Workspace, "_publish", side_effect=OSError),
            )
            with self.assertRaises(AssertionError):
                verify(
                    Path(tmp) / "broken", patch.object(_workspace.Workspace, "share_many", partial)
                )

    def test_reference_corpus(self):
        path = ROOT / "docs/engineering/phase-6-measurements.jsonl"
        data = [json.loads(line) for line in path.read_text().splitlines()]
        check_corpus(data)
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            check_corpus(data[:-1])
        next(row for row in data[1:] if row["name"] == "StateUniversal-reuse")["hits"] = 0
        with self.assertRaisesRegex(ValueError, "Cache regression"):
            check_corpus(data)

    def test_work_regression(self):
        rows = list(workspace_case(4, 2))
        check_work(rows, [4])
        rows[0]["warm"][0]["report_loads"] = 16
        with self.assertRaisesRegex(ValueError, "report_loads"):
            check_work(rows, [4])
        with self.assertRaises(ValueError):
            check_coverage({"files": {}})

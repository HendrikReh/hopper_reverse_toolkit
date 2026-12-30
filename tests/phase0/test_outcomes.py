"""Conditional outcomes retain witnesses, including unresolved predecessors."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

import hopper_explain_call as calls
from src.hopper_core.analysis.outcomes import Definition, OutcomeJoin, joint_value
from tests.phase0.test_baseline import STATE


class Outcomes(unittest.TestCase):
    def test_limit_unknown_and_unreachable(self):
        joined = OutcomeJoin(2)
        joined.add({"outputs": {"x0": 999}}, reachable=False)
        self.assertEqual(joined.state, "unreachable")
        joined.unresolved("opaque call")
        self.assertEqual(joined.state, "unknown")
        left = {"outputs": {"x0": 2, "x1": 3}}
        right = {"outputs": {"x0": 7, "x1": 9}}
        for row in (left, left, right):
            self.assertTrue(joined.add(row))
        self.assertFalse(joined.add({"outputs": {"x0": 4}}))
        self.assertTrue(joined.truncated)
        self.assertEqual(joined.state, "conditional")
        self.assertEqual(joined.rows, [left, right])
        self.assertIn("opaque call", joined.remainder)

    def test_guard_lifetimes_and_widths(self):
        keys = [Definition("0x4", (4,), 1), Definition("0x4", (8,), 1), Definition("0x4", (4,), 2)]
        choices = {k: (i % 2, None) for i, k in enumerate(keys)}
        result = joint_value(
            {"w0": {"value": -1}, "x1": {"value": 513, "width": 8}}, choices, {"0x4"}, True
        )
        self.assertEqual(result.outputs, (("w0", 2**32 - 1, 32), ("x1", 1, 8)))
        self.assertEqual([g[0] for g in result.guards], keys)
        self.assertTrue(result.assumptions)

    def test_replay_keeps_a_failed_sibling(self):
        flow = SimpleNamespace(caller_limit=None, entry=lambda pc: pc, callers=lambda *_: [])
        joined = OutcomeJoin(4)

        def advance(machine, site):
            if not machine.choices:
                raise calls._ForkBit(calls.Definition("0x4", (), 1), None)
            if next(iter(machine.choices.values()))[0]:
                raise calls.TraceLimit("opaque path")
            return 0

        with patch.object(calls._Replay, "advance", advance):
            for _ in calls._scenarios(flow, 4, purpose="before", join=joined):
                joined.add({"outputs": {"x0": 7}})
        self.assertEqual(joined.state, "conditional")
        self.assertEqual(joined.remainder, ["opaque path"])

    def test_reference_outcomes(self):
        with calls.AnalysisContext(STATE, "arm64e") as ctx:
            report = calls.decision_report(ctx, 0x1000014CC)
            self.assertEqual(
                {tuple(row["outputs"].values()) for row in report["paths"]}, {(2, 3), (7, 9)}
            )

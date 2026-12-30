"""Function effects stay structural. Cached values belong to an exact calling context."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import hopper_explain_call as calls
from src.hopper_core.analysis.summaries import Specializations, function_summary
from src.hopper_core.architectures.arm64 import decode_arm64
from tests.test_value_flow import RET, SITE, program


class Summaries(unittest.TestCase):
    def test_summary_dependencies(self):
        ops = ((4, 0x52800061), (8, 0x71000C3F), (12, 0x1A820020), (16, 0x94000001))
        result = function_summary(ops, 20, RET, decode_arm64, False)
        self.assertIn(2, result.inputs)
        self.assertIn(0, result.outputs)
        self.assertEqual(result.nested, (16,))
        self.assertEqual(result.memory, ((16, "unknown"),))
        self.assertEqual(dict(result.dependencies)[12], (4, 8))
        for pc, dependencies in result.dependencies:
            self.assertTrue(all(source in dict(ops) and source < pc for source in dependencies))
        self.assertEqual(
            function_summary(((4, 0xFFFFFFFF),), 8, RET, decode_arm64, False).incomplete, (4,)
        )

    def test_context_isolation_and_eviction(self):
        cache = Specializations()
        evaluate = Mock(return_value=({"value": 3, "evidence": [1]}, []))
        key = (1, "caller", "receiver", {"value": 7}, {"budget": 8}, ["assumption"])
        one = cache.evaluate(key, evaluate)
        one[0]["evidence"].clear()
        self.assertEqual(cache.evaluate(key, evaluate)[0]["evidence"], [1])
        for i in range(len(key)):
            other = (*key[:i], None, *key[i + 1 :])
            cache.evaluate(other, evaluate)
        self.assertEqual(evaluate.call_count, len(key) + 1)
        for i in range(100):
            cache.evaluate((i,), evaluate)
        self.assertLessEqual(len(cache.entries), 64)

    def test_warm_and_cold_integer_return(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test"
            path.write_bytes(
                program([0xD2800060, 0x94000003, 0x91000400, RET, 0x91000400, RET], (0, 4))
            )
            with calls.AnalysisContext(path) as ctx:
                first = ctx.explain(SITE + 4)
                self.assertTrue(ctx.text.specializations.entries)
                with patch.object(calls, "_evaluate_body", side_effect=AssertionError):
                    self.assertEqual(ctx.explain(SITE + 4), first)
                self.assertEqual(first["result_flow"]["alternatives"][0]["value"], 5)

    def test_recursive_dependency_is_incomplete(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "recursive"
            path.write_bytes(
                program([0xD2800060, 0x94000003, 0x91000400, RET, 0x94000000, RET], (0, 4))
            )
            with calls.AnalysisContext(path) as ctx:
                result = ctx.explain(SITE + 4)["result_flow"]
                self.assertFalse(result["alternatives"])
                self.assertIn("Recursive", str(result["limitations"]))
                self.assertFalse(ctx.text.specializations.entries)

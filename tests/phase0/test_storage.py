"""Store lifetime, byte overlap and evidence preservation across calls."""

import unittest

from src.hopper_core.analysis.storage import Region, Span, Storage, global_span


class StorageTests(unittest.TestCase):
    def test_partial_write_and_adjacent_pair(self):
        state = Storage()
        left, right = global_span(16, 8), global_span(24, 8)
        state.write(left, 4, {"value": 7})
        state.write(right, 4, {"value": 9})
        other = state.copy()
        other.write(global_span(23, 1), 8, {"value": 1})
        self.assertIsNone(other.load(left))
        self.assertEqual(other.load(right), {"value": 9})
        self.assertEqual(other.cells[right].writer, 4)
        self.assertEqual(state.load(left), {"value": 7})
        other.write(global_span(20, 8), 12)
        self.assertIsNone(other.load(right))

    def test_distinct_frames_and_capture_lifetime(self):
        frame = Region("stack", 1, 1)
        capture = Span(frame, 8, 8)
        state = Storage()
        state.write(capture, 0, {"value": 7})
        self.assertEqual(capture.alias(Span(frame, 8, 8)), "must")
        self.assertEqual(capture.alias(Span(frame, 15, 1)), "partial")
        for region in (Region("stack", 1, 2), Region("stack", 2, 1), Region("allocation", 1, 1)):
            self.assertIsNone(state.load(Span(region, 8, 8)))
            self.assertEqual(capture.alias(Span(region, 8, 8)), "none")
        state.write(Span(Region("unknown", 0), 0, 1), 4)
        self.assertIsNone(state.load(capture))

    def test_opaque_calls_retain_only_conditional_witnesses_for_exposed_storage(self):
        field = Span(Region("allocation", 1), 16, 8)
        other = Span(Region("allocation", 2), 16, 8)
        state = Storage()
        state.write(field, 4, {"value": 7, "evidence": [4]})
        state.write(other, 8, {"value": 1})
        state.opaque_call(frozenset({field.region}))
        self.assertIsNone(state.load(field))
        self.assertEqual(
            state.load(field, candidate=True), {"value": 7, "evidence": [4], "status": "candidate"}
        )
        self.assertEqual(state.load(other), {"value": 1})
        state.write(field, 12, {"value": 2})
        self.assertEqual(state.load(field), {"value": 2})
        self.assertEqual(state.cells[field].writer, 12)

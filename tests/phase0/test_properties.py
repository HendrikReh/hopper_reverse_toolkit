"""The original unittest runner can run without development dependencies."""

import unittest

try:
    from hypothesis import given
    from hypothesis import strategies as st
except ModuleNotFoundError as error:
    if error.name != "hypothesis":
        raise
    raise unittest.SkipTest("Install the dev group for property tests") from error

from src.hopper_core.reports import checked_id, report_digest


class ReportProperties(unittest.TestCase):
    @given(st.dictionaries(st.text(max_size=20), st.integers(), max_size=12))
    def test_key_permutation_preserves_identity(self, mapping):
        original = report_digest(mapping)
        self.assertEqual(checked_id(original), original)
        self.assertEqual(report_digest(dict(reversed(mapping.items()))), original)

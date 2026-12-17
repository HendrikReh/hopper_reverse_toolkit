"""Exercise the actual menu entry points with temporary documents and scripted selections."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_explain_call as calls
import hopper_explain_function as functions
import hopper_explain_value as values
from tests.test_dispatch_menu import START, Menu
from tests.test_value_flow import RET, program


class ResultMenuTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "Wrapper"
        self.data = program([0xD2800060, 0x94000003, 0x91000400, RET, 0x91000800, RET], (0, 4))

    def run_menu(self, *actions, script=calls, site=START + 4, answers=()):
        menu = Menu(self.path, self.data, site, actions, answers)
        with patch.object(script, "Document", menu):
            script.run_in_hopper()
        return menu

    def test_selected_body_only(self):
        report = {
            "result_flow": {
                "alternatives": [{"body": "0x10", "value": 193}, {"body": "0x20", "value": 1537}],
                "limitations": [],
            }
        }
        selected = calls.selected_results(report, {"implementation": "0x20"})
        self.assertEqual([x["value"] for x in selected["result_flow"]["alternatives"]], [1537])
        self.assertEqual(len(report["result_flow"]["alternatives"]), 2)

    def test_from_call(self):
        m = self.run_menu("Explain Result…", "Back", "Close")
        self.assertIn("6 [candidate]", m.sheets[1][0])

    def test_from_function(self):
        m = self.run_menu("Explain Result…", "Back", "Close", script=functions)
        self.assertIn("6 [candidate]", m.sheets[1][0])

    def test_follow_use_then_return(self):
        m = self.run_menu("Explain Result…", "Follow Uses…", "1", "Return to origin")
        self.assertEqual(m.visited, [START + 8, START + 4])

    def test_visit_value_use(self):
        m = self.run_menu(
            "Follow Uses…", "1", "Return to origin", script=values, site=START, answers=["x0 after"]
        )
        self.assertEqual(m.visited, [START + 4, START])

    def test_compare_results(self):
        m = self.run_menu("Explain Result…", "Compare Paths…", "Back", "Back", "Close")
        self.assertIn("6", m.sheets[2][0])

    def test_save_reload(self):
        m = self.run_menu("Explain Result…", "Save Investigation…", "Back", "Close")
        saved = json.loads(m.output.read_text())
        self.assertEqual(saved["call"]["result_flow"]["alternatives"][0]["value"], 6)
        m = self.run_menu("More…", "Open Investigation…", "Back", "Close")
        self.assertIn("6 [candidate]", m.sheets[2][0])

    def test_reopen_away_from_a_call(self):
        self.run_menu("Explain Result…", "Save Investigation…", "Back", "Close")
        m = self.run_menu("Open Investigation…", "Go to call…", "Return to origin", site=START)
        self.assertEqual(m.visited, [START + 4, START])

    def test_changed_evidence(self):
        m = self.run_menu("Explain Result…", "Save Investigation…", "Back", "Close")
        saved = json.loads(m.output.read_text())
        saved["call"]["result_flow"]["alternatives"][0]["value"] = 1
        m.output.write_text(json.dumps(saved))
        with self.assertRaises(ValueError):
            self.run_menu("More…", "Open Investigation…")

    def test_proposal(self):
        m = self.run_menu("Explain Result…", "Save Proposal…", "Back", "Close")
        proposal = json.loads(m.output.read_text())["inline_comments"][0]
        self.assertIn("Possible", proposal["comment"])
        self.assertIn("6", proposal["comment"])
        self.assertEqual(proposal["expected_bytes"], self.data[516:520].hex())

    def test_cancel_evidence(self):
        m = self.run_menu("Explain Result…", "Show Evidence…", answers=[""])
        self.assertEqual(m.visited, [])

    def test_invalid_use_number(self):
        self.data = program(
            [0xD2800060, 0x94000008, *([0x91000400] * 6), RET, 0x91000800, RET], (0, 9)
        )
        with self.assertRaises(ValueError):
            self.run_menu("Explain Result…", "Follow Uses…", "More…", answers=["0"])

    def test_use_buttons_show_numbers(self):
        m = self.run_menu("Explain Result…", "Follow Uses…", "Cancel")
        self.assertIn("1. " + hex(START + 8), m.sheets[-1][0])
        self.assertEqual(m.visited, [])

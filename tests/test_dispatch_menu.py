"""Drive the standalone menu controls against a rebased, local Mach-O fixture."""

import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import hopper_explain_branch as branches
import hopper_explain_call as calls
import hopper_explain_function as functions
import hopper_explain_value as values
from tests.test_apple import BASE, SITE, mapped
from tests.test_value_flow import RET, program

SLIDE = 0x1000
START = SITE + SLIDE


class Menu:
    """Hopper's sheet and address APIs with choices supplied by each test."""

    def __init__(self, path, data, site, actions=(), answers=()):
        path.write_bytes(data)
        self.document = mapped(path, data, BASE + SLIDE)
        self.document.getCurrentAddress = lambda: site
        self.visited = []
        self.document.setCurrentAddress = self.visited.append
        self.actions = iter(actions)
        self.answers = iter(answers)
        self.sheets = []
        self.prompts = []
        self.output = path.with_suffix(".json")

    def getCurrentDocument(self):
        return self.document

    def message(self, message, buttons):
        self.sheets.append((message, buttons))
        action = next(self.actions, "Close")
        if action not in buttons:
            raise AssertionError(f"Missing action {action!r} in {buttons!r}")
        return buttons.index(action)

    def ask(self, prompt):
        self.prompts.append(prompt)
        return next(self.answers, None)

    def askFile(self, title, folder, save):
        return str(self.output)


class CallerMenuTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fixture"

    def test_select_by_number_and_switch_callers_in_all_four_scripts(self):
        # Direct calls at offsets 4 and 16 pass 3 and 4 to the helper.
        data = program(
            [
                0x52800060,
                0x94000005,
                RET,
                0x52800080,
                0x94000002,
                RET,
                0xB4000040,
                0x94000002,
                RET,
                RET,
            ],
            (0, 3, 6, 9),
        )
        for module in (calls, values, branches, functions):
            with self.subTest(script=module.__name__):
                menu = Menu(
                    self.path,
                    data,
                    START + (24 if module is branches else 28),
                    ["Choose caller…", "Choose caller…", "Save report…"],
                    (["x0"] if module is values else []) + ["1", "2"],
                )
                with patch.object(module, "Document", menu):
                    module.run_in_hopper()
                for prompt in menu.prompts[-2:]:
                    self.assertIn(f"1. {hex(START + 4)}", prompt)
                    self.assertIn(f"2. {hex(START + 16)}", prompt)
                report = json.loads(menu.output.read_text())
                if module is values:
                    self.assertEqual(report["result"]["value"], 4)
                elif module is branches:
                    self.assertFalse(report["taken"])
                else:
                    self.assertEqual(report.get("flow", report)["inputs"]["x0"]["value"], 4)
                self.assertEqual(menu.visited, [])


class DispatchMenuTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fixture"
        # blr x16, then two implementations returning 3 and 4 and a tail adapter.
        self.data = program(
            [0x52800020, 0xD63F0200, RET, 0x52800060, RET, 0x52800080, RET, 0x17FFFFFE],
            (0, 3, 5, 7),
        )
        self.dispatch = {
            "kind": "swift_protocol",
            "protocol": "Preview.Renderer",
            "requirement_index": 0,
            "runtime_target": None,
            "evidence": [{"address": hex(START + 4), "instruction": "blr x16"}],
            "limitations": ["The active witness table is unknown."],
            "candidates": [
                {
                    "type": "Preview.Thumbnail",
                    "confidence": "candidate",
                    "implementation": hex(START + 12),
                    "evidence": [],
                },
                {
                    "type": "Preview.Poster",
                    "confidence": "candidate",
                    "implementation": hex(START + 20),
                    "entry": hex(START + 28),
                    "witness_table": hex(BASE + SLIDE + 400),
                    "evidence": [{"address": hex(START + 28), "instruction": "tail adapter"}],
                },
            ],
        }
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        original = calls.AnalysisContext.explain

        def with_dispatch(context, address, caller):
            report = original(context, address, caller)
            report["dispatch"] = self.dispatch
            return report

        self.patches.enter_context(patch.object(calls.AnalysisContext, "explain", with_dispatch))
        self.patches.enter_context(
            patch.object(
                calls,
                "dispatch_lines",
                lambda report: ["Protocol " + report["dispatch"]["protocol"]],
                create=True,
            )
        )
        # Exercise the actual function engine when testing the unsynced menu source.
        for name in ("explain_function", "describe_function"):
            if not hasattr(calls, name):
                self.patches.enter_context(
                    patch.object(calls, name, getattr(functions, name), create=True)
                )

    def menu(self, *actions, answers=()):
        menu = Menu(self.path, self.data, START + 4, ["Follow Dispatch…", *actions], answers)
        self.patches.enter_context(patch.object(calls, "Document", menu))
        return menu

    def test_select_implementation_explain_and_save_related_reports_then_return(self):
        menu = self.menu("2", "Explain Destination…", "Save Investigation…", "Return to origin")
        calls.run_in_hopper()
        self.assertIn("Preview.Renderer", menu.sheets[0][0])
        self.assertIn("Preview.Poster", menu.sheets[1][0])
        self.assertIn(hex(START + 28), menu.sheets[2][0])
        self.assertIn("Returns 4", menu.sheets[3][0])
        self.assertEqual(menu.visited, [START + 20, START + 4])
        saved = json.loads(menu.output.read_text())
        self.assertEqual(saved["call"]["call_site"], hex(START + 4))
        self.assertIsNone(saved["call"]["dispatch"]["runtime_target"])
        self.assertEqual(saved["candidate"]["type"], "Preview.Poster")
        self.assertEqual(saved["destination"]["entry"], hex(START + 20))
        self.assertEqual(saved["destination"]["image"], saved["call"]["image"])
        self.assertEqual(saved["destination"]["returns"][0]["result"]["value"], 4)
        self.assertFalse(menu.document.getSegmentsList()[0].inline_comments)

    def test_markdown_preserves_flow_dispatch_and_destination_evidence(self):
        menu = self.menu("2", "Explain Destination…", "Save Investigation…", "Stay here")
        menu.output = self.path.with_suffix(".md")
        calls.run_in_hopper()
        markdown = menu.output.read_text()
        for fact in (
            "Preview.Poster",
            "Returns 4",
            "blr x16",
            "tail adapter",
            hex(START),
            hex(START + 24),
            "active witness table is unknown",
        ):
            self.assertIn(fact, markdown)
        self.assertEqual(menu.visited, [START + 20])

    def test_unknown_dispatch_can_copy_summary_without_offering_a_destination(self):
        self.dispatch["candidates"] = []
        menu = self.menu("Why Unknown?", "Back", "Copy Summary", "Back", "Close")
        with patch.object(calls.subprocess, "run") as copy:
            calls.run_in_hopper()
        self.assertNotIn("Explain Destination…", menu.sheets[1][1])
        self.assertIn("active witness table is unknown", menu.sheets[2][0])
        self.assertEqual(copy.call_args.args[0], ["/usr/bin/pbcopy"])
        self.assertIn("Preview.Renderer", copy.call_args.kwargs["input"])
        self.assertIn("active witness table is unknown", copy.call_args.kwargs["input"])
        self.assertEqual(menu.visited, [])
        self.assertFalse(menu.output.exists())

    def test_long_list_uses_number_prompt_and_bounds_dialog_sizes(self):
        self.dispatch["candidates"] += [
            dict(self.dispatch["candidates"][0], type=f"Renderer{index}") for index in range(3, 30)
        ]
        menu = self.menu("More…", "Go to destination…", "Return to origin", answers=["29"])
        calls.run_in_hopper()
        self.assertEqual(menu.visited, [START + 12, START + 4])
        self.assertIn("Renderer29", "\n".join(menu.document.logs))
        self.assertIn("Renderer29", menu.sheets[2][0])
        for message, buttons in menu.sheets:
            self.assertLessEqual(len(message.splitlines()), 12)
            self.assertLessEqual(len(buttons), 6)

    def test_cancelling_candidate_selection_keeps_the_call_site(self):
        menu = self.menu("1", "Candidates", "Back", "Close")
        calls.run_in_hopper()
        self.assertEqual(menu.visited, [])
        self.assertFalse(menu.output.exists())

    def test_document_switch_does_not_move_the_old_cursor(self):
        menu = self.menu("1", "Explain Destination…")
        original = menu.message

        def switch(message, buttons):
            choice = original(message, buttons)
            if buttons[choice] == "Explain Destination…":
                menu.getCurrentDocument = lambda: None
            return choice

        menu.message = switch
        with self.assertRaisesRegex(ValueError, "Active document changed"):
            calls.run_in_hopper()
        self.assertEqual(menu.visited, [])

    def test_cannot_save_an_investigation_over_the_binary(self):
        menu = self.menu("1", "Save Investigation…")
        menu.output = self.path
        with self.assertRaisesRegex(ValueError, "separate paths"):
            calls.run_in_hopper()
        self.assertEqual(self.path.read_bytes(), self.data)

    def test_long_evidence_keeps_the_function_summary_visible(self):
        self.dispatch["candidates"][1]["evidence"] = [
            {"address": hex(START + 28), "instruction": f"adapter detail {index}"}
            for index in range(30)
        ]
        menu = self.menu("2", "Explain Destination…", "Return to origin")
        calls.run_in_hopper()
        self.assertIn("Returns 4", menu.sheets[3][0])
        self.assertIn("adapter detail 29", "\n".join(menu.document.logs))

    def test_clipboard_failure_leaves_a_concise_summary_in_the_log(self):
        menu = self.menu("2", "Explain Destination…", "Copy Summary", "Back", "Return to origin")
        with patch.object(calls.subprocess, "run", side_effect=OSError("No pasteboard")):
            calls.run_in_hopper()
        self.assertIn("log", menu.sheets[-2][0])
        self.assertIn("Returns 4", menu.document.logs[-1])
        self.assertIn("Preview.Poster", menu.document.logs[-1])
        self.assertNotIn("tail adapter", menu.document.logs[-1])
        self.assertEqual(menu.visited, [START + 20, START + 4])

    def test_non_code_candidate_cannot_be_followed(self):
        self.dispatch["candidates"][0]["implementation"] = hex(BASE + SLIDE)
        menu = self.menu("1", "Go to destination…")
        with self.assertRaisesRegex(ValueError, "aligned code"):
            calls.run_in_hopper()
        self.assertEqual(menu.visited, [])

    def test_dispatch_evidence_appears_after_the_original_flow_steps(self):
        menu = Menu(self.path, self.data, START + 4, ["Go to evidence…"], ["3"])
        with patch.object(calls, "Document", menu):
            calls.run_in_hopper()
        self.assertEqual(menu.visited, [START + 28])

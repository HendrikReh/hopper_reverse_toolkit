"""Independent AArch64 encodings plus the stripped, two-slice walkthrough."""

import json
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import hopper_explain_call as calls
import hopper_explain_value as values
from tests.test_apple import BASE, SITE, mapped, thin
from tests.test_hopper_tools import SCRIPT_DIR

SAMPLE = SCRIPT_DIR / "examples" / "PreviewUniversal"
RET = 0xD65F03C0
NOP = 0xD503201F


def program(words, entries=(0,)):
    """Minimal Mach-O with LC_FUNCTION_STARTS. Entries index the word list."""
    block = bytearray(thin()[:512])
    code = struct.pack(f"<{len(words)}I", *words)
    starts = bytearray()
    last = 0
    for index in entries:
        delta = 512 + 4 * index - last
        last += delta
        while delta >= 128:
            starts.append(128 | (delta & 127))
            delta >>= 7
        starts.append(delta)
    starts.append(0)
    struct.pack_into("<II", block, 16, 3, 192)
    struct.pack_into("<Q", block, 80, 512 + len(code))
    struct.pack_into("<Q", block, 144, len(code))
    struct.pack_into("<4I", block, 208, 0x26, 16, 512 + len(code), len(starts))
    return bytes(block + code + starts)


class FlowTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fixture"

    def value(self, words, register="x0", entries=(0,)):
        self.path.write_bytes(program([*words, RET], entries))
        return values.explain_value(self.path, SITE + 4 * len(words), register)["result"]

    def test_move_wide_arithmetic_and_width(self):
        # mov x0,#-1 / mov w1,#3 / mov x0,x1 / add x0,x0,#1
        result = self.value([0x92800000, 0x52800061, 0xAA0103E0, 0x91000400])
        self.assertEqual(result["value"], 4)
        self.assertEqual(
            [s["address"] for s in result["evidence"]],
            [hex(SITE + i) for i in (4, 8, 12)],
        )
        self.assertEqual(self.value([0x92800000], "w0")["value"], 0xFFFFFFFF)
        self.assertEqual(self.value([0x92800000, 0x91000400])["value"], 0)
        self.assertEqual(self.value([0x52800060, 0xD37AE400])["value"], 192)
        self.assertEqual(self.value([0xD2800060, 0xF2A00020])["value"], 65539)

    def test_volatile_registers_and_unknown_writes_stop_the_trace(self):
        for barrier in (0x94000001, 0xD63F0200, 0xD73F0A11, 0xFFFFFFFF, 0xF9400020):
            r = self.value([0x52800060, barrier])
            self.assertEqual(r["status"], "unknown")
            self.assertTrue(r["reason"])
            self.assertNotIn("value", r)
        self.assertEqual(self.value([0x52800073, 0x94000001], "x19")["value"], 3)
        self.assertEqual(self.value([0x52800060, NOP], entries=(0, 1))["status"], "unknown")

    def test_branches_preserve_conflicts_and_loops_stop(self):
        # cbz x1,alt / mov w0,#3 / b join / alt: mov w0,#4 / join: ret
        result = self.value([0xB4000061, 0x52800060, 0x14000002, 0x52800080])
        self.assertEqual(result["status"], "conflicting")
        self.assertEqual({r["value"] for r in result["alternatives"]}, {3, 4})
        self.assertEqual(self.value([0x52800060, 0xB5FFFFE1])["status"], "unknown")

    def test_unknown_predecessor_cannot_be_ignored(self):
        self.assertEqual(self.value([0xB4000041, 0x52800060])["status"], "unknown")

    def test_distinct_callers_and_selected_caller(self):
        # Two direct callers passing 3 and 4 into a helper.
        code = [0x52800060, 0x94000005, RET, 0x52800080, 0x94000002, RET, NOP]
        self.assertEqual(self.value(code, entries=(0, 3, 6))["status"], "conflicting")
        picked = values.explain_value(self.path, SITE + 28, "x0", caller=SITE + 16)
        self.assertEqual(picked["result"]["value"], 4)
        with self.assertRaises(ValueError):
            values.explain_value(self.path, SITE + 28, "x0", caller=SITE + 12)

    def test_indirect_call_reports_register_evidence_only(self):
        for branch in [0xD63F0200, 0xD73F0A11]:
            self.path.write_bytes(program([0x10000050, branch, RET]))  # adr x16, +8
            report = calls.explain(self.path, SITE + 4)
            self.assertIn("flow", report)
            self.assertIsNone(report["target"])
            self.assertEqual(report["flow"]["target_register"], "x16")
            self.assertEqual(report["flow"]["inputs"]["x16"]["value"], SITE + 8)
            with self.assertRaises(ValueError):
                calls.proposal(report)

    def test_stack_reloads_and_overlapping_store(self):
        words = [0x52800060, 0xF90007E0, 0xF94007E1]  # [sp,#8]
        self.assertEqual(self.value(words, "x1")["value"], 3)
        words.insert(2, 0xB9000FE2)  # str w2,[sp,#12]
        self.assertEqual(self.value(words, "x1")["status"], "unknown")

    def test_rebased_document_verifies_contributing_bytes(self):
        data = program([0x10000040, NOP, RET])
        self.path.write_bytes(data)
        report = values.explain_value(
            self.path, SITE + 4100, "x0", document=mapped(self.path, data, BASE + 4096)
        )
        self.assertEqual(report["result"]["value"], SITE + 4104)
        self.assertEqual(report["result"]["evidence"][0]["address"], hex(SITE + 4096))
        changed = program([0x52800060, NOP, RET])
        with self.assertRaisesRegex(ValueError, "differs"):
            values.explain_value(self.path, SITE + 4, "x0", document=mapped(self.path, changed))
        for register in ("x31", "x32", "sp", "x-1", "x00"):
            with self.assertRaises(ValueError):
                values.explain_value(self.path, SITE, register)

    def test_standalone_value_menu_saves_trace(self):
        data = program([0x52800060, NOP, RET])
        self.path.write_bytes(data)
        doc = mapped(self.path, data)
        doc.getCurrentAddress = lambda: SITE + 4
        api = Mock()
        api.getCurrentDocument.return_value = doc
        api.ask.return_value = "w0"
        api.message.return_value = 1
        output = self.path.with_suffix(".json")
        api.askFile.return_value = str(output)
        script = SCRIPT_DIR / "hopper_explain_value.py"
        self.assertTrue(script.exists())
        runpy.run_path(str(script), init_globals={"Document": api})
        self.assertEqual(json.loads(output.read_text())["result"]["value"], 3)
        self.assertFalse(doc.refreshed)

    def test_compare_and_select_track_flags_without_guessing(self):
        # mov w1,#3 / mov w2,#4 / cmp w1,#3 / csel w0,w1,w2,eq
        args = [0x52800061, 0x52800082]
        select = 0x1A820020
        self.assertEqual(self.value([*args, 0x71000C3F, select]).get("value"), 3)
        self.assertEqual(self.value([*args, 0x7100103F, select]).get("value"), 4)
        self.assertEqual(self.value([*args, 0x6A02003F, select]).get("value"), 3)  # tst w1,w2
        self.assertEqual(self.value([*args, select])["status"], "unknown")
        self.assertEqual(self.value([0x71000C3F, 0x94000001, *args, select])["status"], "unknown")

    def test_taken_constant_branch_does_not_invent_an_alternative(self):
        # mov w1,#0 / cbz w1,alt / mov w0,#3 / b join / alt: mov w0,#4
        r = self.value([0x52800001, 0x34000061, 0x52800060, 0x14000002, 0x52800080])
        self.assertEqual(r.get("value"), 4)

    def test_dead_or_over_budget_path_returns_unknown(self):
        r = self.value([0x52800060] + [NOP] * 257)
        self.assertEqual(r["status"], "unknown")
        self.assertIn("limit", r["reason"])
        self.assertEqual(self.value([RET, 0x52800060])["status"], "unknown")

    def test_selected_caller_is_shown_with_each_competing_value(self):
        result = self.value(
            [0x52800060, 0x94000005, RET, 0x52800080, 0x94000002, RET, NOP],
            entries=(0, 3, 6),
        )
        self.assertEqual(
            {(v.get("caller"), v["value"]) for v in result["alternatives"]},
            {(hex(SITE + 4), 3), (hex(SITE + 16), 4)},
        )

    def test_no_function_table_preserves_the_direct_call(self):
        self.path.write_bytes(thin())
        report = calls.explain(self.path, SITE)
        self.assertEqual(report["target"], hex(SITE + 8))
        self.assertEqual(report["flow"]["inputs"]["x0"]["status"], "unknown")
        self.assertTrue(calls.proposal(report)["inline_comments"])

    def test_value_menu_can_navigate_and_cancel(self):
        data = program([0x52800060, NOP, RET])
        self.path.write_bytes(data)
        doc = mapped(self.path, data)
        doc.getCurrentAddress = lambda: SITE + 4
        visited = []
        doc.setCurrentAddress = visited.append
        api = Mock()
        api.getCurrentDocument.return_value = doc
        api.ask.side_effect = ["x0 after", "1", None]
        api.message.return_value = 2
        for _ in range(2):
            runpy.run_path(
                str(SCRIPT_DIR / "hopper_explain_value.py"),
                init_globals={"Document": api},
            )
        self.assertEqual(visited, [SITE])

    def test_constructed_strings_do_not_cross_functions_or_emit_partial_text(self):
        # 'ABCD' followed by 'EF' in the third halfword
        self.path.write_bytes(
            program(
                [0xD2884820, 0xF2A88860, 0xF2C8C8A0, RET, 0xD2884820, 0xF2A88860, RET],
                (0, 4, 5),
            )
        )
        strings = values.constructed_strings(self.path)["strings"]
        self.assertEqual(
            [(s["address"], s["text_candidate"]) for s in strings],
            [(hex(SITE), "ABCDEF")],
        )

    def test_strings_cli_runs_without_the_other_scripts(self):

        script = self.path.with_name("Explain This Value.py")
        shutil.copyfile(SCRIPT_DIR / "hopper_explain_value.py", script)
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                str(script),
                str(SAMPLE),
                "--arch",
                "arm64e",
                "--strings",
                "--out-json",
                str(self.path),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        strings = json.loads(self.path.read_text())["strings"]
        options = [s for s in strings if s["text_candidate"] == "--poster"]
        self.assertEqual([s["address"] for s in options], ["0x100000e90"])
        self.assertEqual(options[0]["status"], "candidate")

    def test_many_callers_report_limit_and_allow_explicit_selection(self):
        sites = []
        for i in range(9):
            sites.extend([0x52800060, 0x94000000 + 26 - 3 * i, RET])
        self.path.write_bytes(program([*sites, NOP, RET], tuple(range(0, 28, 3))))
        selected = SITE + 28 * 4
        report = values.explain_value(self.path, selected, "x0")
        self.assertIn("caller", report["result"]["reason"].lower())
        self.assertEqual(
            values.explain_value(self.path, selected, "x0", caller=SITE + 4)["result"]["value"],
            3,
        )

    def test_compare_evidence_is_in_the_result_when_a_branch_was_pruned(self):
        r = self.value([0x52800001, 0x34000061, 0x52800060, 0x14000002, 0x52800080])
        self.assertIn(hex(SITE + 4), [x["address"] for x in r["evidence"]])
        self.assertEqual(r["status"], "inferred")

    def test_bad_function_starts_do_not_break_legacy_analysis(self):
        data = bytearray(program([0x94000001, RET]))
        data[-1] = 0x80
        self.path.write_bytes(data)
        report = calls.explain(self.path, SITE)
        self.assertEqual(report["target"], hex(SITE + 4))
        self.assertEqual(report["flow"]["inputs"]["x2"]["status"], "unknown")

    def test_value_cli_isolated_after_and_selected_caller(self):
        script = self.path.with_name("Explain This Value.py")
        shutil.copyfile(SCRIPT_DIR / "hopper_explain_value.py", script)
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                str(script),
                str(SAMPLE),
                "0x10000108c",
                "x2",
                "--after",
                "--caller",
                "0x100000f14",
                "--arch",
                "arm64e",
                "--out-json",
                str(self.path),
            ],
            check=True,
            text=True,
            capture_output=True,
        )
        self.assertIn("0x100000f10", result.stdout)
        self.assertEqual(json.loads(self.path.read_text())["result"]["value"], 3)

    def test_call_navigation_leaves_comments_unchanged(self):
        data = program([0x52800060, 0x94000001, RET])
        self.path.write_bytes(data)
        doc = mapped(self.path, data)
        doc.getCurrentAddress = lambda: SITE + 4
        visited = []
        doc.setCurrentAddress = visited.append
        doc.getNameAtAddress = lambda address: None
        api = Mock()
        api.getCurrentDocument.return_value = doc
        api.ask.return_value = "1"
        api.message.side_effect = lambda message, buttons: buttons.index("Go to evidence…")
        runpy.run_path(str(SCRIPT_DIR / "hopper_explain_call.py"), init_globals={"Document": api})
        self.assertEqual(visited, [SITE])
        self.assertFalse(doc.getSegmentsList()[0].inline_comments)


class PreviewFlowTests(unittest.TestCase):
    def test_call_arguments_and_result_across_the_helper(self):
        for arch, site, caller in (
            ("arm64e", 0x100001090, 0x100000F14),
            ("arm64", 0x100000FB8, 0x100000E70),
        ):
            with self.subTest(arch=arch):
                report = calls.explain(SAMPLE, site, arch)
                self.assertIn("flow", report)
                flow = report["flow"]
                page = flow["inputs"]["x2"]
                self.assertEqual(page["value"], 3)
                self.assertEqual(
                    [e["address"] for e in page["evidence"]],
                    [hex(caller - 4), hex(caller), hex(site - 4)],
                )
                self.assertEqual(flow["return_use"]["immediate"], 1)
                self.assertEqual(flow["return_use"]["address"], hex(site + 4))

    def test_constructed_text_is_a_candidate(self):
        result = values.explain_value(SAMPLE, 0x100000EA8, "x0", "arm64e")["result"]
        self.assertEqual(result["value"], 0x726574736F702D2D)
        self.assertEqual(result["text_candidate"], "--poster")
        self.assertEqual(len(result["evidence"]), 4)

    @unittest.skipUnless(sys.platform == "darwin", "Apple tools")
    def test_receiver_origins_are_linked_to_their_own_branch(self):
        for arch, site, branch in (
            ("arm64e", 0x100001090, 0x100000EB8),
            ("arm64", 0x100000FB8, 0x100000E14),
        ):
            with self.subTest(arch=arch):
                report = calls.explain(SAMPLE, site, arch)
                self.assertIn("flow", report)
                self.assertIsNone(report["receiver"])
                origins = report["flow"]["receiver_origins"]
                self.assertEqual(
                    {o["class"]: o["condition"]["taken"] for o in origins},
                    {
                        "Preview.ThumbnailRenderer": True,
                        "Preview.PosterRenderer": False,
                    },
                )
                for o in origins:
                    self.assertEqual(o["status"], "candidate")
                    self.assertEqual(o["condition"]["address"], hex(branch))
                    self.assertEqual(o["condition"]["input_text"], "--poster")
                self.assertEqual(
                    calls.proposal(report)["inline_comments"][0]["comment"],
                    "Sends renderPage:",
                )
                self.assertIn("--poster", calls.describe(report))
                self.assertTrue(hasattr(calls, "call_dialog"))
                summary = calls.call_dialog(report)
                self.assertLessEqual(len(summary.splitlines()), 12)
                for fact in (
                    "renderPage:",
                    "Receiver unknown",
                    "ThumbnailRenderer",
                    "PosterRenderer",
                    "x2",
                    "3 [confirmed]",
                    "--poster",
                    "add x0, x0, #1",
                ):
                    self.assertIn(fact, summary)
                self.assertIn("Go to", summary)


class DialogTests(unittest.TestCase):
    def test_long_output_points_to_full_log(self):
        message = "\n".join(f"Finding {i}" for i in range(50))
        self.assertTrue(hasattr(values, "dialog_text"))
        shown = values.dialog_text(message)
        self.assertLessEqual(len(shown.splitlines()), 12)
        self.assertIn("log", shown)
        self.assertEqual(values.dialog_text("Trace\n3 [confirmed]"), "Trace\n3 [confirmed]")

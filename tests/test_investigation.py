"""Round-trip Explain This Call reports without trusting persisted analysis or addresses."""

import json
import shutil
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import hopper_explain_call as calls
from _investigation import make_investigation, reopen_investigation
from tests.test_apple import BASE, SITE, mapped, thin, universal
from tests.test_dispatch import CASES, SAMPLE
from tests.test_value_flow import RET, program


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.binary = Path(directory.name) / "fixture"
        self.path = self.binary.with_suffix(".json")
        # adr x16, body / blr x16 / ret / body: mov w0, #3 / ret
        self.data = program([0x10000070, 0xD63F0200, RET, 0x52800060, RET], (0, 3))
        self.binary.write_bytes(self.data)
        self.report = calls.explain(self.binary, SITE + 4)
        self.candidate = self.report["dispatch"]["candidates"][0]
        self.destination = calls.explain_function(self.binary, SITE + 12)

    def save(self):
        return make_investigation(self.report, self.candidate, self.destination)

    def reopen(self, payload, document=None, arch=None):
        calls.write_json(self.path, payload)
        with calls.AnalysisContext(self.binary, arch=arch, document=document) as ctx:
            return reopen_investigation(ctx, self.path)

    def test_round_trip_uses_current_document_without_navigating(self):
        doc = mapped(self.binary, self.data)
        segment = doc.getSegmentsList()[0]
        segment.inline_comments[SITE + 4] = "Reviewed yesterday"
        report = calls.explain(self.binary, SITE + 4, document=doc)
        segment.inline_comments[SITE + 4] = "Revised today"
        doc.setCurrentAddress = self.fail
        result = self.reopen(make_investigation(report, self.candidate), doc)
        self.assertEqual(result["kind"], "dispatch_investigation")
        self.assertEqual(result["schema_version"], 1)
        self.assertIsNone(result["destination"])
        self.assertEqual(result["call"]["hopper"]["inline_comment"], "Revised today")
        self.assertEqual(result["candidate"], self.candidate)
        self.assertIsNone(result["call"]["dispatch"]["runtime_target"])

    def test_ordinary_call_report_accepted_without_an_envelope(self):
        self.binary.write_bytes(program([0x94000002, RET, RET], (0, 2)))
        call = calls.explain(self.binary, SITE)
        self.assertNotIn("dispatch", call)
        result = self.reopen(call)
        self.assertEqual(result["call"], call)
        self.assertIsNone(result["candidate"])
        self.assertIsNone(result["destination"])

    def test_display_labels_do_not_change_evidence(self):
        self.binary.write_bytes(program([0x94000002, RET, 0x94000002, RET, RET], (0, 2, 4)))
        call = calls.explain(self.binary, SITE)
        destination = calls.explain_function(self.binary, SITE + 8)
        inner = destination["calls"][0]
        self.assertIn(inner["target"], destination["summary"])
        inner["target_name"] = "renamed_helper"
        destination["summary"] = destination["summary"].replace(inner["target"], "renamed_helper")
        reopened = self.reopen(make_investigation(call, destination=destination))
        self.assertNotIn("renamed_helper", reopened["destination"]["summary"])

    def test_direct_destination_uses_the_verified_target(self):
        self.binary.write_bytes(program([0x94000002, RET, RET], (0, 2)))
        call = calls.explain(self.binary, SITE)
        destination = calls.explain_function(self.binary, SITE + 8)
        result = self.reopen(make_investigation(call, destination=destination))
        self.assertEqual(result["destination"]["site"], call["target"])
        self.assertIsNone(result["candidate"])

    def test_unknown_dispatch_stays_unknown(self):
        self.binary.write_bytes(program([0xD63F0100, RET]))
        report = calls.explain(self.binary, SITE)
        result = self.reopen(make_investigation(report))
        self.assertEqual(result["call"]["dispatch"]["candidates"], [])
        self.assertIsNone(result["candidate"])

    def test_rebase_preserves_candidate_and_destination_in_both_directions(self):
        slide = 0x1000
        doc = mapped(self.binary, self.data, BASE + slide)
        moved = self.reopen(self.save(), doc)
        self.assertEqual(moved["call"]["call_site"], hex(SITE + 4 + slide))
        self.assertEqual(moved["candidate"]["implementation"], hex(SITE + 12 + slide))
        self.assertEqual(moved["destination"]["entry"], hex(SITE + 12 + slide))
        self.assertEqual(moved["destination"]["returns"][0]["result"]["value"], 3)
        self.assertEqual(self.reopen(moved), self.save())

    def test_selected_caller_and_legacy_single_caller_scope_survive_rebase(self):
        data = program(
            [0x52800060, 0x94000005, RET, 0x52800080, 0x94000002, RET, 0x94000002, RET, RET],
            (0, 3, 6, 8),
        )
        self.binary.write_bytes(data)
        call = calls.explain(self.binary, SITE + 24, caller=SITE + 16)
        slide = 0x3000
        doc = mapped(self.binary, data, BASE + slide)
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                if legacy:
                    call["version"] = "1.10.0"
                    call.pop("result_flow", None)
                    call.pop("selected_caller", None)
                else:
                    call["selected_caller"] = hex(SITE + 16)
                fresh = self.reopen(call, doc)["call"]
                self.assertEqual(fresh["flow"]["callers"], [hex(SITE + 16 + slide)])
                self.assertEqual(fresh["flow"]["inputs"]["x0"]["value"], 4)

    def test_real_signed_and_plain_closures_reopen_with_their_own_slice(self):
        self.binary = SAMPLE
        for arch in ("arm64e", "arm64"):
            with self.subTest(arch=arch):
                offset, (body,) = CASES[arch]["swift_closure"]
                report = calls.explain(SAMPLE, BASE + offset, arch)
                chosen = report["dispatch"]["candidates"][0]
                destination = calls.explain_function(SAMPLE, BASE + body, arch)
                saved = make_investigation(report, chosen, destination)
                result = self.reopen(saved, arch=arch)
                self.assertEqual(result["candidate"]["implementation"], hex(BASE + body))
                self.assertEqual(result["candidate"]["possible_results"], [5, 11])
                self.assertEqual(result["destination"]["image"], result["call"]["image"])

    @unittest.skipUnless(shutil.which("xcrun"), "Apple tools")
    def test_rebased_second_witness_keeps_its_own_type_and_slot(self):
        self.binary = SAMPLE
        call = calls.explain(SAMPLE, BASE + 0x1504, "arm64e")
        chosen = call["dispatch"]["candidates"][1]
        image = call["image"]
        data = SAMPLE.read_bytes()[image["slice_offset"] :][: image["slice_size"]]
        doc = mapped(SAMPLE, data, BASE + 0x10000)
        result = self.reopen(make_investigation(call, chosen), doc)
        self.assertEqual(result["candidate"]["type"], chosen["type"])
        for key in ("slot_address", "witness_table", "implementation"):
            self.assertEqual(result["candidate"][key], hex(int(chosen[key], 16) + 0x10000))
        self.assertIsNone(result["call"]["dispatch"]["runtime_target"])

    def test_same_slice_can_move_from_universal_to_thin_binary(self):
        self.binary.write_bytes(universal())
        report = calls.explain(self.binary, SITE, "arm64")
        self.binary.write_bytes(thin())
        fresh = self.reopen(report)["call"]
        self.assertEqual(fresh["file_offset"], 512)
        self.assertEqual(fresh["image"]["slice_offset"], 0)

    def test_wrong_slice_and_mismatched_identity_fail_before_analysis(self):
        for key in (
            "architecture",
            "sha256",
            "uuid",
            "cpu_type",
            "cpu_subtype",
            "preferred_base",
        ):
            with (
                self.subTest(key=key),
                patch.object(calls.AnalysisContext, "explain") as explain,
            ):
                report = deepcopy(self.report)
                report["image"][key] = "invalid"
                with self.assertRaisesRegex(ValueError, "mismatch"):
                    self.reopen(report)
                explain.assert_not_called()

    def test_changed_binary_with_same_uuid_and_instruction_is_rejected(self):
        self.binary.write_bytes(program([0x10000070, 0xD63F0200, RET, 0x52800080, RET], (0, 3)))
        with self.assertRaisesRegex(ValueError, "sha256"):
            self.reopen(self.save())

    def test_live_document_patches_to_contributing_code_are_rejected(self):
        for offset in (0, 4, 12, 16):
            with self.subTest(offset=offset):
                data = bytearray(self.data)
                data[SITE - BASE + offset] ^= 1
                with self.assertRaises(ValueError):
                    self.reopen(self.save(), mapped(self.binary, data))

    def test_tampered_call_site_offset_bytes_or_caller_rejected(self):
        for key, value in (
            ("call_site", hex(SITE + 8)),
            ("offset", "0x208"),
            ("offset", True),
            ("offset", "-4"),
            ("offset", "0x10000000000000000"),
            ("file_offset", 0),
            ("bytes", "00000000"),
            ("selected_caller", hex(SITE)),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.reopen(dict(self.report, **{key: value}))

    def test_cannot_inject_caller_without_function_boundaries(self):
        self.binary.write_bytes(thin())
        call = calls.explain(self.binary, SITE)
        self.assertNotIn("entry", call["flow"])
        call["selected_caller"] = hex(SITE + 4)
        with self.assertRaises(ValueError):
            self.reopen(call)

    def test_tampered_input_dispatch_and_destination_evidence_rejected(self):
        for path, replacement in (
            (("call", "flow", "inputs", "x16", "evidence", 0, "bytes"), "00000000"),
            (("call", "dispatch", "evidence", 0, "address"), hex(SITE + 4)),
            (("call", "dispatch", "runtime_target"), hex(SITE + 12)),
            (("call", "dispatch", "candidates", 0, "evidence"), []),
            (("candidate", "implementation"), hex(SITE)),
            (("candidate", "evidence", 0, "instruction"), "forged"),
            (("destination", "image", "sha256"), "bad"),
            (("destination", "site"), hex(SITE + 16)),
            (("destination", "entry_bytes"), "00000000"),
            (("destination", "evidence", 1, "bytes"), "00000000"),
            (("destination", "returns", 0, "result", "value"), 4),
        ):
            with self.subTest(path=path):
                # Strip Python object aliases to model an edit to just one JSON field.
                saved = json.loads(json.dumps(self.save()))
                part = saved
                for field in path[:-1]:
                    part = part[field]
                part[path[-1]] = replacement
                with self.assertRaises(ValueError):
                    self.reopen(saved)

    def test_legacy_dispatch_investigation_refreshes_missing_result_flow(self):
        original = calls.AnalysisContext.explain
        saved = self.save()
        for item in (saved, saved["call"], saved["destination"]):
            item["version"] = "1.10.0"
            item.pop("result_flow", None)

        def with_flow(ctx, address, caller=None):
            result = original(ctx, address, caller)
            result["result_flow"] = {"evidence": []}
            return result

        with patch.object(calls.AnalysisContext, "explain", with_flow):
            result = self.reopen(saved)
        self.assertEqual(result["call"]["result_flow"], {"evidence": []})
        self.assertEqual(result["candidate"], self.candidate)
        self.assertEqual(result["destination"]["entry"], hex(SITE + 12))

    def test_candidate_matching_also_checks_fresh_analysis(self):
        saved = self.save()
        # Forge both the chosen candidate and its copy in the call report.
        saved["candidate"]["implementation"] = hex(SITE)
        saved["call"]["dispatch"]["candidates"] = [saved["candidate"]]
        saved["destination"] = None
        with self.assertRaises(ValueError):
            self.reopen(saved)

    def test_saved_result_flow_is_recomputed_and_compared(self):
        original = calls.AnalysisContext.explain

        def with_flow(ctx, address, caller=None):
            result = original(ctx, address, caller)
            result["result_flow"] = {
                "evidence": [{"address": hex(SITE + 8), "bytes": "c0035fd6", "instruction": "ret"}]
            }
            return result

        with patch.object(calls.AnalysisContext, "explain", with_flow):
            report = calls.explain(self.binary, SITE + 4)
            self.assertEqual(self.reopen(report)["call"]["result_flow"], report["result_flow"])
            report["result_flow"]["evidence"][0]["bytes"] = "00000000"
            with self.assertRaises(ValueError):
                self.reopen(report)

    def test_inconsistent_selections_cannot_be_saved(self):
        with self.assertRaises(ValueError):
            make_investigation(self.report, dict(self.candidate, implementation=hex(SITE)))
        with self.assertRaises(ValueError):
            make_investigation(self.report, destination=self.destination)
        with self.assertRaises(ValueError):
            make_investigation(self.report, self.candidate, dict(self.destination, site=hex(SITE)))

    def test_malformed_envelopes_schema_and_report_types_rejected(self):
        saved = self.save()
        for bad in (
            None,
            [],
            {},
            {"schema_version": 1},
            self.destination,
            dict(saved, kind="unexpected"),
            dict(saved, schema_version=True),
            dict(saved, schema_version=2),
            dict(saved, call=[]),
            dict(saved, candidate=42),
            dict(saved, destination=[]),
            dict(saved, tool="other"),
            dict(self.report, schema_version=False),
            dict(self.report, image=None),
            dict(self.report, flow=[]),
            dict(self.report, dispatch=None),
        ):
            with self.subTest(payload=str(bad)[:40]), self.assertRaises(ValueError):
                self.reopen(bad)

    def test_malformed_duplicate_deep_and_oversized_json_rejected(self):
        valid = json.dumps(self.report)
        bad = [
            b"{",
            b"\xff",
            b"[" * 2000 + b"]" * 2000,
            ('{"tool":"ignored",' + valid[1:]).encode(),
            ('{"hopper":NaN,' + valid[1:]).encode(),
            valid.encode() + b" " * (8 << 20),
        ]
        with calls.AnalysisContext(self.binary) as ctx:
            for data in bad:
                with self.subTest(sample=data[:30]), self.assertRaises(ValueError):
                    self.path.write_bytes(data)
                    reopen_investigation(ctx, self.path)

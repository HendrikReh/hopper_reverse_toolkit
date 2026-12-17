"""Behavior checks against the stripped samples and compiler symbols."""

import json
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_explain_call as calls
from tests.test_value_flow import RET, SITE, program

BASE = 1 << 32
SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "DispatchUniversal"
# Offsets are test oracles from the symbol-bearing builds, never analysis inputs.
CASES = {
    "arm64": {
        "swift_protocol": (0x1408, [0x1260, 0x1274]),
        "swift_class": (0x1460, [0x1248, 0x1290]),
        "swift_closure": (0x14A8, [0x1248]),
        "c_callback": (0x16E8, [0x171C]),
        "cpp_virtual": (0x1734, [0x1778]),
    },
    "arm64e": {
        "swift_protocol": (0x1504, [0x1328, 0x133C]),
        "swift_class": (0x1590, [0x1310, 0x1358]),
        "swift_closure": (0x15E4, [0x1310]),
        "c_callback": (0x1848, [0x1888]),
        "cpp_virtual": (0x18B4, [0x1910]),
    },
}


def query(arch, kind):
    return calls.explain(SAMPLE, BASE + CASES[arch][kind][0], arch)


class InstructionTests(unittest.TestCase):
    def trace(self, code, reg):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Case"
            p.write_bytes(program(code + [RET]))
            with calls.AnalysisContext(p) as ctx:
                return ctx.flow().trace(SITE + 4 * len(code), [reg])["inputs"][reg]

    def test_signed_offset_load_does_not_destroy_unrelated_register(self):
        self.assertEqual(self.trace([0x52800073, 0xF8408D09], "x19").get("value"), 3)

    def test_preindex_base(self):
        self.assertEqual(self.trace([0xD2802008, 0xF8408D09], "x8").get("value"), 264)

    def test_postindex_base(self):
        self.assertEqual(self.trace([0xD2802008, 0xF8408509], "x8").get("value"), 264)

    def test_pair_writeback(self):
        self.assertEqual(self.trace([0xD2802008, 0xA9C12909], "x8").get("value"), 272)

    def test_preindex_store_postindex_load(self):
        self.assertEqual(self.trace([0x52800060, 0xF81F8FE0, 0xF84087E1], "x1").get("value"), 3)

    def spilled_target(self, middle):
        # adr x0,body / str x0,[sp] / ... / ldr x8,[sp] / blr x8 / ret / body: ret
        body = 5 + len(middle)
        code = [0x10000000 | body << 5, 0xF90003E0, *middle, 0xF94003E8, 0xD63F0100, RET, RET]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Spill"
            p.write_bytes(program(code, (0, body)))
            return calls.explain(p, SITE + 4 * (body - 2))

    def test_reloaded_code_pointer_keeps_its_provenance(self):
        report = self.spilled_target([])
        self.assertEqual(report["flow"]["inputs"]["x8"]["value"], SITE + 20)
        dispatch = report["dispatch"]
        self.assertIsNone(dispatch["runtime_target"])
        self.assertEqual([c["implementation"] for c in dispatch["candidates"]], [hex(SITE + 20)])
        proof = {item["address"] for item in dispatch["candidates"][0]["evidence"]}
        self.assertTrue({hex(SITE + i) for i in (0, 4, 8)} <= proof)

    def test_overlapping_store_invalidates_spilled_code_pointer(self):
        report = self.spilled_target([0xB90007E1])  # str w1,[sp,#4]
        self.assertEqual(report["dispatch"]["candidates"], [])

    def test_signing_preserves_only_a_candidate_origin(self):
        v = self.trace([0x10000050, 0xDAC10230], "x16")
        self.assertEqual(v.get("unsigned_origin"), hex(SITE + 8))
        self.assertNotIn("value", v)
        self.assertEqual(v["status"], "candidate")

    def test_authentication_never_yields_numeric_pointer(self):
        v = self.trace([0x10000050, 0xDAC11A30], "x16")
        self.assertNotIn("value", v)
        self.assertIn("auth", v["reason"].lower())

    def test_unknown_has_actionable_diagnostic(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Case"
            p.write_bytes(program([0xD63F0100, RET]))
            result = calls.explain(p, SITE)
        self.assertIn("dispatch", result)
        self.assertEqual(result["dispatch"]["candidates"], [])
        self.assertTrue(result["dispatch"]["limitations"])

    def test_code_middle_is_not_an_entry(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Case"
            p.write_bytes(program([0x10000050, 0xD63F0200, RET]))
            result = calls.explain(p, SITE + 4)
        self.assertEqual(result.get("dispatch", {}).get("candidates"), [])


@unittest.skipUnless(shutil.which("xcrun"), "Xcode command line tools")
class DispatchTests(unittest.TestCase):
    def test_same_address_different_meaning(self):
        for arch in CASES:
            a = query(arch, "swift_class")
            b = query(arch, "swift_closure")
            self.assertIn("dispatch", a)
            self.assertIn("dispatch", b)
            self.assertNotEqual(a["dispatch"]["kind"], b["dispatch"]["kind"])
            self.assertIn(
                b["dispatch"]["candidates"][0]["implementation"],
                {c["implementation"] for c in a["dispatch"]["candidates"]},
            )

    def test_protocol_names_and_slots(self):
        d = query("arm64e", "swift_protocol").get("dispatch", {})
        self.assertEqual(d.get("protocol"), "DispatchDemo.Rendering")
        self.assertEqual(d["requirement_index"], 0)
        self.assertEqual(d["slot_offset"], 8)
        self.assertEqual(
            {c["type"]: c["witness_table"] for c in d["candidates"]},
            {"DispatchDemo.Thumbnail": "0x100004038", "DispatchDemo.Poster": "0x100004048"},
        )

    def test_only_supported_static_protocol_layouts(self):
        with calls.AnalysisContext(SAMPLE, "arm64e") as ctx:
            reader = ctx.text.read

            def modified(pc, size):
                raw = bytearray(reader(pc, size))
                offset = BASE + 0x1ACC - pc
                if 0 <= offset <= size - 4:
                    struct.pack_into("<I", raw, offset, 0x20000)
                return bytes(raw)

            with patch.object(ctx.text, "read", side_effect=modified):
                d = ctx.explain(BASE + 0x1504).get("dispatch", {})
            self.assertEqual([x["type"] for x in d.get("candidates", [])], ["DispatchDemo.Poster"])
            self.assertIn("unsupported", " ".join(d["limitations"]).lower())

    def test_member_roles(self):
        d = query("arm64", "swift_class").get("dispatch", {})
        self.assertEqual(
            {c["type"] for c in d.get("candidates", [])},
            {"DispatchDemo.Renderer", "DispatchDemo.BorderRenderer"},
        )
        self.assertEqual(d["slot_offset"], 96)

    def test_rtti(self):
        d = query("arm64e", "cpp_virtual").get("dispatch", {})
        self.assertEqual([c["type"] for c in d.get("candidates", [])], ["Paper"])

    def test_objc_keeps_existing_fields(self):
        r = calls.explain(SAMPLE, BASE + 0x15B4, "arm64e")
        self.assertEqual(r.get("dispatch", {}).get("kind"), "objc")
        self.assertEqual(len(r["candidates"]), 2)
        self.assertIsNone(r["dispatch"]["runtime_target"])

    def test_no_fixups(self):
        with patch.object(calls, "dyld_info", side_effect=FileNotFoundError("missing dyld_info")):
            d = query("arm64e", "cpp_virtual").get("dispatch", {})
        self.assertEqual(d.get("candidates"), [])
        self.assertIn("dyld_info", str(d["limitations"]))

    def test_missing_fixup(self):
        real = calls.dyld_info
        with patch.object(
            calls,
            "dyld_info",
            side_effect=lambda *a: "\n".join(
                line for line in real(*a).splitlines() if "0x100004040" not in line
            ),
        ):
            d = query("arm64", "swift_protocol").get("dispatch", {})
        self.assertEqual([c["type"] for c in d.get("candidates", [])], ["DispatchDemo.Poster"])

    def test_caches_fixup_index(self):
        with (
            calls.AnalysisContext(SAMPLE, "arm64e") as ctx,
            patch.object(calls, "dyld_info", wraps=calls.dyld_info) as tool,
        ):
            for site, _ in CASES["arm64e"].values():
                self.assertIn("dispatch", ctx.explain(BASE + site))
            self.assertEqual(tool.call_count, 1)

    def test_function_and_call_agree(self):
        import hopper_explain_function as functions

        r = functions.explain_function(SAMPLE, BASE + 0x1504, "arm64e")
        d = r["calls"][-1].get("dispatch")
        self.assertIsNotNone(d)
        self.assertEqual(d, query("arm64e", "swift_protocol")["dispatch"])
        self.assertIn("DispatchDemo.Rendering", functions.describe_function(r))


def check_site(arch, kind, proof):
    def check(self):
        r = query(arch, kind)
        self.assertIn("dispatch", r)
        d = r["dispatch"]
        self.assertEqual(d["kind"], kind)
        self.assertIsNone(r["target"])
        self.assertIsNone(d["runtime_target"])
        self.assertEqual(r["kind"], "indirect")
        self.assertEqual(
            {int(c["implementation"], 16) - BASE for c in d["candidates"]},
            set(CASES[arch][kind][1]),
            d["limitations"],
        )
        if proof:
            self.assertTrue(d["evidence"])
            self.assertIn(r["call_site"], [s["address"] for s in d["evidence"]])
            for c in d["candidates"]:
                self.assertEqual(c["confidence"], "candidate")
                self.assertTrue(c["evidence"])
                self.assertIn(c["implementation"], calls.describe(r))
            self.assertTrue(d["limitations"])
            json.dumps(r)

    return check


for arch, kinds in CASES.items():
    for kind in kinds:
        for proof in (False, True):
            setattr(
                DispatchTests,
                f"test_{arch}_{kind}_{'evidence' if proof else 'targets'}",
                check_site(arch, kind, proof),
            )


class FoundationTests(unittest.TestCase):
    def test_csinc_both_arms(self):
        for val, expected in ((7, 7), (1, 1)):
            r = InstructionTests().trace([0xD2800000 | val << 5, 0xF100041F, 0x9A9F1400], "x0")
            self.assertEqual(r.get("value"), expected)

    def test_csinc_unknown_does_not_invent_zero(self):
        self.assertNotIn("value", InstructionTests().trace([0x9A9F1400], "x0"))

    def test_unscaled_stack_pair(self):
        self.assertEqual(
            InstructionTests().trace([0x52800060, 0xF81F83E0, 0xF85F83E1], "x1").get("value"), 3
        )

    def test_exact_data_slot(self):
        with calls.AnalysisContext(SAMPLE, "arm64") as ctx:
            self.assertEqual(len(ctx.text.read_slot(BASE + 0x4040, "__const")), 8)

    def test_disallow_zero_fill_data(self):
        with calls.AnalysisContext(SAMPLE, "arm64") as ctx, self.assertRaises(ValueError):
            ctx.text.read_slot(BASE + 0x85A8)

    def test_slot_alignment(self):
        with calls.AnalysisContext(SAMPLE, "arm64") as ctx, self.assertRaises(ValueError):
            ctx.text.read_slot(BASE + 0x4039)

    def test_wrong_section(self):
        with calls.AnalysisContext(SAMPLE, "arm64") as ctx, self.assertRaises(ValueError):
            ctx.text.read_slot(BASE + 0x4038, "__objc_data")

    def test_reject_ambiguous_slots(self):
        with calls.AnalysisContext(SAMPLE, "arm64") as ctx, self.assertRaises(ValueError):
            ctx.text.data_sections *= 2
            ctx.text.read_slot(BASE + 0x4038)

    def test_changed_mapped_slot(self):
        from unittest.mock import Mock

        with (
            calls.AnalysisContext(SAMPLE, "arm64") as ctx,
            self.assertRaisesRegex(ValueError, "differs"),
        ):
            ctx.text.document = Mock()
            ctx.text.document.getSegmentAtAddress.return_value.readBytes.return_value = b"\x3c" * 8
            ctx.text.read_slot(BASE + 0x4038)

    def test_forwarded_callback_through_selected_wrapper(self):
        # adr x0, body / bl forward / ret / bl next / ret / blr x0 / ret / ret
        code = [0x100000E0, 0x94000002, RET, 0x94000002, RET, 0xD63F0000, RET, RET]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Example"
            p.write_bytes(program(code, (0, 3, 5, 7)))
            r = calls.explain(p, SITE + 20, caller=SITE + 12)
            self.assertEqual(
                [x["implementation"] for x in r["dispatch"]["candidates"]], [hex(SITE + 28)]
            )
            self.assertIn(hex(SITE + 4), [e["address"] for e in r["dispatch"]["evidence"]])

    def test_forwarding_thunk(self):
        code = [0x10000060, 0xD63F0000, RET, 0x14000001, RET]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Example"
            p.write_bytes(program(code, (0, 3, 4)))
            r = calls.explain(p, SITE + 4)
            self.assertEqual(r["dispatch"]["candidates"][0]["entry"], hex(SITE + 12))
            self.assertEqual(r["dispatch"]["candidates"][0]["implementation"], hex(SITE + 16))

    def test_reject_thunk_cycle(self):
        code = [0x10000060, 0xD63F0000, RET, 0x14000000]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Example"
            p.write_bytes(program(code, (0, 3)))
            self.assertFalse(calls.explain(p, SITE + 4)["dispatch"]["candidates"])

    def test_stack_frame_change_does_not_reuse_spilled_pointer(self):
        r = InstructionTests().trace([0x52800060, 0xF90007E0, 0xD10043FF, 0xF94007E1], "x1")
        self.assertNotIn("value", r)

    def test_closure_capture_alternatives(self):
        for arch in CASES:
            d = query(arch, "swift_closure")["dispatch"]
            c = d["candidates"][0]
            self.assertEqual(c.get("capture_values"), [1, 7])
            self.assertEqual(c["possible_results"], [5, 11])
            self.assertEqual(c["context"]["register"], "x20")

    def test_changed_closure_body(self):
        with calls.AnalysisContext(SAMPLE, "arm64e") as ctx:
            pc = BASE + 0x1310
            ctx.flow().words(pc)[pc + 4] = RET
            d = ctx.explain(BASE + 0x15E4)["dispatch"]
            self.assertNotIn("possible_results", d["candidates"][0])

    def test_class_and_callback_never_get_closure_math(self):
        for kind in ("swift_class", "c_callback"):
            for c in query("arm64", kind)["dispatch"]["candidates"]:
                self.assertNotIn("possible_results", c)


class ImportedSlotTests(unittest.TestCase):
    def read_slot(self, addend=16, name="type_info", segment="External Symbols"):
        from unittest.mock import Mock

        with calls.AnalysisContext(SAMPLE, "arm64") as ctx:
            doc = Mock()
            ctx.text.document = doc
            seg = doc.getSegmentAtAddress.return_value
            seg.readBytes.return_value = struct.pack("<Q", BASE + 0x10000 + addend)
            seg.getName.return_value = segment
            doc.getNameAtAddress.side_effect = lambda addr: name if addr == BASE + 0x10000 else None
            return ctx.text.read_slot(BASE + 0x4150, "__const", binding=("type_info", 16))

    def test_external_symbol_including_addend(self):
        self.assertEqual(len(self.read_slot()), 8)

    def test_authenticated_external_symbol_without_addend(self):
        self.assertEqual(len(self.read_slot(addend=0)), 8)

    def test_symbol_mismatch(self):
        with self.assertRaises(ValueError):
            self.read_slot(name="other")

    def test_external_offset_mismatch(self):
        with self.assertRaises(ValueError):
            self.read_slot(addend=8)

    def test_ordinary_data_symbol_cannot_stand_in_for_import(self):
        with self.assertRaises(ValueError):
            self.read_slot(segment="__DATA")


class GraphDiscoveryTests(unittest.TestCase):
    def enrich(self, blocks, edges=(), slide=0, code=None):
        from _apple import select_image
        from _semantic_graph import enrich_views

        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Case"
            p.write_bytes(program(code or [0x10000060, 0xD63F0000, RET, RET], (0, 3)))
            image, _ = select_image(p)
            image["image_base"] = hex(BASE + slide)
            row = {
                "address": hex(SITE + slide),
                "basic_blocks": [
                    {"start": hex(SITE + slide + a), "end": hex(SITE + slide + b)}
                    for a, b in blocks
                ],
            }
            data = {"image": image, "functions": [row], "calls": list(edges)}
            enrich_views(data, p)
        return data

    def test_missing_indirect_sites_kept_separate(self):
        data = self.enrich([(0, 12)])
        self.assertEqual(len(data.get("discovered_calls", [])), 1)
        self.assertEqual(data["calls"], [])
        self.assertEqual({e["target"] for e in data["logical_calls"]}, {None, hex(SITE + 12)})
        self.assertTrue(all(c["evidence"]["discovered"] for c in data["logical_calls"]))

    def test_rebuilding_without_binary_removes_prior_discoveries(self):
        from _semantic_graph import enrich_views

        data = self.enrich([(0, 12)])
        self.assertTrue(data["discovered_calls"])
        enrich_views(data)
        self.assertNotIn("discovered_calls", data)
        self.assertEqual(data["logical_calls"], [])

    def test_rebased_missing_site(self):
        data = self.enrich([(0, 12)], slide=0x2000)
        self.assertEqual({c["call_site"] for c in data["logical_calls"]}, {hex(SITE + 4 + 0x2000)})
        self.assertIn(hex(SITE + 12 + 0x2000), [c["target"] for c in data["logical_calls"]])

    def test_hopper_site_not_duplicated(self):
        data = self.enrich(
            [(0, 12)], [{"call_site": hex(SITE + 4), "source": hex(SITE), "target": None}]
        )
        self.assertEqual(len(data["logical_calls"]), 2)
        self.assertFalse(data.get("discovered_calls"))

    def test_unreachable_code_excluded(self):
        data = self.enrich([(0, 12)], code=[RET, 0xD63F0000, RET, RET])
        self.assertFalse(data["logical_calls"])

    def test_unreported_blocks_excluded(self):
        data = self.enrich([(0, 4)])
        self.assertFalse(data["logical_calls"])


class DestinationTests(unittest.TestCase):
    def test_numeric_register_arithmetic(self):
        for op, expected in [(0x9B007D00, 12), (0x8B002500, 1540)]:
            v = InstructionTests().trace([0x52800060, 0x52800088, op], "x0")
            self.assertEqual(v.get("value"), expected)

    def test_witness_destination_summary(self):
        for offset, operator in ((0x1328, "×"), (0x133C, "<< 9")):
            r = calls.explain_function(SAMPLE, BASE + offset, "arm64e")
            self.assertIn("load64(x20)", r["summary"])
            self.assertIn(operator, r["summary"])
            self.assertFalse(r["warnings"])

    def test_shared_body_has_no_assumed_type(self):
        r = calls.explain_function(SAMPLE, BASE + 0x1310, "arm64e")
        self.assertIn("load64(x20 + 16)", r["summary"])
        self.assertNotIn("Renderer", r["summary"])

    def test_c_and_cpp_summary(self):
        for offset, expression in ((0x1888, "x0 << 1"), (0x1910, "x1 << 2")):
            r = calls.explain_function(SAMPLE, BASE + offset, "arm64e")
            self.assertIn(expression, r["summary"])

    @unittest.skipUnless(shutil.which("xcrun"), "Xcode command line tools")
    def test_cli_markdown_includes_dispatch_proof(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as d:
            script = Path(d) / "standalone.py"
            shutil.copyfile(calls.__file__, script)
            out = Path(d) / "result.md"
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    script,
                    SAMPLE,
                    "0x100001504",
                    "--arch",
                    "arm64e",
                    "--out-md",
                    out,
                ],
                check=True,
                capture_output=True,
            )
            data = out.read_text()
            self.assertIn("0x100004040", data)
            self.assertIn("DispatchDemo.Rendering", data)

    @unittest.skipUnless(shutil.which("xcrun"), "Xcode command line tools")
    def test_rebased_targets(self):
        from tests.test_apple import mapped

        image, _ = calls.select_image(SAMPLE, "arm64e")
        data = SAMPLE.read_bytes()[image["slice_offset"] :][: image["slice_size"]]
        doc = mapped(SAMPLE, data, BASE + 0x10000)
        r = calls.explain(SAMPLE, BASE + 0x11504, document=doc)
        self.assertEqual(
            {c["implementation"] for c in r["dispatch"]["candidates"]},
            {"0x100011328", "0x10001133c"},
        )


class EvidenceTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("xcrun"), "Xcode command line tools")
    def test_candidate_sheet_includes_the_slot(self):
        c = query("arm64e", "swift_protocol")["dispatch"]["candidates"][0]
        self.assertIn(c["slot_address"], calls.candidate_detail(c))

    def test_signed_closure_keeps_origin_and_modifier(self):
        d = query("arm64e", "swift_closure")["dispatch"]
        self.assertEqual(d["authentication"]["modifier"], "x17")
        self.assertEqual(d["authentication"].get("key"), "ia")
        self.assertEqual(d["candidates"][0]["signing"]["modifier"], 0x489B)
        self.assertEqual(d["candidates"][0]["signing"]["origin"], "0x100001310")

    def test_plain_closure_has_no_signing(self):
        d = query("arm64", "swift_closure")["dispatch"]
        self.assertNotIn("authentication", d)
        self.assertNotIn("signing", d["candidates"][0])

    def test_invalid_key_disagreement(self):
        # adr x16, +12 / pacizb x16 / blraaz x16 / ret
        code = [0x10000070, 0xDAC127F0, 0xD63F0A1F, RET]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "Case"
            p.write_bytes(program(code, (0, 3)))
            r = calls.explain(p, SITE + 8)["dispatch"]
            self.assertFalse(r["candidates"])
            self.assertIn("key", " ".join(r["limitations"]))

    def test_unavailable_apple_tools_do_not_hide_local_closure(self):
        with patch.object(calls, "dyld_info", side_effect=FileNotFoundError("missing dyld_info")):
            d = query("arm64e", "swift_closure")["dispatch"]
        self.assertEqual(d["kind"], "swift_closure")

    @unittest.skipUnless(shutil.which("xcrun"), "Xcode command line tools")
    def test_report_does_not_mutate_cache(self):
        with calls.AnalysisContext(SAMPLE, "arm64") as ctx:
            f = calls.function_report(ctx, BASE + 0x1408)
            f["swift"]["types"][0]["name"] = "modified"
            self.assertNotEqual(
                calls.function_report(ctx, BASE + 0x1408)["swift"]["types"][0]["name"], "modified"
            )

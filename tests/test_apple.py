from __future__ import annotations

import hashlib
import json
import runpy
import struct
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import hopper_explain_call as calls
from _apple import select_image, swift_names
from enrich_hopper_exports import enrich
from hopper_apply_annotations import apply_annotations, preview_annotations
from hopper_export_callgraph import collect_callgraph
from hopper_export_metadata import collect_metadata
from tests.test_hopper_tools import (
    SCRIPT_DIR,
    FakeBasicBlock,
    FakeCallReference,
    FakeDocument,
    FakeProcedure,
    FakeSegment,
)

BASE = 0x100000000
SITE = BASE + 0x200
ARM = 0x0100000C


def thin(subtype=0, instruction=0x94000002):
    # A small 64-bit image with one file-backed section. No Xcode dependency.
    section = struct.pack("<16s16sQQ8I", b"__text", b"__TEXT", SITE, 16, 512, 2, 0, 0, 0, 0, 0, 0)
    segment = struct.pack("<II16s4Q4I", 0x19, 152, b"__TEXT", BASE, 4096, 0, 528, 5, 5, 1, 0)
    uuid = struct.pack("<II16s", 0x1B, 24, bytes([1 + (subtype & 255)]) * 16)
    header = struct.pack("<8I", 0xFEEDFACF, ARM, subtype, 2, 2, 176, 0, 0)
    return (header + segment + section + uuid).ljust(512, b"\0") + struct.pack(
        "<4I", instruction, 0xD63F0200, 0xD65F03C0, 0
    )


def universal():
    return (
        struct.pack(">12I", 0xCAFEBABE, 2, ARM, 0, 64, 528, 2, ARM, 0x81000002, 592, 528, 2).ljust(
            64, b"\0"
        )
        + thin()
        + thin(0x81000002)
    )


def mapped(path, data, base=BASE):
    block = FakeBasicBlock(base + 512, base + 528)
    proc = FakeProcedure(base + 512, basic_blocks=[block])
    proc.getBasicBlockAtAddress = lambda address: block
    seg = FakeSegment(
        "__TEXT",
        base,
        len(data),
        0,
        procedures=[proc],
        strings=[(base + 520, "Swift text")],
    )
    seg.readBytes = lambda address, size: data[address - base : address - base + size]
    seg.getInlineCommentAtAddress = seg.inline_comments.get
    seg.getCommentAtAddress = seg.comments.get
    seg.getProcedureAtAddress = lambda site: proc
    seg.getInstructionAtAddress = lambda addr: None
    seg.getReferencesOfAddress = lambda addr: [base + 512]
    seg.getReferencesFromAddress = lambda addr: [base + 520]
    seg.getDemangledNameAtAddress = lambda addr: "Swift.test"
    doc = FakeDocument(str(path), entry_point=base + 512, segments=[seg])
    doc.getCurrentAddress = lambda: base + 512
    doc.getNameAtAddress = seg.getNameAtAddress
    return doc


class WalkthroughTests(unittest.TestCase):
    def test_preview_universal_call_sites(self):
        # The guide uses fixed addresses. The compiled Swift test discovers its own.
        path = SCRIPT_DIR / "examples" / "PreviewUniversal"
        self.assertEqual(
            hashlib.sha256(path.read_bytes()).hexdigest(),
            "7d23ea7a82ee0221d407cddad3efb137d69d3dc9f962eb8127a92ddf085ca0d4",
        )
        for arch, site, offset, raw, target in (
            ("arm64e", 0x100001090, 0x15090, "cc000094", "0x1000013c0"),
            ("arm64", 0x100000FB8, 0x4FB8, "ba000094", "0x1000012a0"),
        ):
            with self.subTest(arch=arch), patch.object(calls, "dyld_info", return_value=""):
                report = calls.explain(path, site, arch)
                self.assertEqual(report["file_offset"], offset)
                self.assertEqual(report["bytes"], raw)
                self.assertEqual(report["target"], target)
                self.assertEqual(report["stub"]["section"], "__objc_stubs")
                self.assertEqual(report["stub"]["import_slot"], "0x100004068")


class AppleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "program"
        self.path.write_bytes(universal())
        self.doc = mapped(self.path, thin())
        self.seg = self.doc.getSegmentsList()[0]

    def test_select_requires_unique_matching_header(self):
        with self.assertRaises(ValueError):
            select_image(self.path)
        report = calls.explain(self.path, SITE, "arm64e")
        self.assertEqual(report["image"]["cpu_subtype"], 0x81000002)
        self.assertEqual(report["target"], hex(SITE + 8))
        self.assertEqual(report["file_offset"], 592 + 512)
        with self.assertRaises(ValueError):
            calls.explain(self.path, SITE, document=mapped(self.path, thin(1)))
        for data in (
            b"",
            universal()[:100],
            thin()[:160],
            b"\xca\xfe\xba\xbf" + b"\xff" * 28,
            thin()[:36] + bytes(4) + thin()[40:],
        ):
            self.path.write_bytes(data)
            with self.assertRaises(ValueError):
                select_image(self.path)

    def test_decodes_only_call_instructions(self):
        report = calls.explain(self.path, SITE + 4, "arm64")
        self.assertEqual(report["mnemonic"], "blr")
        self.assertIsNone(report["target"])
        with self.assertRaises(ValueError):
            calls.proposal(report)
        for address in (SITE - 4, SITE + 1, SITE + 8):
            with self.assertRaises(ValueError):
                calls.explain(self.path, address, "arm64")
        self.assertEqual(calls.branch_target(SITE, 0x97FFFFFF), SITE - 4)
        self.assertEqual(calls.indirect_call(0xD73F0A11), "blraa")
        self.assertIsNone(calls.indirect_call(0xD71F0A11))

    def test_guard_rejects_wrong_slice_legacy_and_conflicts(self):
        payload = calls.proposal(calls.explain(self.path, SITE, "arm64e"))
        with self.assertRaisesRegex(ValueError, "mismatch"):
            apply_annotations(self.doc, payload)
        with self.assertRaisesRegex(ValueError, "versioned"):
            apply_annotations(self.doc, {"inline_comments": payload["inline_comments"]})
        good = calls.proposal(calls.explain(self.path, SITE, "arm64"))
        for key, bad in (
            ("expected_bytes", "00000000"),
            ("offset", "0x204"),
            ("expected_value", "prior"),
            ("expected_bytes", "ff"),
        ):
            broken = deepcopy(good)
            broken["inline_comments"][0][key] = bad
            broken["comments"] = [dict(good["inline_comments"][0])]
            with self.assertRaises(ValueError):
                apply_annotations(self.doc, broken)
        self.assertFalse(self.seg.inline_comments)
        self.assertFalse(self.seg.comments)
        self.assertFalse(self.doc.refreshed)
        self.path.write_bytes(universal()[:580] + b"bad!" + universal()[584:])
        with self.assertRaisesRegex(ValueError, "sha256"):
            apply_annotations(self.doc, good)

    def test_preview_rebase_repeat_and_local_edit(self):
        report = calls.explain(self.path, SITE, document=self.doc)
        payload = calls.proposal(report)
        other = mapped(self.path, thin(), BASE + 4096)
        changes = preview_annotations(other, payload)
        self.assertEqual(changes[0]["address"], hex(SITE + 4096))
        self.assertIsNone(changes[0]["before"])
        self.assertFalse(other.refreshed)
        self.assertEqual(apply_annotations(other, payload)["inline_comments"], 1)
        self.assertEqual(apply_annotations(other, payload)["inline_comments"], 0)
        self.seg.inline_comments[SITE] = "User note"
        with self.assertRaisesRegex(ValueError, "conflict"):
            apply_annotations(self.doc, payload)
        modified = mapped(self.path, thin(instruction=0x94000001))
        with self.assertRaisesRegex(ValueError, "Bytes changed"):
            apply_annotations(modified, payload)
        with self.assertRaisesRegex(ValueError, "differs"):
            calls.explain(self.path, SITE, document=modified)

    def test_selection_runs_standalone_and_cancel_is_read_only(self):
        api = Mock()
        api.getCurrentDocument.return_value = self.doc
        output = self.path.with_suffix(".proposal.json")
        api.askFile.return_value = str(output)
        api.message.return_value = 2
        runpy.run_path(str(SCRIPT_DIR / "hopper_explain_call.py"), init_globals={"Document": api})
        self.assertEqual(json.loads(output.read_text())["image"]["architecture"], "arm64")
        api.message.return_value = 0
        runpy.run_path(
            str(SCRIPT_DIR / "hopper_apply_annotations.py"),
            init_globals={"Document": api},
        )
        self.assertFalse(self.doc.refreshed)
        self.assertIn("Calls image offset", api.message.call_args.args[0])
        api.message.return_value = 1
        runpy.run_path(
            str(SCRIPT_DIR / "hopper_apply_annotations.py"),
            init_globals={"Document": api},
        )
        self.assertEqual(self.seg.inline_comments[SITE], "Calls image offset 0x208")
        with self.assertRaises(ValueError):
            calls.check_outputs(self.path, self.path)
        self.assertEqual(self.path.read_bytes(), universal())

    def test_recheck_does_not_add_changes_that_were_absent_from_preview(self):
        payload = calls.proposal(calls.explain(self.path, SITE, "arm64"))
        self.seg.inline_comments[SITE] = payload["inline_comments"][0]["comment"]
        reviewed = preview_annotations(self.doc, payload)
        self.assertEqual(reviewed, [])
        self.seg.inline_comments.clear()
        with self.assertRaisesRegex(ValueError, "preview"):
            apply_annotations(self.doc, payload, reviewed=reviewed)
        self.assertFalse(self.seg.inline_comments)

    def test_objc_candidates_without_a_direct_edge_remain_unresolved(self):
        references = [
            {"source": "0x4", "target": target, "call_site": "0x8", "call_type": 3}
            for target in ("0x10", "0x20")
        ]
        data = enrich({}, {"nodes": [{"id": "0x4"}], "edges": references})
        self.assertEqual(len(data["calls"]), 1)
        self.assertIsNone(data["calls"][0]["target"])
        self.assertEqual(data["calls"][0]["references"], references)
        self.assertEqual(data["functions"][0]["out_degree"], 1)
        self.assertEqual(data["functions"][0]["callees"], [])

    def test_partial_analysis_disallows_writes(self):
        self.doc._background_active = True
        report = calls.explain(self.path, SITE, document=self.doc)
        self.assertEqual(report["analysis_state"], "incomplete")
        with self.assertRaises(ValueError):
            calls.proposal(report)
        with self.assertRaises(ValueError):
            apply_annotations(self.doc, calls.proposal(calls.explain(self.path, SITE, "arm64")))
        self.assertFalse(self.doc.waited)

    @patch(
        "hopper_export_metadata.dyld_info",
        side_effect=FileNotFoundError("missing dyld_info"),
    )
    def test_enrichment_preserves_strings_symbols_and_unresolved_sites(self, tool):
        self.seg._labels[SITE] = "_$s4test"
        metadata = collect_metadata(self.doc)
        rebased = mapped(self.path, thin(), BASE + 4096)
        proc = rebased.getSegmentsList()[0].getProcedureAtIndex(0)
        site = SITE + 4096
        proc._callees = [
            FakeCallReference(3, site, site + 4),
            FakeCallReference(2, site, site + 8),
            FakeCallReference(3, site, site + 12),
            FakeCallReference(1, site + 4, -1),
        ]
        with patch("_apple.apple_tool", side_effect=FileNotFoundError):
            enriched = enrich(metadata, collect_callgraph(rebased))
        self.assertEqual(enriched["schema_version"], 1)
        self.assertEqual(enriched["symbols"], metadata["symbols"])
        self.assertEqual(len(enriched["calls"]), 2)
        self.assertEqual(enriched["calls"][0]["target"], hex(SITE + 8))
        self.assertEqual(len(enriched["calls"][0]["references"]), 3)
        self.assertIsNone(enriched["calls"][1]["target"])
        main = enriched["functions"][0]
        self.assertEqual(main["out_degree"], 2)
        self.assertEqual(main["callees"], [hex(SITE + 8)])
        self.assertEqual(main["string_references"][0]["value"], "Swift text")
        self.assertEqual(main["name_demangled"], "Swift.test")
        self.assertEqual(main["annotation_context"]["expected_bytes"], "02000094")
        self.assertEqual(main["subsystem"], "Swift")
        self.assertIn("missing dyld_info", enriched["warnings"][0])
        other = mapped(self.path, thin(0x81000002))
        with self.assertRaisesRegex(ValueError, "Different Mach-O"):
            enrich(metadata, collect_callgraph(other))
        with self.assertRaises(TypeError):
            enrich(metadata, {"nodes": []})
        with self.assertRaises(ValueError):
            enrich({"schema_version": 999}, {})

    @patch("_apple.apple_tool")
    def test_demangler_preserves_raw_symbols_on_failure(self, tool):
        symbol = "_$s7Preview7previewySiAA13PageRendering_p_SitF"
        tool.return_value = "Preview.preview(...)\n"
        self.assertEqual(
            swift_names([symbol, symbol, "_main", symbol + "\nwrong"]),
            {symbol: "Preview.preview(...)"},
        )
        tool.assert_called_once_with(["swift-demangle", "--compact"], symbol + "\n")
        tool.side_effect = OSError()
        self.assertEqual(swift_names([symbol]), {})

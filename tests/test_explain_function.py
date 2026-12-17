"""Cross-slice integration and independently encoded control-flow cases."""

import json
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import hopper_explain_call as calls
from tests.test_apple import BASE, SITE, mapped
from tests.test_value_flow import RET, SAMPLE, program


class ContextTests(unittest.TestCase):
    def test_separates_calls_tail_forwarders_and_stubs(self):
        with calls.AnalysisContext(SAMPLE, "arm64e") as ctx:
            self.assertEqual(ctx.transfer(0x100001090)["kind"], "call")
            self.assertEqual(ctx.transfer(0x1000010CC)["kind"], "tail")
            self.assertEqual(ctx.transfer(0x1000010CC)["target"], "0x100001198")
            self.assertEqual(ctx.transfer(0x1000013D4)["kind"], "stub")
            self.assertEqual(ctx.transfer(0x100000EB8)["kind"], "branch")
            self.assertEqual(ctx.transfer(0x100001094)["kind"], "unknown")

    @unittest.skipUnless(shutil.which("xcrun"), "Apple Command Line Tools")
    def test_index_and_bindings_reused(self):
        with patch.object(calls, "dyld_info", wraps=calls.dyld_info) as dyld:
            with calls.AnalysisContext(SAMPLE, "arm64e") as ctx:
                self.assertEqual(ctx.explain(0x100001090)["selector"], "renderPage:")
                self.assertEqual(ctx.explain(0x100000ECC)["selector"], "init")
                self.assertEqual(ctx.explain(0x100001090)["flow"]["callers"], ["0x100000f14"])
                self.assertEqual(ctx.text.callers[0x100001080], [0x100000F14])
            self.assertEqual(dyld.call_count, 1)

    def test_different_selectors_share_one_metadata_pass(self):
        output = Mock()
        output.splitlines.return_value = [
            "__DATA_CONST __auth_got 0x100004068 auth-bind libobjc/_objc_msgSend",
            "__DATA __objc_selrefs 0x100008140 rebase 0x1000014cc",
            "__DATA __objc_selrefs 0x100008148 rebase 0x1000014d1",
            "  0x1000010c8  -[One renderPage:]",
            "  0x1000010d4  -[Two renderPage:]",
            "  0x100001118  -[Two init]",
            "  -[Protocol renderPage:]",
        ]
        with (
            patch.object(calls, "dyld_info", return_value=output),
            calls.AnalysisContext(SAMPLE, "arm64e") as ctx,
        ):
            render = ctx.explain(0x100001090)
            init = ctx.explain(0x100000ECC)
            self.assertEqual([m["class"] for m in render["candidates"]], ["One", "Two"])
            self.assertEqual([m["class"] for m in init["candidates"]], ["Two"])
        output.splitlines.assert_called_once()

    def test_cache_rechecks_live_bytes_and_original_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Test"
            data = bytearray(program([0x52800060, 0x94000001, RET]))
            path.write_bytes(data)
            doc = mapped(path, data, BASE + 4096)
            with calls.AnalysisContext(path, document=doc) as ctx:
                self.assertEqual(ctx.explain(SITE + 4100)["flow"]["inputs"]["x0"]["value"], 3)
                data[512] ^= 1
                with self.assertRaisesRegex(ValueError, "differs"):
                    ctx.explain(SITE + 4100)
            with (
                self.assertRaisesRegex(ValueError, "changed"),
                calls.AnalysisContext(path, document=doc) as ctx,
            ):
                path.write_bytes(data + b"more")
                with self.assertRaisesRegex(ValueError, "changed"):
                    ctx.transfer(SITE + 4100)


class BranchTests(unittest.TestCase):
    def branch(self, words, index):
        from hopper_explain_branch import explain_branch

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Test"
            path.write_bytes(program(words))
            return explain_branch(path, SITE + 4 * index)

    def test_test_bit_compare_and_select(self):
        for op, name, taken in (
            (0x34000041, "cbz", False),
            (0x35000041, "cbnz", True),
            (0x36000041, "tbz", False),
            (0x37000041, "tbnz", True),
        ):
            result = self.branch([0x52800061, op, RET, RET], 1)
            self.assertEqual((result["mnemonic"], result["taken"]), (name, taken))
            self.assertEqual(result["target"], hex(SITE + 12))
        for flag, name in ((0x71000C3F, "cmp"), (0x6A02003F, "tst")):
            words = [0x52800061, 0x52800082, flag, 0x1A820020, RET]
            result = self.branch(words, 3)
            self.assertEqual(result["selection"]["value"], 3)
            self.assertIn(name, result["condition"])
            self.assertIsNone(result["target"])
            self.assertEqual(self.branch([*words[:3], 0x54000040, RET, RET], 3)["taken"], True)
        with self.assertRaises(ValueError):
            self.branch([0x52800061, RET], 0)

    def test_unknown_and_loop(self):
        for code, i in (([0x34000041, RET, RET], 0), ([0x35FFFFE1, 0x35FFFFE1, RET], 1)):
            self.assertIsNone(self.branch(code, i)["taken"])
        self.assertIsNone(self.branch([0x71000C3F, 0x94000001, 0x54000040, RET, RET], 2)["taken"])

    @unittest.skipUnless(shutil.which("xcrun"), "Apple Command Line Tools")
    def test_renderer_paths(self):
        from hopper_explain_branch import explain_branch

        for arch, pc in (("arm64", 0x100000E14), ("arm64e", 0x100000EB8)):
            result = explain_branch(SAMPLE, pc, arch)
            self.assertIsNone(result["taken"])
            self.assertEqual(result["input_text"], "--poster")
            self.assertEqual(result["register"], "w20")
            self.assertEqual(result["bit"], 0)
            self.assertEqual(result["outcomes"]["taken"]["class"], "Preview.ThumbnailRenderer")
            self.assertEqual(result["outcomes"]["fallthrough"]["class"], "Preview.PosterRenderer")
            self.assertIn(hex(pc - 16), [s["address"] for s in result["evidence"]])


class FunctionTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("xcrun"), "Apple Command Line Tools")
    def test_return_choices_follow_real_method_bodies(self):
        from hopper_apply_annotations import preview_annotations
        from hopper_explain_function import explain_function, function_proposal

        for arch, pc, entry, caller in (
            ("arm64", 0x100000FB8, "0x100000fac", "0x100000e70"),
            ("arm64e", 0x100001090, "0x100001080", "0x100000f14"),
        ):
            result = explain_function(SAMPLE, pc + 4, arch)
            self.assertEqual(result["entry"], entry)
            self.assertEqual(result["callers"], [caller])
            self.assertEqual(result["calls"][0]["selector"], "renderPage:")
            self.assertEqual(result["inputs"]["x1"]["value"], 3)
            self.assertIsNone(result["calls"][0]["receiver"])
            self.assertEqual(
                {r["class"]: r["value"] for r in result["possibilities"]},
                {"Preview.ThumbnailRenderer": 193, "Preview.PosterRenderer": 1537},
            )
            for case in result["possibilities"]:
                self.assertEqual(case["status"], "candidate")
                self.assertTrue(any("lsl" in s["instruction"] for s in case["evidence"]))
            self.assertIn("renderPage:", result["summary"])
            proposal = function_proposal(result)
            self.assertNotIn("Renderer", json.dumps(proposal))
            self.assertEqual(proposal["comments"][0]["address"], entry)
            self.assertEqual(proposal["labels"][0]["address"], entry)
            image = result["image"]
            data = SAMPLE.read_bytes()[image["slice_offset"] :][: image["slice_size"]]
            doc = mapped(SAMPLE, data)
            self.assertEqual(len(preview_annotations(doc, proposal)), 2)

    def test_constant_returns_unreachable_calls_and_limits(self):
        from hopper_explain_function import explain_function, function_proposal

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test"
            path.write_bytes(program([0x52800060, 0x91000400, RET, 0x94000001]))
            result = explain_function(path, SITE + 4)
            self.assertFalse(result["calls"])
            self.assertEqual(result["returns"][0]["result"]["value"], 4)
            with self.assertRaises(ValueError):
                function_proposal(result)
            path.write_bytes(program([0x52800060, 0xFFFFFFFF, RET]))
            result = explain_function(path, SITE)
            self.assertEqual(result["returns"][0]["result"]["status"], "unknown")
            self.assertIn(hex(SITE + 4), str(result["warnings"]))
            path.write_bytes(program([0xD503201F] * 4100))
            result = explain_function(path, SITE)
            self.assertEqual(result["coverage"], "partial")
            self.assertTrue(result["warnings"])

    def test_caller_conflict_is_never_chosen_for_user(self):
        from hopper_explain_function import explain_function

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test"
            path.write_bytes(
                program(
                    [0x52800060, 0x94000005, RET, 0x52800080, 0x94000002, RET, 0x91000400, RET],
                    (0, 3, 6),
                )
            )
            result = explain_function(path, SITE + 24)
            self.assertEqual(result["inputs"]["x0"]["status"], "conflicting")
            picked = explain_function(path, SITE + 24, caller=SITE + 16)
            self.assertEqual(picked["returns"][0]["result"]["value"], 5)
            with self.assertRaises(ValueError):
                explain_function(path, SITE + 24, caller=SITE + 12)

    def test_function_and_branch_cli_standalone(self):
        for topic, pc, expected in (
            ("function", "0x100001090", "0x100001080"),
            ("branch", "0x100000eb8", "w20"),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                script = Path(tmp) / "explain.py"
                shutil.copyfile(SAMPLE.parents[1] / f"hopper_explain_{topic}.py", script)
                out = Path(tmp) / "result.json"
                md = Path(tmp) / "result.md"
                result = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        str(script),
                        str(SAMPLE),
                        pc,
                        "--arch",
                        "arm64e",
                        "--out-json",
                        str(out),
                        "--out-md",
                        str(md),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, md.read_text())
                self.assertEqual(json.loads(out.read_text())["site"], pc)
                self.assertIn("Evidence", md.read_text())


class WorkflowTests(unittest.TestCase):
    def test_select_caller_in_installed_commands(self):
        from tools.install_hopper import install

        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "Scripts"
            with patch("builtins.print"):
                install(directory)
            path = Path(tmp) / "example"
            # Two callers pass different x0. Helper tests x0 then calls another function.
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
            path.write_bytes(data)
            doc = mapped(path, data)
            for name in ("Function", "Branch", "Call", "Value"):
                with self.subTest(tool=name):
                    address = SITE + (24 if name == "Branch" else 28)
                    doc.getCurrentAddress = lambda address=address: address
                    api = Mock()
                    api.getCurrentDocument.return_value = doc
                    api.ask.side_effect = (["x0"] if name == "Value" else []) + [hex(SITE + 16)]
                    out = Path(tmp) / (name + ".json")
                    api.askFile.return_value = str(out)
                    actions = iter(["Choose caller…", "Save report…"])
                    api.message.side_effect = lambda message, buttons, actions=actions: (
                        buttons.index(next(actions))
                    )
                    runpy.run_path(
                        str(directory / f"Explain This {name}.py"), init_globals={"Document": api}
                    )
                    result = json.loads(out.read_text())
                    if name == "Function":
                        self.assertEqual(result["inputs"]["x0"]["value"], 4)
                    elif name == "Value":
                        self.assertEqual(result["result"]["value"], 4)
                    elif name == "Call":
                        self.assertEqual(result["flow"]["inputs"]["x0"]["value"], 4)
                    else:
                        self.assertFalse(result["taken"])
                    self.assertFalse(doc.getSegmentsList()[0].inline_comments)

    def test_origin_action_and_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "example"
            data = program([0x52800060, 0x34000040, RET, RET])
            path.write_bytes(data)
            doc = mapped(path, data)
            doc.getCurrentAddress = lambda: SITE + 4
            visited = []
            doc.setCurrentAddress = visited.append
            api = Mock()
            api.getCurrentDocument.return_value = doc
            api.ask.side_effect = ["1", None]
            api.message.side_effect = [2, 1, 3]
            for _ in range(2):
                runpy.run_path(
                    str(SAMPLE.parents[1] / "hopper_explain_branch.py"),
                    init_globals={"Document": api},
                )
            self.assertEqual(visited, [SITE + 12, SITE + 4])
            api.askFile.assert_not_called()

    @unittest.skipUnless(shutil.which("xcrun"), "Apple Command Line Tools")
    def test_logical_edges_from_direct_only_rebased_export(self):
        from enrich_hopper_exports import enrich

        for arch, entry, site, target in (
            ("arm64", 0xFAC, 0xFB8, 0x12A0),
            ("arm64e", 0x1080, 0x1090, 0x13C0),
        ):
            image, _ = calls.select_image(SAMPLE, arch)
            base = BASE + 0x100000
            src = hex(base + entry)
            doc = {"image": dict(image, image_base=hex(base))}
            graph = {
                **doc,
                "nodes": [{"id": src}],
                "edges": [
                    {
                        "source": src,
                        "call_type": 2,
                        "call_site": hex(base + site),
                        "target": hex(base + target),
                    }
                ],
            }
            result = enrich(doc, graph, binary=SAMPLE)
            self.assertEqual(len(result["calls"]), 1)
            candidates = [e for e in result["logical_calls"] if e["confidence"] == "candidate"]
            self.assertEqual(
                {e["evidence"]["class"] for e in candidates},
                {"Preview.ThumbnailRenderer", "Preview.PosterRenderer"},
            )
            self.assertTrue(all(int(e["target"], 16) > base for e in candidates))
            self.assertTrue(any(e["target"] is None for e in result["logical_calls"]))

    @unittest.skipUnless(shutil.which("xcrun"), "Apple Command Line Tools")
    def test_tail_dispatch_survives_without_hopper_objc_hints(self):
        from enrich_hopper_exports import enrich
        from generate_mermaid import render_callflow_diagram

        for arch, source, site, target, stub in (
            ("arm64", 0xF24, 0xF38, 0x1280, 0x1290),
            ("arm64e", 0xFDC, 0x1004, 0x13A0, 0x13B4),
        ):
            image, _ = calls.select_image(SAMPLE, arch)
            graph = {
                "image": image,
                "nodes": [{"id": hex(BASE + source)}, {"id": hex(BASE + target)}],
                "edges": [
                    {
                        "source": hex(BASE + source),
                        "call_site": hex(BASE + site),
                        "call_type": 2,
                        "target": hex(BASE + target),
                    },
                    {
                        "source": hex(BASE + target),
                        "call_site": hex(BASE + stub),
                        "call_type": 1,
                        "target": None,
                    },
                ],
            }
            result = enrich({"image": image}, graph, binary=SAMPLE)
            self.assertEqual(len(result["calls"]), 2)
            logical = result["logical_calls"]
            self.assertEqual([e["kind"] for e in logical], ["unresolved", "objc", "objc"])
            self.assertEqual(logical[1]["evidence"]["selector"], "init")
            functions = [{"address": "0x10", "in_degree": 100}, *result["functions"]]
            diagram = render_callflow_diagram(functions, 1, view="logical", logical_calls=logical)
            self.assertIn("init", diagram)
            self.assertIn("-.->", diagram)

    def test_selected_caller_return_stays_scoped(self):
        from hopper_explain_function import explain_function

        binary = SAMPLE.with_name("DispatchUniversal")
        for arch, site, first, last in (
            ("arm64", 0x14DC, 0x14F8, 0x1514),
            ("arm64e", 0x161C, 0x163C, 0x165C),
        ):
            conflict = explain_function(binary, BASE + site, arch)
            self.assertNotIn("value", conflict["returns"][0]["result"])
            for caller, expected in ((first, 25), (last, 57)):
                result = explain_function(binary, BASE + site, arch, caller=BASE + caller)
                value = result["returns"][0]["result"]
                self.assertEqual(value["value"], expected)
                self.assertEqual(value["status"], "inferred")
                self.assertIn(hex(BASE + caller), [s["address"] for s in value["evidence"]])
                self.assertTrue(result["swift"]["conformances"])

    @unittest.skipUnless(shutil.which("xcrun"), "Apple Command Line Tools")
    def test_method_math_comes_from_decoded_instructions(self):
        from hopper_explain_function import explain_function

        f = explain_function(SAMPLE, 0x100001090, "arm64e")
        self.assertEqual(
            {x["calculation"] for x in f["possibilities"]}, {"3 × 64 + 1", "3 × 512 + 1"}
        )
        self.assertIn("x1", f["calls"][0]["argument_sources"]["x2"])
        self.assertTrue(f["calls"][0]["flow"]["receiver_origins"])
        f = explain_function(SAMPLE, 0x100001198, "arm64e")
        self.assertIn("ThumbnailRenderer.renderPage", [r.get("string") for r in f["references"]])
        self.assertFalse(any("PosterRenderer" in str(r) for r in f["references"]))

    def test_tail_and_conditional_successors(self):
        from hopper_explain_function import explain_function

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test"
            path.write_bytes(program([0x14000001, RET], (0, 1)))
            self.assertEqual(explain_function(path, SITE)["tails"][0]["target"], hex(SITE + 4))
            path.write_bytes(program([0x34000080, RET], (0,)))
            self.assertEqual(explain_function(path, SITE)["coverage"], "partial")

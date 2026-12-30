from __future__ import annotations

import importlib
import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from xml.etree import ElementTree

SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))


def sample_functions() -> list[dict[str, object]]:
    return [
        {
            "address": "0x10",
            "name_demangled": "app::main",
            "name_mangled": "_RNvmain",
            "subsystem": "application-or-unknown",
            "interesting_score": 7.5,
            "in_degree": 1,
            "out_degree": 2,
            "callees": ["0x20", "0x30"],
        },
        {
            "address": "0x20",
            "name_demangled": "axum::routing::Router",
            "name_mangled": "_RNvrouter",
            "subsystem": "http-routing",
            "interesting_score": 9.0,
            "in_degree": 2,
            "out_degree": 1,
            "callees": ["0x30"],
        },
        {
            "address": "0x30",
            "name_demangled": "serde_json::from_slice",
            "name_mangled": "_RNvserde",
            "subsystem": "serialization",
            "interesting_score": 6.5,
            "in_degree": 3,
            "out_degree": 0,
            "callees": [],
        },
    ]


class FakeTag:
    def __init__(self, name: str) -> None:
        self._name = name

    def getName(self) -> str:
        return self._name


class FakeLocalVariable:
    def __init__(self, name: str, displacement: int) -> None:
        self._name = name
        self._displacement = displacement

    def name(self) -> str:
        return self._name

    def displacement(self) -> int:
        return self._displacement


class FakeBasicBlock:
    def __init__(
        self,
        start: int,
        end: int,
        successors: list[int] | None = None,
        tags: list[FakeTag] | None = None,
    ) -> None:
        self._start = start
        self._end = end
        self._successors = successors or []
        self._tags = tags or []

    def getStartingAddress(self) -> int:
        return self._start

    def getEndingAddress(self) -> int:
        return self._end

    def getSuccessorCount(self) -> int:
        return len(self._successors)

    def getSuccessorAddressAtIndex(self, index: int) -> int:
        return self._successors[index]

    def getTagList(self) -> list[FakeTag]:
        return list(self._tags)


class FakeCallReference:
    def __init__(self, type_value: int, from_address: int, to_address: int) -> None:
        self._type_value = type_value
        self._from_address = from_address
        self._to_address = to_address

    def type(self) -> int:
        return self._type_value

    def fromAddress(self) -> int:
        return self._from_address

    def toAddress(self) -> int:
        return self._to_address


class FakeProcedure:
    def __init__(
        self,
        entry: int,
        *,
        signature: str = "",
        heap_size: int = 0,
        locals_: list[FakeLocalVariable] | None = None,
        tags: list[FakeTag] | None = None,
        basic_blocks: list[FakeBasicBlock] | None = None,
        callees: list[FakeCallReference] | None = None,
    ) -> None:
        self._entry = entry
        self._signature = signature
        self._heap_size = heap_size
        self._locals = locals_ or []
        self._tags = tags or []
        self._basic_blocks = basic_blocks or []
        self._callees = callees or []

    def getEntryPoint(self) -> int:
        return self._entry

    def signatureString(self) -> str:
        return self._signature

    def getHeapSize(self) -> int:
        return self._heap_size

    def getLocalVariableList(self) -> list[FakeLocalVariable]:
        return list(self._locals)

    def getTagList(self) -> list[FakeTag]:
        return list(self._tags)

    def getBasicBlockCount(self) -> int:
        return len(self._basic_blocks)

    def getBasicBlock(self, index: int) -> FakeBasicBlock:
        return self._basic_blocks[index]

    def getAllCallees(self) -> list[FakeCallReference]:
        return list(self._callees)

    def decompile(self):
        raise AssertionError("Batch decompilation can deadlock Hopper")


class FakeSection:
    def __init__(self, name: str, start: int, length: int, flags: int) -> None:
        self._name = name
        self._start = start
        self._length = length
        self._flags = flags

    def getName(self) -> str:
        return self._name

    def getStartingAddress(self) -> int:
        return self._start

    def getLength(self) -> int:
        return self._length

    def getFlags(self) -> int:
        return self._flags


class FakeSegment:
    def __init__(
        self,
        name: str,
        start: int,
        length: int,
        file_offset: int,
        *,
        sections: list[FakeSection] | None = None,
        procedures: list[FakeProcedure] | None = None,
        labels: dict[int, str] | None = None,
        strings: list[tuple[int, str]] | None = None,
    ) -> None:
        self._name = name
        self._start = start
        self._length = length
        self._file_offset = file_offset
        self._sections = sections or []
        self._procedures = procedures or []
        self._labels = labels or {}
        self._strings = strings or []
        self.comments: dict[int, str] = {}
        self.inline_comments: dict[int, str] = {}

    def setCommentAtAddress(self, address: int, comment: str) -> None:
        self.comments[address] = comment

    def setInlineCommentAtAddress(self, address: int, comment: str) -> None:
        self.inline_comments[address] = comment

    def getName(self) -> str:
        return self._name

    def getStartingAddress(self) -> int:
        return self._start

    def getLength(self) -> int:
        return self._length

    def getFileOffset(self) -> int:
        return self._file_offset

    def getSectionCount(self) -> int:
        return len(self._sections)

    def getSection(self, index: int) -> FakeSection:
        return self._sections[index]

    def getNamedAddresses(self) -> list[int]:
        return list(self._labels.keys())

    def getNameAtAddress(self, address: int) -> str | None:
        return self._labels.get(address)

    def getProcedureCount(self) -> int:
        return len(self._procedures)

    def getProcedureAtIndex(self, index: int) -> FakeProcedure:
        return self._procedures[index]

    def getStringCount(self) -> int:
        return len(self._strings)

    def getStringsList(self) -> list[tuple[str, int]]:
        return [(text, address) for address, text in self._strings]


class FakeDocument:
    def __init__(
        self,
        executable_path: str,
        *,
        entry_point: int = 0x1000,
        database_path: str = "/tmp/sample.hop",
        segments: list[FakeSegment] | None = None,
        document_name: str = "Sample",
        is_64_bit: bool = True,
        background_active: bool = False,
    ) -> None:
        self._executable_path = executable_path
        self._entry_point = entry_point
        self._database_path = database_path
        self._segments = segments or []
        self._document_name = document_name
        self._is_64_bit = is_64_bit
        self._background_active = background_active
        self.waited = False
        self.logs: list[str] = []
        self.names: dict[int, str] = {}
        self.colors: dict[int, int] = {}
        self.bookmarks: dict[int, str | None] = {}
        self.tags_by_address: dict[int, set[str]] = {}
        self.tags: dict[str, FakeTag] = {}
        self.refreshed = False

    def backgroundProcessActive(self) -> bool:
        return self._background_active

    def waitForBackgroundProcessToEnd(self) -> None:
        self.waited = True
        self._background_active = False

    def getDocumentName(self) -> str:
        return self._document_name

    def getDatabaseFilePath(self) -> str:
        return self._database_path

    def getExecutableFilePath(self) -> str:
        return self._executable_path

    def is64Bits(self) -> bool:
        return self._is_64_bit

    def getEntryPoint(self) -> int:
        return self._entry_point

    def getSegmentsList(self) -> list[FakeSegment]:
        return list(self._segments)

    def setNameAtAddress(self, address: int, name: str) -> None:
        self.names[address] = name

    def log(self, message: str) -> None:
        self.logs.append(message)

    def getSegmentAtAddress(self, address: int) -> FakeSegment | None:
        for segment in self._segments:
            start = segment.getStartingAddress()
            if start <= address < start + segment.getLength():
                return segment
        return None

    def buildTag(self, name: str) -> FakeTag:
        tag = self.tags.setdefault(name, FakeTag(name))
        return tag

    def addTagAtAddress(self, tag: FakeTag, address: int) -> None:
        self.tags_by_address.setdefault(address, set()).add(tag.getName())

    def setColorAtAddress(self, color: int, address: int) -> None:
        self.colors[address] = color

    def setBookmarkAtAddress(self, address: int, name: str | None = None) -> None:
        self.bookmarks[address] = name

    def refreshView(self) -> None:
        self.refreshed = True


def build_fake_document(tmp_path: Path, *, background_active: bool = False) -> FakeDocument:
    tag_hot = FakeTag("hot")
    block_1 = FakeBasicBlock(0x1000, 0x1010, successors=[0x1010], tags=[tag_hot])
    block_2 = FakeBasicBlock(0x1010, 0x1020, successors=[], tags=[])
    procedure_main = FakeProcedure(
        0x1000,
        signature="fn main()",
        heap_size=32,
        locals_=[FakeLocalVariable("var_8", -8)],
        tags=[tag_hot],
        basic_blocks=[block_1, block_2],
        callees=[FakeCallReference(2, 0x1004, 0x2000)],
    )
    procedure_helper = FakeProcedure(
        0x2000,
        signature="fn helper()",
        basic_blocks=[FakeBasicBlock(0x2000, 0x2010)],
        callees=[],
    )
    text_segment = FakeSegment(
        "TEXT",
        0x1000,
        0x2200,
        0,
        sections=[FakeSection("__text", 0x1000, 0x120, 0x80000000)],
        procedures=[procedure_main, procedure_helper],
        labels={0x1000: "main", 0x2000: "helper"},
        strings=[(0x3000, "token"), (0x3010, "router")],
    )
    return FakeDocument(
        str(tmp_path / "sample.bin"),
        segments=[text_segment],
        background_active=background_active,
    )


class ExportGraphMlTests(unittest.TestCase):
    def test_render_graphml_escapes_names_and_backfills_nodes(self) -> None:
        module = importlib.import_module("export_graphml")

        graphml = module.render_graphml(
            {
                "nodes": [{"id": "0x1", "name": 'alpha & "beta"'}],
                "edges": [{"source": "0x1", "target": "0x2"}],
            }
        )

        self.assertIn('alpha &amp; "beta"', graphml)
        self.assertIn('<node id="0x2"/>', graphml)
        self.assertIn('<edge source="0x1" target="0x2"/>', graphml)


class MermaidRendererTests(unittest.TestCase):
    def test_generate_mermaid_exposes_render_helpers(self) -> None:
        module = importlib.import_module("generate_mermaid")

        subsystem = module.render_subsystem_diagram(sample_functions(), top_n=2)
        hotspots = module.render_hotspot_diagram(sample_functions(), top_n=2)
        callflow = module.render_callflow_diagram(sample_functions(), top_n=2)

        self.assertIn("flowchart TD", subsystem)
        self.assertIn("http-routing", subsystem)
        self.assertIn("Interesting Functions", hotspots)
        self.assertIn("score=9.0", hotspots)
        self.assertIn("flowchart LR", callflow)
        self.assertIn("0x10", callflow)


class ArchitectureRendererTests(unittest.TestCase):
    def test_runtime_and_calls_connect_to_the_actual_function_groups(self):
        from generate_c4_architecture import render_mermaid, render_plantuml
        from json_to_mermaid_architecture import render_architecture

        functions = sample_functions()
        for root, render in (("System", render_mermaid), ("Runtime", render_architecture)):
            diagram = render(functions)
            for index in range(3):
                self.assertIn(f"subgraph group_{index} [", diagram)
                self.assertIn(f"{root} -.-> group_{index}\n", diagram)
            self.assertIn("group_0 -->|calls=1| group_1", diagram)
        plantuml = render_plantuml(functions)
        for index in range(3):
            self.assertIn(f"System ..> group_{index}\n", plantuml)

    def test_json_architecture_module_renders_mermaid(self) -> None:
        module = importlib.import_module("json_to_mermaid_architecture")

        mermaid = module.render_architecture(sample_functions(), max_groups=3, max_edges=4)

        self.assertIn("Recovered Runtime Architecture", mermaid)
        self.assertIn("calls=1", mermaid)
        self.assertIn("http-routing", mermaid)

    def test_c4_module_renders_mermaid_and_plantuml(self) -> None:
        module = importlib.import_module("generate_c4_architecture")

        mermaid = module.render_mermaid(sample_functions(), max_groups=3, max_edges=4)
        plantuml = module.render_plantuml(sample_functions(), max_groups=3, max_edges=4)

        self.assertIn("Recovered Runtime System", mermaid)
        self.assertIn("calls=1", mermaid)
        self.assertIn("@startuml", plantuml)
        self.assertIn("component", plantuml)


class HopperExporterTests(unittest.TestCase):
    def test_inclusive_block_ends_count_final_instructions_but_exclude_gaps(self):
        from hopper_export_metadata import collect_metadata
        from hopper_export_rust_analysis import collect_analysis

        # A single-instruction block, a longer block and an already exclusive end.
        blocks = [
            FakeBasicBlock(0x1000, 0x1000),
            FakeBasicBlock(0x1010, 0x1014),
            FakeBasicBlock(0x1016, 0x1019),
        ]
        proc = FakeProcedure(0x1000, basic_blocks=blocks)
        segment = FakeSegment("TEXT", 0x1000, 0x100, 0, procedures=[proc])
        document = FakeDocument("sample", segments=[segment])
        proc.getBasicBlockAtAddress = {0x1000: blocks[0], 0x1014: blocks[1]}.get
        segment.getObjectLength = {0x1000: 4, 0x1014: 2}.__getitem__

        info = collect_metadata(document)["procedures"][0]
        ends = [block["end"] for block in info["basic_blocks"]]
        self.assertEqual(ends, ["0x1004", "0x1016", "0x1019"])
        self.assertEqual(collect_analysis(document)["functions"][0]["size"], 4 + 6 + 3)

    def test_collect_metadata_exports_sections_cfg_and_locals(self) -> None:
        module = importlib.import_module("hopper_export_metadata")

        with tempfile.TemporaryDirectory() as tmpdir:
            document = build_fake_document(Path(tmpdir))
            result = module.collect_metadata(document)

        self.assertEqual(result["document"]["entry_point"], "0x1000")
        self.assertTrue(result["document"]["is_64_bit"])
        self.assertEqual(result["segments"][0]["sections"][0]["name"], "__text")
        self.assertEqual(result["segments"][0]["string_count"], 2)
        self.assertEqual(result["procedures"][0]["signature"], "fn main()")
        self.assertEqual(result["procedures"][0]["local_variables"][0]["name"], "var_8")
        self.assertEqual(result["procedures"][0]["basic_blocks"][0]["successors"], ["0x1010"])
        self.assertEqual(result["procedures"][0]["tags"], ["hot"])

    def test_export_metadata_warns_without_blocking_background_analysis(self) -> None:
        module = importlib.import_module("hopper_export_metadata")

        with tempfile.TemporaryDirectory() as tmpdir:
            document = build_fake_document(Path(tmpdir), background_active=True)
            output_path, _ = module.export_hopper_metadata(document=document)
            exported = json.loads(Path(output_path).read_text(encoding="utf-8"))

        self.assertFalse(document.waited)
        self.assertTrue(any("background analysis" in message for message in document.logs))
        self.assertEqual(exported["document"]["entry_point"], "0x1000")

    def test_collect_callgraph_uses_call_references(self) -> None:
        module = importlib.import_module("hopper_export_callgraph")

        with tempfile.TemporaryDirectory() as tmpdir:
            document = build_fake_document(Path(tmpdir))
            result = module.collect_callgraph(document)

        self.assertEqual(result["nodes"][0]["signature"], "fn main()")
        self.assertEqual(result["edges"][0]["source"], "0x1000")
        self.assertEqual(result["edges"][0]["target"], "0x2000")
        self.assertEqual(result["edges"][0]["call_site"], "0x1004")
        self.assertEqual(result["edges"][0]["call_type"], 2)
        self.assertEqual(result["edges"][0]["call_type_name"], "direct")

    def test_collect_rust_analysis_uses_documented_traversal(self) -> None:
        module = importlib.import_module("hopper_export_rust_analysis")

        with tempfile.TemporaryDirectory() as tmpdir:
            document = build_fake_document(Path(tmpdir))
            result = module.collect_analysis(document)

        self.assertEqual(result["functions"][0]["signature"], "fn main()")
        self.assertEqual(result["functions"][0]["local_variable_count"], 1)
        self.assertEqual(result["functions"][0]["size"], 32)
        self.assertEqual(result["calls"][0]["call_site"], "0x1004")
        self.assertEqual(result["calls"][0]["call_type_name"], "direct")

    def test_enrichment_preserves_exported_call_metadata(self) -> None:
        module = importlib.import_module("enrich_hopper_exports")

        functions, edges = module.normalize(
            {
                "procedures": [
                    {
                        "entry_point": "0x1000",
                        "start": "0x1000",
                        "name": "main",
                        "signature": "fn main()",
                        "basic_block_count": 2,
                    }
                ]
            },
            {
                "nodes": [{"id": "0x1000", "name": "main"}],
                "edges": [
                    {
                        "source": "0x1000",
                        "target": "0x2000",
                        "call_site": "0x1004",
                        "call_type": 2,
                        "call_type_name": "direct",
                    }
                ],
            },
            demangle_fn=lambda name: name,
        )

        self.assertEqual(functions[0]["signature"], "fn main()")
        self.assertEqual(functions[0]["basic_block_count"], 2)
        self.assertEqual(edges[0]["call_site"], "0x1004")
        self.assertEqual(edges[0]["call_type_name"], "direct")


class HopperAnnotationTests(unittest.TestCase):
    def test_annotation_import_applies_document_changes(self) -> None:
        module = importlib.import_module("hopper_apply_annotations")

        with tempfile.TemporaryDirectory() as tmpdir:
            document = build_fake_document(Path(tmpdir))
            payload = {
                "labels": [{"address": "0x1000", "name": "entry_main"}],
                "comments": [{"address": "0x1000", "comment": "entry point"}],
                "inline_comments": [{"address": "0x1004", "comment": "calls helper"}],
                "tags": [{"address": "0x1000", "tag": "review"}],
                "colors": [{"address": "0x1000", "color": "#FF112233"}],
                "bookmarks": [{"address": "0x1000", "name": "main entry"}],
            }

            summary = module.apply_annotations(document, payload)

        self.assertEqual(summary["labels"], 1)
        self.assertEqual(summary["tags"], 1)
        self.assertEqual(document.names[0x1000], "entry_main")
        self.assertEqual(document.getSegmentsList()[0].comments[0x1000], "entry point")
        self.assertEqual(document.getSegmentsList()[0].inline_comments[0x1004], "calls helper")
        self.assertEqual(document.colors[0x1000], 0xFF112233)
        self.assertEqual(document.bookmarks[0x1000], "main entry")
        self.assertIn("review", document.tags_by_address[0x1000])
        self.assertTrue(document.refreshed)

    def test_parse_color_accepts_hex_notation(self) -> None:
        module = importlib.import_module("hopper_apply_annotations")

        self.assertEqual(module.parse_color("#FF112233"), 0xFF112233)
        self.assertEqual(module.parse_color("0xFF112233"), 0xFF112233)
        self.assertEqual(module.parse_color(0xFF112233), 0xFF112233)


class HopperModuleImportTests(unittest.TestCase):
    def test_hopper_exports_import_without_hopper_runtime(self) -> None:
        metadata = importlib.import_module("hopper_export_metadata")
        callgraph = importlib.import_module("hopper_export_callgraph")
        analysis = importlib.import_module("hopper_export_rust_analysis")
        annotations = importlib.import_module("hopper_apply_annotations")

        self.assertFalse(metadata.HAS_HOPPER)
        self.assertFalse(callgraph.HAS_HOPPER)
        self.assertFalse(analysis.HAS_HOPPER)
        self.assertFalse(annotations.HAS_HOPPER)
        self.assertEqual(metadata.to_hex(16), "0x10")
        self.assertEqual(callgraph.to_hex(32), "0x20")
        self.assertEqual(analysis.to_hex(48), "0x30")


class NativeScriptTests(unittest.TestCase):
    def test_shared_sections_stay_in_sync(self):
        from tools.sync_hopper import updated_scripts

        self.assertEqual(list(updated_scripts()), [])

    def test_files_execute_with_injected_document_and_without_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            document = build_fake_document(root, background_active=True)
            hopper = Mock()
            hopper.getCurrentDocument.return_value = document
            for script, suffix in (
                ("metadata", "hopper_export"),
                ("callgraph", "callgraph"),
                ("rust_analysis", "analysis"),
            ):
                runpy.run_path(
                    str(SCRIPT_DIR / f"hopper_export_{script}.py"),
                    init_globals={"Document": hopper},
                )
                output = json.loads((root / f"sample.bin.{suffix}.json").read_text())
                self.assertEqual(output["tool"], f"hopper_export_{script}.py")
            self.assertFalse(document.waited)
            path = root / "annotations.json"
            path.write_text('{"bookmarks": [{"address": "4096"}]}')
            hopper.askFile.return_value = str(path)
            hopper.message.return_value = 1  # Review and accept the preview.
            runpy.run_path(
                str(SCRIPT_DIR / "hopper_apply_annotations.py"), init_globals={"Document": hopper}
            )
            self.assertEqual(document.bookmarks, {4096: None})

    def test_bad_symbols_do_not_discard_strings_or_procedures(self):
        from hopper_export_metadata import collect_metadata

        document = build_fake_document(Path("."))
        with patch.object(FakeSegment, "getNamedAddresses", side_effect=RuntimeError("busy")):
            data = collect_metadata(document)
        self.assertIn("busy", data["warnings"][0])
        self.assertEqual(data["segments"][0]["strings"][0]["value"], "token")
        self.assertEqual(len(data["procedures"]), 2)

    def test_bad_call_and_duplicate_do_not_hide_distinct_call_sites(self):
        from hopper_export_callgraph import collect_callgraph
        from hopper_export_rust_analysis import collect_analysis

        document = build_fake_document(Path("."))
        proc = document.getSegmentsList()[0].getProcedureAtIndex(0)
        ref = FakeCallReference(2, 0x1004, 0x2000)
        calls = [None, ref, ref, FakeCallReference(2, 0x1008, 0x2000)]
        with patch.object(proc, "getAllCallees", return_value=calls):
            graph = collect_callgraph(document)
            rust = collect_analysis(document)
        self.assertEqual(graph["edges"], rust["calls"])
        self.assertEqual([edge["call_site"] for edge in graph["edges"]], ["0x1004", "0x1008"])
        self.assertTrue(graph["warnings"])

    def test_invalid_annotation_prevents_all_writes(self):
        from hopper_apply_annotations import apply_annotations

        document = build_fake_document(Path("."))
        for bad in (
            {"colors": [{"address": 4096, "color": 2**32}]},
            {"bookmarks": [{"address": 2**64}]},
            {"comments": [{"address": 4096, "comment": None}]},
            {"tags": [{"address": "0x4000", "tag": "unmapped"}]},
            {"tags": [{"address": True, "tag": "invalid"}]},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                apply_annotations(document, {"labels": [{"address": 4096, "name": "a"}], **bad})
        self.assertFalse(document.names)
        self.assertFalse(document.refreshed)

    def test_hopper_rejection_is_reported_and_prior_changes_refreshed(self):
        from hopper_apply_annotations import apply_annotations

        document = build_fake_document(Path("."))
        with (
            patch.object(document, "setColorAtAddress", return_value=False),
            self.assertRaisesRegex(RuntimeError, "colors"),
        ):
            apply_annotations(
                document,
                {
                    "labels": [{"address": 4096, "name": "a"}],
                    "colors": [{"address": 4096, "color": 123}],
                },
            )
        self.assertTrue(document.refreshed)


class PipelineTests(unittest.TestCase):
    def test_bad_enriched_input_preserves_existing_output(self):
        from json_to_mermaid_architecture import synthesize

        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data.json"
            diagram = Path(tmp) / "diagram.mmd"
            diagram.write_text("original")
            for payload in (
                [],
                {"wrong": []},
                {"functions": [None]},
                {"functions": [{"callees": "text"}]},
                {"functions": [{"interesting_score": float("inf")}]},
                {"functions": [], "calls": [1]},
            ):
                data.write_text(json.dumps(payload))
                with self.subTest(payload=payload), self.assertRaises((ValueError, TypeError)):
                    synthesize(str(data), str(diagram))
                self.assertEqual(diagram.read_text(), "original")

    def test_summary_keeps_symbol_text_inside_one_code_span(self):
        from enrich_hopper_exports import normalize, render_summary

        node = {"id": "0x1", "name": "sample`\n## heading\n[link](example)"}
        functions, edges = normalize({}, {"nodes": [node]}, demangle_fn=str)
        summary = render_summary(functions, edges)
        self.assertIn("`sample' ## heading [link](example)`", summary)
        self.assertNotIn("\n## heading", summary)
        self.assertEqual(functions[0]["name_mangled"], node["name"])

    @patch("shutil.which", return_value="/tools/rustfilt")
    @patch("subprocess.run")
    def test_demangler_batches_unique_inputs_on_stdin_and_bounds_failures(self, run, which):
        from hopper_export_rust_analysis import demangle_symbols

        run.return_value.stdout = "main\n--help\n"
        names = ["_Zmain", "_Zmain", "--help", "two\nlines", ""]
        self.assertEqual(demangle_symbols(names), {"_Zmain": "main", "--help": "--help"})
        which.assert_called_once_with("rustfilt")
        self.assertEqual(run.call_args.args, (["/tools/rustfilt"],))
        self.assertEqual(run.call_args.kwargs["input"], "_Zmain\n--help\n")
        self.assertGreater(run.call_args.kwargs["timeout"], 0)
        run.return_value.stdout = "only one line\n"
        self.assertEqual(demangle_symbols(names), {})
        run.side_effect = subprocess.TimeoutExpired("rustfilt", 10)
        self.assertEqual(demangle_symbols(names), {})

    @patch("shutil.which", return_value="/tools/rustfilt")
    @patch("subprocess.run")
    def test_macho_rust_symbols_drop_only_the_linker_prefix(self, run, which):
        from hopper_export_rust_analysis import demangle_symbols

        names = ["__RNvCsfvSlprO6dyx_7orchard9calculate", "__ZN4test4mainE", "__Random", "_main"]
        run.return_value.stdout = "orchard::calculate\ntest::main\n_Random\n_main\n"
        result = demangle_symbols(names)
        self.assertEqual(
            run.call_args.kwargs["input"],
            "_RNvCsfvSlprO6dyx_7orchard9calculate\n_ZN4test4mainE\n_Random\n_main\n",
        )
        self.assertEqual(
            list(result.values()), ["orchard::calculate", "test::main", "__Random", "_main"]
        )

    def test_metadata_joins_by_entry_point_and_graph_uses_full_calls(self):
        from enrich_hopper_exports import MAX_NEIGHBORS, normalize
        from generate_c4_architecture import render_plantuml
        from generate_mermaid import render_callflow_diagram
        from json_to_mermaid_architecture import render_architecture

        count = MAX_NEIGHBORS + 5
        metadata = {"procedures": [{"entry_point": "0x10", "start": "0x8", "name": "app"}]}
        graph = {
            "nodes": [{"id": "0x10"}, {"id": 0, "name": "serde_json::parse"}],
            "edges": [{"source": "0x10", "target": "other"}] * count
            + [{"source": "0x10", "target": 0}] * 2,
        }
        functions, calls = normalize(metadata, graph, demangle_fn=str)
        self.assertEqual(len(functions), 2)
        source = functions[1]
        self.assertEqual(source["start"], "0x8")
        self.assertEqual(source["out_degree"], count + 2)
        self.assertEqual(source["callees"], ["other"] * MAX_NEIGHBORS)
        for render in (render_architecture, render_plantuml):
            self.assertIn("calls=2", render(functions, calls=calls))
            self.assertNotIn("calls=", render(functions, calls=[]))
        flow = render_callflow_diagram(functions, calls=calls)
        self.assertEqual(flow.count("fn_0x10 --> fn_0"), 1)

    def test_graphml_round_trips_attributes_and_removes_invalid_text(self):
        from export_graphml import render_graphml

        address = "a'\"&<b"
        node = {"id": address, "name": "a\x00<b"}
        edge = {"source": address, "target": 0}
        xml = render_graphml({"nodes": [node, node], "edges": [edge, edge]})
        graph = ElementTree.fromstring(xml).find("{*}graph")
        self.assertEqual(len(graph.findall("{*}node")), 2)
        self.assertEqual(graph.find("{*}node").attrib, {"id": address})
        self.assertEqual(graph.find(".//{*}data").text, "a\ufffd<b")
        self.assertEqual(len(graph.findall("{*}edge")), 1)
        self.assertEqual(graph.find("{*}edge").attrib, {"source": address, "target": "0"})

    def test_diagram_labels_cannot_add_statements_or_merge_node_ids(self):
        from generate_c4_architecture import render_mermaid, render_plantuml
        from generate_mermaid import (
            render_callflow_diagram,
            render_hotspot_diagram,
            render_subsystem_diagram,
        )
        from json_to_mermaid_architecture import render_architecture

        text = '"]\r\n!include x\n@enduml\n<image>'
        functions = [
            {"name_demangled": text, "subsystem": text, "address": "a-b", "callees": ["a_b"]},
            {"address": "a_b", "subsystem": "other"},
        ]
        for render in (
            render_mermaid,
            render_plantuml,
            render_subsystem_diagram,
            render_hotspot_diagram,
            render_callflow_diagram,
            render_architecture,
        ):
            diagram = render(functions)
            self.assertNotIn("!include", diagram)
            self.assertNotIn("<image>", diagram)
            self.assertEqual(diagram.count("@enduml"), int(render is render_plantuml))
        left, right = render_callflow_diagram(functions).splitlines()[-1].split(" --> ")
        self.assertNotEqual(left.strip(), right)

    def test_streamed_graph_matches_single_encoding(self):
        from hopper_export_callgraph import write_json

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "graph.json"
            rows = [{"text": "Δ", "nested": [1, None, {}]}] * 1025
            graph = {"nodes": rows, "edges": rows[:1024], "meta": {"ok": True}, "empty": []}
            expected = (json.dumps(graph, indent=2, allow_nan=False) + "\n").encode()
            write_json(path, graph)
            self.assertEqual(path.read_bytes(), expected)
            with self.assertRaises(ValueError):
                write_json(path, {"edges": [*rows, float("nan")]})
            self.assertEqual(path.read_bytes(), expected)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_atomic_output_keeps_prior_file_and_does_not_follow_symlinks(self):
        from hopper_export_callgraph import write_json

        with tempfile.TemporaryDirectory() as tmp:
            original = Path(tmp) / "original"
            original.write_text("unchanged")
            with self.assertRaises(TypeError):
                write_json(original, {"invalid": object()})
            self.assertEqual(list(Path(tmp).iterdir()), [original])
            output = Path(tmp) / "output"
            output.symlink_to(original)
            write_json(output, {"ok": True})
            self.assertEqual(original.read_text(), "unchanged")
            self.assertEqual(json.loads(output.read_text()), {"ok": True})

    def test_string_is_not_the_ring_crypto_crate(self):
        from _hopper_utils import guess_subsystem
        from hopper_export_rust_analysis import guess_crate

        self.assertEqual(guess_subsystem("std::string::String"), "std")
        self.assertEqual(guess_crate("app::parse_string"), "unknown")
        self.assertEqual(guess_subsystem("ring::digest::Context"), "crypto")


if __name__ == "__main__":
    unittest.main()

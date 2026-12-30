"""Check schema, claim and publication decisions at the release boundary."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import _services as services
import _workspace as workspace
from src.hopper_core import codec
from src.hopper_core.disclosure import project
from src.hopper_core.evidence import Dependencies, Kind, Node, finding_graph
from tests.phase0.test_baseline import ARCHIVE, STATE, mcp, read


class ReportBoundary(unittest.TestCase):
    def test_bad_field_shapes_and_coordinates(self):
        for name, changes, reason in [
            ("decision", {"site": "0X10"}, "address"),
            ("decision", {"site": "0x0"}, "below"),
            ("decision", {"site": None}, "Missing"),
            ("decision", {"analysis_version": True}, "text"),
            ("decision", {"tool": "future.py"}, "tool"),
            ("decision", {"paths": [1]}, "rows"),
            ("decision", {"paths": [{"outputs": {"x1": True}}]}, "tuple"),
            ("dispatch", {"version": "1.0.0"}, "envelope"),
            (
                "dispatch",
                {"destination": {**read("dispatch")["destination"], "site": "0x0"}},
                "Destination",
            ),
            ("object", {"site": hex(read("object")["image"]["slice_size"])}, "outside"),
            ("crash", {"site": None}, "Missing"),
        ]:
            with self.subTest(name=name, reason=reason), self.assertRaisesRegex(ValueError, reason):
                codec.decode(json.dumps({**read(name), **changes}).encode())
        crash = {**read("crash"), "site": None, "confirmed": []}
        self.assertIsNone(codec.decode(json.dumps(crash).encode()).site)
        with self.assertRaisesRegex(ValueError, "file"):
            codec.read_report(ARCHIVE)

    def test_disclosure_overflow_and_single_frame(self):
        with self.assertRaisesRegex(ValueError, "channel"):
            project({}, "other")
        for hidden in [["x" * 4097, "one"], [str(i) for i in range(130)]]:
            view, omissions = project(
                {"note": hidden, "summary": "free text", "site": "0x0"}, "mcp"
            )
            self.assertIn("private", omissions)
            self.assertEqual(view, {"summary": "[withheld]", "site": "0x0"})
        crash = read("crash")
        crash["recorded"]["exception_backtrace"] = {"frames": [{"symbol": "only_symbol"}]}
        crash["findings"] = [{"text": "private", "status": "recorded"}]
        view, _ = project(crash, "prompt")
        self.assertEqual(view["findings"][0]["text"], "Exception thrown from only_symbol")

    def test_only_claims_can_depend_on_evidence(self):
        root, left, right, top = [str(i) * 64 for i in range(4)]
        base = Node(root, Kind.EVIDENCE)
        with self.assertRaisesRegex(ValueError, "Only a claim"):
            Dependencies((base, Node(left, Kind.ASSUMPTION, (root,))))
        with self.assertRaisesRegex(ValueError, "reference"):
            finding_graph([], [{"refs": [1]}])
        graph = Dependencies(
            (
                base,
                Node(left, Kind.CLAIM, (root,)),
                Node(right, Kind.CLAIM, (root,)),
                Node(top, Kind.CLAIM, (left, right)),
            )
        )
        self.assertEqual([n.id for n in graph.resolve(top)], [root, left, right])
        with self.assertRaisesRegex(ValueError, "Unknown"):
            graph.resolve("a" * 64)


class PublicationBoundary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.ws = mcp.initialize(Path(temp.name) / "case", [STATE], [read("decision")])
        self.pointer = self.ws.file("manifest.json")
        self.original = json.loads(self.pointer.read_bytes())
        self.generation = self.ws.generation
        self.record = read("plain")
        self.rid = mcp.report_digest(self.record)

    def test_paths_and_report_identity(self):
        for args in (("..",), ("file", "../reports")):
            with self.assertRaises(ValueError):
                self.ws.file(*args)
        for record in [None, {"tool": "unknown"}, {**self.record, "image": {}}, read("object")]:
            with self.assertRaises(ValueError):
                self.ws.check(record)
        self.assertEqual(self.ws.share_many([]), [])
        with self.assertRaisesRegex(ValueError, "Unknown report"):
            self.ws.select(self.rid)
        self.assertEqual(self.ws.generation, self.generation)
        self.ws.root.rename(self.ws.root.with_name("old"))
        self.ws.root.mkdir()
        with self.assertRaisesRegex(ValueError, "changed"):
            self.ws.file("manifest.json")

    def test_reject_inconsistent_generations_even_with_valid_digest(self):
        with self.ws.pin() as current:
            state = dict(current)
        for change, reason in [
            ({"images": {}}, "Register"),
            ({"images": {"1" * 64: next(iter(self.ws.images.values()))}}, "identity"),
            ({"images": dict(list(self.ws.images.items())[:1])}, "registry"),
            ({"reports": []}, "membership"),
            ({"comparisons": {"invalid": self.rid}}, "comparison"),
            ({"extra": 1}, "generation"),
            ({"selected": self.rid}, "selection"),
        ]:
            modified = {**state, **change}
            key = mcp.report_digest(modified)
            self.ws.file(key + ".json", "generations").write_text(json.dumps(modified))
            self.pointer.write_text(json.dumps({**self.original, "generation": key}))
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.ws.selected()
        self.pointer.write_text(json.dumps({**self.original, "workspace": "0" * 32}))
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.ws.selected()

    def test_invalid_operation_receipt(self):
        with self.assertRaisesRegex(ValueError, "identifier"):
            self.ws.outcome("abc")
        token = "1" * 32
        self.assertEqual(self.ws.outcome(token), {"status": "unknown"})
        for invalid in ([], None, {f"{n:032x}": self.generation for n in range(33)}):
            self.pointer.write_text(json.dumps({**self.original, "operations": invalid}))
            with self.assertRaisesRegex(ValueError, "operation history"):
                self.ws.share(self.record)
            with self.assertRaisesRegex(ValueError, "operation history"):
                self.ws.outcome(token)
            self.assertEqual(self.ws.generation, self.generation)
        self.pointer.write_text(
            json.dumps({**self.original, "operations": {token: self.generation}})
        )
        self.ws.share(self.record)
        self.ws.file(self.generation + ".json", "generations").write_text("{}")
        with self.assertRaisesRegex(ValueError, "receipt"):
            self.ws.outcome(token)

    def test_corrupted_proof_and_comparison_never_publish(self):
        before = self.ws.selected()
        proof = self.ws.file(before + ".json", "evidence")
        original = proof.read_bytes()
        proof.write_text("{}")
        with self.assertRaisesRegex(ValueError, "proof changed"):
            self.ws.share(self.record)
        self.assertEqual(self.ws.generation, self.generation)
        proof.write_bytes(original)
        self.ws.share(self.record)
        generation = self.ws.generation
        with self.assertRaisesRegex(ValueError, "comparison changed"):
            self.ws.save_comparison(before, self.rid, {"report_ids": [self.rid, before]})
        self.assertEqual(self.ws.generation, generation)
        with self.ws.writer() as state, self.assertRaisesRegex(ValueError, "committed report"):
            self.ws._publish(state, dict(self.ws.records()), {}, "a" * 64)
        self.assertEqual(self.ws.generation, generation)

    def test_creation_detects_another_publisher(self):
        real = workspace.durable_write
        target = self.ws.root.parent / "race"

        def race(path, data):
            real(path, data)
            if path.parent.name == "generations":
                real(target / "manifest.json", self.pointer.read_bytes())

        with (
            patch.object(workspace, "durable_write", race),
            self.assertRaisesRegex(ValueError, "already exists"),
        ):
            mcp.initialize(target, [STATE])
        self.assertEqual((target / "manifest.json").read_bytes(), self.pointer.read_bytes())

    def test_malformed_and_legacy_workspaces(self):
        with self.assertRaisesRegex(ValueError, "directory"):
            workspace.Workspace(self.pointer)
        self.pointer.write_text("[]")
        with self.assertRaisesRegex(ValueError, "Malformed manifest"):
            workspace.Workspace(self.ws.root)
        self.pointer.write_text(
            json.dumps({"format": "hopper-workspace-1", "images": self.ws.images})
        )
        legacy = workspace.Workspace(self.ws.root)
        index = legacy.file("index.html")
        initial = index.read_bytes()
        legacy.refresh_index([], legacy.generation)
        self.assertEqual(index.read_bytes(), initial)
        (legacy.root / "reports").rename(legacy.root / "missing")
        with self.assertRaisesRegex(ValueError, "legacy reports"):
            workspace.Workspace(legacy.root)

    def test_review_inputs_and_summaries(self):
        folder = self.ws.root / "reports"
        self.assertEqual(len(list(services.records([folder, folder]))), 1)
        with self.assertRaisesRegex(ValueError, "No JSON"):
            list(services.records([]))
        with self.assertRaisesRegex(ValueError, "saved JSON"):
            services.read(folder / "bad.txt")
        with (
            patch.object(services.WorkspaceLimits, "workspace_bytes", 1),
            self.assertRaisesRegex(ValueError, "64 MiB"),
        ):
            list(services.records([ARCHIVE / "decision.json"]))
        rows = services.search([folder])
        for as_json in (True, False):
            with redirect_stdout(io.StringIO()) as out:
                services.print_rows(rows, as_json)
            if as_json:
                self.assertEqual(json.loads(out.getvalue()), rows)
            else:
                self.assertIn(rows[0]["title"], out.getvalue())
        self.assertEqual(services.normalized("x" * 513), "x" * 513)
        with self.assertRaisesRegex(ValueError, "envelope"):
            workspace.primary_report({**read("dispatch"), "unknown": 1})
        branch = {"condition": "x0 == 0"}
        self.assertEqual(list(workspace.facts(branch)), [("x0 == 0", branch)])
        signed = {"kind": "authentication", "origin": "x1", "evidence": []}
        self.assertEqual(next(workspace.facts(signed))[0], "Unsigned origin x1")

    def test_nested_observations(self):
        call = {
            "kind": "direct",
            "mnemonic": "bl",
            "target_name": "total",
            "register": "x0",
            "result": {"value": 7, "status": "candidate"},
        }
        rows = list(services.semantic_rows({"calls": [call]}))
        self.assertIn({"call": "total", "kind": "direct"}, rows)
        self.assertIn({"callee": {"register": "x0", "value": 7, "status": "candidate"}}, rows)
        self.assertIn("fields", next(services.semantic_rows(read("swift"))))

    def test_stage_corruption_and_retry(self):
        real = workspace.durable_write

        def corrupt(path, data):
            real(path, b"{}" if path.parent.name == "reports" else data)

        with (
            patch.object(workspace, "durable_write", corrupt),
            self.assertRaisesRegex(ValueError, "staged"),
        ):
            self.ws.share(self.record)
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            self.ws.share(self.record)
        self.assertFalse(self.ws.contains(self.rid))
        self.assertEqual(self.ws.generation, self.generation)

    def test_uncertain_publication(self):
        real = workspace.durable_write

        def interfere(path, data):
            if path == self.pointer:
                real(path, json.dumps({**self.original, "operations": {}}).encode())
                raise OSError("unconfirmed replace")
            real(path, data)

        with (
            patch.object(workspace, "durable_write", interfere),
            self.assertRaisesRegex(ValueError, "uncertain"),
        ):
            self.ws.share(self.record)
        self.assertEqual(self.ws.generation, self.generation)
        self.assertFalse(self.ws.contains(self.rid))

"""Exercise the publication point and local cross-process coordination."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _workspace as workspace
import hopper_mcp as mcp
import hopper_review as review
import hopper_toolkit
import investigations
from src.hopper_core.workspace import local_writer
from tests.phase0.test_baseline import ROOT, STATE, read


class Publication(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ws = mcp.initialize(self.root / "case", [STATE])
        self.first = self.ws.share(read("decision"))
        self.record = read("plain")
        self.second = mcp.report_digest(self.record)

    def test_failure_boundaries(self):
        real = workspace.durable_write
        for stage in ("reports", "evidence", "generations", "manifest.json", "index.html"):
            for after in (False, True):
                with self.subTest(stage=stage, after=after):
                    ws = mcp.initialize(self.root / f"{stage}-{after}", [STATE], [read("decision")])
                    old = ws.generation
                    calls = []

                    def write(path, data, stage=stage, calls=calls, after=after):
                        if stage in (path.parent.name, path.name):
                            calls.append(path)
                            if after:
                                real(path, data)
                            raise OSError("injected boundary")
                        real(path, data)

                    committed = stage == "index.html" or (stage == "manifest.json" and after)
                    with patch.object(workspace, "durable_write", write):
                        if committed:
                            self.assertEqual(ws.share(self.record), self.second)
                            self.assertIn("Committed", ws.warning)
                        else:
                            with self.assertRaises(OSError):
                                ws.share(self.record)
                    self.assertEqual(len(calls), 1)
                    reopened = workspace.Workspace(ws.root)
                    self.assertEqual(reopened.generation != old, committed)
                    self.assertEqual(reopened.selected(), self.second if committed else self.first)
                    self.assertEqual(
                        set(dict(reopened.records())),
                        {self.first, self.second} if committed else {self.first},
                    )
                    self.assertEqual(ws.share(self.record), self.second)
                    self.assertEqual(len(dict(ws.records())), 2)

    def test_unpublished_objects_invisible_to_all_readers(self):
        raw = self.ws.root / "reports" / (self.second + ".json")
        raw.write_text(json.dumps(self.record))
        self.assertEqual(list(dict(self.ws.records())), [self.first])
        self.assertEqual(len(list(review.records([raw.parent]))), 1)
        self.assertNotIn(self.second, self.ws.preview_export())
        session = mcp.Session(self.ws.root, [])
        self.assertEqual(session.search("")["total"], 1)
        for action in (
            lambda: self.ws.load(self.second),
            lambda: session.inspect(self.second),
            lambda: review.read(raw),
        ):
            with self.assertRaises(ValueError):
                action()

    def test_snapshot_and_cross_host_compatibility(self):
        menu = hopper_toolkit.Workspace(self.ws.root)
        session = mcp.Session(self.ws.root, [])
        with session.ws.pin():
            generation = session.ws.generation
            menu.share(self.record)
            self.assertEqual(session.context()["report_id"], self.first)
            self.assertEqual(session.ws.generation, generation)
            with self.assertRaises(ValueError):
                session.inspect(report_id=self.second)
        self.assertEqual(session.context()["report_id"], self.second)
        self.assertNotEqual(session.ws.generation, generation)
        self.ws.save_comparison(self.first, self.second, {"changed": False})
        with self.ws.pin() as state:
            self.assertEqual(len(state["comparisons"]), 1)

    def test_writers_rebase_and_timeout(self):
        code = """from _workspace import Workspace
from tests.phase0.test_baseline import read
import sys
ws=Workspace(sys.argv[1])
print('ready',flush=True)
input()
print(ws.share(read(sys.argv[2])),flush=True)
"""
        with (
            self.ws.writer(),
            self.assertRaisesRegex(ValueError, "busy"),
            local_writer(self.ws.root, self.ws.identity, 0.02),
        ):
            self.fail("overlapping lock")

        def child(name):
            return subprocess.Popen(
                [sys.executable, "-B", "-S", "-c", code, self.ws.root, name],
                cwd=ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )

        with child("plain") as a, child("call") as b:
            for proc in (a, b):
                self.assertEqual(proc.stdout.readline().strip(), "ready")
            for proc in (a, b):
                proc.stdin.write("go\n")
                proc.stdin.flush()
            ids = [p.communicate(timeout=20)[0].strip() for p in (a, b)]
            self.assertEqual((a.returncode, b.returncode), (0, 0))
        self.assertEqual(set(dict(self.ws.records())), {self.first, *ids})
        self.assertIn(self.ws.selected(), ids)

    def test_reselection_signals_the_app_without_creating_history(self):
        manifest = self.ws.root / "manifest.json"
        generation = self.ws.generation
        with manifest.open("rb") as old:
            self.ws.select(self.first)
            self.assertFalse(os.path.samestat(os.fstat(old.fileno()), manifest.stat()))
            self.assertEqual(old.read(), manifest.read_bytes())
            self.assertEqual(self.ws.generation, generation)

    def test_reselection_reconciles_identical_pointer_after_replace(self):
        real = workspace.durable_write

        def late_error(path, data):
            real(path, data)
            if path.name == "manifest.json":
                raise OSError("flush interrupted")

        with (
            patch.object(workspace, "durable_write", side_effect=OSError),
            self.assertRaises(OSError),
        ):
            self.ws.select(self.first)
        with patch.object(workspace, "durable_write", late_error):
            self.ws.select(self.first)
        self.assertIn("Committed", self.ws.warning)
        self.assertEqual(self.ws.selected(), self.first)

    def test_manifest_replaced_during_staging(self):
        manifest = self.ws.root / "manifest.json"
        previous = manifest.read_bytes()
        self.ws.share(self.record)
        real = workspace.durable_write

        def intervene(path, data):
            real(path, data)
            if path.parent.name == "generations":
                real(manifest, previous)

        with (
            patch.object(workspace, "durable_write", intervene),
            self.assertRaisesRegex(ValueError, "changed"),
        ):
            self.ws.share(read("call"))
        self.assertEqual(manifest.read_bytes(), previous)
        self.assertEqual(list(dict(self.ws.records())), [self.first])

    def test_comparison_and_refresh_failures(self):
        self.ws.share(self.record)
        previous = self.ws.generation
        real = workspace.durable_write

        def interrupt(path, data):
            real(path, data)
            if path.parent.name == "comparisons":
                raise OSError("comparison staged")

        with patch.object(workspace, "durable_write", interrupt), self.assertRaises(OSError):
            self.ws.save_comparison(self.first, self.second, {"changed": False})
        self.assertEqual(self.ws.generation, previous)
        with self.ws.pin() as state:
            self.assertEqual(state["comparisons"], {})
        with patch.object(workspace.Workspace, "_write_index", side_effect=OSError):
            req = {"workspace": self.ws.root, "report": self.first}
            result = investigations.execute({**req, "operation": "select"})
            self.assertIn("Committed", result["message"])
            self.assertEqual(self.ws.selected(), self.first)
            result = investigations.execute(
                {**req, "operation": "compare", "other": self.second, "save": True}
            )
            self.assertIn("Committed", result["warning"])
        with self.ws.pin() as state:
            self.assertEqual(len(state["comparisons"]), 1)

    def test_rebuild_derived_views_only(self):
        path = self.ws.root / "index.html"
        previous = path.read_bytes()
        self.ws.share(self.record)
        current = path.read_bytes()
        self.assertIn(self.ws.generation.encode(), current)
        self.assertIn(b"html-default-v1", current)
        investigations.save_note(self.ws, self.first, "private-note-only", "")

        def authoritative():
            return {p: p.read_bytes() for p in self.ws.root.rglob("*") if p.is_file() and p != path}

        before = authoritative()
        for data in (None, previous, current + b"untrusted"):
            if data is None:
                path.unlink()
            else:
                path.write_bytes(data)
            session = mcp.Session(self.ws.root, [])
            self.assertEqual(session.search("private-note-only")["total"], 0)
            self.assertEqual(path.read_bytes() if path.exists() else None, data)
            snapshot = investigations.execute({"operation": "open", "workspace": self.ws.root})
            self.assertEqual(snapshot["generation"], self.ws.generation)
            self.assertEqual(snapshot["disclosure"], "local-v1")
            self.assertEqual(path.read_bytes(), current)
            self.assertEqual(authoritative(), before)

    def test_old_reader_cannot_republish_stale_html(self):
        path = self.ws.root / "index.html"
        with self.ws.pin():
            old = self.ws.generation
            other = workspace.Workspace(self.ws.root)
            other.share(self.record)
            self.ws.refresh_index([], old)
            self.assertNotIn(self.second, self.ws.preview_export())
            self.assertEqual(path.read_text(), other.preview_export())
            self.assertIn(self.second, path.read_text())

    def test_stale_note_preserves_saved_bytes(self):
        investigations.save_note(self.ws, self.first, "original", "")
        with self.assertRaisesRegex(ValueError, "draft"):
            investigations.save_note(self.ws, self.first, "draft", "")
        self.assertEqual((self.ws.root / "notes" / (self.first + ".md")).read_text(), "original")

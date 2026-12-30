"""Copy-only recovery from archived schema-one records and a damaged generation."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _recovery as recovery
import hopper_mcp as mcp
import investigations
from _workspace import Workspace, evidence, image_identity, report_digest
from tests.phase0.test_baseline import ARCHIVE, ROOT, read


def files(root):
    return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.old = base / "old"
        self.new = base / "new"
        self.backup = base / "backup"
        self.restored = base / "restored"
        for name in ("notes", "reports", "evidence", "comparisons"):
            (self.old / name).mkdir(parents=True)
        images = {}
        ids = []
        for name in ("decision-2.2.0", "plain"):
            record = read(name)
            image = record["image"]
            images[image["sha256"]] = image_identity(image)
            rid = report_digest(record)
            ids.append(rid)
            (self.old / "reports" / (rid + ".json")).write_bytes(
                (ARCHIVE / (name + ".json")).read_bytes()
            )
            (self.old / "evidence" / (rid + ".json")).write_text(
                json.dumps({"report_id": rid, "steps": list(evidence(record))})
            )
        self.first, self.second = ids
        (self.old / "manifest.json").write_text(
            json.dumps({"format": "hopper-workspace-1", "images": images})
        )
        (self.old / "selection.json").write_text(json.dumps({"report_id": ids[0]}))
        (self.old / "comparisons" / ("-".join(ids) + ".json")).write_text(
            json.dumps({"report_ids": ids})
        )
        self.note = Path("notes") / (ids[0] + ".md")
        (self.old / self.note).write_bytes(b"private\r\n")
        (self.old / "index.html").write_bytes(b"old index")
        self.before = files(self.old)

    def convert(self):
        return recovery.convert(
            self.old, "migrate", apply=True, backup=self.backup, destination=self.new
        )

    def test_diagnostics_do_not_change_migration(self):
        logs = self.old.parent / "events"
        subprocess.run(
            [
                sys.executable,
                "-B",
                "-S",
                "hrt",
                "--diagnostics",
                logs,
                "workspace",
                "migrate",
                self.old,
                "--apply",
                "--backup",
                self.backup,
                "--destination",
                self.new,
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
        )
        self.assertEqual(files(self.old), self.before)
        self.assertEqual(Workspace(self.new).selected(), self.first)
        self.assertNotIn("operations", json.loads((self.new / "manifest.json").read_bytes()))
        self.assertTrue((logs / "events.jsonl").is_file())

    def test_roundtrip(self):
        legacy = Workspace(self.old)
        self.assertEqual(legacy.load(self.first), read("decision-2.2.0"))
        with self.assertRaisesRegex(ValueError, "read-only"):
            legacy.select(self.second)
        plan = recovery.convert(self.old, "migrate")
        self.assertTrue(plan["healthy"])
        self.assertFalse(self.backup.exists() or self.new.exists())
        self.convert()
        first = files(self.new)
        self.assertTrue(self.convert()["already_converted"])
        self.assertEqual(first, files(self.new))
        after = Workspace(self.new)
        self.assertEqual(after.selected(), self.first)
        self.assertEqual(set(dict(after.records())), {self.first, self.second})
        self.assertEqual((self.new / self.note).read_bytes(), b"private\r\n")
        self.assertEqual(recovery.inspect_workspace(after)[0]["comparisons"], 1)
        self.assertNotIn("private", (self.new / "index.html").read_text())
        self.assertEqual(files(self.old), self.before)
        recovery.restore(self.backup, self.restored)
        self.assertEqual(files(self.restored), self.before)
        (self.new / self.note).write_text("later draft")
        self.convert()
        self.assertEqual((self.new / self.note).read_text(), "later draft")

    def test_interruption_and_reverification(self):
        with (
            patch.object(Workspace, "_publish", side_effect=OSError("interrupted")),
            self.assertRaises(OSError),
        ):
            self.convert()
        self.assertFalse(self.new.exists())
        self.assertEqual(files(self.old), self.before)
        self.assertEqual(files(self.backup / "original"), self.before)
        self.convert()
        (self.backup / "original" / self.note).write_text("tampered")
        with self.assertRaisesRegex(ValueError, "verification"):
            recovery.restore(self.backup, self.restored)
        self.assertFalse(self.restored.exists())

    def test_damage_isolated_and_copy_repaired(self):
        self.convert()
        proof = Path("evidence") / (self.first + ".json")
        (self.new / proof).write_bytes(b"broken")
        app = investigations.execute({"operation": "open", "workspace": self.new})
        self.assertIsNone(app["selected"])
        self.assertIn("damaged", app["warning"])
        session = mcp.Session(self.new, [])
        self.assertEqual(session.search()["total"], 1)
        with self.assertRaises(ValueError):
            session.inspect()
        archive = self.backup.parent / "damaged"
        status = recovery.convert(
            self.new, "repair", apply=True, backup=archive, destination=self.restored
        )
        self.assertEqual(status["damaged_reports"], [self.first])
        self.assertTrue(status["invalid_selection"])
        self.assertEqual((archive / "original" / proof).read_bytes(), b"broken")
        self.assertEqual(list(dict(Workspace(self.restored).records())), [self.second])
        self.assertNotIn(self.first, (self.restored / "index.html").read_text())

    def test_cli_and_invalid_format(self):
        command = [sys.executable, "-B", "-S", "hopper_mcp.py", "workspace"]
        plan = subprocess.check_output([*command, "migrate", self.old, "--dry-run"], cwd=ROOT)
        self.assertTrue(json.loads(plan)["dry_run"])
        (self.old / "selection.json").write_text("broken")
        self.assertTrue(recovery.convert(self.old, "migrate")["invalid_selection"])
        (self.old / "manifest.json").write_text('{"format":"future"}')
        result = subprocess.run(
            [*command, "doctor", self.old], cwd=ROOT, capture_output=True, check=False
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"workspace restore", result.stderr)
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            self.convert()
        self.assertFalse(self.backup.exists())

    def test_unsafe_targets(self):
        with self.assertRaises(ValueError):
            recovery.convert(
                self.old, "migrate", apply=True, backup=self.old / "bad", destination=self.new
            )
        (self.old / "link").symlink_to(self.old / self.note)
        with self.assertRaises(ValueError):
            self.convert()
        self.assertFalse(self.backup.exists())

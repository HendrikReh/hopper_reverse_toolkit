"""The native app and MCP must agree on report identity, evidence and selection."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_mcp as mcp
import hopper_toolkit as h
import investigations as app
from tests.test_decisions import BASE, STATE
from tests.test_dispatch_menu import START, Menu
from tests.test_value_flow import RET, program


class Investigations(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.root = self.folder / "Review '1' case"
        self.binary = self.folder / "State Copy"
        shutil.copyfile(STATE, self.binary)
        self.call("create", binaries=[self.binary])
        self.ws = mcp.Workspace(self.root)
        self.first = self.save(0x14CC)
        self.second = self.save(0x138C, "arm64")

    def save(self, off, arch="arm64e"):
        with h.AnalysisContext(self.binary, arch) as ctx:
            report = h.inspect_site(ctx, BASE + off)[1]
        return self.ws.share(report)

    def call(self, op, **kwargs):
        return app.execute({"operation": op, "workspace": str(self.root), **kwargs})

    def test_resume(self):
        snapshot = self.call("open")
        self.assertEqual(snapshot["selected"], self.second)
        self.assertEqual(len(snapshot["reports"]), 2)
        self.call("select", report=self.first)
        server = mcp.Session(self.root, [])
        self.assertEqual(server.context()["report_id"], self.first)
        with patch.object(h, "inspect_site", side_effect=AssertionError):
            data = self.call("detail", report=self.first)
            self.assertEqual(data["steps"], server.evidence(limit=64)["steps"])
            self.assertEqual(data["findings"], server.inspect()["findings"])
            self.assertIn("x1 = 9", str(data["findings"]))
            self.assertEqual(len(data["steps"]), 33)

    def test_select_does_not_change_reports(self):
        before = {
            p: p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file() and p.name != "selection.json"
        }
        self.call("select", report=self.first)
        self.assertTrue(all(k.read_bytes() == v for k, v in before.items()))

    def test_freshness(self):
        self.assertEqual(
            self.call("verify", binary=self.binary, report=self.first)["status"], "verified"
        )
        self.binary.write_bytes(
            self.binary.read_bytes()[:-1] + bytes([self.binary.read_bytes()[-1] ^ 1])
        )
        self.assertEqual(
            self.call("verify", binary=self.binary, report=self.first)["status"], "stale"
        )
        self.assertEqual(
            self.call("verify", binary=self.binary, report=self.second)["status"], "verified"
        )
        self.assertTrue(self.call("detail", report=self.first)["steps"])

    def test_compare(self):
        self.assertFalse(self.call("compare", report=self.first, other=self.second)["changed"])
        self.assertEqual(list((self.root / "comparisons").iterdir()), [])
        pair = self.call("compare", report=self.first, other=self.second, save=True)
        self.assertTrue(pair["relocated"])
        self.assertEqual(len(list((self.root / "comparisons").iterdir())), 1)
        with self.assertRaises(ValueError):
            self.call("compare", report=self.first, other=self.save(0x1314))

    def test_private_note(self):
        text = "Analyst only <secret> — Δ"
        self.call("note", report=self.first, note=text, previous="")
        self.assertEqual(self.call("detail", report=self.first)["note"], text)
        self.assertEqual(self.call("detail", report=self.second)["note"], "")
        self.assertEqual(mcp.Session(self.root, []).search("secret")["total"], 0)
        self.call("export")
        self.assertNotIn(text, (self.root / "index.html").read_text())
        self.assertNotIn(
            "secret", json.dumps(mcp.Session(self.root, []).inspect(self.first, detail="full"))
        )
        with self.assertRaisesRegex(ValueError, "changed"):
            self.call("note", report=self.first, note="overwrite", previous="")

    def test_note_link(self):
        target = self.folder / "private.txt"
        target.write_text("unchanged")
        (self.root / "notes" / (self.first + ".md")).symlink_to(target)
        with self.assertRaises(ValueError):
            self.call("note", report=self.first, note="update", previous="unchanged")
        self.assertEqual(target.read_text(), "unchanged")

    def test_note_limits(self):
        with self.assertRaises(ValueError):
            self.call("note", report=self.first, note="x" * 65537, previous="")

    def test_tampered(self):
        p = self.root / "reports" / (self.first + ".json")
        d = json.loads(p.read_bytes())
        d["paths"][0]["outputs"]["x0"] = 9
        h.write_json(p, d)
        for act in ("detail", "open", "select", "export"):
            with self.assertRaises(ValueError):
                self.call(act, report=self.first)
        self.assertEqual(self.ws.selected(), self.second)

    def test_traversal(self):
        for act in ("detail", "note", "select", "verify", "compare"):
            with self.assertRaises(ValueError):
                self.call(act, report="../manifest", binary=self.binary, other=self.first)
        self.assertEqual(self.ws.selected(), self.second)

    def test_import(self):
        report = self.ws.load(self.first)
        h.write_json(self.folder / "copy.json", report)
        self.call("import", paths=[self.folder / "copy.json"])
        self.assertEqual(self.ws.selected(), self.first)
        self.assertEqual(len(self.call("open")["reports"]), 2)

    def test_selected_report_and_search(self):
        self.call("select", report=self.first)
        selected = self.call("open")["reports"][0]
        self.assertEqual(selected["id"], self.first)
        for word in ("0x1000014dc", "x1 = 9", "csel"):
            self.assertIn(word, selected["keywords"])

    def test_untrusted_site_never_enters_a_prompt(self):
        report = self.ws.load(self.first)
        report["site"] = "0x1000014cc (untrusted text)"
        self.ws.share(report)
        with self.assertRaisesRegex(ValueError, "address"):
            self.call("open")

    def test_three_examples(self):
        for name, site in [
            ("PreviewUniversal", 0x1090),
            ("DispatchUniversal", 0x1174),
            ("StateUniversal", 0x1314),
        ]:
            binary = STATE.with_name(name)
            folder = self.folder / name
            ws = mcp.initialize(folder, [binary])
            with h.AnalysisContext(binary, "arm64e") as ctx:
                rid = ws.share(h.inspect_site(ctx, BASE + site)[1])
            request = {"workspace": str(folder), "report": rid}
            steps = app.execute({**request, "operation": "detail"})["steps"]
            self.assertEqual(steps[0]["address"], hex(BASE + site))
            status = app.execute({**request, "operation": "verify", "binary": binary})
            self.assertEqual(status["status"], "verified", status)

    def test_protocol(self):
        for args in [
            {"operation": "detail", "report": self.first},
            {"operation": "open"},
            {"operation": "unknown"},
        ]:
            p = subprocess.run(
                [sys.executable, "-I", "-S", "-B", app.__file__],
                input=json.dumps({**args, "workspace": str(self.root)}),
                capture_output=True,
                check=True,
                text=True,
                cwd=self.folder,
            )
            response = json.loads(p.stdout)
            self.assertEqual("error" in response, args["operation"] == "unknown")
            self.assertFalse(p.stderr)

    def test_hopper_handoff(self):
        sample = self.folder / "tiny"
        menu = Menu(
            sample,
            program([0xD2800060, 0xF100041F, 0x9A9FC000, RET]),
            START + 4,
            ["More…", "Ask About This…", "Close"],
        )
        root = self.folder / "Tiny Hopper"
        mcp.initialize(root, [sample])
        menu.output = root / "manifest.json"
        with patch.object(h, "Document", menu), patch.object(h, "open_investigations") as launch:
            h.run_in_hopper()
        launch.assert_called_once_with(menu.output)
        self.assertTrue(mcp.Workspace(root).selected())

    def test_no_application_required(self):
        with patch.object(h.subprocess, "run", side_effect=OSError):
            self.assertFalse(h.open_investigations(self.root / "manifest.json"))

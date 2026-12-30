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
            default = server.inspect()
            self.assertIn("strings", default["omitted"])
            self.assertNotIn("--rush", json.dumps(default["findings"]))
            permitted = mcp.Session(self.root, [], grants={"strings"})
            self.assertEqual(data["findings"], permitted.inspect()["findings"])
            self.assertIn("x1 = 9", str(data["findings"]))
            self.assertEqual(len(data["steps"]), 33)

    def test_select_does_not_change_reports(self):
        before = {
            p: p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file() and p.name not in ("manifest.json", "index.html")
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

    def test_rows_are_distinguishable(self):
        stores = [self.save(0xF30), self.save(0xF38)]
        rows = {row["id"]: row for row in self.call("open")["reports"]}
        self.assertEqual({rows[r]["title"] for r in stores}, {"str"})
        self.assertEqual(
            [rows[r]["headline"] for r in stores],
            [
                "str 8 bytes per register at [x22, +888]",
                "str 8 bytes per register at [x23, +896]",
            ],
        )
        self.assertEqual([rows[r]["preview"] for r in stores], ["x0 = 2 or 7", "x1 = 3 or 9"])
        # Pairs from one path stay together. (2, 9) must never be suggested.
        self.assertEqual(rows[self.first]["preview"], "(x0, x1) = (2, 3) or (7, 9)")

    def test_readable_differences(self):
        stores = [self.save(0xF30), self.save(0xF38)]
        delta = self.call("compare", report=stores[0], other=stores[1], save=True)
        self.assertTrue(delta["same_slice"])
        self.assertEqual(
            [row["title"] for row in delta["removed"]], ["x0 = 2", "x0 = 7", "Instruction str"]
        )
        self.assertIn("When bit 0 = 1", delta["added"][1]["details"][0])
        self.assertIn("Status: candidate", delta["shared"])
        self.assertNotIn("{", str([row["details"] for row in delta["added"]]))
        # The saved file keeps the exact observations, not the display text.
        saved = json.loads(next((self.root / "comparisons").iterdir()).read_bytes())
        self.assertEqual(saved["removed"][0]["outputs"], {"x0": 2})

    def test_identical_wording_never_hides_a_difference(self):
        delta = {"removed": [{"outputs": {"x0": 1}, "value": None}], "added": [{"outputs": {"x0": 1}}]}
        shown = app.differences(delta)
        self.assertEqual(shown["removed"][0]["title"], shown["added"][0]["title"])
        self.assertNotEqual(shown["removed"][0]["details"], shown["added"][0]["details"])

    def test_every_compared_value_is_shown(self):
        row = {
            "guards": [[["bl <address> | mov x1, x0"], 0, 1]],
            "outputs": {"x0": 41},
            "outcome": True,
            "calculation": {"op": "add", "args": ["x9", 42]},
            "fields": [["Courier", "fee", 16, 8, 43]],
            "assumptions": ["May alias"],
            "future_key": 44,
        }
        shown = app.describe(row)
        text = shown["title"] + str(shown["details"])
        for value in ("41", "42", "43", "44", "True", "Courier.fee", "May alias", "mov x1, x0"):
            self.assertIn(value, text)
        nested = app.describe({"callee": {"unresolved": "Unknown target"}})
        self.assertEqual(nested["title"], "In the called function: Unresolved: Unknown target")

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

    def test_damaged_selected_note(self):
        path = self.root / "notes" / (self.second + ".md")
        for raw in (bytes(65537), bytes([255])):
            path.write_bytes(raw)
            self.assertEqual(self.call("open")["selected"], self.second)
            detail = self.call("detail", report=self.second)
            self.assertIn("UTF-8", detail["noteWarning"])
            self.assertTrue(detail["steps"])
            self.assertNotIn("noteWarning", self.call("detail", report=self.first))
            with self.assertRaises(ValueError):
                self.call("note", report=self.second, note="overwrite", previous="")
            self.assertEqual(path.read_bytes(), raw)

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
        snapshot = self.call("open")
        self.assertIn("damaged", snapshot["warning"])
        self.assertEqual([row["id"] for row in snapshot["reports"]], [self.second])
        for act in ("detail", "select", "export"):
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
        with self.assertRaisesRegex(ValueError, "address"):
            self.ws.share(report)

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

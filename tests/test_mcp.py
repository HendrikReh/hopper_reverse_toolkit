"""Exercise the same reports through Hopper, the local workspace and MCP."""

import asyncio
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_mcp as server
import hopper_toolkit as h
from tests.test_decisions import BASE, STATE
from tests.test_dispatch_menu import START, Menu
from tests.test_value_flow import RET, program

PREVIEW = STATE.with_name("PreviewUniversal")
DISPATCH = STATE.with_name("DispatchUniversal")
IMAGES = [STATE, PREVIEW, DISPATCH]
CASES = [
    (STATE, "decision", 0x138C, 0x14CC),
    (STATE, "decision", 0x1330, 0x1464),
    (STATE, "decision", 0x1320, 0x1454),
    (STATE, "memory", 0x1214, 0x1314),
    (STATE, "memory", 0x158C, 0x16D4),
    (STATE, "memory", 0x12B8, 0x13D8),
    (STATE, "call", 0x1120, 0x11F8),
    (STATE, "call", 0x1304, 0x1438),
    (STATE, "call", 0x1380, 0x14C0),
    (STATE, "call", 0xE48, 0xEF8),
    (STATE, "call", 0xE78, 0xF28),
    (STATE, "function", 0x138C, 0x14CC),
    (STATE, "value", 0x138C, 0x14CC),
    (PREVIEW, "call", 0xFB8, 0x1090),
    (DISPATCH, "call", 0x1408, 0x1504),
    (DISPATCH, "call", 0x10C4, 0x1174),
]


class Parity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name) / "case"
        server.initialize(cls.root, IMAGES)
        # Full parity includes recovered command-line string labels. Exercise
        # that capability explicitly and test default withholding independently.
        cls.session = server.Session(cls.root, IMAGES, grants={"strings"})

    def test_follow_dispatch_stops_after_overwrite(self):
        session = server.Session(self.root, IMAGES)
        for arch, off in (("arm64", 0x10C4), ("arm64e", 0x1174)):
            key = h.select_image(DISPATCH, arch)[0]["sha256"]
            result = session.uses(hex(BASE + off), key)
            self.assertEqual([step["kind"] for step in result["across_calls"]], ["store"])
            self.assertEqual(result["across_calls"][0]["address"], hex(BASE + off + 8))
            self.assertNotIn("Possible call argument", str(result["findings"]))

    def test_follow_pair(self):
        session = server.Session(self.root, IMAGES)
        image = h.select_image(STATE, "arm64e")[0]
        result = session.uses("0x1000014c0", image["sha256"])
        self.assertEqual(
            [step["kind"] for step in result["across_calls"]],
            ["comparison", "selection", "selection", "return", "caller", "store"],
        )
        self.assertEqual(result["across_calls"][1]["bytes"], "0x20c1889a")
        rid = result["report_id"]
        store = result["findings"][-1]
        evidence = session.evidence(rid, offset=store["refs"][0] - 1, limit=1)["steps"][0]
        self.assertEqual(evidence["address"], "0x100000f30")
        self.assertEqual(session.verify(rid)["status"], "verified")

    def test_no_sdk(self):
        import subprocess

        cmd = [sys.executable, "-B", "-S", "hopper_mcp.py", "index", str(self.root)]
        p = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("index.html", p.stdout)

    def check_case(self, path, kind, arch, off, aspect):
        address = BASE + off
        reg = "x0" if kind == "value" else None
        with h.AnalysisContext(path, arch) as ctx:
            expected = h.inspect_site(ctx, address, kind, register=reg)[1]
        args = {"address": hex(address), "image_id": expected["image"]["sha256"], "register": reg}
        result = self.session.analyze(
            kind, **args, detail="full" if aspect == "full" else "summary"
        )
        self.assertEqual(result["site"], hex(address))
        rid = result["report_id"]
        if aspect == "full":
            self.assertEqual(result["report"], expected)
        if aspect == "summary":
            self.assertNotIn("report", result)
            self.assertTrue(result["findings"])
            self.assertLess(len(json.dumps(result)), 10000)
            self.assertTrue(
                all(
                    f["status"] in ("unknown", "candidate", "confirmed", "inferred")
                    for f in result["findings"]
                )
            )
        if aspect == "proof":
            evidence = self.session.evidence(rid, limit=3)
            self.assertTrue(0 < len(evidence["steps"]) <= 3)
            for s in evidence["steps"]:
                self.assertRegex(s["bytes"], r"^0x[0-9a-f]+$")
                self.assertRegex(s["address"], r"^0x[0-9a-f]+$")
            self.assertTrue(result["findings"][0]["refs"])
        if aspect == "verify":
            self.assertEqual(self.session.verify(rid)["status"], "verified")


for path, kind, plain, signed in CASES:
    for arch, offset in (("arm64", plain), ("arm64e", signed)):
        for aspect in ("full", "summary", "proof", "verify"):
            setattr(
                Parity,
                f"test_{path.name}_{kind}_{arch}_{offset:x}_{aspect}",
                lambda self, p=path, k=kind, a=arch, o=offset, x=aspect: self.check_case(
                    p, k, a, o, x
                ),
            )


class Workspace(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.root = self.folder / "review"
        self.binary = self.folder / "local"
        shutil.copyfile(STATE, self.binary)
        self.ws = server.initialize(self.root, [self.binary])
        self.session = server.Session(self.root, [self.binary])
        self.rid = self.save(0x14CC)

    def save(self, off, arch="arm64e"):
        with h.AnalysisContext(self.binary, arch) as ctx:
            report = h.inspect_site(ctx, BASE + off)[1]
        return self.ws.share(report)

    def test_summary_cites_joint_outputs(self):
        view = self.session.inspect(detail="evidence")
        refs = {s["ref"]: s["address"] for s in view["steps"]}
        for f in view["findings"]:
            if "outputs" in f:
                self.assertTrue(
                    {"0x1000014cc", "0x1000014d0", "0x1000014dc"}
                    <= {refs.get(r) for r in f["refs"]}
                )

    def test_bad_image_on_resume(self):
        context = self.session.context()
        path = self.root / "reports" / (self.rid + ".json")
        self.session.analyze("decision")
        path.write_text("{}")
        with self.assertRaises(ValueError):
            self.session.inspect(report_id=context["report_id"])

    def test_notes_and_html_escape(self):
        with h.AnalysisContext(self.binary, "arm64e") as ctx:
            report = h.inspect_site(ctx, BASE + 0x14CC)[1]
        report["warnings"].append("<script>bad()</script>")
        self.ws.share(report)
        html = (self.root / "index.html").read_text()
        self.assertIn("&lt;script&gt;bad()", html)
        self.assertNotIn("<script>bad()", html)
        with self.assertRaises(ValueError):
            self.session.verify()

    def test_wrong_kind(self):
        with self.assertRaises(ValueError):
            self.session.compare(self.rid, self.save(0x13E8))

    def test_empty_manifest(self):
        new = self.folder / "empty"
        server.initialize(new, [STATE])
        session = server.Session(new, [STATE])
        self.assertNotIn("report_id", session.context())
        with self.assertRaises(ValueError):
            session.inspect()

    def test_no_mutations(self):
        def contents():
            return {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}

        before = contents()
        self.session.verify()
        self.session.analyze("decision")
        self.session.search("")
        self.session.compare(self.rid, self.rid)
        self.assertEqual(contents(), before)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "Install requirements-mcp.txt")
    def test_cancel(self):
        import threading

        from mcp import Client

        started, release = threading.Event(), threading.Event()

        def delayed(*args):
            started.set()
            release.wait(3)
            return {"status": "interrupted"}

        async def run():
            async with Client(server.build_server(self.session), read_timeout_seconds=5) as client:
                task = asyncio.create_task(client.call_tool("hrt_verify"))
                try:
                    self.assertTrue(await asyncio.to_thread(started.wait, 2))
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                finally:
                    release.set()
                result = await client.call_tool("hrt_get_context")
                self.assertEqual(result.structured_content["report_id"], self.rid)

        with patch.object(self.session, "verify", delayed):
            asyncio.run(run())

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "Install requirements-mcp.txt")
    def test_probe(self):
        import subprocess

        cmd = [
            sys.executable,
            "-B",
            "hopper_mcp.py",
            "probe",
            str(self.root),
            "--binary",
            str(self.binary),
        ]
        p = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("verified", p.stdout)
        self.assertIn("x0 = 7, x1 = 9", p.stdout)

    def test_legacy_decision(self):
        with h.AnalysisContext(self.binary, "arm64e") as ctx:
            d = h.inspect_site(ctx, BASE + 0x1454)[1]
        d.pop("representation")
        d["version"] = "2.0.0"
        d["evidence"] = h._unique_steps(
            d["inputs"], d["effects"], *(p["evidence"] for p in d["paths"])
        )
        self.assertEqual(self.session.verify(self.ws.share(d))["status"], "verified")

    def test_investigation_includes_destination(self):
        with h.AnalysisContext(self.binary, "arm64e") as ctx:
            call = h.inspect_site(ctx, BASE + 0x11F8)[1]
            candidate = call["dispatch"]["candidates"][0]
            dest = h.function_report(ctx, int(candidate["implementation"], 16))
            envelope = h.make_investigation(call, candidate, dest)
        rid = self.ws.share(envelope)
        self.assertEqual(self.session.inspect(report_id=rid, detail="full")["report"], envelope)
        self.assertEqual(self.session.verify(rid)["status"], "verified")
        envelope["destination"]["summary"] = "tampered"
        with self.assertRaises(ValueError):
            self.session.verify(self.ws.share(envelope))

    def test_reject_incomplete(self):
        report = self.ws.load(self.rid)
        report["analysis_state"] = "incomplete"
        with self.assertRaises(ValueError):
            self.ws.share(report)

    def test_selection_updates(self):
        self.assertEqual(self.session.context()["report_id"], self.rid)
        rid = self.save(0x1314)
        self.assertEqual(self.session.context()["report_id"], rid)
        self.assertEqual(self.session.inspect(report_id=self.rid)["site"], "0x1000014cc")
        self.assertEqual(self.session.search("surcharge")["matches"][0]["report_id"], rid)
        self.assertIn("surcharge", (self.root / "index.html").read_text())

    def test_reuse(self):
        self.assertEqual(self.rid, self.save(0x14CC))
        self.assertEqual(len(self.session.search("")["matches"]), 1)

    def test_offline(self):
        session = server.Session(self.root, [])
        with patch.object(h, "inspect_site", side_effect=AssertionError):
            self.assertTrue(session.evidence(self.rid)["steps"])
            self.assertEqual(session.inspect()["verification"], "saved")
        with self.assertRaises(ValueError):
            session.verify(self.rid)

    def test_no_notes_or_paths(self):
        (self.root / "notes" / "secret.md").write_text("private analyst note")
        payload = json.dumps(
            [self.session.search(""), self.session.context(), self.session.inspect(detail="full")]
        )
        self.assertNotIn("private analyst note", payload)
        self.assertNotIn(str(self.folder), payload)
        self.assertNotIn(str(self.binary), (self.root / "manifest.json").read_text())

    def test_compare(self):
        second = self.save(0x138C, "arm64")
        result = self.session.compare(self.rid, second)
        self.assertFalse(result["changed"])
        self.assertTrue(result["relocated"])

    def test_evidence_pages(self):
        part = self.session.evidence(self.rid, limit=1)
        self.assertEqual(part["next_offset"], 1)
        self.assertNotEqual(
            part["steps"], self.session.evidence(self.rid, offset=1, limit=1)["steps"]
        )

    def test_decision(self):
        result = self.session.inspect(detail="evidence")
        self.assertEqual(
            [f["outputs"] for f in result["findings"] if "outputs" in f],
            [{"x0": 2, "x1": 3}, {"x0": 7, "x1": 9}],
        )
        self.assertIn("steps", result)
        self.assertTrue(result["limitations"])

    def test_invalid_page(self):
        for limit in (0, -1, 1000, True):
            with self.assertRaises(ValueError):
                self.session.evidence(self.rid, limit=limit)

    def test_refuse_new_image(self):
        with self.assertRaises(ValueError):
            server.Session(self.root, [DISPATCH])

    def test_stale(self):
        data = self.binary.read_bytes()
        self.binary.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaises(ValueError):
            self.session.inspect()

    def test_bad_selection(self):
        h.write_json(self.root / "selection.json", {"report_id": "../local"})
        self.assertEqual(self.session.context()["report_id"], self.rid)
        with self.assertRaises(ValueError):
            self.ws.select("../local")
        h.write_json(self.root / "manifest.json", {"format": "hopper-workspace-2", "generation": "../local"})
        with self.assertRaises(ValueError):
            self.session.context()

    def test_same_report_tampering(self):
        f = self.root / "reports" / (self.rid + ".json")
        d = json.loads(f.read_text())
        d["paths"][0]["outputs"]["x1"] = 9
        h.write_json(f, d)
        with self.assertRaises(ValueError):
            self.session.inspect()

    def test_duplicate_keys(self):
        f = self.root / "manifest.json"
        f.write_text('{"report_id": "bad", "report_id": "' + self.rid + '"}')
        with self.assertRaises(ValueError):
            self.session.context()

    def test_linked_directory(self):
        reports = self.root / "reports"
        reports.rename(self.folder / "moved")
        reports.symlink_to(self.folder / "moved")
        with self.assertRaises(ValueError):
            self.session.inspect()

    def test_linked_report(self):
        path = self.root / "reports" / (self.rid + ".json")
        path.rename(self.folder / "moved")
        path.symlink_to(self.folder / "moved")
        with self.assertRaises(ValueError):
            self.session.inspect()

    def test_menu(self):
        menu = Menu(
            self.folder / "small",
            program([0xD2800060, 0xF100041F, 0x9A9FC000, RET]),
            START + 4,
            ["More…", "Ask About This…", "Close"],
        )
        root = self.folder / "small-case"
        server.initialize(root, [self.folder / "small"])
        menu.output = root / "manifest.json"
        with patch.object(h, "Document", menu), patch.object(h, "open_investigations"):
            h.run_in_hopper()
        session = server.Session(root, [self.folder / "small"])
        self.assertEqual(session.context()["site"], hex(START + 4))
        self.assertEqual(session.verify()["status"], "verified")
        self.assertFalse(menu.visited)

    def test_outside(self):
        for key in ("../local", "/etc/passwd", "", self.rid + "/x", "a" * 64):
            with self.assertRaises(ValueError):
                self.session.inspect(report_id=key)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "Install requirements-mcp.txt")
    def test_stdio(self):
        from mcp import Client, StdioServerParameters

        async def run():
            params = StdioServerParameters(
                command=sys.executable,
                args=["-B", "hopper_mcp.py", "serve", str(self.root), "--binary", str(self.binary)],
            )
            async with Client(params, read_timeout_seconds=20) as client:
                tools = (await client.list_tools()).tools
                self.assertEqual(len(tools), 12)
                self.assertTrue(
                    all(
                        t.annotations.read_only_hint
                        and t.output_schema
                        and t.name.startswith("hrt_")
                        for t in tools
                    )
                )
                for name, args in [
                    ("get_context", {}),
                    ("inspect", {}),
                    ("explain_call", {"address": "0x100001438"}),
                    ("explain_function", {}),
                    ("explain_decision", {}),
                    ("explain_value", {"register": "x0"}),
                    ("explain_memory", {"address": "0x100001314"}),
                    ("follow_uses", {"address": "0x1000014c0"}),
                    ("search", {}),
                    ("get_evidence", {}),
                    ("compare", {"before": self.rid, "after": self.rid}),
                    ("verify", {}),
                ]:
                    result = await client.call_tool("hrt_" + name, args)
                    self.assertFalse(result.is_error, (name, result.content))
                    self.assertTrue(result.structured_content)
                for args in (
                    {"address": "../test"},
                    {"report_id": "../test"},
                    {"detail": "raw"},
                    {"path": "/tmp/secret"},
                ):
                    result = await client.call_tool("hrt_inspect", args)
                    self.assertTrue(result.is_error, args)
                    self.assertNotIn(str(self.folder), str(result.content))

        asyncio.run(run())

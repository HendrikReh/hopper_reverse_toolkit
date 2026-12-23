"""Run with python3 -B path/to/test_macos_release.py. No Apple account required."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import build_app
import macos_release as mac


class SourceInfoTests(unittest.TestCase):
    def test_commit_and_local_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", root, "-c", "user.name=T", "-c", "user.email=t@example.com",
                     "-c", "commit.gpgsign=false", *args], text=True).strip()

            self.assertEqual(build_app.source_info(root), {})
            git("init", "-q")
            self.assertEqual(build_app.source_info(root), {})
            (root / "a").write_text("1")
            git("add", "a")
            git("commit", "-q", "-m", "First")
            info = build_app.source_info(root)
            self.assertEqual(info["SourceCommit"], git("rev-parse", "HEAD"))
            self.assertRegex(info["SourceCommitDate"], r"^\d{4}-\d\d-\d\d$")
            self.assertIs(info["SourceModified"], False)
            (root / "new.swift").write_text("2")
            self.assertIs(build_app.source_info(root)["SourceModified"], True)
            nested = root / "archive"
            nested.mkdir()
            self.assertEqual(build_app.source_info(nested), {})


class MacReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = self.root / "Test App.app"
        self.zip = self.root / "Test App.zip"
        self.team = "AB12345678"
        self.calls = []
        self.cert = '  1) ' + 'A' * 40 + ' "Developer ID Application: Example (' + self.team + ')"'
        self.reply = '{"id":"test","status":"Accepted"}'
        for p in (patch.dict(os.environ, {}, clear=True), patch.object(mac, "TEAM_FILE", self.root / "team"),
                  patch.object(mac, "run", self.run_tool),
                  patch.object(subprocess, "check_output", self.output)):
            p.start()
            self.addCleanup(p.stop)

    def run_tool(self, *args):
        self.calls.append(args)
        if args[:2] == ("ditto", "-c"):
            args[-1].write_bytes(b"zip")

    def output(self, args, **kwargs):
        self.calls.append(tuple(args))
        if args[0] == "security":
            return self.cert
        self.assertEqual(args[:3], ["xcrun", "notarytool", "submit"])
        self.assertIn("--wait", args)
        return self.reply

    def test_unconfigured_never_contacts_apple(self):
        mac.app_zip(self.app, self.zip, mac.team_id())
        self.assertFalse(any(c[0] in ("security", "xcrun") for c in self.calls))

    def test_release_requires_configured_mac(self):
        with self.assertRaises(SystemExit):
            mac.release_team()
        mac.TEAM_FILE.write_text(self.team)
        self.assertEqual(mac.release_team(), self.team)
        os.environ["GITHUB_ACTIONS"] = "true"
        with self.assertRaises(SystemExit):
            mac.release_team()

    def test_shared_local_team_and_invalid_config(self):
        mac.TEAM_FILE.write_text(self.team + "\n")
        self.assertEqual(mac.team_id(), self.team)
        for value in ("", "wrong"):
            mac.TEAM_FILE.write_text(value)
            with self.assertRaises(SystemExit):
                mac.team_id()

    def test_sign_submit_staple_repack_assess(self):
        mac.app_zip(self.app, self.zip, self.team, ["Contents/Helpers/tool"])
        signs = [c for c in self.calls if "--sign" in c]
        self.assertEqual([c[-1] for c in signs], [self.app / "Contents/Helpers/tool", self.app])
        for call in signs:
            self.assertIn("--timestamp", call)
            self.assertIn("runtime", call)
            self.assertNotIn("--deep", call)
        order = [c[2] if c[0] == "xcrun" else c[1] for c in self.calls
                 if c[0] in ("ditto", "xcrun", "spctl")]
        self.assertEqual(order, ["-c", "submit", "staple", "-c", "-x", "validate", "--assess"])
        self.assertNotEqual(self.calls[-1][-1], self.app)

    def test_no_fallback_on_missing_or_ambiguous_identity(self):
        for self.cert in (self.cert + "\n" + self.cert, ""):
            with self.assertRaises(SystemExit):
                mac.app_zip(self.app, self.zip, self.team)
        self.assertFalse(self.zip.exists())

    def test_rejection_and_failed_assessment_do_not_publish(self):
        self.zip.write_bytes(b"previous")
        self.reply = '{"status":"Invalid"}'
        with self.assertRaises(SystemExit):
            mac.app_zip(self.app, self.zip, self.team)
        self.assertFalse(any("staple" in c for c in self.calls))
        self.reply = '{"status":"Accepted"}'
        with patch.object(mac, "verify", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                mac.app_zip(self.app, self.zip, self.team)
        self.assertEqual(self.zip.read_bytes(), b"previous")


if __name__ == "__main__":
    unittest.main()

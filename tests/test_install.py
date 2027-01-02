"""Exercise an isolated Scripts folder. Never install to the user's home."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class InstallationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "Scripts"
        self.script = Path(__file__).resolve().parents[1] / "tools" / "install_hopper.py"

    def run_tool(self, *args, ok=True):
        self.assertTrue(self.script.exists())
        p = subprocess.run(
            [sys.executable, str(self.script), "--directory", str(self.folder), *args],
            cwd=self.root,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(p.returncode == 0, ok, p.stdout + p.stderr)
        return p.stdout

    def test_check_install_upgrade(self):
        self.run_tool("--check", ok=False)
        self.assertFalse(self.folder.exists())
        self.run_tool()
        self.assertEqual(len(list(self.folder.glob("*.py"))), 11)
        self.assertTrue((self.folder / "Hopper Toolkit.py").is_file())
        self.assertTrue((self.folder / "Explain This Memory.py").exists())
        self.assertTrue((self.folder / "Audit Privacy Imports.py").exists())
        self.run_tool("--check")
        installed = self.folder / "Explain This Value.py"
        original = installed.read_bytes()
        installed.write_bytes(b"edited")
        self.run_tool("--check", ok=False)
        self.run_tool(ok=False)
        self.assertEqual(installed.read_bytes(), b"edited")
        self.run_tool("--upgrade")
        self.assertEqual(installed.read_bytes(), original)
        self.assertEqual(
            [p.read_bytes() for p in self.root.rglob("Explain This Value.py") if p != installed],
            [b"edited"],
        )
        self.run_tool("--check")

    def test_symlink_is_refused_before_any_installs(self):
        self.folder.mkdir()
        target = self.root / "local.py"
        target.write_bytes(b"local copy")
        link = self.folder / "Export Rust Analysis.py"
        link.symlink_to(target)
        self.run_tool("--upgrade", ok=False)
        self.assertEqual(list(self.folder.iterdir()), [link])
        self.assertEqual(target.read_bytes(), b"local copy")

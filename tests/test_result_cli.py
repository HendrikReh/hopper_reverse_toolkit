"""CLI and script entry points must agree about candidate results and evidence."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.test_value_flow import RET, SITE, program


class ResultCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.binary = Path(temp.name) / "Fixture"
        self.binary.write_bytes(
            program([0xD2800060, 0x94000003, 0x91000400, RET, 0x91000800, RET], (0, 4))
        )
        self.saved = self.binary.with_suffix(".json")
        self.site = hex(SITE + 4)

    def cli(self, *args, ok=True, script="call"):
        path = Path(__file__).parents[1] / f"hopper_explain_{script}.py"
        r = subprocess.run(
            [sys.executable, "-B", path, self.binary, *args],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0 if ok else 2, r.stderr)
        return r.stdout

    def test_roundtrip(self):
        self.cli(self.site, "--save-investigation", self.saved)
        self.assertIn("6 [candidate]", self.cli("--open-investigation", self.saved))

    def test_compare(self):
        self.assertIn(
            "No shared condition", self.cli(self.site, "--compare-paths", "--out-json", self.saved)
        )
        self.assertEqual(json.loads(self.saved.read_text())["comparison"], [])
        self.assertIn("6 [candidate]", self.cli("--open-investigation", self.saved))

    def test_uses(self):
        self.assertIn("Forward uses", self.cli(self.site, "--follow-uses"))
        self.assertIn(
            "Forward uses", self.cli(self.site, "x0", "--after", "--follow-uses", script="value")
        )

    def test_review(self):
        self.cli(self.site, "--result-proposal", self.saved)
        self.assertIn(
            "Possible", json.loads(self.saved.read_text())["inline_comments"][0]["comment"]
        )

    def test_input_aliases(self):
        self.cli(self.site, "--save-investigation", self.saved)
        original = self.saved.read_bytes()
        self.cli("--open-investigation", self.saved, "--out-json", self.saved, ok=False)
        self.cli("--open-investigation", self.saved, self.site, ok=False)
        self.assertEqual(self.saved.read_bytes(), original)

    def test_incomplete(self):
        self.cli(ok=False)
        self.cli("--strings", "--follow-uses", script="value", ok=False)

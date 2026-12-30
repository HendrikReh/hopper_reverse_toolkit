"""Cross-check the source contract with both generated consumers."""

import json
import os
import subprocess
import sys
import unittest

import _workspace
import hopper_toolkit
from tests.phase0.test_baseline import ARCHIVE, ROOT


class Identity(unittest.TestCase):
    def test_import_core_without_site_packages(self):
        subprocess.run(
            [
                sys.executable,
                "-B",
                "-S",
                "-c",
                "from hopper_core.reports import checked_id, report_digest; checked_id(report_digest({}))",
            ],
            cwd=ROOT / "src",
            env={**os.environ, "PYTHONPATH": ""},
            check=True,
        )

    def test_reference_identities(self):
        from src.hopper_core import reports

        for name, expected in json.loads((ARCHIVE / "expected.json").read_bytes()).items():
            record = json.loads((ARCHIVE / name).read_bytes())
            for module in (reports, _workspace, hopper_toolkit):
                with self.subTest(name=name, module=module.__name__):
                    self.assertEqual(
                        module.checked_id(module.report_digest(record)), expected["id"]
                    )

    def test_reject_invalid_ids(self):
        from src.hopper_core.reports import checked_id

        for value in (None, 42, "a" * 63, "a" * 65, "A" * 64, "x" * 64):
            with self.subTest(value=value), self.assertRaises(ValueError):
                checked_id(value)

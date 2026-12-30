"""Local release boundary tests. No signing identity or Apple service required."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.engineering import inventory as package


class Inventory(unittest.TestCase):
    def test_revision_and_platform(self):
        info = {
            "SourceCommit": "a" * 40,
            "SourceModified": False,
            "CFBundleShortVersionString": package.VERSION,
            "CFBundleVersion": package.VERSION,
            "CFBundleIdentifier": "com.hendrikreh.HopperInvestigations",
            "CFBundleExecutable": package.build_app.PRODUCT,
            "LSMinimumSystemVersion": "14.0",
        }
        package.validate_info(info, "a" * 40)
        for key, value in (
            ("SourceCommit", "b" * 40),
            ("SourceModified", True),
            ("LSMinimumSystemVersion", "15.0"),
            ("CFBundleVersion", "0"),
        ):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                package.validate_info({**info, key: value}, "a" * 40)

    def test_artifacts(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            for name in package.ARTIFACTS:
                (path / name).write_bytes(b"fixture")
            manifest = {
                "commit": "a" * 40,
                "toolkit": package.VERSION,
                "artifacts": {name: package.sha(path / name) for name in package.ARTIFACTS},
            }
            (path / package.MANIFEST).write_bytes(package.encode(manifest))
            (path / package.SUMS).write_text(package.checksums(path))
            package.validate_files(path, manifest, "a" * 40)
            with self.assertRaisesRegex(ValueError, "Mixed"):
                package.validate_files(path, manifest, "b" * 40)
            (path / package.SOURCE).write_bytes(b"altered")
            with self.assertRaisesRegex(ValueError, "Changed artifact"):
                package.validate_files(path, manifest, "a" * 40)

    def test_extracted_scripts(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "scripts.zip"
            copy = Path(temp) / "copy.zip"
            scripts = package.scripts(package.ROOT)
            package.archive(archive, scripts)
            package.archive(copy, scripts)
            package.contents(archive, scripts)
            self.assertEqual(copy.read_bytes(), archive.read_bytes())
            altered = {**scripts, "Hopper Toolkit.py": b"changed"}
            package.archive(copy, altered)
            with self.assertRaisesRegex(ValueError, "Changed archive member"):
                package.contents(copy, scripts)

    def test_release_requires_distribution_checks(self):
        mac = package.build_app.macos_release
        with (
            patch.object(mac, "release_team", return_value="TEST"),
            patch.object(mac, "verify", side_effect=ValueError("ticket")) as verify,
            self.assertRaisesRegex(ValueError, "ticket"),
        ):
            package.verify_distribution(Path("Example.app"))
        verify.assert_called_once_with(Path("Example.app"), "TEST")

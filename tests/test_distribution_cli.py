"""Compare the isolated command-line artifact with the shared reference corpus."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import hopper_toolkit
from src.hopper_core.codec import read_report
from tests.test_mcp import BASE, CASES
from tools.sync_hopper import build


@unittest.skipUnless(shutil.which("xcrun"), "Apple tools required for linked image analysis")
class DistributionParity(unittest.TestCase):
    def test_isolated_toolkit(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            script = root / "hopper_toolkit.py"
            script.write_bytes(build()[script.name].encode())
            for path, kind, plain, signed in CASES:
                for arch, offset in (("arm64", plain), ("arm64e", signed)):
                    with self.subTest(file=path.name, kind=kind, arch=arch, offset=offset):
                        address = BASE + offset
                        out = root / f"{path.name}-{arch}-{kind}-{offset}.json"
                        command = [
                            sys.executable,
                            "-I",
                            "-B",
                            "-S",
                            str(script),
                            str(path),
                            hex(address),
                            "--arch",
                            arch,
                            "--kind",
                            kind,
                            "--out-json",
                            str(out),
                        ]
                        register = "x0" if kind == "value" else None
                        if register:
                            command.extend(["--register", register])
                        subprocess.run(command, cwd=root, check=True, stdout=subprocess.DEVNULL)
                        with hopper_toolkit.AnalysisContext(path, arch) as ctx:
                            report = hopper_toolkit.inspect_site(
                                ctx, address, kind, register=register
                            )[1]
                        self.assertEqual(read_report(out).record(), report)

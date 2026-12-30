"""Exercise independent observations, seeded errors and adapter equivalence."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tests.phase0.test_baseline import ROOT, STATE, app, mcp, read
from tools.engineering.oracle import check_state, matrix


def cli(seed):
    return json.loads(
        subprocess.check_output(
            [
                sys.executable,
                "-B",
                ROOT / "hrt",
                "explain",
                "decision",
                STATE,
                "0x1000014cc",
                "--arch",
                "arm64e",
                "--format",
                "json",
            ],
            env={**os.environ, "PYTHONHASHSEED": str(seed)},
            timeout=60,
        )
    )


class Oracle(unittest.TestCase):
    def test_constraints(self):
        for name in ("plain", "decision", "decision-2.2.0"):
            check_state(read(name), read("dispatch"))

    def test_negative_controls(self):
        decision = read("decision")
        dispatch = read("dispatch")
        decision["status"] = "complete"
        with self.assertRaisesRegex(ValueError, "completeness"):
            check_state(decision, dispatch)
        decision = read("decision")
        decision["paths"][0]["outputs"]["x1"] = 9
        with self.assertRaisesRegex(ValueError, "joint"):
            check_state(decision, dispatch)
        dispatch["candidate"]["type"] = "StateDemo.Express"
        with self.assertRaisesRegex(ValueError, "candidate"):
            check_state(read("decision"), dispatch)

    @unittest.skipUnless(shutil.which("xcrun"), "Apple tools required")
    def test_emitted(self):
        rows = list(matrix())
        self.assertEqual(len(rows), 30)
        for row in rows:
            with self.subTest(case=row["source"], arch=row["arch"], level=row["option"]):
                if "skip" in row:
                    self.skipTest(row["skip"])
                self.assertTrue(row["branches"])

    @unittest.skipUnless(shutil.which("xcrun"), "Apple tools required")
    def test_repeat(self):
        reference = cli(1)
        with ThreadPoolExecutor(2) as pool:
            for result in pool.map(cli, [17, 23]):
                for field in ("report_id", "coverage", "findings", "limitations"):
                    self.assertEqual(result[field], reference[field])
        with tempfile.TemporaryDirectory() as folder:
            ws = mcp.initialize(Path(folder) / "oracle", [STATE])
            session = mcp.Session(ws.root, [STATE], grants={"strings"})
            image = read("decision")["image"]["sha256"]
            for _ in range(2):
                live = session.analyze("decision", "0x1000014cc", image, detail="full")
                for field in ("report_id", "coverage", "findings", "limitations"):
                    self.assertEqual(live[field], reference[field])
            self.assertEqual(live["coverage"], "partial")
            rid, raw = session.load(live["report_id"])
            check_state(raw, read("dispatch"))
            self.assertEqual(session.ws.share(dict(reversed(raw.items()))), rid)
            detail = app.execute({"operation": "detail", "workspace": ws.root, "report": rid})
            for field in ("coverage", "findings", "limitations"):
                self.assertEqual(detail[field], reference[field])
            self.assertEqual(detail["steps"], session.evidence(rid, limit=64)["steps"])

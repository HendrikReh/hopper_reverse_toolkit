"""Check the shape of the benchmark corpus with small, deterministic cases."""

import json
import tempfile
import unittest
from pathlib import Path

import hopper_object
from tools.engineering.benchmark import large_object, workspace_case


class BenchmarkTests(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            obj = Path(folder) / "inventory.o"
            obj.write_bytes(large_object())
            image = hopper_object.identities(obj)["arm64"]
            result = hopper_object.inventory(obj, image)
            self.assertEqual(len(result["symbols"]), 1500)
            self.assertEqual(result["symbols"][-1]["name"], "_example_symbol_1499")
            self.assertEqual(result["relocations"][0]["target"], "_add")

    def test_workspace_measurements(self):
        ingest, snapshot = workspace_case(3, 2)
        self.assertEqual(ingest["fixture_sha256"], snapshot["fixture_sha256"])
        self.assertEqual(ingest["name"], "import-3")
        self.assertEqual(snapshot["first"]["report_loads"], 3)
        self.assertEqual(len(ingest["warm"]), 1)
        self.assertGreater(ingest["first"]["report_digests"], 0)
        self.assertNotIn("0x1000014cc", json.dumps(ingest))

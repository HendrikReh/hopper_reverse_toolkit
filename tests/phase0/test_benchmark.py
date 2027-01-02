"""Check the shape of the benchmark corpus with small, deterministic cases."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_object
import investigations as app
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

    def test_late_search(self):
        with tempfile.TemporaryDirectory() as folder:
            obj = Path(folder) / "inventory.o"
            obj.write_bytes(large_object())
            root = Path(folder) / "case"
            snapshot = app.execute({"operation": "create", "workspace": root, "binaries": [obj]})
            row = snapshot["reports"][0]
            self.assertTrue(row["searchTruncated"])
            self.assertNotIn("_example_symbol_1499", row["keywords"])
            self.assertLessEqual(len(row["keywords"]), 32768)
            self.assertIn("_example_symbol_1499", row["completeSearch"])
            folds = snapshot["searchFolds"]
            for query in (
                "ſymbol",
                "Straße",
                "İΣς",
                "ﬃ",
                "a\x1cb\u00a0c",
                "  \u00a0a\x1c\tb\u2003 ",
                "𐐀",
                "e\u0301",
            ):
                native = "".join(folds.get(str(ord(c)), c) for c in query)
                self.assertEqual([t for t in native.split(" ") if t], query.casefold().split())
            text_bytes = len(json.dumps({"completeSearch": row["completeSearch"]}))
            with patch.object(app, "SEARCH_SUPPLEMENT_BYTES", text_bytes):
                tight = app.execute({"operation": "open", "workspace": root})
            self.assertNotIn("searchFolds", tight)
            self.assertEqual(tight["reports"][0]["completeSearch"], row["completeSearch"])
            with patch.object(app, "SEARCH_SUPPLEMENT_BYTES", 0):
                bounded = app.execute({"operation": "open", "workspace": root})
            self.assertNotIn("searchFolds", bounded)
            self.assertNotIn("completeSearch", bounded["reports"][0])
            self.assertTrue(bounded["reports"][0]["searchTruncated"])
            rid = row["id"]
            steps = app.execute({"operation": "detail", "workspace": root, "report": rid})["steps"]
            last = next(s for s in steps if "_example_symbol_1499" in s["instruction"])
            (root / "notes" / (rid + ".md")).write_text("only_in_note")
            req = {"operation": "search", "workspace": root, "searchIDs": [rid]}
            stale = {**req, "generation": "0" * 64, "text": last["address"]}
            with self.assertRaisesRegex(ValueError, "Workspace changed"):
                app.execute(stale)
            req["generation"] = snapshot["generation"]
            self.assertNotIn(
                "only_in_note",
                app.execute({"operation": "open", "workspace": root})["reports"][0][
                    "completeSearch"
                ],
            )
            for term in ("_EXAMPLE_symbol_1499 arm64", "_example_ſymbol_1499", last["address"]):
                self.assertEqual(app.execute({**req, "text": term}), [rid])
            for term in ("only_in_note", "arm64e _example_symbol_1499"):
                self.assertEqual(app.execute({**req, "text": term}), [])

    def test_workspace_measurements(self):
        ingest, snapshot = workspace_case(3, 2)
        self.assertEqual(ingest["fixture_sha256"], snapshot["fixture_sha256"])
        self.assertEqual(ingest["name"], "import-3")
        self.assertEqual(snapshot["first"]["report_loads"], 3)
        self.assertEqual(len(ingest["warm"]), 1)
        self.assertEqual(ingest["first"]["report_loads"], 3)
        self.assertEqual(ingest["first"]["report_digests"], 6)
        self.assertGreater(ingest["first"]["metadata_digests"], 0)
        self.assertNotIn("0x1000014cc", json.dumps(ingest))

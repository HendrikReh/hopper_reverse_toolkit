"""Regression cases for the engineering review findings."""

import json
import tempfile
import unittest
from pathlib import Path

import hopper_mcp as mcp
import investigations as app
from _workspace import evidence
from hopper_explain_call import _result_identity, result_proposal, selected_results
from tests.phase0.test_baseline import STATE, read
from tools.engineering.benchmark import large_object


def archived_order(item):
    """Replay the original producer order only for the frozen input files."""
    if isinstance(item, dict):
        if {"address", "bytes", "instruction"} <= item.keys():
            yield item["address"], item["bytes"], item["instruction"]
        for value in item.values():
            yield from archived_order(value)
    elif isinstance(item, list):
        for value in item:
            yield from archived_order(value)


class ReviewRegressions(unittest.TestCase):
    def test_avr_1_citations_ignore_key_order(self):
        record = read("call")
        sorted_record = json.loads(json.dumps(record, sort_keys=True))
        self.assertEqual(mcp.report_digest(record), mcp.report_digest(sorted_record))
        for name in (
            "call",
            "dispatch",
            "plain",
            "decision",
            "decision-2.2.0",
            "object",
            "swift",
            "crash",
        ):
            original = read(name)
            self.assertEqual(
                list(evidence(original)), list(dict.fromkeys(archived_order(original))), name
            )
            shuffled = json.loads(
                json.dumps(original), object_pairs_hook=lambda pairs: dict(reversed(pairs))
            )
            self.assertEqual(mcp.steps(original), mcp.steps(shuffled), name)
            self.assertEqual(
                mcp.steps(original),
                mcp.steps(json.loads(json.dumps(original, sort_keys=True))),
                name,
            )
        self.assertEqual(
            [s["address"] for s in mcp.steps(read("decision"))[:3]],
            ["0x1000014cc", "0x1000014d0", "0x1000014dc"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            ws = mcp.initialize(Path(tmp) / "case", [STATE])
            rid = ws.share(sorted_record)
            session = mcp.Session(ws.root, [])
            native = app.execute({"operation": "detail", "workspace": ws.root, "report": rid})
            self.assertEqual(native["steps"], session.evidence(rid, limit=64)["steps"])
            self.assertEqual(session.evidence(rid, legacy_ref=4)["legacy"]["status"], "ambiguous")
            for address in ("0x1000014cc", "0x100001484"):
                row = next(s for s in native["steps"] if s["address"] == address)
                legacy = session.evidence(
                    rid, legacy_ref=4, address=address, original_bytes=row["bytes"]
                )
                self.assertEqual(legacy["legacy"]["step"], row)

    def test_avr_2_shared_body_preserves_candidate(self):
        saved = read("dispatch")
        candidate = saved["candidate"]
        report = saved["call"]
        first, second = report["result_flow"]["alternatives"]
        second.update(body=first["body"], method=first["method"], caller=first["caller"])
        a, b = report["dispatch"]["candidates"]
        b.update(implementation=a["implementation"], caller=a["caller"])
        for choice, row, other in ((candidate, first, second), (b, second, first)):
            view = selected_results(report, choice)
            comment = result_proposal(view)["inline_comments"][0]["comment"]
            self.assertIn(str(row["value"]), comment)
            self.assertNotIn(str(other["value"]), comment)
        self.assertEqual(len(report["result_flow"]["alternatives"]), 2)
        rows = selected_results(report, candidate)["result_flow"]["alternatives"]
        self.assertEqual([row["class"] for row in rows], [candidate["type"]])

        legacy = {**report, "dispatch": {}}
        view = selected_results(legacy, {"implementation": a["implementation"]})
        with self.assertRaises(ValueError):
            result_proposal(view)

        b["type"] = a["type"]
        second["class"] = first["class"]
        view = selected_results(report, a)
        self.assertIn("Ambiguous", view["result_flow"]["limitations"][0])
        with self.assertRaises(ValueError):
            result_proposal(view)
        first["candidate_identity"] = _result_identity(a)
        second["candidate_identity"] = _result_identity(b)
        self.assertEqual(selected_results(report, b)["result_flow"]["alternatives"], [second])

    def test_avr_3_capacity_rejection_preserves_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "inventory.o"
            obj.write_bytes(large_object())
            ws = mcp.initialize(Path(tmp) / "case", [STATE, obj])
            inventory = ws.selected()
            record = read("decision")
            initial = ws.share(record)
            ws.share_many([{**record, "hopper": {"label": str(i)}} for i in range(253)] + [record])
            paths = []
            for name in ("call", "plain"):
                path = Path(tmp) / (name + ".json")
                path.write_text(json.dumps(read(name)))
                paths.append(path)

            def files():
                return {p: p.read_bytes() for p in ws.root.rglob("*") if p.is_file()}

            before = files()
            with self.assertRaises(ValueError):
                app.execute({"operation": "import", "workspace": ws.root, "paths": paths})
            self.assertEqual(mcp.Session(ws.root, []).context()["report_id"], initial)
            self.assertEqual(files(), before)
            ids = ws.share_many([read("call"), read("call"), record])
            self.assertEqual(ids, [ids[0], ids[0], initial])
            self.assertEqual(ws.selected(), initial)
            self.assertEqual(len(list(ws.records())), 256)
            term = "_example_symbol_1499"
            self.assertIn(term, (ws.root / "index.html").read_text())
            hits = mcp.Session(ws.root, []).search(term)
            self.assertEqual([row["report_id"] for row in hits["matches"]], [inventory])
            self.assertEqual(hits["generation"], ws.generation)
            self.assertEqual(hits["disclosure"]["allow"], [])
            self.assertEqual(app.search_reports(ws, [inventory], term), [inventory])

    def test_batch_index_once(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            ws = mcp.initialize(Path(tmp) / "case", [STATE])
            record = read("decision")
            records = [{**record, "hopper": {"label": str(i)}} for i in range(64)]
            with (
                patch.object(ws, "_write_index", wraps=ws._write_index) as index,
                patch.object(ws, "load", wraps=ws.load) as load,
            ):
                ids = ws.share_many(records)
                self.assertEqual(index.call_count, 1)
                self.assertLessEqual(load.call_count, 64)
            self.assertEqual(ws.selected(), ids[-1])
            self.assertEqual(len(list(ws.records())), 64)

    def test_batch_serialized_sizes_before_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = mcp.initialize(Path(tmp) / "case", [STATE])
            record = read("decision")
            with self.assertRaisesRegex(ValueError, "8 MiB"):
                ws.share_many([record, {**record, "hopper": {"label": "é" * (2 << 20)}}])
            self.assertEqual(list(ws.records()), [])
            self.assertIsNone(ws.selected())

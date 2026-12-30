"""Turn each expected failure into a normal regression test when its repair lands."""

import json
import tempfile
import unittest
from pathlib import Path

import hopper_mcp as mcp
import investigations as app
from hopper_explain_call import selected_results
from tests.phase0.test_baseline import STATE, read


class ReviewRegressions(unittest.TestCase):
    @unittest.expectedFailure
    def test_avr_1_citations_ignore_key_order(self):
        record = read("call")
        sorted_record = json.loads(json.dumps(record, sort_keys=True))
        self.assertEqual(mcp.report_digest(record), mcp.report_digest(sorted_record))
        self.assertEqual(mcp.steps(record)[3], mcp.steps(sorted_record)[3])

    @unittest.expectedFailure
    def test_avr_2_shared_body_preserves_candidate(self):
        saved = read("dispatch")
        candidate = saved["candidate"]
        report = saved["call"]
        first, second = report["result_flow"]["alternatives"]
        second.update(body=first["body"], method=first["method"], caller=first["caller"])
        rows = selected_results(report, candidate)["result_flow"]["alternatives"]
        self.assertEqual([row["class"] for row in rows], [candidate["type"]])

    @unittest.expectedFailure
    def test_avr_3_capacity_rejection_preserves_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = mcp.initialize(Path(tmp) / "case", [STATE])
            record = read("decision")
            initial = ws.share(record)
            for i in range(254):
                row = {**record, "hopper": {"label": str(i)}}
                path = ws.root / "reports" / (mcp.report_digest(row) + ".json")
                path.write_text(json.dumps(row))
            paths = []
            for name in ("call", "plain"):
                path = Path(tmp) / (name + ".json")
                path.write_text(json.dumps(read(name)))
                paths.append(path)
            with self.assertRaises(ValueError):
                app.execute({"operation": "import", "workspace": ws.root, "paths": paths})
            self.assertEqual(mcp.Session(ws.root, []).context()["report_id"], initial)

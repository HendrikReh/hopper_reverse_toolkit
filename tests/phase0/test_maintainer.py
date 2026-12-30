"""Cross-client acceptance checks from the v2.6.0 maintainer review."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _services as services
import hopper_mcp
import hopper_toolkit
import investigations
from _workspace import Workspace, image_identity
from adapters.cli.commands import describe
from hopper_explain_call import make_investigation
from src.hopper_core import codec
from src.hopper_core.evidence import Kind, finding_graph
from src.hopper_core.limits import LimitExceeded
from src.hopper_core.operations import Interrupted, RequestBudget, current_budget
from tests.phase0.test_baseline import STATE, read


class Maintainer(unittest.TestCase):
    def test_workspace_rejects_invalid_reports_like_codec(self):
        for name in ("call", "decision"):
            record = read(name)
            image = record["image"]
            if name == "decision":
                record["paths"][0]["outputs"]["x0"] = True
            else:
                record["file_offset"] += 4
            with self.assertRaises(ValueError):
                codec.decode(json.dumps(record).encode())
            for cls in (Workspace, hopper_toolkit.Workspace):
                with self.subTest(name=name, cls=cls), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder) / "case"
                    ws = cls.create(root, [image])
                    before = (root / "manifest.json").read_bytes()
                    with self.assertRaises(ValueError):
                        ws.share_many([read(name), record])
                    self.assertEqual((root / "manifest.json").read_bytes(), before)
                    with self.assertRaises(ValueError):
                        cls._check({image["sha256"]: image_identity(image)}, record)

    def test_capacity_exception_is_canonical(self):
        from _workspace import check_limit

        with self.assertRaises(LimitExceeded):
            check_limit("reports", 257, 256)

    def test_same_address_distinct_field_steps(self):
        record = read("swift")
        view = describe(record)
        steps = view["steps"]
        fee, surcharge = view["findings"][:2]
        self.assertIn("Courier.fee", fee["text"])
        self.assertEqual(steps[25]["address"], steps[30]["address"])
        self.assertIn("+0x10", steps[30]["instruction"])
        self.assertIn(31, fee["refs"])
        self.assertNotIn(26, fee["refs"])
        self.assertIn(26, surcharge["refs"])
        graph = finding_graph(steps, [fee])
        claim = next(n for n in graph if n.kind == Kind.CLAIM)
        self.assertIn(steps[30]["evidence_id"], claim.dependencies)
        self.assertNotIn(steps[25]["evidence_id"], claim.dependencies)
        shadow = copy.deepcopy(record)
        shadow["fields"][0]["evidence"][-1]["instruction"] = "Unresolved operation"
        ambiguous = services.summarize(shadow, steps)[0][0]
        self.assertNotIn(26, ambiguous["refs"])
        self.assertNotIn(31, ambiguous["refs"])

    def test_wire_ranges_and_types(self):
        record = read("call")
        for changes in ({"slice_size": 0}, {"format": "unknown"}, {"slice_size": 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                codec.decode(
                    json.dumps({**record, "image": {**record["image"], **changes}}).encode()
                )
        for changes in (
            {"paths": [{"guards": [{"source": "0x0"}]}]},
            {"paths": [{"assumptions": [1]}]},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                codec.decode(json.dumps({**record, **changes}).encode())

    def test_request_lifetime_in_packaged_engines(self):
        import hopper_explain_call
        import hopper_explain_memory
        import hopper_explain_value

        engines = (hopper_toolkit, hopper_explain_call, hopper_explain_memory, hopper_explain_value)
        budget = RequestBudget(3)
        with services.engine_scope(budget):
            self.assertIs(current_budget(), budget)
            for engine in engines:
                self.assertIs(engine.current_budget(), budget)
                with patch("subprocess.run") as runner:
                    engine.apple_tool(["swift-demangle"])
                    self.assertLessEqual(runner.call_args.kwargs["timeout"], 3)
            budget.cancelled = True
            for engine in engines:
                with self.assertRaises(Interrupted):
                    engine.apple_tool(["swift-demangle"])
            with (
                patch.object(services, "AnalysisContext", side_effect=Interrupted("cancel")),
                self.assertRaises(Interrupted),
            ):
                services.verify_record(read("decision"), Path("unused"))
        self.assertIsNone(current_budget())
        for engine in engines:
            self.assertIsNone(engine.current_budget())

    def test_candidate_rows_and_selections(self):
        report = read("dispatch")["call"]
        choices = report["dispatch"]["candidates"]
        left, right = [make_investigation(report, c) for c in choices]
        self.assertFalse(services.compare(left, left)["changed"])
        self.assertTrue(services.compare(left, right)["observations_changed"])
        for remove in (False, True):
            changed = copy.deepcopy(report)
            candidates = changed["dispatch"]["candidates"]
            if remove:
                candidates.pop()
            else:
                candidates[1]["witness_table"] = "0x100004040"
            self.assertTrue(services.compare(report, changed)["changed"])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "case"
            ws = Workspace.create(root, [report["image"]])
            first, second = ws.share_many([left, right])
            delta = hopper_mcp.Session(root, []).compare(first, second)
            self.assertTrue(delta["changed"])
            native = investigations.execute(
                {"operation": "compare", "workspace": root, "report": first, "other": second}
            )
            self.assertTrue(native["changed"])
            self.assertIn("selection", delta["added"][0])

    def test_swapping_candidate_outcomes_changes_the_delta(self):
        report = read("dispatch")["call"]
        a, b = report["dispatch"]["candidates"]
        b.update(type=a["type"], implementation=a["implementation"])
        first, second = report["result_flow"]["alternatives"]
        second.update(body=first["body"], method=first["method"], **{"class": first["class"]})
        for row, choice in zip((first, second), (a, b), strict=True):
            row["candidate_identity"] = hopper_toolkit.result_identity(choice)
        other = copy.deepcopy(report)
        x, y = other["result_flow"]["alternatives"]
        x["candidate_identity"], y["candidate_identity"] = (
            y["candidate_identity"],
            x["candidate_identity"],
        )
        self.assertTrue(services.compare(report, other)["observations_changed"])

    def test_analysis_contract_and_legacy_reproduction(self):
        for analyze, site in (
            (hopper_toolkit.explain_decision, 0x1000014CC),
            (hopper_toolkit.explain, 0x1000014C0),
        ):
            with self.subTest(site=site):
                a, b = [analyze(STATE, site, "arm64e") for _ in range(2)]
                result = services.compare(a, b)
                self.assertFalse(result["changed"])
                self.assertEqual(result["comparability"]["attribution"], "same_contract")
                self.assertEqual(services.verify_record(a, STATE)["status"], "verified")
                legacy = {
                    key: value
                    for key, value in a.items()
                    if key not in hopper_toolkit.CONTRACT_FIELDS
                }
                self.assertEqual(services.verify_record(legacy, STATE)["status"], "verified")
                legacy_result = services.compare(legacy, legacy)
                self.assertEqual(legacy_result["comparability"]["attribution"], "legacy_unknown")
                b["budgets"]["steps"] -= 1
                self.assertTrue(services.compare(a, b)["changed"])
                self.assertEqual(services.verify_record(b, STATE)["status"], "changed")
                del a["budgets"]
                self.assertEqual(services.verify_record(a, STATE)["status"], "changed")

    def test_contract_projection_is_scoped(self):
        record = hopper_toolkit.flow_contract(include_capture=True)
        for channel in ("html", "mcp", "prompt"):
            safe, omitted = services.project(
                {**record, "steps": "private", "include_capture": "private"}, channel
            )
            self.assertEqual(safe, record)
            self.assertIn("unknown", omitted)

    def test_cancel_during_reproduction(self):
        with (
            patch.object(services, "verify_one", side_effect=Interrupted("cancel")),
            self.assertRaises(Interrupted),
        ):
            services.verify_record(read("decision"), STATE)

    def test_ambiguous_dispatch_keeps_review_flag(self):
        record = read("dispatch")
        call = record["call"]
        first, second = call["dispatch"]["candidates"]
        second.update(
            type=first["type"], implementation=first["implementation"], caller=first["caller"]
        )
        record = make_investigation(call)
        other = copy.deepcopy(record)
        other["call"]["image"]["sha256"] = "0" * 64
        result = services.compare(record, other)
        self.assertIn("dispatch candidate", result["ambiguous"])
        self.assertIn("legacy candidate binding", result["ambiguous"])
        self.assertTrue(result["comparability"]["review_required"])
        self.assertTrue(services.compare(record, call)["same_slice"])

    def test_candidate_without_optional_type_and_destination_contract(self):
        record = read("dispatch")
        call = copy.deepcopy(record["call"])
        del call["dispatch"]["candidates"][0]["type"]
        codec.decode(json.dumps(call).encode())
        self.assertFalse(services.compare(record, record)["changed"])
        other = copy.deepcopy(record)
        other["destination"].update(hopper_toolkit.flow_contract())
        delta = services.compare(record, other)
        self.assertTrue(delta["changed"])
        self.assertEqual(delta["comparability"]["attribution"], "indeterminate")
        self.assertIn("analysis", delta["comparability"]["destination"]["differences"])

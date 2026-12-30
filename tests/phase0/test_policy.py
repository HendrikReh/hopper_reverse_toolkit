"""Cross-channel checks with synthetic values only."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hopper_mcp as mcp
import hopper_review
import hopper_toolkit
from src.hopper_core.disclosure import diagnostic, project
from src.hopper_core.limits import (
    AnalysisBudget,
    DomainError,
    LimitExceeded,
    UnsupportedPattern,
    WorkspaceLimits,
    check_limit,
    truncation,
)
from tests.phase0.test_baseline import STATE, read


class Limits(unittest.TestCase):
    def test_published_limits(self):
        for config in (AnalysisBudget, WorkspaceLimits):
            for name, limit in vars(config).items():
                if not name.startswith("_"):
                    with self.subTest(name=name):
                        check_limit(name, limit, limit)
                        with self.assertRaises(LimitExceeded) as error:
                            check_limit(name, limit + 1, limit)
                        self.assertEqual(error.exception.maximum, limit)
                        self.assertEqual(error.exception.limit, name)
                        self.assertEqual(truncation(name, limit)["coverage"], "truncated")
        self.assertNotEqual(UnsupportedPattern.code, DomainError.code)

    def test_slice_error_uses_type(self):
        missing = hopper_toolkit.SliceUnavailable("new locale")
        self.assertEqual(missing.code, "slice_unavailable")
        with (
            patch.object(mcp.objects, "identities", return_value={}),
            patch.object(hopper_toolkit, "select_image", side_effect=missing),
            self.assertRaisesRegex(ValueError, "Select an arm64"),
        ):
            list(mcp.images([STATE]))
        with (
            patch.object(mcp.objects, "identities", return_value={}),
            patch.object(
                hopper_toolkit,
                "select_image",
                side_effect=ValueError("Expected one matching malformed slice"),
            ),
            self.assertRaisesRegex(ValueError, "malformed slice"),
        ):
            list(mcp.images([STATE]))


class Views(unittest.TestCase):
    def test_external_projection_distinguishes_register_names_and_values(self):
        static, _ = project({"registers": ["x0", "x1"]}, "mcp")
        self.assertEqual(static["registers"], ["x0", "x1"])
        shared, _ = project(
            {
                "registers": [{"value": "0x10"}],
                "summary": "register = 0x10",
                "instruction": "bl 0x100000200",
            },
            "mcp",
        )
        self.assertEqual(shared["instruction"], "bl 0x100000200")
        self.assertEqual(shared["summary"], "[withheld]")

    def test_withheld_instruction_preserves_only_unambiguous_citations(self):
        with tempfile.TemporaryDirectory() as folder:
            ws = mcp.initialize(Path(folder) / "case", [STATE])
            session = mcp.Session(ws.root, [])
            report = read("plain")
            row = {"address": "0x100000020", "bytes": "00000000", "instruction": "SECRET"}
            report.update(string="SECRET", evidence=[row])
            original = next(s for s in mcp.cited_steps(report) if s["instruction"] == "SECRET")
            _, proof, _ = session.projection(report)
            self.assertIn({**original, "instruction": "[withheld]"}, proof)
            self.assertNotIn("SECRET", json.dumps(proof))
            report["evidence"].append({**row, "instruction": "another operation"})
            with self.assertRaisesRegex(ValueError, "filtered citation"):
                session.projection(report)

    def test_matrix(self):
        r = read("crash")
        r["recorded"]["messages"] = [{"image": "Example", "text": "HIDDEN_MESSAGE"}]
        r["recorded"]["registers"] = [{"name": "x1", "value": "0xdeadbeef"}]
        r.update(
            note="PRIVATE_NOTE",
            raw_crash="PRIVATE_RAW",
            string="PRIVATE_LITERAL",
            future={"text": "FUTURE_VALUE"},
            warnings=["/Users/PRIVATE_NAME/file"],
            summary="0xdeadbeef HIDDEN_MESSAGE",
            expression="derived PRIVATE_LITERAL",
        )
        self.assertEqual(project(r, "local")[0], r)
        for channel in ("mcp", "html", "prompt"):
            view, omissions = project(r, channel)
            self.assertTrue(
                {"private", "unknown", "messages", "registers", "strings"} <= set(omissions)
            )
            self.assertNotRegex(json.dumps(view), r"PRIVATE_|HIDDEN_|0xdeadbeef|FUTURE_VALUE")
            opt, _ = project(r, channel, frozenset({"strings", "messages", "registers"}))
            self.assertEqual(opt["string"], "PRIVATE_LITERAL")
            self.assertEqual(opt["recorded"]["registers"][0]["value"], "0xdeadbeef")
            self.assertIn("HIDDEN_MESSAGE", json.dumps(opt))
            self.assertNotRegex(
                json.dumps(opt), r"PRIVATE_NOTE|PRIVATE_RAW|PRIVATE_NAME|FUTURE_VALUE"
            )
        self.assertEqual(
            diagnostic("open", {"reports": 2, "note": "PRIVATE", "hits": "PRIVATE"}),
            {"event": "open", "reports": 2},
        )
        with self.assertRaises(ValueError):
            diagnostic("PRIVATE", {})

    def test_pins_and_derived_outputs(self):
        with tempfile.TemporaryDirectory() as folder:
            ws = mcp.initialize(Path(folder) / "case", [STATE])
            secret = "SYNTHETIC_PRIVATE_TEXT"
            r = read("decision")
            r.update(string=secret, expression="Result " + secret, annotations={"text": secret})
            first = ws.share(r)
            pinned = mcp.Session(ws.root, [], pinned=[first])
            other = ws.share(read("plain"))
            self.assertEqual(pinned.context()["report_id"], first)
            self.assertNotIn(other, json.dumps(pinned.context()))
            with (
                patch.object(pinned.ws, "load", side_effect=AssertionError),
                self.assertRaisesRegex(ValueError, "pinned"),
            ):
                pinned.inspect(other)
            for op in (
                lambda: pinned.search(""),
                lambda: pinned.compare(first, other),
                lambda: pinned.analyze("call"),
                lambda: pinned.verify(first),
            ):
                with self.assertRaises(ValueError):
                    op()
            full = pinned.inspect(detail="full")
            self.assertEqual(full["report_id"], first)
            self.assertIn("strings", full["omitted"])
            self.assertNotIn(secret, json.dumps(full))
            self.assertNotIn("--rush", json.dumps(full))
            self.assertIn(
                "--rush",
                json.dumps(
                    mcp.Session(ws.root, [], grants={"strings"}).inspect(first, detail="full")
                ),
            )
            broad = mcp.Session(ws.root, [])
            self.assertEqual(broad.search(secret)["total"], 0)
            self.assertNotIn(secret, json.dumps(broad.compare(first, other)))
            self.assertEqual(ws.preview_export(), (ws.root / "index.html").read_text())
            self.assertNotIn(secret, ws.preview_export())
            self.assertIn(secret, json.dumps(ws.load(first)))

    def test_comparability(self):
        left = {
            **read("decision"),
            "analysis_version": "1",
            "provider": "local",
            "options": {},
            "budgets": {"paths": 4},
        }
        right = {
            **left,
            "image": read("plain")["image"],
            "analysis_version": "2",
            "budgets": {"paths": 3},
        }
        delta = hopper_review.compare(left, right)
        self.assertFalse(delta["observations_changed"])
        self.assertTrue(delta["changed"])
        self.assertEqual(delta["comparability"]["attribution"], "indeterminate")
        self.assertTrue(
            {"image", "analysis", "budgets"} <= set(delta["comparability"]["differences"])
        )
        same = hopper_review.compare(left, {**left, "version": "2.6.1"})
        self.assertEqual(same["comparability"]["attribution"], "same_contract")
        self.assertFalse(same["changed"])
        old = hopper_review.compare(read("decision"), read("plain"))
        self.assertFalse(old["changed"])
        self.assertIn("analysis", old["comparability"]["unknown"])

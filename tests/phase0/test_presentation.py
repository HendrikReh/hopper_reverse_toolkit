"""One source report, consistent references and a reviewable disclosure."""

import hashlib
import tempfile
import unittest
from pathlib import Path

import hopper_mcp as mcp
import investigations
from adapters.cli.commands import describe
from tests.phase0.test_baseline import STATE, read


class Presentation(unittest.TestCase):
    def test_archived_and_partial(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "case"
            ws = mcp.initialize(root, [STATE])
            current = read("call")
            current["truncations"] = [{"reason": "limit_exceeded"}]
            for report in [read("decision-2.2.0"), current]:
                rid = ws.share(report)
                local = describe(report)
                native = investigations.execute(
                    {"operation": "detail", "workspace": root, "report": rid}
                )
                remote = mcp.Session(root, [], pinned=[rid]).inspect(detail="full")
                html = ws.preview_export()
                self.assertEqual(native["id"], remote["report_id"])
                self.assertEqual(local["report_id"], rid)
                self.assertIn(rid, html)
                self.assertIn("Coverage · " + local["coverage"], html)
                for view in (native, remote):
                    self.assertEqual(local["coverage"], view["coverage"])
                    self.assertEqual(view["checks"]["reproduction"], "unverified")
                    self.assertEqual(
                        [row["refs"] for row in view["findings"]],
                        [row["refs"] for row in local["findings"]],
                    )
                    for item in view["findings"]:
                        if "unknown" in item:
                            self.assertIn(item["unknown"]["reason"], html)
                        for ref in item["refs"]:
                            self.assertIn(f"#{ref} · ", html)
            self.assertEqual(local["coverage"], "truncated")
            self.assertTrue(any("unknown" in row for row in local["findings"]))

    def test_approval_is_bound_to_projection(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "case"
            ws = mcp.initialize(root, [STATE])
            row = read("decision")
            row["string"] = "PRIVATE_LITERAL"
            row["expression"] = "PRIVATE_LITERAL"
            rid = ws.share(row)
            investigations.save_note(ws, rid, "PRIVATE_NOTE", "")

            def invoke(operation, **args):
                return investigations.execute({"operation": operation, "workspace": root, **args})

            preview = invoke("preview")
            self.assertNotIn("PRIVATE_", preview["html"])
            invoke("export", previous=preview["digest"])
            raw = (root / "index.html").read_bytes()
            self.assertEqual(raw, preview["html"].encode())
            self.assertEqual(hashlib.sha256(raw).hexdigest(), preview["digest"])
            ws.share(read("plain"))
            current = (root / "index.html").read_bytes()
            with self.assertRaisesRegex(ValueError, "Review"):
                invoke("export", previous=preview["digest"])
            self.assertEqual(current, (root / "index.html").read_bytes())

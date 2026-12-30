"""Local, content-addressed Hopper reports. This section also runs inside Hopper."""

import hashlib
import json
import re
from pathlib import Path
from src.hopper_core.disclosure import project
from src.hopper_core.reports import checked_id, report_digest
from typing import Any

from _review_page import card, render_page
from hopper_explain_call import (
    WorkspaceLimits,
    check_limit,
    _format_path,
    _investigation_header,
    _read_record,
    atomic_output,
    make_investigation,
    write_json,
)

_IMAGE_KEYS = (
    "format",
    "architecture",
    "sha256",
    "uuid",
    "preferred_base",
    "cpu_type",
    "cpu_subtype",
    "slice_size",
)
_WORKSPACE_VERSION = "hopper-workspace-1"


def image_identity(image):
    return {k: image[k] for k in _IMAGE_KEYS}


# Schema 1 producers wrote these proof groups in presentation order. Keep
# arrays in order and break ties between other fields by name, never insertion.
_PROOF_ORDER = {
    name: rank for rank, name in enumerate((
        "call", "candidate", "destination", "flow", "inputs", "dispatch",
        "candidates", "result_flow", "alternatives", "uses", "callee_results",
        "relocations", "symbols", "sections", "evidence", "paths", "effects",
    ))
}


def evidence(report):
    """Deduplicate proof steps in a stable schema 1 presentation order."""
    seen = set()
    pending = [report]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if {"address", "bytes", "instruction"} <= item.keys():
                key = tuple(str(item[k]) for k in ("address", "bytes", "instruction"))
                if key not in seen:
                    seen.add(key)
                    yield key
            keys = [k for k, v in item.items() if isinstance(v, (dict, list))]
            keys.sort(key=lambda k: (_PROOF_ORDER.get(k, len(_PROOF_ORDER)), k))
            # A result alternative lists the receiver fields before the calculation.
            # A top-level Swift report instead leads with its instruction proof.
            if "body" in item and "fields" in keys:
                keys.remove("fields")
                keys.insert(0, "fields")
            pending.extend(item[k] for k in reversed(keys))
        elif isinstance(item, list):
            pending.extend(reversed(item))


def primary_report(record):
    """Keep the original candidate and destination available for full verification."""
    if record.get("kind") == "dispatch_investigation":
        saved = make_investigation(
            record.get("call"), record.get("candidate"), record.get("destination")
        )
        if record != saved:
            raise ValueError("Invalid investigation envelope")
        return record["call"]
    return record


class Workspace:
    """Only init and explicit analyst actions write. Readers accept IDs, never paths."""

    directories = ("reports", "evidence", "comparisons", "notes")

    @classmethod
    def create(cls, root, images, reports=()):
        root = Path(root)
        identities = {image["sha256"]: image_identity(image) for image in images}
        if not 1 <= len(identities) <= WorkspaceLimits.images:
            raise ValueError("Register 1–32 Apple Silicon slices")
        plan = cls._plan(identities, reports, {}, 0)
        root.mkdir(mode=0o700)
        for name in cls.directories:
            (root / name).mkdir(mode=0o700)
        write_json(root / "manifest.json", {"format": _WORKSPACE_VERSION, "images": identities})
        ws = cls(root)
        ws._publish(*plan)
        return ws

    def __init__(self, root):
        root = Path(root)
        if root.is_symlink() or not root.is_dir():
            raise ValueError("Select a local workspace directory")
        self.root = root.resolve()
        self.identity = self.root.stat()
        manifest = _read_record(self.file("manifest.json"))
        if not isinstance(manifest, dict) or manifest.get("format") != _WORKSPACE_VERSION:
            raise ValueError("Expected a Hopper workspace manifest")
        self.images = manifest.get("images")
        if not isinstance(self.images, dict) or not 1 <= len(self.images) <= WorkspaceLimits.images:
            raise ValueError("Invalid image registry")
        for key, image in self.images.items():
            if (
                checked_id(key) != image["sha256"]
                or image_identity(image) != image
                or image["architecture"] not in ("arm64", "arm64e")
            ):
                raise ValueError("Invalid image identity")

    def file(self, name, folder=None):
        root = self.root
        if (
            root.stat().st_ino != self.identity.st_ino
            or root.stat().st_dev != self.identity.st_dev
            or root.is_symlink()
        ):
            raise ValueError("Workspace changed")
        if folder:
            root = root / folder
            if root.is_symlink() or not root.is_dir():
                raise ValueError("Invalid workspace directory")
        p = root / name
        if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink != 1)):
            raise ValueError("Invalid workspace file")
        return p

    def selected(self):
        path = self.file("selection.json")
        if path.exists():
            return checked_id(_read_record(path)["report_id"])
        return None

    def check(self, report):
        self._check(self.images, report)

    @staticmethod
    def _check(images, report):
        report = primary_report(report)
        _investigation_header(report, report["tool"])
        image = report["image"]
        if images.get(checked_id(image["sha256"])) != image_identity(image):
            raise ValueError("Image mismatch. Register this exact build and slice.")
        if report.get("analysis_state") == "incomplete":
            raise ValueError("Wait for Hopper analysis to finish")

    def load(self, rid):
        path = self.file(checked_id(rid) + ".json", "reports")
        if not path.exists():
            raise ValueError("Unknown report ID")
        report = _read_record(path)
        if rid != report_digest(report):
            raise ValueError("Saved report changed")
        self.check(report)
        return report

    def records(self):
        folder = self.file("manifest.json").parent / "reports"
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError("Invalid reports directory")
        total = 0
        ids = []
        for path in folder.iterdir():
            if path.suffix != ".json":
                continue
            total += self.file(path.name, "reports").stat().st_size
            ids.append(checked_id(path.stem))
            check_limit("reports", len(ids), WorkspaceLimits.reports, "Select at most 256 records")
            check_limit("workspace_bytes", total, WorkspaceLimits.workspace_bytes, "Select at most 64 MiB per workspace")
        for rid in sorted(ids):
            yield rid, self.load(rid)

    def share(self, report):
        return self.share_many([report])[0]

    def share_many(self, reports):
        existing = dict(self.records())
        total = sum(self.file(key + ".json", "reports").stat().st_size for key in existing)
        plan = self._plan(self.images, reports, existing, total)
        if plan[0]:
            self._publish(*plan)
        return plan[0]

    @classmethod
    def _plan(cls, images, reports, existing, total):
        # Validate the final unique set, including pretty printing and the final LF.
        # Retain input order separately for CLI output and the last selection.
        ids = []
        additions = {}
        for report in reports:
            cls._check(images, report)
            rid = report_digest(report)
            ids.append(rid)
            if rid in existing or rid in additions:
                continue
            size = len(json.dumps(report, indent=2, allow_nan=False).encode()) + 1
            check_limit("report_bytes", size, WorkspaceLimits.report_bytes, "Report exceeds 8 MiB")
            total += size
            check_limit("reports", len(existing) + len(additions) + 1, WorkspaceLimits.reports, "Workspace is full")
            check_limit("workspace_bytes", total, WorkspaceLimits.workspace_bytes, "Workspace is full")
            additions[rid] = report
        records = {**existing, **additions}
        proofs = {rid: list(evidence(records[rid])) for rid in dict.fromkeys(ids)}
        page = cls._render_index(sorted(records.items()), proofs)
        return ids, additions, proofs, page

    def _publish(self, ids, additions, proofs, page):
        # Check every destination before publishing. Each replacement is atomic,
        # but a disk or process failure can still interrupt the batch.
        self.file("index.html")
        if ids:
            self.file("selection.json")
        for rid in proofs:
            self.file(rid + ".json", "evidence")
            if rid in additions and self.file(rid + ".json", "reports").exists():
                raise ValueError("Workspace changed")
        for rid, report in additions.items():
            write_json(self.file(rid + ".json", "reports"), report)
        for rid, proof in proofs.items():
            write_json(self.file(rid + ".json", "evidence"), {"report_id": rid, "steps": proof})
        self.index(page)
        if ids:
            write_json(self.file("selection.json"), {"report_id": ids[-1]})

    def preview_export(self):
        """Generate the exact external view without changing the saved workspace."""
        return self._render_index(self.records())

    def index(self, page=None):
        if page is None:
            page = self.preview_export()
        with atomic_output(self.file("index.html")) as out:
            out.write(page)

    @staticmethod
    def _render_index(records, proofs=None):
        cards = []
        for rid, record in records:
            view, omitted = project(record, "html")
            r = primary_report(view)
            flow = r.get("result_flow", {})
            kind = r.get("kind") or r["tool"].removeprefix("hopper_explain_").removesuffix(".py")
            observations = [
                _format_path(p) for p in [*r.get("paths", []), *flow.get("callee_results", [])]
            ]
            observations.extend(
                f"{f['owner']}.{f['name']} = {f['value']}" for f in r.get("fields", [])
            )
            observations.extend(
                f"{a['class']} → {a['value']}" for a in flow.get("alternatives", [])
            )
            observations.extend(f"{f['status']}: {f['text']}" for f in r.get("findings", []))
            row = {
                "file": rid,
                "kind": kind,
                # A crash report has no site when none of its frames are in the binary.
                "site": r.get("call_site") or r["site"] or "no address",
                "arch": r["image"]["architecture"],
                "title": r.get("expression")
                or r.get("selector")
                or r.get("summary")
                or r.get("mnemonic")
                or kind,
                "observations": observations,
                "unresolved": [*r.get("warnings", []), *flow.get("limitations", [])],
                "sha256": r["image"]["sha256"],
            }
            if omitted:
                row["unresolved"].append("Withheld " + ", ".join(omitted))
            steps = proofs[rid] if not omitted and proofs and rid in proofs else list(evidence(view))
            cards.append(card(row, steps, len(cards) + 1))
        return render_page(cards)

"""Local, content-addressed Hopper reports. This section also runs inside Hopper."""

import hashlib
import json
import re
from pathlib import Path

from _review_page import card, render_page
from hopper_explain_call import (
    _format_path,
    _investigation_header,
    _read_record,
    atomic_output,
    make_investigation,
    write_json,
)

# Shared workspace (edit in _workspace.py, then run tools/sync_hopper.py).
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


# Shared report identity (edit in src/hopper_core/reports.py).
def report_digest(report: object) -> str:
    """Preserve schema 1's exact sorted JSON encoding, including spaces and ASCII escapes."""
    encoded = json.dumps(report, sort_keys=True, allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def checked_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError("Expected a SHA-256 identifier")
    return value


# End shared report identity.


def evidence(report):
    """Deduplicate proof steps in first-seen order for an offline reader."""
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
            pending.extend(reversed(list(item.values())))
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
    def create(cls, root, images):
        root = Path(root)
        identities = {image["sha256"]: image_identity(image) for image in images}
        if not 1 <= len(identities) <= 32:
            raise ValueError("Register 1–32 Apple Silicon slices")
        root.mkdir(mode=0o700)
        for name in cls.directories:
            (root / name).mkdir(mode=0o700)
        write_json(root / "manifest.json", {"format": _WORKSPACE_VERSION, "images": identities})
        ws = cls(root)
        ws.index()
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
        if not isinstance(self.images, dict) or not 1 <= len(self.images) <= 32:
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
        report = primary_report(report)
        _investigation_header(report, report["tool"])
        image = report["image"]
        if self.images.get(checked_id(image["sha256"])) != image_identity(image):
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
            if len(ids) > 256 or total > 64 << 20:
                raise ValueError("Select at most 256 records and 64 MiB per workspace")
        for rid in sorted(ids):
            yield rid, self.load(rid)

    def share(self, report):
        self.check(report)
        rid = report_digest(report)
        path = self.file(rid + ".json", "reports")
        proof = self.file(rid + ".json", "evidence")
        selection = self.file("selection.json")
        if path.exists():
            self.load(rid)
        else:
            size = len(json.dumps(report, indent=2).encode()) + 1
            if size > 8 << 20:
                raise ValueError("Report exceeds 8 MiB")
            existing = [self.file(key + ".json", "reports") for key, _ in self.records()]
            if len(existing) >= 256 or size + sum(p.stat().st_size for p in existing) > 64 << 20:
                raise ValueError("Workspace is full")
            write_json(path, report)
        write_json(proof, {"report_id": rid, "steps": list(evidence(report))})
        self.index()
        write_json(selection, {"report_id": rid})
        return rid

    def index(self):
        cards = []
        for rid, record in self.records():
            r = primary_report(record)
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
            cards.append(card(row, list(evidence(record)), len(cards) + 1))
        with atomic_output(self.file("index.html")) as out:
            out.write(render_page(cards))


# End shared workspace.

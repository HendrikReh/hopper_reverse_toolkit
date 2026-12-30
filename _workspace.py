"""Local, content-addressed Hopper reports. This section also runs inside Hopper."""

from contextlib import contextmanager
from contextvars import ContextVar
import os
import hashlib
from src.hopper_core.presentation import explain_claims, ordered_steps, summary_rows
from src.hopper_core.operations import checkpoint, current_budget
from src.hopper_core.workspace import durable_write, local_writer, sync_directory
from src.hopper_core.compat import parse_payload
import json
import re
from pathlib import Path
from src.hopper_core.disclosure import project
from src.hopper_core.reports import checked_id, report_digest

from _review_page import card, render_page
from hopper_explain_call import (
    WorkspaceLimits,
    check_limit,
    _format_path,
    _investigation_header,
    _read_record,
    make_investigation,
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
_LEGACY_VERSION = "hopper-workspace-1"
_WORKSPACE_VERSION = "hopper-workspace-2"


def image_identity(image):
    return {k: image[k] for k in _IMAGE_KEYS}


# Schema 1 producers wrote these proof groups in presentation order. Keep
# arrays in order and break ties between other fields by name, never insertion.
_PROOF_ORDER = {
    name: rank
    for rank, name in enumerate(
        (
            "call",
            "candidate",
            "destination",
            "flow",
            "inputs",
            "dispatch",
            "candidates",
            "result_flow",
            "alternatives",
            "uses",
            "callee_results",
            "relocations",
            "symbols",
            "sections",
            "evidence",
            "paths",
            "effects",
        )
    )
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


def facts(report):
    """Emit one path at a time. Never combine unrelated alternatives."""
    if report.get("kind") == "crash":
        for row in report["findings"]:
            yield row["text"], row
        return
    if report.get("kind") == "object":
        yield report["summary"], {"status": "confirmed"}
        for row in report["relocations"] + report["symbols"] + report["sections"]:
            yield row["instruction"], {"status": "confirmed", "evidence": [row]}
        return
    flow = report.get("result_flow", {})
    for row in flow.get("alternatives", []):
        yield f"{row['class']} → {row['value']}", row
    for row in [*flow.get("callee_results", []), *report.get("paths", [])]:
        yield _format_path(row), row
    for f in report.get("fields", []):
        yield f"{f['owner']}.{f['name']} = {f['value']}", f
    if "representation" in report:
        yield report["representation"]["description"], report["representation"]
    if "capture" in report:
        capture = report["capture"]
        yield (
            f"Possible capture +{capture['offset']} read by {capture['body']}. Runtime target unknown.",
            capture,
        )
    if "register" in report and "result" in report:
        value = report["result"]
        yield f"{report['register']} = {value.get('value', '?')}", value
    for step in report.get("across_calls", flow.get("uses", [])):
        yield step["instruction"], {"evidence": [step], "status": "inferred"}
    if report.get("summary"):
        yield report["summary"], report
    if report.get("origin") and report.get("kind") == "authentication":
        yield (
            "Unsigned origin " + report["origin"],
            {"status": "candidate", "evidence": report["evidence"]},
        )
    if report.get("condition") and not report.get("paths"):
        yield str(report["condition"]), report


def limits(report):
    return list(
        dict.fromkeys(
            [
                *report.get("warnings", []),
                *report.get("result_flow", {}).get("limitations", []),
                *([report["result"]["reason"]] if report.get("result", {}).get("reason") else []),
            ]
        )
    )


def projected_steps(source, projected):
    """Retain original reference numbers even when disclosure removes a row."""
    original, unique = {}, {}
    for step in source:
        key = step["address"], step["bytes"]
        original[key, step["instruction"]] = step
        unique[key] = None if key in unique else step
    result = []
    for step in projected:
        key = step["address"], step["bytes"]
        instruction = step["instruction"]
        saved = unique.get(key) if instruction == "[withheld]" else original.get((key, instruction))
        if saved is None:
            raise ValueError("Cannot safely resolve a filtered citation")
        result.append({**saved, "instruction": instruction})
    return result


class Workspace:
    """One reader snapshot per operation. Only the manifest publishes membership."""

    directories = ("reports", "evidence", "comparisons", "notes", "generations")

    @classmethod
    def create(cls, root, images, reports=()):
        root = Path(root)
        identities = {image["sha256"]: image_identity(image) for image in images}
        cls._registry(identities)
        ids, additions = cls._prepare(identities, reports)
        root.mkdir(mode=0o700)
        for name in cls.directories:
            (root / name).mkdir(mode=0o700)
        ws = cls.__new__(cls)
        ws._bind(root)
        ws.images = identities
        ws.workspace_id = os.urandom(16).hex()
        ws.legacy = False
        with local_writer(ws.root, ws.identity):
            ws._publish(
                {
                    "workspace": ws.workspace_id,
                    "images": identities,
                    "reports": {},
                    "comparisons": {},
                    "selected": None,
                },
                {},
                additions,
                ids[-1] if ids else None,
            )
        sync_directory(ws.root.parent)
        return ws

    def _bind(self, root):
        root = Path(root)
        if root.is_symlink() or not root.is_dir():
            raise ValueError("Select a local workspace directory")
        self.root = root.resolve()
        self.identity = self.root.stat()
        self._pinned = ContextVar("hopper_generation", default=None)
        self.warning = None

    def __init__(self, root):
        self._bind(root)
        manifest = self._manifest()
        self.legacy = manifest["format"] == _LEGACY_VERSION
        self.workspace_id = manifest.get("workspace")
        state = self._read_state(manifest)
        self.images = state["images"]

    def _manifest(self):
        try:
            manifest = _read_record(self.file("manifest.json"))
            if not isinstance(manifest, dict):
                raise ValueError("Malformed manifest")
            if manifest.get("format") not in (_WORKSPACE_VERSION, _LEGACY_VERSION):
                raise ValueError(
                    "Unsupported workspace format. Use a compatible reader or verified backup."
                )
            if manifest["format"] == _WORKSPACE_VERSION:
                if not isinstance(manifest.get("workspace"), str) or not re.fullmatch(
                    "[0-9a-f]{32}", manifest["workspace"]
                ):
                    raise ValueError("Invalid workspace identity")
                checked_id(manifest.get("generation"))
            return manifest
        except (ValueError, OSError) as exc:
            raise ValueError(
                f"Cannot read workspace manifest. Inspect a verified backup. {exc}"
            ) from exc

    @staticmethod
    def _registry(images):
        if not isinstance(images, dict) or not 1 <= len(images) <= WorkspaceLimits.images:
            raise ValueError("Register 1–32 Apple Silicon slices")
        for key, image in images.items():
            if (
                not isinstance(image, dict)
                or checked_id(key) != image.get("sha256")
                or set(image) != set(_IMAGE_KEYS)
                or image["architecture"] not in ("arm64", "arm64e")
            ):
                raise ValueError("Invalid image identity")

    def _legacy_state(self, manifest):
        reports = {}
        folder = self.file("manifest.json").parent / "reports"
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError("Invalid legacy reports directory")
        for path in folder.glob("*.json"):
            reports[checked_id(path.stem)] = None
            check_limit("reports", len(reports), WorkspaceLimits.reports)
        try:
            selection = self.file("selection.json")
            selected = _read_record(selection)["report_id"] if selection.exists() else None
        except (ValueError, KeyError, TypeError, OSError):
            selected = ""  # Invalid selection, reported separately from membership.
        return {
            "workspace": None,
            "images": manifest.get("images"),
            "reports": reports,
            "comparisons": {},
            "selected": selected,
        }

    def _read_state(self, manifest):
        if self.legacy != (
            manifest["format"] == _LEGACY_VERSION
        ) or self.workspace_id != manifest.get("workspace"):
            raise ValueError("Workspace identity changed. Reopen the investigation.")
        if self.legacy:
            state = self._legacy_state(manifest)
        else:
            digest = checked_id(manifest["generation"])
            state = _read_record(self.file(digest + ".json", "generations"))
            if (
                not isinstance(state, dict)
                or report_digest(state) != digest
                or state.get("workspace") != self.workspace_id
                or set(state) != {"workspace", "images", "reports", "comparisons", "selected"}
            ):
                raise ValueError("Invalid workspace generation. Inspect a verified backup.")
        self._registry(state["images"])
        if hasattr(self, "images") and state["images"] != self.images:
            raise ValueError("Workspace image registry changed")
        members = state["reports"]
        if not isinstance(members, dict) or not isinstance(state["comparisons"], dict):
            raise ValueError("Invalid generation membership")
        check_limit("reports", len(members), WorkspaceLimits.reports)
        for rid, proof in members.items():
            checked_id(rid)
            if not self.legacy:
                checked_id(proof)
        for pair, key in state["comparisons"].items():
            parts = pair.split("-")
            if len(parts) != 2 or not all(p in members for p in parts):
                raise ValueError("Invalid comparison references")
            checked_id(key)
        return state

    @contextmanager
    def pin(self):
        state = self._pinned.get()
        if state is not None:
            yield state
            return
        state = self._read_state(self._manifest())
        token = self._pinned.set(state)
        try:
            yield state
        finally:
            self._pinned.reset(token)

    @property
    def generation(self):
        with self.pin() as state:
            return report_digest(state)

    @contextmanager
    def writer(self):
        if self.legacy:
            raise ValueError(
                "Legacy workspace is read-only. Migrate to a separate copy before writing."
            )
        with local_writer(self.root, self.identity):
            # Writers always reconcile against disk, even inside a pinned request.
            current = self._read_state(self._manifest())
            token = self._pinned.set(current)
            try:
                yield current
            finally:
                self._pinned.reset(token)

    def file(self, name, folder=None):
        root = self.root
        if not os.path.samestat(self.identity, root.stat()) or root.is_symlink():
            raise ValueError("Workspace changed")
        if Path(name).name != name or name in ("", ".", ".."):
            raise ValueError("Invalid workspace name")
        if folder:
            if folder not in self.directories:
                raise ValueError("Invalid workspace directory")
            root = root / folder
            if root.is_symlink() or not root.is_dir():
                raise ValueError("Invalid workspace directory")
        p = root / name
        if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink != 1)):
            raise ValueError("Invalid workspace file")
        return p

    def selected(self):
        with self.pin() as state:
            rid = state["selected"]
            if rid is not None and checked_id(rid) not in state["reports"]:
                raise ValueError("Invalid shared selection. Select a committed report.")
            return rid

    def contains(self, rid):
        with self.pin() as state:
            return checked_id(rid) in state["reports"]

    def check(self, report):
        self._check(self.images, report)

    @staticmethod
    def _check(images, record):
        if not isinstance(record, dict):
            raise ValueError("Invalid report")
        report = primary_report(record)
        for item in (report, record.get("destination") if report is not record else None):
            if item is None:
                continue
            if not isinstance(item, dict) or not re.fullmatch(
                r"hopper_(explain_(branch|call|function|value|memory)|toolkit|object|crash)\.py",
                str(item.get("tool")),
            ):
                raise ValueError("Unsupported report tool")
            _investigation_header(item, item["tool"])
            image = item.get("image")
            if not isinstance(image, dict) or not all(k in image for k in _IMAGE_KEYS):
                raise ValueError("Missing image identity")
            if images.get(checked_id(image["sha256"])) != image_identity(image):
                raise ValueError("Image mismatch. Register this exact build and slice.")
            if item.get("analysis_state") == "incomplete":
                raise ValueError("Wait for Hopper analysis to finish")
            site = item.get("call_site") or item.get("site")
            if not (item.get("kind") == "crash" and not site and not item.get("confirmed")):
                if not isinstance(site, str) or not re.fullmatch("0x[0-9a-f]{1,16}", site):
                    raise ValueError("Invalid report address")

    def load(self, rid):
        with self.pin() as state:
            if checked_id(rid) not in state["reports"]:
                raise ValueError("Unknown report ID")
            report = _read_record(self.file(rid + ".json", "reports"))
            if rid != report_digest(report):
                raise ValueError("Saved report changed")
            self.check(report)
            if not self.legacy:
                proof = _read_record(self.file(rid + ".json", "evidence"))
                if (
                    report_digest(proof) != state["reports"][rid]
                    or proof.get("report_id") != rid
                    or proof.get("steps") != [list(row) for row in evidence(report)]
                ):
                    raise ValueError("Saved proof changed")
            return report

    def records(self, issues=None):
        """Strict for writes. Browsers can collect IDs that failed verification."""
        with self.pin() as state:
            return self._records(state, issues)

    def _records(self, state, issues):
        total = 0
        for rid in sorted(state["reports"]):
            checkpoint()
            token = self._pinned.set(state)
            try:
                size = self.file(rid + ".json", "reports").stat().st_size
                check_limit("workspace_bytes", total + size, WorkspaceLimits.workspace_bytes)
                record = self.load(rid)
                total += size
            except (ValueError, OSError, TypeError, KeyError, AttributeError, IndexError):
                if issues is None:
                    raise
                issues.append(rid)
                continue
            finally:
                self._pinned.reset(token)
            yield rid, record

    def share(self, report):
        return self.share_many([report])[0]

    def share_many(self, reports):
        ids, incoming = self._prepare(self.images, reports)
        with self.writer() as current:
            if ids:
                existing = dict(self.records())
                additions = {k: v for k, v in incoming.items() if k not in existing}
                self._publish(current, existing, additions, ids[-1])
        return ids

    @staticmethod
    def _encode(value):
        return (json.dumps(value, indent=2, allow_nan=False) + "\n").encode()

    @classmethod
    def _prepare(cls, images, reports):
        ids, incoming = [], {}
        total = 0
        for record in reports:
            checkpoint()
            raw = cls._encode(record)
            check_limit(
                "report_bytes", len(raw), WorkspaceLimits.report_bytes, "Report exceeds 8 MiB"
            )
            record = parse_payload(raw)
            cls._check(images, record)
            rid = report_digest(record)
            ids.append(rid)
            if rid not in incoming:
                total += len(raw)
                check_limit(
                    "workspace_bytes", total, WorkspaceLimits.workspace_bytes, "Workspace is full"
                )
                check_limit(
                    "reports", len(incoming) + 1, WorkspaceLimits.reports, "Workspace is full"
                )
                incoming[rid] = record
        return ids, incoming

    def select(self, rid):
        with self.writer() as current:
            self.load(rid)
            self._publish(current, dict(self.records()), {}, rid, reselect=True)

    def save_comparison(self, before, after, comparison):
        with self.writer() as current:
            self.load(before)
            self.load(after)
            key = report_digest(comparison)
            pairs = {**current["comparisons"], before + "-" + after: key}
            self._publish(
                {**current, "comparisons": pairs},
                dict(self.records()),
                {},
                self.selected(),
                comparison,
            )
            return self.file(key + ".json", "comparisons")

    def _immutable(self, folder, key, value):
        path = self.file(key + ".json", folder)
        raw = self._encode(value)
        check_limit("report_bytes", len(raw), WorkspaceLimits.report_bytes)
        if path.exists():
            if report_digest(_read_record(path)) != report_digest(value):
                raise ValueError("Conflicting immutable workspace object")
            return
        durable_write(path, raw)
        with self.file(path.name, folder).open("rb") as stream:
            if stream.read(len(raw) + 1) != raw:
                raise ValueError("Cannot verify staged workspace object")

    def _publish(self, current, existing, additions, selection, comparison=None, *, reselect=False):
        self.warning = None
        records = {**existing, **additions}
        check_limit("reports", len(records), WorkspaceLimits.reports, "Workspace is full")
        total = sum(self.file(rid + ".json", "reports").stat().st_size for rid in existing)
        total += sum(len(self._encode(v)) for v in additions.values())
        check_limit("workspace_bytes", total, WorkspaceLimits.workspace_bytes, "Workspace is full")
        if selection is not None and checked_id(selection) not in records:
            raise ValueError("Select a committed report")
        proofs = {
            rid: {"report_id": rid, "steps": list(evidence(record))}
            for rid, record in additions.items()
        }
        state = {
            **current,
            "selected": selection,
            "reports": {
                **current["reports"],
                **{rid: report_digest(proof) for rid, proof in proofs.items()},
            },
        }
        generation = report_digest(state)
        pointer = {
            "format": _WORKSPACE_VERSION,
            "workspace": self.workspace_id,
            "generation": generation,
        }
        manifest = self.file("manifest.json")
        self.file("index.html")
        for rid, record in additions.items():
            checkpoint()
            self._immutable("reports", rid, record)
            self._immutable("evidence", rid, proofs[rid])
        if additions:
            actual = sum(self.file(rid + ".json", "reports").stat().st_size for rid in records)
            check_limit(
                "workspace_bytes", actual, WorkspaceLimits.workspace_bytes, "Workspace is full"
            )
        if comparison is not None:
            self._immutable("comparisons", report_digest(comparison), comparison)
        for pair, key in state["comparisons"].items():
            saved = _read_record(self.file(key + ".json", "comparisons"))
            if (
                not isinstance(saved, dict)
                or report_digest(saved) != key
                or saved.get("report_ids", pair.split("-")) != pair.split("-")
            ):
                raise ValueError("Saved comparison changed")
        self._immutable("generations", generation, state)
        sync_directory(self.root)
        starting = self._pinned.get()
        previous = self._manifest() if manifest.exists() else None
        if starting is None:
            if previous is not None:
                raise ValueError("Workspace already exists")
        elif (
            previous is None
            or previous.get("workspace") != self.workspace_id
            or previous.get("generation") != report_digest(starting)
        ):
            raise ValueError("Workspace changed during publication. Reopen and verify.")
        # Publish only bounded operation receipts, atomically with membership.
        budget = current_budget()
        receipts = self._receipts(previous or {})
        if budget is not None:
            if budget.identifier in receipts:
                raise ValueError("Request already committed. Check its outcome.")
            receipts[budget.identifier] = generation
        if receipts:
            pointer["operations"] = dict(list(receipts.items())[-32:])
        checkpoint()
        # Explicit reselection also signals an open app browsing a different report.
        # Replace the pointer, while reusing the immutable generation.
        if previous != pointer or reselect:
            old_identity = manifest.stat() if previous == pointer else None
            try:
                durable_write(manifest, self._encode(pointer))
            except OSError:
                try:
                    observed = self._manifest() if manifest.exists() else None
                    if observed != pointer and observed != previous:
                        raise ValueError("Unexpected manifest")
                    committed = observed == pointer and (
                        old_identity is None or not os.path.samestat(old_identity, manifest.stat())
                    )
                except (OSError, ValueError) as exc:
                    raise ValueError(
                        "Publication outcome uncertain. Reopen and verify the workspace."
                    ) from exc
                if not committed:
                    raise
                self.warning = (
                    "Committed. Could not confirm directory durability. Reopen and verify."
                )
        if budget is not None:
            budget.committed = generation
        try:
            self._write_index(self._render_index(sorted(records.items()), generation))
        except (ValueError, OSError, KeyError, TypeError, AttributeError, IndexError):
            self.warning = "Committed. Refresh failed. Rebuild the workspace index."

    @staticmethod
    def _receipts(manifest):
        receipts = manifest.get("operations", {})
        if not isinstance(receipts, dict) or len(receipts) > 32:
            raise ValueError("Invalid operation history")
        return {
            key: checked_id(value)
            for key, value in receipts.items()
            if re.fullmatch("[0-9a-f]{32}", key)
        }

    def outcome(self, identifier):
        if not re.fullmatch("[0-9a-f]{32}", identifier):
            raise ValueError("Invalid request identifier")
        with self.pin():
            receipts = self._receipts(self._manifest())
            generation = receipts.get(identifier)
            if generation is None:
                return {"status": "unknown"}
            digest = checked_id(generation)
            saved = _read_record(self.file(digest + ".json", "generations"))
            if report_digest(saved) != digest or saved.get("workspace") != self.workspace_id:
                raise ValueError("Invalid publication receipt")
            return {"status": "committed", "generation": digest}

    def preview_export(self):
        with self.pin():
            return self._render_index(self.records(), self.generation)

    def preview(self):
        with self.pin():
            html = self.preview_export()
            return {
                "html": html,
                "generation": self.generation,
                "digest": hashlib.sha256(html.encode()).hexdigest(),
            }

    def index(self, expected=None):
        with self.writer():
            preview = self.preview()
            if expected is not None and checked_id(expected) != preview["digest"]:
                raise ValueError("Export changed. Review the current preview before sharing.")
            self._write_index(preview["html"])

    def _write_index(self, page):
        durable_write(self.file("index.html"), page.encode())

    def refresh_index(self, cards, generation):
        """A reader may repair a stale view only if its snapshot is still current."""
        if self.legacy:
            return
        expected = render_page(cards, generation)
        path = self.file("index.html")
        if path.exists():
            raw = expected.encode()
            with path.open("rb") as stream:
                if stream.read(len(raw) + 1) == raw:
                    return
        with self.writer():
            if self.generation == generation:
                self._write_index(expected)

    @classmethod
    def _render_index(cls, records, generation):
        cards = [cls.index_card(rid, record, i) for i, (rid, record) in enumerate(records, 1)]
        return render_page(cards, generation)

    @staticmethod
    def index_card(rid, record, number):
        view, omitted = project(record, "html")
        r = primary_report(view)
        kind = r.get("kind") or r["tool"].removeprefix("hopper_explain_").removesuffix(".py")
        proof = ordered_steps(r, evidence(view))
        if omitted:
            proof = projected_steps(ordered_steps(primary_report(record), evidence(record)), proof)
        findings, warnings = summary_rows(r, proof, facts(r), limits(r))
        scope = explain_claims(r, findings)
        observations = []
        for finding in findings:
            refs = " ".join("#" + str(ref) for ref in finding["refs"])
            # Keep the crash review's historical recorded/confirmed status labels.
            label = (f"{finding['status']}: " if kind == "crash" else f"{finding['origin']} · ")
            observations.append(f"{label}{finding['text']} {refs}".strip())
            for assumption in finding.get("assumptions", ()):
                observations.append(f"Assumption · {assumption}")
            if "unknown" in finding:
                detail = finding["unknown"]
                warnings.append(f"{detail['reason']} · {detail['next_evidence']}")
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
            "coverage": scope,
            "unresolved": list(warnings),
            "sha256": r["image"]["sha256"],
        }
        if omitted:
            row["unresolved"].append("Withheld " + ", ".join(omitted))
        return card(
            row,
            [
                (f"#{step['ref']} · {step['address']}", step["bytes"], step["instruction"])
                for step in proof
            ],
            number,
        )

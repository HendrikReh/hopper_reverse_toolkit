"""Offline workspace inspection and copy-only recovery. No scanning of v2 orphans."""

import hashlib
import json
import os
import stat
from pathlib import Path
from tempfile import TemporaryDirectory

from _workspace import Workspace, evidence
from src.hopper_core.compat import parse_payload
from src.hopper_core.limits import WorkspaceLimits
from src.hopper_core.reports import checked_id, report_digest
from src.hopper_core.workspace import durable_write, local_writer, sync_directory


def _tree(root, target=None):
    """Fingerprint relative names, empty directories and bytes. Never follow links."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Expected a local archive directory")
    if target:
        target.mkdir(mode=0o700)
    digest = hashlib.sha256()
    for path in sorted(root.iterdir()):
        mode = path.lstat()
        dest = target / path.name if target else None
        if stat.S_ISDIR(mode.st_mode):
            entry = ("directory", path.name, _tree(path, dest))
        elif stat.S_ISREG(mode.st_mode) and mode.st_nlink == 1:
            content = hashlib.sha256()
            with path.open("rb") as source:
                if dest:
                    with dest.open("xb") as out:
                        while chunk := source.read(1 << 20):
                            content.update(chunk)
                            out.write(chunk)
                        out.flush()
                        os.fsync(out.fileno())
                else:
                    while chunk := source.read(1 << 20):
                        content.update(chunk)
            entry = ("file", path.name, content.hexdigest())
        else:
            raise ValueError("Backup requires regular files and directories without links")
        digest.update(json.dumps(entry).encode() + b"\n")
    if target:
        sync_directory(target)
    return digest.hexdigest()


def _json(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("Expected a regular workspace file")
    with path.open("rb") as stream:
        item = parse_payload(stream.read(WorkspaceLimits.report_bytes + 1))
    if not isinstance(item, dict):
        raise ValueError("Expected a workspace record")
    return item


def _distinct(*roots):
    for path in roots:
        if path.is_symlink() or not path.parent.is_dir():
            raise ValueError("Choose local paths with existing parents")
        if sum(path.resolve().is_relative_to(other.resolve()) for other in roots) != 1:
            raise ValueError("Source, backup and destination must be separate trees")


def _stage(destination, build):
    if destination.exists() or destination.is_symlink():
        raise ValueError("Choose a new destination. Existing histories are preserved.")
    with TemporaryDirectory(dir=destination.parent) as temp:
        staged = Path(temp) / "copy"
        build(staged)
        with local_writer(destination.parent, destination.parent.stat()):
            if destination.exists() or destination.is_symlink():
                raise ValueError("Destination appeared during recovery")
            staged.rename(destination)
            sync_directory(destination.parent)


def verify_backup(backup):
    if backup.is_symlink():
        raise ValueError("Select the original backup directory")
    receipt = _json(backup / "receipt.json")
    expected = checked_id(receipt.get("tree"))
    if _tree(backup / "original") != expected:
        raise ValueError("Backup verification failed. Preserve both copies.")
    return expected


def _backup(source, backup, expected):
    def build(staged):
        staged.mkdir(mode=0o700)
        if _tree(source, staged / "original") != expected or _tree(staged / "original") != expected:
            raise ValueError("Workspace changed while copying")
        durable_write(staged / "receipt.json", json.dumps({"tree": expected}).encode())

    if not backup.exists():
        _stage(backup, build)
    if verify_backup(backup) != expected or _tree(source) != expected:
        raise ValueError("Backup does not match the source. Choose a fresh backup.")


def restore(backup, destination):
    _distinct(backup, destination)
    expected = verify_backup(backup)

    def build(staged):
        if _tree(backup / "original", staged) != expected or _tree(staged) != expected:
            raise ValueError("Restored bytes do not match backup")

    _stage(destination, build)
    return expected


def inspect_workspace(ws):
    """Keep broken items in the original history, out of the new membership."""
    damaged, invalid_notes, invalid_pairs, legacy_proof = [], [], [], []
    notes, comparisons = {}, {}
    with ws.pin() as state:
        records = dict(ws.records(damaged))
        try:
            selected = ws.selected()
            invalid_selection = selected is not None and selected not in records
        except ValueError:
            selected, invalid_selection = None, True
        if invalid_selection:
            selected = None
        for rid, record in records.items():
            try:
                path = ws.file(rid + ".md", "notes")
                if path.exists():
                    if path.stat().st_size > WorkspaceLimits.note_bytes:
                        raise ValueError("Oversized note")
                    notes[rid] = path.read_bytes()
                    notes[rid].decode("utf-8")
            except (OSError, ValueError):
                invalid_notes.append(rid)
            if ws.legacy:
                try:
                    proof = _json(ws.file(rid + ".json", "evidence"))
                    if proof.get("report_id") != rid or proof.get("steps") != [
                        list(s) for s in evidence(record)
                    ]:
                        legacy_proof.append(rid)
                except (OSError, ValueError):
                    legacy_proof.append(rid)
        pairs = state["comparisons"].items()
        if ws.legacy:
            folder = ws.file("probe", "comparisons").parent
            pairs = ((p.stem, p.stem) for p in sorted(folder.glob("*.json")))
        for pair, key in pairs:
            try:
                before, after = pair.split("-")
                if before not in records or after not in records:
                    raise ValueError("Missing comparison member")
                delta = _json(ws.file(key + ".json", "comparisons"))
                if not ws.legacy and report_digest(delta) != key:
                    raise ValueError("Comparison digest mismatch")
                if delta.get("report_ids", [before, after]) != [before, after]:
                    raise ValueError("Comparison ID mismatch")
                comparisons[pair] = delta
            except (ValueError, OSError):
                invalid_pairs.append(pair if not ws.legacy else "legacy comparison")
    problems = {
        "damaged_reports": damaged,
        "invalid_selection": invalid_selection,
        "invalid_notes": invalid_notes,
        "invalid_comparisons": invalid_pairs,
        "legacy_proof_differences": legacy_proof,
    }
    summary = {
        "legacy": ws.legacy,
        "reports": len(records),
        "selected": selected,
        "comparisons": len(comparisons),
        "notes": len(notes),
        "healthy": not any(problems.values()),
        **problems,
    }
    return summary, records, notes, comparisons


def convert(source, action, *, apply=False, backup=None, destination=None):
    with local_writer(source, source.stat()):
        original = Workspace(source)
        if original.legacy != (action == "migrate"):
            raise ValueError(
                "Use migrate for legacy workspaces and repair for generation workspaces"
            )
        summary, records, notes, comparisons = inspect_workspace(original)
        fingerprint = _tree(source)
        summary.update(source_tree=fingerprint, dry_run=not apply)
        if not apply:
            return summary
        if backup is None or destination is None:
            raise ValueError("Applying recovery requires --backup and --destination")
        _distinct(source, backup, destination)
        _backup(source, backup, fingerprint)
        receipt = "recovery.json"
        if destination.exists():
            previous = _json(destination / receipt)
            if previous.get("source_tree") != fingerprint or previous.get("action") != action:
                raise ValueError("Existing destination belongs to another history")
            result = Workspace(destination)
            if result.legacy or result.workspace_id != previous.get("workspace"):
                raise ValueError("Destination changed. Inspect it with workspace doctor.")
            return {**summary, "already_converted": True, "generation": result.generation}

        def build(staged):
            result = Workspace.create(staged, original.images.values())
            with result.writer() as state:
                keys = {}
                for pair, delta in comparisons.items():
                    keys[pair] = report_digest(delta)
                    result._immutable("comparisons", keys[pair], delta)
                result._publish({**state, "comparisons": keys}, {}, records, summary["selected"])
            for rid, raw in notes.items():
                durable_write(result.file(rid + ".md", "notes"), raw)
            checked, saved, saved_notes, saved_pairs = inspect_workspace(Workspace(staged))
            if (
                saved != records
                or saved_notes != notes
                or saved_pairs != comparisons
                or checked["selected"] != summary["selected"]
                or result.warning
            ):
                raise ValueError("Conversion failed verification. Reopen the original.")
            if _tree(source) != fingerprint or verify_backup(backup) != fingerprint:
                raise ValueError("Source or backup changed. Reopen the original.")
            summary["generation"] = result.generation
            durable_write(
                staged / receipt,
                json.dumps(
                    {
                        "source_tree": fingerprint,
                        "workspace": result.workspace_id,
                        "action": action,
                    }
                ).encode(),
            )

        _stage(destination, build)
        return summary


def add_commands(parser):
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("doctor", "verify", "migrate", "repair", "restore", "rebuild-index"):
        command = commands.add_parser(name)
        command.add_argument("source", type=Path)
        if name in ("migrate", "repair", "restore"):
            command.add_argument("--destination", type=Path, required=name == "restore")
        if name in ("migrate", "repair"):
            command.add_argument("--backup", type=Path)
            mode = command.add_mutually_exclusive_group()
            mode.add_argument(
                "--apply", action="store_true", help="Create a verified backup and a new workspace"
            )
            mode.add_argument(
                "--dry-run", action="store_true", help="Inspect without writing (default)"
            )

    return commands


def run(args):
    source = args.source
    if args.action == "restore":
        result = {"restored_tree": restore(source, args.destination)}
    elif args.action in ("migrate", "repair"):
        result = convert(
            source, args.action, apply=args.apply, backup=args.backup, destination=args.destination
        )
    elif args.action == "rebuild-index":
        ws = Workspace(source)
        ws.index()
        result = {"rebuilt": True}
    else:
        try:
            result = inspect_workspace(Workspace(source))[0]
        except (ValueError, OSError) as exc:
            raise ValueError(
                "Cannot establish membership. Use workspace restore with a verified backup."
            ) from exc
    print(json.dumps(result, indent=2))
    if args.action == "verify" and not result["healthy"]:
        raise SystemExit(1)

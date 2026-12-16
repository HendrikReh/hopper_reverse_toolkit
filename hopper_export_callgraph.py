"""Export a standalone Hopper call graph with call-site metadata."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, TextIO

# Shared exporter helpers (edit in hopper_export_callgraph.py, then run tools/sync_hopper.py).
VERSION = "1.5.2"

# Hopper injects Document and can run a script without __file__ or __main__.
try:
    HAS_HOPPER = Document is not None
except NameError:
    Document = None
    HAS_HOPPER = False


@contextmanager
def atomic_output(path: str | Path) -> Iterator[TextIO]:
    """Publish a complete file without following a pre-existing output symlink."""
    path = Path(path)
    temp = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            yield stream
        temp.replace(path)
    except BaseException:
        if temp is not None:
            temp.unlink(missing_ok=True)
        raise


def write_json(path: str | Path, payload: Any) -> None:
    with atomic_output(path) as stream:
        stream.write(json.dumps(payload, indent=2, allow_nan=False))
        stream.write("\n")


HOPPER_ERRORS = (
    AttributeError,
    LookupError,
    TypeError,
    ValueError,
    RuntimeError,
    OverflowError,
    OSError,
)


def optional(owner: Any, method: str, *args, default: Any = None) -> Any:
    """Read an optional property across Hopper API versions."""
    getter = getattr(owner, method, None)
    if getter is None:
        return default
    try:
        value = getter(*args)
    except HOPPER_ERRORS:
        return default
    return default if value is None else value


def to_hex(value: object) -> str | None:
    if isinstance(value, bool):
        return None
    try:
        address = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return hex(address) if address >= 0 else None


def tag_names(owner: Any) -> list[str]:
    return [
        str(name)
        for tag in optional(owner, "getTagList", default=())
        if tag is not None and (name := optional(tag, "getName"))
    ]


def procedures(segment: Any, warnings: list[str]) -> Iterator[tuple[Any, dict[str, Any]]]:
    """Read each procedure once. Hopper 6 exposes bounds on basic blocks."""
    try:
        indices = range(segment.getProcedureCount())
    except HOPPER_ERRORS as error:
        warnings.append(f"Procedure count unavailable: {error}")
        return
    for index in indices:
        try:
            proc = segment.getProcedureAtIndex(index)
            entry = proc.getEntryPoint()
            address = to_hex(entry)
            if address is None:
                raise ValueError("invalid entry point")
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping procedure {index}: {error}")
            continue

        info = {
            "entry_point": address,
            "start": to_hex(optional(proc, "getStartingAddress")) or address,
            "end": to_hex(optional(proc, "getEndingAddress")),
            "name": str(optional(segment, "getNameAtAddress", entry, default="")),
            "signature": str(optional(proc, "signatureString", default="")),
            "basic_block_count": optional(proc, "getBasicBlockCount", default=0),
            "tags": tag_names(proc),
        }
        yield proc, info


def export(
    document: Any, collect: Callable, suffix: str, fallback: str
) -> tuple[Path, dict[str, Any]]:
    if document is None and HAS_HOPPER:
        document = Document.getCurrentDocument()
    if document is None:
        raise RuntimeError("No active Hopper document.")

    # Waiting or decompiling in a batch script can deadlock Hopper's main thread.
    log = getattr(document, "log", print)
    if optional(document, "backgroundProcessActive", default=False):
        log("Warning: background analysis still active. Export may be incomplete.")

    executable = optional(document, "getExecutableFilePath")
    path = Path(f"{executable}{suffix}") if executable else Path.home() / fallback
    result = collect(document)
    write_json(path, result)
    for warning in result.get("warnings", []):
        log(f"Warning: {warning}")
    log(f"Export complete: {path}")
    return path, result


# End shared exporter helpers.


# Shared call collection (edit in hopper_export_callgraph.py, then run tools/sync_hopper.py).
CALL_TYPE_NAMES = {0: "none", 1: "unknown", 2: "direct", 3: "objc"}


def collect_calls(proc: Any, source: str, seen: set, warnings: list[str]) -> Iterator[dict]:
    try:
        calls = proc.getAllCallees()
    except HOPPER_ERRORS as error:
        warnings.append(f"Calls unavailable at {source}: {error}")
        return
    for call in calls or ():
        try:
            target = to_hex(call.toAddress())
            site = to_hex(call.fromAddress())
            kind = int(call.type())
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping call at {source}: {error}")
            continue
        key = source, target, site, kind
        if target is None or key in seen:
            continue
        seen.add(key)
        yield {
            "source": source,
            "target": target,
            "call_site": site,
            "call_type": kind,
            "call_type_name": CALL_TYPE_NAMES.get(kind, f"unknown-{kind}"),
        }


# End shared call collection.


def collect_callgraph(document: Any) -> dict[str, Any]:
    nodes, edges = [], []
    warnings = []
    seen = set()
    for segment in document.getSegmentsList():
        for proc, node in procedures(segment, warnings):
            node["id"] = node["entry_point"]
            nodes.append(node)
            edges.extend(collect_calls(proc, node["id"], seen, warnings))

    result = {
        "tool": "hopper_export_callgraph.py",
        "version": VERSION,
        "nodes": nodes,
        "edges": edges,
    }
    if warnings:
        result["warnings"] = warnings
    return result


def export_callgraph(document: Any = None) -> Path:
    path, _ = export(document, collect_callgraph, ".callgraph.json", "hopper_callgraph.json")
    return path


if HAS_HOPPER:
    export_callgraph()

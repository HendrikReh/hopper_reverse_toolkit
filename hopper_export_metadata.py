"""Export document, segment, symbol, and procedure metadata from Hopper."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, TextIO

# Shared exporter helpers (edit in hopper_export_callgraph.py, then run tools/sync_hopper.py).
VERSION = "1.6.1"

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


# Shared block bounds (edit in hopper_export_metadata.py, then run tools/sync_hopper.py).
def block_end(segment: Any, proc: Any, block: Any) -> int:
    """Return the first address past the block, including its final instruction."""
    end = block.getEndingAddress()
    # Hopper 6.6.3 reports the last instruction's start despite the API docstring.
    if optional(proc, "getBasicBlockAtAddress", end) == block:
        end += segment.getObjectLength(end)
    return end


# End shared block bounds.


def basic_block_details(segment: Any, proc: Any, count: int, warnings: list[str]) -> list[dict]:
    blocks = []
    for index in range(count):
        try:
            block = proc.getBasicBlock(index)
            start = to_hex(block.getStartingAddress())
            end = to_hex(block_end(segment, proc, block))
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping basic block {index}: {error}")
            continue
        successors = []
        for i in range(optional(block, "getSuccessorCount", default=0)):
            address = to_hex(optional(block, "getSuccessorAddressAtIndex", i))
            if address:
                successors.append(address)
        blocks.append(
            {
                "start": start,
                "end": end,
                "successors": successors,
                "tags": tag_names(block),
            }
        )
    return blocks


def local_variable_details(proc: Any, warnings: list[str]) -> list[dict]:
    details = []
    for variable in optional(proc, "getLocalVariableList", default=()):
        try:
            details.append(
                {
                    "name": str(variable.name() or ""),
                    "displacement": int(variable.displacement()),
                }
            )
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping local variable: {error}")
    return details


def segment_details(segment: Any, result: dict, warnings: list[str]) -> None:
    name = str(optional(segment, "getName", default=""))
    sections = []
    for index in range(optional(segment, "getSectionCount", default=0)):
        try:
            section = segment.getSection(index)
            sections.append(
                {
                    "name": str(section.getName() or ""),
                    "start": to_hex(section.getStartingAddress()),
                    "length": int(section.getLength()),
                    "flags": int(section.getFlags()),
                }
            )
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping section {index} in {name}: {error}")

    info = {
        "name": name,
        "start": to_hex(optional(segment, "getStartingAddress")),
        "length": optional(segment, "getLength", default=0),
        "file_offset": optional(segment, "getFileOffset", default=0),
        "sections": sections,
        "procedure_count": optional(segment, "getProcedureCount", default=0),
        "string_count": optional(segment, "getStringCount", default=0),
    }
    result["segments"].append(info)
    try:
        for address in segment.getNamedAddresses():
            result["symbols"].append(
                {
                    "segment": name,
                    "address": to_hex(address),
                    "name": str(optional(segment, "getNameAtAddress", address, default="")),
                }
            )
    except HOPPER_ERRORS as error:
        warnings.append(f"Symbols unavailable in {name}: {error}")

    try:
        strings = segment.getStringsList()
        if strings:
            info["strings"] = [
                {"address": to_hex(address), "value": str(text or "")} for text, address in strings
            ]
    except HOPPER_ERRORS as error:
        warnings.append(f"Strings unavailable in {name}: {error}")


def collect_metadata(document: Any) -> dict[str, Any]:
    entry = to_hex(optional(document, "getEntryPoint"))
    result = {
        "tool": "hopper_export_metadata.py",
        "version": VERSION,
        "document": {
            "name": str(optional(document, "getDocumentName", default="")),
            "database_path": str(optional(document, "getDatabaseFilePath", default="")),
            "file_path": str(optional(document, "getExecutableFilePath", default="")),
            "entry_point": entry,
            "is_64_bit": optional(document, "is64Bits"),
        },
        "segments": [],
        "symbols": [],
        "procedures": [],
        "entry_points": [entry] if entry else [],
    }
    warnings = []
    for segment in document.getSegmentsList():
        segment_details(segment, result, warnings)
        for proc, info in procedures(segment, warnings):
            blocks = basic_block_details(segment, proc, info["basic_block_count"], warnings)
            info.update(
                heap_size=optional(proc, "getHeapSize", default=0),
                local_variables=local_variable_details(proc, warnings),
                basic_block_count=len(blocks),
                basic_blocks=blocks,
            )
            result["procedures"].append(info)
    if warnings:
        result["warnings"] = warnings
    return result


def export_hopper_metadata(document: Any = None) -> tuple[Path, dict[str, Any]]:
    return export(document, collect_metadata, ".hopper_export.json", "hopper_export.json")


if HAS_HOPPER:
    export_hopper_metadata()

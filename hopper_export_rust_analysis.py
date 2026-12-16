"""Export Rust-oriented function and call data from Hopper."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, TextIO

# Shared exporter helpers (edit in hopper_export_callgraph.py, then run tools/sync_hopper.py).
VERSION = "1.6.0"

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


# Shared block bounds (edit in hopper_export_metadata.py, then run tools/sync_hopper.py).
def block_end(segment: Any, proc: Any, block: Any) -> int:
    """Return the first address past the block, including its final instruction."""
    end = block.getEndingAddress()
    # Hopper 6.6.3 reports the last instruction's start despite the API docstring.
    if optional(proc, "getBasicBlockAtAddress", end) == block:
        end += segment.getObjectLength(end)
    return end


# End shared block bounds.


# Allow crate suffixes (serde_json) and length-prefixed Rust symbols (4ring).
# Matching inside a word would classify String as ring.
CRATE = re.compile(
    r"(?<![a-z])(?:tokio|axum|hyper|serde|tracing|rustls|ring|sqlx|reqwest|tower)(?![a-z])"
)


def guess_crate(name: str) -> str:
    normalized = name.lower()
    match = CRATE.search(normalized)
    if match:
        return match.group()
    return "std" if "std::" in normalized else "unknown"


def demangle_symbols(names: Iterable[str]) -> dict[str, str]:
    """Pass distinct single-line names as data, never as rustfilt command options."""
    executable = shutil.which("rustfilt")
    if not executable or not Path(executable).is_absolute():
        return {}
    unique = list(
        dict.fromkeys(name for name in names if name and "\n" not in name and "\r" not in name)
    )
    results = {}
    for offset in range(0, len(unique), 4096):
        batch = unique[offset : offset + 4096]
        # Mach-O adds one linker underscore to both Rust v0 and legacy symbols.
        symbols = [name[1:] if name.startswith(("__R", "__ZN")) else name for name in batch]
        try:
            output = subprocess.run(
                [executable],
                input="\n".join(symbols) + "\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                encoding="utf-8",
                check=True,
                timeout=10,
            ).stdout
        except (OSError, UnicodeError, subprocess.SubprocessError):
            break
        lines = output.removesuffix("\n").split("\n")
        if len(lines) == len(batch):
            for name, symbol, text in zip(batch, symbols, lines):
                results[name] = text if text and text != symbol else name
    return results


def procedure_size(segment: Any, proc: Any, info: dict[str, Any], warnings: list[str]) -> int:
    start = int(info["start"], 16)
    if info["end"] is not None:
        return max(0, int(info["end"], 16) - start)
    # Hopper 6 has no procedure bounds. Count block bytes without including gaps.
    size = 0
    for index in range(info["basic_block_count"]):
        try:
            block = proc.getBasicBlock(index)
            size += max(0, block_end(segment, proc, block) - block.getStartingAddress())
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping block {index} at {start:#x}: {error}")
    return size


def collect_analysis(document: Any) -> dict[str, Any]:
    functions, calls = [], []
    warnings = []
    seen = set()
    for segment in document.getSegmentsList():
        for proc, info in procedures(segment, warnings):
            entry = info["entry_point"]
            functions.append(
                {
                    "address": info["start"],
                    "name_mangled": info["name"],
                    "size": procedure_size(segment, proc, info, warnings),
                    "entry_point": entry,
                    "signature": info["signature"],
                    "basic_block_count": info["basic_block_count"],
                    "local_variable_count": len(optional(proc, "getLocalVariableList", default=())),
                    "tags": info["tags"],
                }
            )
            calls.extend(collect_calls(proc, entry, seen, warnings))

    demangled = demangle_symbols(f["name_mangled"] for f in functions)
    for function in functions:
        name = function["name_mangled"]
        function["name_demangled"] = demangled.get(name, name)
        function["crate"] = guess_crate(function["name_demangled"])

    result = {
        "tool": "hopper_export_rust_analysis.py",
        "version": VERSION,
        "functions": functions,
        "calls": calls,
    }
    if warnings:
        result["warnings"] = warnings
    return result


def export_analysis(document: Any = None) -> Path:
    path, _ = export(document, collect_analysis, ".analysis.json", "hopper_analysis.json")
    return path


if HAS_HOPPER:
    export_analysis()

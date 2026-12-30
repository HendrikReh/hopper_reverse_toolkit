"""Export Rust-oriented function and call data from Hopper."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, TextIO

# Shared image identity (edit in _apple.py, then run tools/sync_hopper.py).
VERSION = "2.5.1"
SCHEMA_VERSION = 1
MACH64 = b"\xcf\xfa\xed\xfe"
FAT_FORMATS = {
    b"\xca\xfe\xba\xbe": ">5I",
    b"\xca\xfe\xba\xbf": ">IIQQII",
    b"\xbe\xba\xfe\xca": "<5I",
    b"\xbf\xba\xfe\xca": "<IIQQII",
}


# Shared domain limits (edit in src/hopper_core/limits.py).
class DomainError(ValueError):
    code = "invalid_request"
    recovery = "Check the selected report and request parameters."


class UnsupportedPattern(DomainError):
    code = "unsupported_pattern"
    recovery = "Select a supported operation or inspect the original evidence."


class SliceUnavailable(UnsupportedPattern):
    code = "slice_unavailable"
    recovery = "Select an architecture present in the supplied image."


class LimitExceeded(DomainError):
    code = "limit_exceeded"
    recovery = "Reduce the requested scope or page the response."

    def __init__(self, limit: str, maximum: int, message: str):
        super().__init__(message)
        self.limit = limit
        self.maximum = maximum


class WorkspaceLimits:
    images = 32
    reports = 256
    report_bytes = 8 << 20
    workspace_bytes = 64 << 20
    note_bytes = 64 << 10
    response_bytes = 512 << 10
    live_reports = 16
    page_items = 64


class AnalysisBudget:
    sites = 8192
    explanations = 128
    candidates = 64
    discovery_functions = 8192
    discovery_bytes = 4 << 20
    discovery_sites = 128
    alternatives = 16


def check_limit(
    name: str, amount: int, maximum: int, message: str = "Request exceeds budget"
) -> None:
    if type(amount) is not int or amount < 0:
        raise DomainError("Invalid count")
    if amount > maximum:
        raise LimitExceeded(name, maximum, message)


def truncation(limit: str, maximum: int) -> dict[str, str | int]:
    return {"reason": "limit_exceeded", "coverage": "truncated", "limit": limit, "maximum": maximum}


# End shared domain limits.


def slice_ranges(file):
    size = file.seek(0, 2)
    file.seek(0)
    magic = file.read(4)
    if magic not in FAT_FORMATS:
        if magic != MACH64:
            raise ValueError("Expected a 64-bit little-endian Mach-O executable")
        yield 0, size, None
        return
    fmt = FAT_FORMATS[magic]
    count = int.from_bytes(file.read(4), "big" if fmt[0] == ">" else "little")
    stride = struct.calcsize(fmt)
    if not 1 <= count <= 128 or 8 + count * stride > size:
        raise ValueError("Invalid universal binary table")
    table = file.read(count * stride)
    previous = 8 + count * stride
    for cpu, subtype, start, length, *_ in sorted(
        struct.iter_unpack(fmt, table), key=lambda r: r[2]
    ):
        if start < previous or length < 32 or start + length > size:
            raise ValueError("Invalid or overlapping Mach-O slice")
        previous = start + length
        if cpu & 0x01000000:
            yield start, length, (cpu, subtype)


def mach_commands(header):
    count, size = struct.unpack_from("<II", header, 16)
    if size != len(header) - 32:
        raise ValueError("Truncated load commands")
    pos = 32
    for _ in range(count):
        if pos + 8 > len(header):
            raise ValueError("Missing load command")
        kind, length = struct.unpack_from("<II", header, pos)
        if length < 8 or length % 8 or pos + length > len(header):
            raise ValueError("Invalid load command size")
        yield kind, header[pos : pos + length]
        pos += length
    if pos != len(header):
        raise ValueError("Invalid load command count")


def select_image(path, arch=None, segment=None):
    """Match the mapped Mach header, never the host CPU or the first fat slice."""
    matches = []
    with Path(path).open("rb") as file:
        for start, length, expected in slice_ranges(file):
            file.seek(start)
            prefix = file.read(32)
            if len(prefix) != 32 or prefix[:4] != MACH64:
                raise ValueError("Invalid Mach-O header")
            cpu, subtype = struct.unpack_from("<II", prefix, 4)
            if expected and (cpu, subtype) != expected:
                raise ValueError("Slice disagrees with universal binary table")
            name = {0x0100000C: "arm64", 0x01000007: "x86_64"}.get(cpu, hex(cpu))
            if name == "arm64" and subtype & 0xFFFFFF == 2:
                name = "arm64e"
            if arch and name != arch:
                continue
            size = struct.unpack_from("<I", prefix, 20)[0]
            if size > min(length - 32, 16 << 20):
                raise ValueError("Invalid Mach-O load command range")
            header = prefix + file.read(size)
            if segment is not None:
                base = segment.getStartingAddress()
                if segment.readBytes(base, len(header)) != header:
                    continue
            preferred = identifier = None
            for kind, cmd in mach_commands(header):
                if kind == 0x1B:
                    if identifier is not None or len(cmd) != 24:
                        raise ValueError("Invalid or repeated LC_UUID")
                    identifier = str(uuid.UUID(bytes=cmd[8:])).upper()
                if kind == 0x19 and cmd[8:24].rstrip(b"\0") == b"__TEXT":
                    if len(cmd) < 72 or preferred is not None:
                        raise ValueError("Invalid or repeated __TEXT mapping")
                    preferred, _, offset, span = struct.unpack_from("<4Q", cmd, 24)
                    if offset or span > length or span < len(header):
                        raise ValueError("Invalid __TEXT mapping")
            if preferred is None or not identifier or not uuid.UUID(identifier).int:
                raise ValueError("A __TEXT mapping and build UUID are required")
            matches.append((start, length, cpu, subtype, name, preferred, identifier, header))
        if len(matches) != 1:
            raise SliceUnavailable(
                "Expected one matching Mach-O slice. Check the document or select --arch"
            )
        start, length, cpu, subtype, name, preferred, identifier, header = matches[0]
        file.seek(start)
        digest = hashlib.sha256()
        remaining = length
        while remaining:
            block = file.read(min(remaining, 1 << 20))
            if not block:
                raise ValueError("Truncated Mach-O slice")
            digest.update(block)
            remaining -= len(block)
    manifest = {
        "format": "Mach-O",
        "architecture": name,
        "cpu_type": cpu,
        "cpu_subtype": subtype,
        "uuid": identifier,
        "sha256": digest.hexdigest(),
        "slice_offset": start,
        "slice_size": length,
        "preferred_base": hex(preferred),
        "image_base": hex(preferred if segment is None else segment.getStartingAddress()),
    }
    return manifest, header


def document_image(document):
    text = [s for s in document.getSegmentsList() if s.getName() in ("__TEXT", "TEXT")]
    if len(text) != 1:
        raise ValueError("Cannot identify a unique __TEXT segment")
    return select_image(document.getExecutableFilePath(), segment=text[0])


# End shared image identity.


# Shared exporter helpers (edit in hopper_export_callgraph.py, then run tools/sync_hopper.py).
# Hopper injects Document and can run a script without __file__ or __main__.
try:
    HAS_HOPPER = Document is not None
except NameError:
    Document = None
    HAS_HOPPER = False


# Shared JSON output (edit in hopper_export_callgraph.py, then run tools/sync_hopper.py).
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


def _write_graph(stream, payload):
    """Batch large top-level arrays while retaining the stdlib's fast encoder."""
    stream.write("{\n")
    for index, (key, value) in enumerate(payload.items()):
        if index:
            stream.write(",\n")
        if not isinstance(value, list) or not value:
            # Drop the enclosing object, preserving the field's indentation.
            field = json.dumps({key: value}, indent=2, allow_nan=False)
            stream.write(field.removeprefix("{\n").removesuffix("\n}"))
            continue
        stream.write("  " + json.dumps(key) + ": [\n")
        for start in range(0, len(value), 512):
            if start:
                stream.write(",\n")
            # An outer array puts each item at the same depth as in the document.
            chunk = json.dumps([value[start:start + 512]], indent=2, allow_nan=False)
            stream.write(chunk.removeprefix("[\n  [\n").removesuffix("\n  ]\n]"))
        stream.write("\n  ]")
    stream.write("\n}")


def write_json(path: str | Path, payload: Any) -> None:
    with atomic_output(path) as stream:
        if (isinstance(payload, dict) and all(isinstance(k, str) for k in payload)
                and any(isinstance(v, list) and len(v) > 512 for v in payload.values())):
            _write_graph(stream, payload)
        else:
            json.dump(payload, stream, indent=2, allow_nan=False)
        stream.write("\n")


# End shared JSON output.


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


def export_context(document, warnings):
    state = optional(document, "backgroundProcessActive")
    try:
        image, _ = document_image(document)
    except HOPPER_ERRORS as error:
        image = None
        warnings.append(f"Image identity unavailable: {error}")
    return {
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "analysis_state": "unknown" if state is None else ("incomplete" if state else "ready"),
        "image": image,
    }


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
            "hopper_demangled": optional(segment, "getDemangledNameAtAddress", entry),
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
        if target == "0xffffffffffffffff":
            target = None
        key = source, target, site, kind
        if key in seen or (target is None and site is None):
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
    context = export_context(document, warnings)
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
        **context,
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

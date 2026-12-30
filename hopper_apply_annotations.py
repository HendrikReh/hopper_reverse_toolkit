"""Apply a reviewed JSON file to the active Hopper document."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import uuid
from pathlib import Path
from typing import Any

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


try:
    HAS_HOPPER = Document is not None
except NameError:
    Document = None
    HAS_HOPPER = False

FIELDS = {
    "labels": "name",
    "comments": "comment",
    "inline_comments": "comment",
    "tags": "tag",
    "colors": "color",
    "bookmarks": "name",
}


def parse_address(value: object) -> int:
    if isinstance(value, str):
        text = value.strip().lower()
        if re.fullmatch(r"0x[0-9a-f]+|[0-9]+", text):
            value = int(text, 16 if text.startswith("0x") else 10)
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("Expected an unsigned 64-bit address")
    return value


def parse_color(value: object) -> int:
    if isinstance(value, str):
        text = value.strip().lower()
        if re.fullmatch(r"(?:#|0x)?[0-9a-f]{1,8}", text):
            value = int(text.removeprefix("#"), 16)
    if type(value) is not int or not 0 <= value < 2**32:
        raise ValueError("Expected a 32-bit color")
    return value


def is_mach_document(document):
    for segment in document.getSegmentsList():
        if segment.getName() == "__TEXT":
            return True
        if (
            segment.getName() == "TEXT"
            and hasattr(segment, "readBytes")
            and segment.readBytes(segment.getStartingAddress(), 4) == MACH64
        ):
            return True
    path = document.getExecutableFilePath()
    if path and Path(path).is_file():
        with Path(path).open("rb") as file:
            magic = file.read(4)
        return magic == MACH64 or magic in FAT_FORMATS
    return False


def verify_identity(document, payload):
    if "schema_version" not in payload and "image" not in payload:
        if is_mach_document(document):
            raise ValueError("Mach-O annotations require a versioned image and byte checks")
        return None
    if (
        type(payload.get("schema_version")) is not int
        or payload["schema_version"] != SCHEMA_VERSION
    ):
        raise ValueError("Unsupported annotation schema")
    image = payload.get("image")
    if not isinstance(image, dict):
        raise TypeError("Missing image identity")
    if document.backgroundProcessActive():
        raise ValueError("Wait for Hopper analysis to finish before applying annotations")
    current, _ = document_image(document)
    for key in (
        "format",
        "uuid",
        "architecture",
        "cpu_type",
        "cpu_subtype",
        "sha256",
        "preferred_base",
    ):
        if type(image.get(key)) is not type(current[key]) or image[key] != current[key]:
            raise ValueError(f"Image mismatch ({key}). No annotations applied.")
    return parse_address(image.get("image_base")), parse_address(current["image_base"])


def current_value(document, segment, address, kind, value):
    if kind == "labels":
        return segment.getNameAtAddress(address) or None
    if kind == "comments":
        return segment.getCommentAtAddress(address) or None
    if kind == "inline_comments":
        return segment.getInlineCommentAtAddress(address) or None
    if kind == "tags":
        return next(
            (t.getName() for t in document.getTagListAtAddress(address) if t.getName() == value),
            None,
        )
    if kind == "colors":
        return document.getColorAtAddress(address) if document.hasColorAtAddress(address) else None
    if document.hasBookmarkAtAddress(address):
        return document.getBookmarkName(address) or ""
    return None


def check_record(document, segment, address, kind, value, record):
    expected = record.get("expected_bytes")
    if not isinstance(expected, str) or not re.fullmatch(r"[a-fA-F0-9]{8}", expected):
        raise ValueError("Expected four bytes in expected_bytes")
    if segment.readBytes(address, 4) != bytes.fromhex(expected):
        raise ValueError(f"Bytes changed at {address:#x}")
    if "expected_value" not in record:
        raise ValueError("Missing expected_value")
    before = current_value(document, segment, address, kind, value)
    if (before is not None and before == value) or (
        kind == "bookmarks" and value is None and before == ""
    ):
        return False
    if type(before) is not type(record["expected_value"]) or before != record["expected_value"]:
        raise ValueError(f"Existing {kind} conflict at {address:#x}")
    return True


def validated_annotations(document: Any, payload: dict):
    """Validate the entire payload before making any change to the live document."""
    if not isinstance(payload, dict) or payload.keys() - FIELDS.keys() - {
        "schema_version",
        "image",
    }:
        raise ValueError("Expected an object with known annotation categories")
    bases = verify_identity(document, payload)
    seen = set()
    for kind, field in FIELDS.items():
        records = payload.get(kind, [])
        if not isinstance(records, list):
            raise TypeError(f"{kind} must be a list")
        for index, record in enumerate(records):
            try:
                if not isinstance(record, dict):
                    raise TypeError("Expected an object")
                address = parse_address(record.get("address"))
                if bases:
                    offset = parse_address(record.get("offset"))
                    if address != bases[0] + offset:
                        raise ValueError("Inconsistent image-relative offset")
                    address = parse_address(bases[1] + offset)
                segment = document.getSegmentAtAddress(address)
                if segment is None:
                    raise ValueError(f"Unmapped address {address:#x}")
                value = record.get(field)
                if kind == "colors":
                    value = parse_color(value)
                elif kind != "bookmarks" or value is not None:
                    if not isinstance(value, str) or not value.strip() or "\0" in value:
                        raise ValueError(f"Expected non-empty text for {field}")
                    value.encode("utf-8")
                if bases:
                    key = (kind, address, value if kind == "tags" else None)
                    if key in seen:
                        raise ValueError("Duplicate annotation")
                    seen.add(key)
                    if not check_record(document, segment, address, kind, value, record):
                        continue
            except (TypeError, ValueError, OverflowError) as error:
                raise ValueError(f"{kind}[{index}] {error}") from error
            yield kind, address, segment, value, record


def preview_annotations(document, payload):
    return describe_changes(validated_annotations(document, payload))


def describe_changes(changes):
    return [
        {
            "kind": kind,
            "address": hex(address),
            "before": record.get("expected_value"),
            "after": value,
        }
        for kind, address, _, value, record in changes
    ]


def apply_annotations(document: Any, payload: dict[str, Any], *, reviewed=None) -> dict[str, int]:
    changes = list(validated_annotations(document, payload))
    if reviewed is not None and describe_changes(changes) != reviewed:
        raise ValueError("The changes no longer match the preview. Review the file again.")
    summary = dict.fromkeys(FIELDS, 0)
    try:
        for kind, address, segment, value, record in changes:
            if "image" in payload and not check_record(
                document, segment, address, kind, value, record
            ):
                continue
            if kind == "labels":
                result = document.setNameAtAddress(address, value)
            elif kind == "comments":
                result = segment.setCommentAtAddress(address, value)
            elif kind == "inline_comments":
                result = segment.setInlineCommentAtAddress(address, value)
            elif kind == "tags":
                result = document.addTagAtAddress(document.buildTag(value), address)
            elif kind == "colors":
                result = document.setColorAtAddress(value, address)
            else:
                result = document.setBookmarkAtAddress(address, value)
            if result is False:
                raise RuntimeError(f"Hopper rejected {kind} at {address:#x}")
            summary[kind] += 1
            if "image" in payload:
                document.log(f"Applied {kind} at {address:#x}")
    finally:
        if any(summary.values()):
            document.refreshView()
    return summary


def run() -> None:
    document = Document.getCurrentDocument()
    if document is None:
        raise RuntimeError("No active Hopper document.")
    try:
        executable = document.getExecutableFilePath()
    except (AttributeError, RuntimeError, OSError):
        executable = None
    start_dir = Path(executable).parent if executable else Path.home()
    selected = Document.askFile("Select annotations JSON", str(start_dir), False)
    if not selected:
        return
    with Path(selected).open(encoding="utf-8") as stream:
        payload = json.load(stream)
    preview = preview_annotations(document, payload)
    if not preview:
        document.log("No changes to apply.")
        return
    lines = [
        f"{item['kind']} {item['address']}  {item['before']!r} → {item['after']!r}"
        for item in preview
    ]
    if "image" not in payload:
        lines.insert(0, "Legacy annotations. Identity and previous values are unverified.")
    else:
        image = payload["image"]
        lines.insert(0, f"{image['architecture']}  {image['uuid']}")
    document.log("\n".join(lines))
    if (
        Document.message(
            "\n".join(lines[:12])[:1600] + f"\nReview all {len(preview)} changes in the log.",
            ["Cancel", "Apply"],
        )
        != 1
    ):
        return
    if Document.getCurrentDocument() != document:
        raise ValueError("The active document changed during review")
    summary = apply_annotations(document, payload, reviewed=preview)
    document.log(f"Applied annotations from {selected}: {summary}")


if HAS_HOPPER:
    try:
        run()
    except (ValueError, TypeError, OSError, RuntimeError) as error:
        Document.message(str(error), ["Close"])

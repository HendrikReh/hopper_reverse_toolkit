"""Explain one Apple silicon call from Hopper or a Mach-O file."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import uuid
from bisect import bisect_right
from collections.abc import Iterator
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


# Shared Apple tools (edit in _apple.py, then run tools/sync_hopper.py).
def apple_tool(args, stdin=""):
    return subprocess.run(
        ["/usr/bin/xcrun", *args],
        input=stdin,
        encoding="utf-8",
        check=True,
        capture_output=True,
        timeout=15,
    ).stdout


def dyld_info(path, image, *flags):
    arch = image["architecture"]
    subtype = image["cpu_subtype"]
    if arch == "arm64e" and subtype & 0x80000000:
        arch += f".v{(subtype >> 24) & 15}"
    output = apple_tool(["dyld_info", "-arch", arch, *flags, str(Path(path).resolve())])
    if not output.partition("\n")[0].endswith(f"[{arch}]:"):
        raise ValueError("dyld_info did not report the expected architecture")
    return output


def swift_names(names):
    """Demangle in batches, preserving the original when the tool is unavailable."""
    symbols = list(
        dict.fromkeys(
            n
            for n in names
            if n.startswith(("$s", "_$s", "$S", "_$S", "_T"))
            and len(n.splitlines()) == 1
            and not n.endswith(("\n", "\r"))
            and "\0" not in n
        )
    )
    result = {}
    for i in range(0, len(symbols), 1024):
        batch = symbols[i : i + 1024]
        try:
            lines = apple_tool(
                ["swift-demangle", "--compact"], "\n".join(batch) + "\n"
            ).splitlines()
        except (OSError, ValueError, subprocess.SubprocessError):
            break
        if len(lines) == len(batch):
            result.update({k: v for k, v in zip(batch, lines) if v and v != k})
    return result


# End shared Apple tools.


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


try:
    HAS_HOPPER = Document is not None
except NameError:
    Document = None
    HAS_HOPPER = False

STUB_SECTIONS = {"__stubs", "__auth_stubs", "__objc_stubs"}


# Shared ARM64 analysis (edit in hopper_explain_call.py, then run tools/sync_hopper.py).
class Text:
    """Read file-backed __TEXT sections using unslid virtual addresses."""

    def __init__(self, file, image, header):
        self.file = file
        self.image = image
        self.slide = int(image["image_base"], 16) - int(image["preferred_base"], 16)
        self.sections = []
        self.starts = None
        self.callers = None
        self.index_limit = None
        self.decoded = {}
        self.predecessors = {}
        self.bindings = {}
        self.document = None
        self.data_ranges = []
        self.data_sections = []
        self.dispatch_index = None
        self.result_bodies = {}
        for kind, cmd in mach_commands(header):
            if kind == 0x19 and cmd[8:24].rstrip(b"\0") in (
                b"__DATA_CONST",
                b"__DATA",
                b"__AUTH_CONST",
                b"__AUTH",
            ):
                if len(cmd) < 72:
                    raise ValueError("Invalid data segment")
                start, size = struct.unpack_from("<QQ", cmd, 24)
                if start + size > 1 << 64:
                    raise ValueError("Invalid data address range")
                self.data_ranges.append((start, start + size))
                fileoff, length = struct.unpack_from("<QQ", cmd, 40)
                count = struct.unpack_from("<I", cmd, 64)[0]
                if 72 + 80 * count != len(cmd) or fileoff + length > image["slice_size"]:
                    raise ValueError("Malformed data mapping")
                for pos in range(72, len(cmd), 80):
                    name, addr, span, offset = struct.unpack_from("<16s16xQQI", cmd, pos)
                    flags = struct.unpack_from("<I", cmd, pos + 64)[0]
                    if not span or flags & 255 in (1, 12, 18):  # zero-fill
                        continue
                    if (
                        addr < start
                        or offset < fileoff
                        or addr - start != offset - fileoff
                        or addr + span > start + size
                        or offset + span > fileoff + length
                    ):
                        raise ValueError("Data section exceeds segment")
                    self.data_sections.append(
                        (addr, addr + span, offset, name.rstrip(b"\0").decode())
                    )
            if kind != 0x19 or cmd[8:24].rstrip(b"\0") != b"__TEXT":
                continue
            segment_start, _, _, segment_size = struct.unpack_from("<4Q", cmd, 24)
            count = struct.unpack_from("<I", cmd, 64)[0]
            if 72 + 80 * count != len(cmd):
                raise ValueError("Malformed __TEXT section table")
            for pos in range(72, len(cmd), 80):
                name, addr, size, offset = struct.unpack_from("<16s16xQQI", cmd, pos)
                if not size:
                    continue
                if addr != segment_start + offset or offset + size > segment_size:
                    raise ValueError("Section exceeds the __TEXT mapping")
                self.sections.append((addr, addr + size, offset, name.rstrip(b"\0").decode()))

    def location(self, address):
        for start, end, offset, name in self.sections:
            if start <= address < end:
                return (
                    name,
                    self.image["slice_offset"] + offset + address - start,
                    end - address,
                )
        return None, None, 0

    def read(self, address, size):
        _, offset, available = self.location(address)
        if available < size:
            raise ValueError(f"Outside the mapped section at {address:#x}")
        self.file.seek(offset)
        data = self.file.read(size)
        if len(data) != size:
            raise ValueError("Truncated section")
        if self.document is not None:
            mapped = address + self.slide
            segment = self.document.getSegmentAtAddress(mapped)
            if not segment or segment.readBytes(mapped, size) != data:
                raise ValueError(f"Trace at {mapped:#x} differs from the original image")
        return data

    def read_data(self, address, size, sections):
        """Read a scalar, not a relocated pointer, from exactly one file-backed range."""
        matches = [
            offset + address - lo
            for lo, hi, offset, name in self.data_sections
            if lo <= address and address + size <= hi and name in sections
        ]
        if size not in (4, 8) or address % size or len(matches) != 1:
            raise ValueError("Invalid metadata scalar")
        self.file.seek(self.image["slice_offset"] + matches[0])
        raw = self.file.read(size)
        if len(raw) != size:
            raise ValueError("Truncated metadata scalar")
        if self.document is not None:
            va = address + self.slide
            seg = self.document.getSegmentAtAddress(va)
            if not seg or seg.readBytes(va, size) != raw:
                raise ValueError(f"Metadata differs at {va:#x}")
        return raw

    def read_slot(self, address, section=None, relocated=None, binding=None):
        """Read one unambiguous slice-backed pointer slot, with a live mapping check."""
        hits = [
            (off + address - a, name)
            for a, b, off, name in self.data_sections
            if a <= address and address + 8 <= b
        ]
        if address % 8 or len(hits) != 1 or (section and hits[0][1] != section):
            raise ValueError(f"Unmapped, ambiguous or misaligned data slot at {address:#x}")
        self.file.seek(self.image["slice_offset"] + hits[0][0])
        raw = self.file.read(8)
        if len(raw) != 8:
            raise ValueError("Truncated pointer slot")
        if self.document is not None:
            va = address + self.slide
            segment = self.document.getSegmentAtAddress(va)
            live = segment.readBytes(va, 8) if segment else None
            if live != raw:
                # Hopper applies local rebases and represents linked imports
                # by external symbols, sometimes including the binding addend.
                if live is not None and len(live) == 8:
                    pointer = int.from_bytes(live, "little")
                    if relocated is not None and pointer == relocated + self.slide:
                        return raw
                    if binding:
                        expected, addend = binding
                        for symbol in (pointer, pointer - addend):
                            if not 0 <= symbol < 1 << 63:
                                continue
                            external = self.document.getSegmentAtAddress(symbol)
                            if (
                                external
                                and external.getName() == "External Symbols"
                                and self.document.getNameAtAddress(symbol) == expected
                            ):
                                return raw
                raise ValueError(f"Data slot at {va:#x} differs from original image")
        return raw

    def display(self, address):
        return hex(address + self.slide)


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def branch_target(site, word):
    return site + 4 * signed(word & 0x03FFFFFF, 26)


def indirect_call(word):
    # Register calls have no statically encoded destination.
    fixed = word & 0xFFFFFC1F
    if fixed in (0xD63F0000, 0xD63F081F, 0xD63F0C1F):
        return {0xD63F0000: "blr", 0xD63F081F: "blraaz", 0xD63F0C1F: "blrabz"}[fixed]
    return {0xD73F0800: "blraa", 0xD73F0C00: "blrab"}.get(word & 0xFFFFFC00)


# Bound path enumeration as well as instruction count. Exhaustion is a result,
# never a reason to drop the remaining predecessors and call a value known.
MAX_PATHS = 16
MAX_STEPS = 256
MAX_FUNCTION_BYTES = 16384
MAX_CALLER_SCAN = 4 << 20


class TraceLimit(ValueError):
    """No complete set of supported paths is available for this selection."""


def function_starts(text, header):
    """LC_FUNCTION_STARTS encodes positive ULEB128 deltas from __TEXT."""
    tables = [c for kind, c in mach_commands(header) if kind == 0x26]
    if len(tables) != 1 or len(tables[0]) != 16:
        raise TraceLimit("Missing or ambiguous function starts")
    offset, size = struct.unpack_from("<II", tables[0], 8)
    if size > 1 << 20 or offset < len(header) or offset + size > text.image["slice_size"]:
        raise TraceLimit("Invalid or oversized function starts")
    text.file.seek(text.image["slice_offset"] + offset)
    data = text.file.read(size)
    start = int(text.image["preferred_base"], 16)
    starts = []
    delta = shift = 0
    for i, b in enumerate(data):
        delta |= (b & 127) << shift
        if b & 128:
            shift += 7
            if shift > 63:
                break
        elif not delta:
            if shift or any(data[i + 1 :]) or len(data) != size:
                break
            return starts
        else:
            start += delta
            if start % 4 or start >= 1 << 64 or len(starts) >= 131072:
                break
            starts.append(start)
            delta = shift = 0
    raise TraceLimit("Malformed function starts")


CONDITIONS = [
    "eq",
    "ne",
    "hs",
    "lo",
    "mi",
    "pl",
    "vs",
    "vc",
    "hi",
    "ls",
    "ge",
    "lt",
    "gt",
    "le",
    "al",
    "nv",
]


def branch_mnemonic(w):
    if w & 0xFF000000 == 0x54000000:
        return "b." + CONDITIONS[w & 15]
    if w & 0x7E000000 in (0x34000000, 0x36000000):
        return ("tb" if w & 0x02000000 else "cb") + ("nz" if w & 0x01000000 else "z")
    if w & 0x7FE00C00 == 0x1A800000:
        return "csel"
    return None


def branch_edges(pc, w):
    """Static successors. Do not follow a jump as a linear fallthrough."""
    if w & 0xFC000000 == 0x14000000:
        return (branch_target(pc, w),)
    if w & 0x7E000000 == 0x36000000:
        return pc + 4, pc + 4 * signed(w >> 5 & 0x3FFF, 14)
    if w & 0x7E000000 == 0x34000000 or w & 0xFF000000 == 0x54000000:
        return pc + 4, pc + 4 * signed(w >> 5 & 0x7FFFF, 19)
    if (w & 0xFE000000 == 0xD6000000 and not indirect_call(w)) or w & 0xFF000000 == 0xD4000000:
        return ()
    return (pc + 4,)


def unknown(reason, evidence=()):
    return {"status": "unknown", "reason": reason, "evidence": list(evidence)}


def numeric(value, bits, evidence, status="confirmed"):
    return {"value": value & ((1 << bits) - 1), "status": status, "evidence": evidence}


def printable(value):
    if "value" in value and value.get("kind") != "address":
        data = value["value"].to_bytes(8, "little").rstrip(b"\0")
        if len(data) >= 4 and all(32 <= b < 127 for b in data):
            return data.decode("ascii")
    return None


def combined(values):
    different = []
    for value in values:
        item = value.copy()
        candidate = printable(item)
        if candidate:
            item["text_candidate"] = candidate
        if item not in different:
            different.append(item)
    if len(different) == 1:
        return different[0]
    if any(v["status"] == "unknown" for v in different):
        result = unknown("At least one incoming path is unresolved")
    elif all("value" in v and v["value"] == different[0].get("value") for v in different):
        result = {**different[0], "status": "inferred"}
        result.pop("caller", None)
    elif all(v["status"] == "candidate" for v in different):
        result = {"status": "candidate", "evidence": []}
    else:
        result = {"status": "conflicting", "evidence": []}
    return {**result, "alternatives": different}


class Flow:
    """Trace paths to a selected instruction. All internal PCs are unslid."""

    def __init__(self, text, header, document=None, bindings=None):
        self.text = text
        if text.starts is None:
            text.starts = function_starts(text, header)
        self.starts = text.starts
        self.document = document
        self.bindings = bindings
        self.functions = {}
        self.budget = 4096
        self.unsupported = set()
        self.caller_limit = None

    def checked(self, pc, size):
        data = self.text.read(pc, size)
        if self.document is not None and self.text.document is None:
            addr = pc + self.text.slide
            seg = self.document.getSegmentAtAddress(addr)
            if not seg or seg.readBytes(addr, size) != data:
                raise ValueError(f"Trace at {addr:#x} differs from the original image")
        return data

    def entry(self, pc):
        i = bisect_right(self.starts, pc)
        if not i or self.text.location(self.starts[i - 1])[0] != "__text":
            raise TraceLimit("No function boundary for this instruction")
        return self.starts[i - 1]

    def words(self, entry):
        if entry not in self.functions:
            end = entry + self.text.location(entry)[2]
            i = bisect_right(self.starts, entry)
            if i < len(self.starts):
                end = min(end, self.starts[i])
            size = end - entry
            if not size or size > MAX_FUNCTION_BYTES or size % 4:
                raise TraceLimit("Unaligned or oversized function")
            data = self.checked(entry, size)
            if entry not in self.text.decoded:
                if len(self.text.decoded) >= 64:
                    self.text.decoded.clear()
                    self.text.predecessors.clear()
                self.text.decoded[entry] = {
                    entry + offset: struct.unpack_from("<I", data, offset)[0]
                    for offset in range(0, size, 4)
                }
            self.functions[entry] = self.text.decoded[entry]
        return self.functions[entry]

    def paths(self, site):
        entry = self.entry(site)
        words = self.words(entry)
        if entry not in self.text.predecessors:
            incoming = {}
            for pc, w in words.items():
                for dest in branch_edges(pc, w):
                    if dest in words:
                        incoming.setdefault(dest, []).append(pc)
            self.text.predecessors[entry] = incoming
        incoming = self.text.predecessors[entry]
        pending = [(site, ())]
        paths = []
        while pending:
            pc, suffix = pending.pop()
            self.budget -= 1
            if self.budget < 0 or len(suffix) > MAX_STEPS or len(paths) + len(pending) >= MAX_PATHS:
                raise TraceLimit("Path or instruction limit reached")
            if pc in suffix[1:]:
                raise TraceLimit("Loop on an incoming path")
            if pc == entry:
                paths.append([(x, words[x]) for x in suffix])
            pending.extend((p, (p,) + suffix) for p in incoming.get(pc, ()))
        if not paths:
            raise TraceLimit("No supported path from the function entry")
        return paths

    def callers(self, entry, selected):
        if selected is not None:
            if selected % 4 or self.text.location(selected)[0] != "__text":
                raise ValueError("Select a direct caller in __text")
            w = int.from_bytes(self.checked(selected, 4), "little")
            if w >> 26 != 0x25 or branch_target(selected, w) != entry:
                raise ValueError("Selected caller does not call this function")
            return [selected]
        callers = self.indexed_callers(entry)
        if len(callers) > 8:
            self.caller_limit = "More than eight callers. Select a direct caller"
            return []
        return callers

    def indexed_callers(self, entry):
        """Index direct BL sites once per file. Never use a truncated index as complete."""
        text = self.text
        if text.callers is None:
            index = {}
            count = 0
            remaining = 64 << 20
            for start, end, _, name in text.sections:
                if name != "__text":
                    continue
                remaining -= end - start
                if remaining < 0:
                    text.index_limit = "Code exceeds 64 MiB. Select a direct caller"
                    break
                for pos in range(start, end, 256 << 10):
                    size = min(end - pos, 256 << 10) & ~3
                    # Discover sites in the original file. Each contributing function
                    # is checked against Hopper separately before using its values.
                    offset = text.location(pos)[1]
                    text.file.seek(offset)
                    data = text.file.read(size)
                    if len(data) != size:
                        raise ValueError("Truncated code")
                    for i, (word,) in enumerate(struct.iter_unpack("<I", data)):
                        if word >> 26 == 0x25:
                            pc = pos + 4 * i
                            index.setdefault(branch_target(pc, word), []).append(pc)
                            count += 1
                            if count > 262144:
                                text.index_limit = (
                                    "Direct call index limit reached. Select a caller"
                                )
                                break
                    if text.index_limit:
                        break
                if text.index_limit:
                    break
            text.callers = {} if text.index_limit else index
        self.caller_limit = text.index_limit
        return text.callers.get(entry, [])

    def step(self, pc, w, instruction):
        return {
            "address": self.text.display(pc),
            "bytes": w.to_bytes(4, "little").hex(),
            "instruction": instruction,
        }

    def states(self, site, caller=None, after=False, machine_factory=None):
        entry = self.entry(site)
        paths = self.paths(site)
        caller_sites = self.callers(entry, caller)
        states = []
        for source in caller_sites or [None]:
            for prefix in self.paths(source) if source is not None else [[]]:
                for suffix in paths:
                    if len(states) >= MAX_PATHS:
                        raise TraceLimit("Too many caller paths")
                    machine = (machine_factory or Registers)(self)
                    if source is not None:
                        machine.run(prefix, source)
                        w = self.words(self.entry(source))[source]
                        call = self.step(source, w, "bl " + self.text.display(entry))
                        machine.enter(call)
                    if not machine.feasible:
                        continue
                    machine.run(suffix, site)
                    if not machine.feasible:
                        continue
                    if after:
                        machine.execute(site, self.words(entry)[site], site + 4)
                    states.append(machine)
        if not states:
            raise TraceLimit("No feasible path to this instruction")
        return entry, caller_sites, states

    def trace(self, site, registers, caller=None, after=False):
        entry, caller_sites, states = self.states(site, caller, after)
        results = {reg: combined([m.result(reg) for m in states]) for reg in registers}
        origins = []
        for machine in states:
            obj = machine.read(0)
            if obj.get("kind") == "object" and obj not in origins:
                origins.append(obj)
        return {
            "entry": self.text.display(entry),
            "callers": [self.text.display(c) for c in caller_sites],
            "scope": "direct callers" if caller_sites else "current function",
            "inputs": results,
            "receiver_origins": origins,
        }


def logical_mask(w, bits):
    """Expand a rotated run of ones repeated over the register width."""
    s = w >> 10 & 63
    size = ((w >> 22 & 1) << 6 | (63 - s)).bit_length() - 1
    if size < 1 or 1 << size > bits:
        return None
    width = 1 << size
    run, rot = (s & (width - 1)) + 1, (w >> 16) & (width - 1)
    if run == width:
        return None
    ones = (1 << run) - 1
    pattern = (ones >> rot | ones << (width - rot)) & ((1 << width) - 1)
    return sum(pattern << i for i in range(0, bits, width))


def register_operation(word):
    if word & 0xFFE0FC00 == 0x9B007C00:
        return "mul"
    if word & 0xFFE00000 == 0x8B000000:
        return "add"
    return None


class Registers:
    """One path. Keep a short proof with each definition, never merge registers across paths."""

    def __init__(self, flow):
        self.flow = flow
        self.regs = {}
        self.stack = {}
        self.condition = None
        self.flags = None
        self.caller = None
        self.feasible = True
        self.decisions = {}
        self.missing = flow.caller_limit or "Unknown at function entry"

    def read(self, reg, bits=64):
        if reg == 31:
            return numeric(0, bits, [])
        value = self.regs.get(reg)
        if value is None:
            return unknown(self.missing)
        if bits == 64:
            return value
        if "value" in value:
            return numeric(value["value"], 32, value["evidence"], value["status"])
        return unknown("Unresolved 32-bit value", value["evidence"])

    def result(self, register):
        value = self.read(int(register[1:]), 64 if register[0] == "x" else 32)
        output = {**value, "caller": self.caller}
        if self.decisions:
            proof = self.decisions.copy()
            proof.update({step["address"]: step for step in value["evidence"]})
            output["evidence"] = list(proof.values())
            if value["status"] == "confirmed":
                output["status"] = "inferred"
        return output

    def enter(self, call):
        self.regs = {
            r: {**v, "evidence": v["evidence"] + [call]} for r, v in self.regs.items() if r < 8
        }
        self.stack.clear()
        self.caller = call["address"]
        self.flags = None
        self.missing = "No known argument in this caller"

    def run(self, path, site):
        for i, (pc, w) in enumerate(path):
            self.execute(pc, w, path[i + 1][0] if i + 1 < len(path) else site)

    def call(self, pc, w):
        target = branch_target(pc, w) if w >> 26 == 0x25 else None
        name = "bl " + self.flow.text.display(target) if target is not None else indirect_call(w)
        step = self.flow.step(pc, w, name)
        first = self.read(0)
        result = unknown("Return value of " + name, [step])
        label = printable(first)
        if label:
            result.update(input_text=label, evidence=first["evidence"] + [step])
        if target is not None and self.flow.bindings:
            origin = self.flow.bindings.returned(self.flow, target, first, self.condition, step)
            if origin:
                result = origin
        self.regs = {r: v for r, v in self.regs.items() if 19 <= r <= 29}
        self.regs[0] = result
        self.stack.clear()
        self.flags = None
        self.missing = "Caller-saved register clobbered by " + name

    def compare(self, name, left, right, bits, event):
        proof = {s["address"]: s for s in left["evidence"] + right["evidence"] + [event]}
        self.flags = {"operation": name, "evidence": list(proof.values())}
        if "value" not in left or "value" not in right:
            return
        a, b = left["value"], right["value"]
        sign = 1 << (bits - 1)
        if name == "tst":
            n, carry, overflow = a & b, False, False
        elif name == "adds":
            n, carry = a + b, a + b >= 2 * sign
            overflow = bool(~(a ^ b) & (a ^ n) & sign)
        else:
            n, carry = a - b, a >= b
            overflow = bool((a ^ b) & (a ^ n) & sign)
        n &= 2 * sign - 1
        self.flags["nzcv"] = (bool(n & sign), n == 0, carry, overflow)

    def condition_holds(self, code):
        if code >= 14:
            return True
        if not self.flags or "nzcv" not in self.flags:
            return None
        n, z, c, v = self.flags["nzcv"]
        test = (z, c, n, v, c and not z, n == v, n == v and not z)[code // 2]
        return test != bool(code & 1)

    def execute(self, pc, w, next_pc):
        bits = 64 if w >> 31 else 32
        dst, src = w & 31, w >> 5 & 31
        prefix = "x" if bits == 64 else "w"

        def step(name):
            return self.flow.step(pc, w, name)

        def put(value, op):
            if dst != 31:
                self.regs[dst] = {**value, "evidence": value["evidence"] + [step(op)]}

        def write(n, op, source=None):
            if source is not None and "value" not in source:
                put(
                    unknown(
                        source.get("reason", "Unknown operand"),
                        source["evidence"],
                    ),
                    op,
                )
                return
            value = numeric(
                n,
                bits,
                source["evidence"] if source else [],
                "inferred" if source else "confirmed",
            )
            if source and source.get("kind") == "address":
                value["kind"] = "address"
            put(value, op)

        if w >> 26 == 0x25 or indirect_call(w):
            self.call(pc, w)
        elif w & 0x7E000000 in (0x34000000, 0x36000000) or w & 0xFF000000 == 0x54000000:
            test = w & 0x7E000000 == 0x36000000
            op = ("tb" if test else "cb") + ("nz" if w >> 24 & 1 else "z")
            if w & 0xFF000000 == 0x54000000:
                op = "b.cond"
            condition = step(op)
            condition.update(
                taken=next_pc != pc + 4,
                target=self.flow.text.display(branch_edges(pc, w)[1]),
            )
            tested = None
            if op != "b.cond":
                condition["register"] = prefix + str(dst)
                tested = self.read(dst)
                condition["evidence"] = tested["evidence"]
                if "input_text" in tested:
                    condition["input_text"] = tested["input_text"]
                if test:
                    condition["bit"] = (w >> 19 & 31) + (32 if w >> 31 else 0)
            expected = None
            if op == "b.cond":
                expected = self.condition_holds(w & 15)
                condition["evidence"] = self.flags["evidence"] if self.flags else []
            elif tested is not None and "value" in tested:
                n = tested["value"] & ((1 << bits) - 1)
                zero = (n & (1 << condition["bit"]) if test else n) == 0
                expected = zero != bool(w >> 24 & 1)
            if (
                expected is not None
                and branch_edges(pc, w)[1] != pc + 4
                and expected != condition["taken"]
            ):
                self.feasible = False
            if expected is not None and self.feasible:
                for record in condition.get("evidence", []):
                    self.decisions[record["address"]] = record
                self.decisions[condition["address"]] = step(op)
            self.condition = condition
        elif w >> 26 == 0x5 or w == 0xD503201F:  # b / nop
            return
        elif w in (0xD503233F, 0xD503237F, 0xD50323BF, 0xD50323FF):
            self.regs.pop(30, None)  # pac/aut i[ab]sp
        elif w & 0xFFFFE000 == 0xDAC10000 or w & 0xFFFFFFE0 in (0xDAC123E0, 0xDAC127E0):
            old = self.read(dst)
            signing = not w & 0x1000
            key = ("ia", "ib", "da", "db")[w >> 10 & 3]
            zero = bool(w & 0x2000)
            op = ("pac" if signing else "aut") + key
            if zero:
                op = "paciz" + key[-1]
            label = f"{op} x{dst}" + ("" if zero else f", x{src}" if src != 31 else ", sp")
            if signing and old.get("kind") == "address" and "value" in old:
                v = {
                    "unsigned_origin": hex(old["value"]),
                    "status": "candidate",
                    "evidence": old["evidence"],
                    "signing_key": key,
                    "modifier": 0 if zero else self.read(src).get("value") if src != 31 else None,
                }
                put(v, label)
            else:
                reason = (
                    "Unknown input to pointer signing"
                    if signing
                    else "Pointer authentication requires runtime evidence"
                )
                put(unknown(reason, old["evidence"]), label)
        elif w & 0x7F800000 in (0x12800000, 0x52800000, 0x72800000) and (
            bits == 64 or not w & 0x400000
        ):
            shift = (w >> 21 & 3) * 16
            imm = (w >> 5 & 65535) << shift
            mode = w >> 29 & 3
            if mode == 3:
                old = self.read(dst, bits)
                write(
                    (old.get("value", 0) & ~(65535 << shift)) | imm,
                    f"movk {prefix}{dst}, #{imm >> shift:#x}, lsl #{shift}",
                    old,
                )
            else:
                write(
                    imm if mode else ~imm,
                    f"mov{'z' if mode else 'n'} {prefix}{dst}, #{imm:#x}",
                )
        elif w & 0x7FE0FC00 == 0x0A200000:  # BIC, unshifted
            other = w >> 16 & 31
            left, right = self.read(src, bits), self.read(other, bits)
            proof = left["evidence"] + right["evidence"]
            value = (
                numeric(left["value"] & ~right["value"], bits, proof, "inferred")
                if "value" in left and "value" in right
                else unknown("Unknown operand of bic", proof)
            )
            put(value, f"bic {prefix}{dst}, {prefix}{src}, {prefix}{other}")
        elif register_operation(w):
            op = register_operation(w)
            other = w >> 16 & 31
            left, right = self.read(src), self.read(other)
            shift = w >> 10 & 63 if op == "add" else 0
            name = f"{op} x{dst}, x{src}, x{other}" + (f", lsl #{shift}" if shift else "")
            proof = list(
                {step["address"]: step for step in left["evidence"] + right["evidence"]}.values()
            )
            if "value" in left and "value" in right:
                a, b = left["value"], right["value"]
                put(
                    numeric(a * b if op == "mul" else a + (b << shift), 64, proof, "inferred"), name
                )
            else:
                put(unknown("Unknown operand of " + op, proof), name)
        elif w & 0x7FE0FFE0 == 0x2A0003E0:  # ORR Rd, ZR, Rm
            other = w >> 16 & 31
            put(self.read(other, bits), f"mov {prefix}{dst}, {prefix}{other}")
        elif w & 0x1F000000 == 0x10000000:
            imm = signed((w >> 5 & 0x7FFFF) * 4 + (w >> 29 & 3), 21)
            address = (pc & ~4095) + 4096 * imm if w >> 31 else pc + imm
            shown = self.flow.text.display(address)
            put(
                {**numeric(int(shown, 16), 64, []), "kind": "address"},
                f"{'adrp' if w >> 31 else 'adr'} x{dst}, {shown}",
            )
        elif w & 0x1F800000 == 0x12000000:  # logical immediate, including ORR aliases
            mask = logical_mask(w, bits)
            if mask is None:
                self.regs.clear()
                self.stack.clear()
                self.flags = None
                self.missing = f"Unsupported instruction at {self.flow.text.display(pc)}"
                return
            old = self.read(src, bits)
            op = w >> 29 & 3
            lhs = old.get("value", 0)
            n = (lhs & mask, lhs | mask, lhs ^ mask, lhs & mask)[op]
            if op == 3:
                self.compare(
                    "tst",
                    old,
                    numeric(mask, bits, []),
                    bits,
                    step(f"tst {prefix}{src}, #{mask:#x}"),
                )
            label = ("and", "orr", "eor", "ands")[op]
            write(n, f"{label} {prefix}{dst}, {prefix}{src}, #{mask:#x}", old)
        elif w & 0x7FE0FC00 in (0x6A000000, 0x6B000000) and dst == 31:
            a, b = self.read(src, bits), self.read(w >> 16 & 31, bits)
            op = "cmp" if w & 0x01000000 else "tst"
            self.compare(op, a, b, bits, step(f"{op} {prefix}{src}, {prefix}{w >> 16 & 31}"))
        elif w & 0x7FE00800 == 0x1A800000:
            cond = w >> 12 & 15
            holds = self.condition_holds(cond)
            if holds is None:
                put(unknown("Unresolved selection condition"), "csel")
            else:
                selected = self.read(src if holds else w >> 16 & 31, bits)
                if not holds and w & 0x400 and "value" in selected:
                    selected = numeric(
                        selected["value"] + 1, bits, selected["evidence"], "inferred"
                    )
                # Repeated selects can share definitions. Keep each instruction once.
                proof = {
                    e["address"]: e
                    for e in selected["evidence"] + (self.flags or {}).get("evidence", [])
                }
                put(
                    {**selected, "evidence": list(proof.values())},
                    ("csinc " if w & 0x400 else "csel ") + CONDITIONS[cond],
                )
        elif w & 0x1F800000 == 0x11000000:
            old = self.read(src, bits) if src != 31 else unknown("Stack address")
            imm = (w >> 10 & 4095) << (12 if w >> 22 & 1 else 0)
            sub = w >> 30 & 1
            if w >> 29 & 1:
                op = ("cmp" if dst == 31 else "subs") if sub else "adds"
                self.compare(
                    op, old, numeric(imm, bits, []), bits, step(f"{op} {prefix}{src}, #{imm}")
                )
            if dst == 31:
                if not w >> 29 & 1:
                    self.stack.clear()
                return
            write(
                old.get("value", 0) + (-imm if sub else imm),
                f"{'sub' if sub else 'add'} {prefix}{dst}, {prefix + str(src) if src != 31 else 'sp'}, #{imm}",
                old,
            )
        elif w & 0x7F800000 in (0x53000000, 0x13000000) and (w >> 22 & 1) == bits // 64:
            r, s = w >> 16 & 63, w >> 10 & 63
            old = self.read(src, bits)
            v = old.get("value", 0)
            if s == bits - 1 and r < bits:
                op = "lsr" if w >> 30 & 1 else "asr"
                n = (v if op == "lsr" else signed(v, bits)) >> r
            elif w >> 30 & 1 and r == s + 1 and r < bits:
                op = "lsl"
                r = bits - r
                n = v << r
            else:
                put(unknown("Unsupported bitfield"), "bitfield")
                return
            write(n, f"{op} {prefix}{dst}, {prefix}{src}, #{r}", old)
        elif w & 0x3B000000 == 0x39000000 and not w & 0x04000000 and (w >> 22 & 3) < 2:
            size = 1 << (w >> 30)
            self.memory(pc, w, src, dst, (w >> 10 & 4095) * size, size)
        elif w & 0x3F200000 == 0x38000000 and (w >> 22 & 3) < 2 and (w >> 10 & 3) != 2:
            self.transfer_memory(
                pc, w, src, [dst], signed(w >> 12 & 511, 9), 1 << (w >> 30), w >> 10 & 3
            )
        elif w & 0x3A000000 == 0x28000000 and not w & 0x04000000 and w >> 30 in (0, 2):
            size = 8 if w >> 31 else 4
            self.transfer_memory(
                pc, w, src, [dst, w >> 10 & 31], signed(w >> 15 & 127, 7) * size, size, w >> 23 & 3
            )
        elif w & 0x3F000000 == 0x3D000000:  # unsigned SIMD load/store
            if not (w >> 22 & 1):
                self.stack.clear()
        else:
            self.regs.clear()
            self.stack.clear()
            self.condition = None
            self.flags = None
            self.flow.unsupported.add(pc)
            self.missing = f"Unsupported instruction at {self.flow.text.display(pc)}"

    def transfer_memory(self, pc, w, base, registers, delta, size, mode):
        # Post-index uses the old address. LDP must read both operands before
        # clobbering a base register that is also a destination.
        writeback = mode in (1, 3)
        old = self.read(base)
        if (writeback and base != 31 and base in registers) or (
            w >> 22 & 1 and len(set(registers)) != len(registers)
        ):
            self.regs.clear()
            self.stack.clear()
            self.flow.unsupported.add(pc)
            self.missing = "Overlapping load or writeback registers"
            return
        offset = 0 if mode == 1 else delta
        order = sorted(enumerate(registers), key=lambda item: item[1] == base)
        for i, reg in order:
            self.memory(pc, w, base, reg, offset + i * size, size)
        if not writeback:
            return
        if base == 31:
            self.stack = {(p - delta, n): v for (p, n), v in self.stack.items() if p >= delta}
        elif "value" in old:
            event = self.flow.step(pc, w, f"writeback x{base} by {delta}")
            self.regs[base] = {
                **old,
                "value": (old["value"] + delta) & ((1 << 64) - 1),
                "status": "inferred",
                "evidence": old["evidence"] + [event],
            }
        else:
            self.regs.pop(base, None)

    def memory(self, pc, w, base, reg, offset, size):
        load = w >> 22 & 1
        event = self.flow.step(
            pc, w, ("load" if load else "store") + f" {size} bytes at offset {offset}"
        )
        if load:
            value = self.stack.get((offset, size)) if base == 31 else None
            if reg != 31:
                if value is None:
                    self.regs[reg] = unknown("Unresolved memory load", [event])
                else:
                    self.regs[reg] = {**value, "evidence": value["evidence"] + [event]}
        elif base != 31:
            self.stack.clear()  # possible alias
        else:
            self.stack = {
                (p, n): v
                for (p, n), v in self.stack.items()
                if p + n <= offset or p >= offset + size
            }
            if size in (4, 8):
                value = self.read(reg, size * 8)
                self.stack[offset, size] = {
                    **value,
                    "evidence": value["evidence"] + [event],
                }


def value_label(value):
    if "value" in value:
        n = value["value"]
        label = str(n) if n < 256 else hex(n)
        if value.get("text_candidate"):
            label += f" (possible text {value['text_candidate']!r})"
    elif "unsigned_origin" in value:
        label = "Address before pointer signing " + value["unsigned_origin"]
    elif "class" in value:
        label = value["class"]
    else:
        label = value.get("reason", "different incoming values")
    return f"{label} [{value['status']}]"


def evidence_steps(value):
    seen = set()
    for path in value.get("alternatives", [value]):
        for step in path["evidence"]:
            if step["address"] not in seen:
                seen.add(step["address"])
                yield step


def show_steps(steps):
    return [f"{i}. {item['address']}  {item['instruction']}" for i, item in enumerate(steps, 1)]


def dialog_text(message):
    """Leave room for Hopper's buttons. The complete report stays in the log."""
    lines = message.splitlines()
    if len(lines) <= 12 and len(message) <= 1800:
        return message
    return "\n".join(lines[:11])[:1750] + "\nSee the Hopper log for the full report."


def report_markdown(title, summary, steps):
    """Use a fence longer than any untrusted run of backticks in a symbol."""
    body = summary + "\n\nEvidence\n" + "\n".join(show_steps(steps))
    fence = chr(96) * max([3] + [len(m) + 1 for m in re.findall(chr(96) + "+", body)])
    return f"# {title}\n\n{fence}text\n{body}\n{fence}\n"


def save_markdown(output, title, summary, steps):
    with atomic_output(output) as stream:
        stream.write(report_markdown(title, summary, steps))


def choose_caller(document, callers=()):
    rows = [f"{i}. {address}" for i, address in enumerate(callers, 1)]
    prompt = "Address of a direct bl into this function (hex, as shown in Hopper)"
    if rows:
        prompt = "Enter a caller number or a direct bl address (0x…)."
        if len(rows) > 8:
            document.log("Direct callers\n" + "\n".join(rows))
            prompt += " See the log for all callers."
        prompt += "\n" + "\n".join(rows[:8])
    answer = Document.ask(prompt)
    if not answer or not answer.strip():
        return None
    if Document.getCurrentDocument() != document:
        raise ValueError("Active document changed")
    answer = answer.strip()
    if answer.isdecimal() and 1 <= int(answer) <= len(callers):
        return int(callers[int(answer) - 1], 16)
    return int(answer, 16)


def navigate(document, origin, destination):
    if Document.getCurrentDocument() != document:
        raise ValueError("Active document changed")
    document.setCurrentAddress(destination)
    if (
        origin != destination
        and Document.message(f"Moved to {destination:#x}", ["Stay here", "Return to origin"]) == 1
    ):
        if Document.getCurrentDocument() != document:
            raise ValueError("Active document changed")
        document.setCurrentAddress(origin)


def go_to_step(document, steps):
    selected = Document.ask("Evidence number from the report in the log")
    if selected:
        index = int(selected) - 1
        if not 0 <= index < len(steps):
            raise ValueError("Choose an evidence number from the report")
        document.setCurrentAddress(int(steps[index]["address"], 16))


def check_outputs(binary, *paths):
    resolved = [Path(p).resolve() for p in (binary, *paths) if p]
    if len(set(resolved)) != len(resolved):
        raise ValueError("Use separate paths for the input, report and annotation proposal")


def result_operation(word):
    """Integer register operations supported by expressions and forward uses."""
    if word & 0x7FE08000 == 0x1B000000:
        return "mul" if word >> 10 & 31 == 31 else "madd"
    if word & 0x7FE0FC00 == 0x0A200000:
        return "bic"
    if word & 0x3FE00000 == 0x0B000000 and (word >> 31 or not word & 0x8000):
        return "sub" if word >> 30 & 1 else "add"
    return None


def memory_access(w):
    """Decode bounded integer addressing modes. Return byte offsets before writeback."""
    base = w >> 5 & 31
    load = w >> 22 & 1
    regs = (w & 31,)
    if w & 0x04000000:
        return None
    if w & 0x3A000000 == 0x28000000 and w >> 30 in (0, 2):
        size = 8 if w >> 31 else 4
        mode = w >> 23 & 3
        if not mode:
            return None
        offset = signed(w >> 15 & 127, 7) * size
        regs += (w >> 10 & 31,)
        if load and regs[0] == regs[1]:
            return None
    elif w >> 22 & 3 < 2:
        size = 1 << (w >> 30)
        if w & 0x3B000000 == 0x39000000:
            mode = 0
            offset = (w >> 10 & 4095) * size
        elif w & 0x3F200000 == 0x38000000 and w >> 10 & 3 != 2:
            mode = w >> 10 & 3
            offset = signed(w >> 12 & 511, 9)
        else:
            return None
    else:
        return None
    if mode in (1, 3) and base != 31 and base in regs:
        return None
    return (
        ("ld" if load else "st") + ("p" if len(regs) > 1 else "r"),
        base,
        0 if mode == 1 else offset,
        size,
        regs,
    )


def follow_across_calls(flow, pc, reg=0, after=True):
    """A bounded extension of follow_uses. Return to the immediate callers once."""
    try:
        returns = []
        steps = follow_uses(flow, pc, reg, after, 3, returns)
        if returns:
            for loc in flow.callers(flow.entry(pc), None):
                uses = follow_uses(flow, loc, 0, True, 2)
                if uses:
                    steps.append(
                        {
                            **flow.step(loc, flow.words(flow.entry(loc))[loc], "Return to caller"),
                            "kind": "caller",
                        }
                    )
                    steps.extend(uses)
        return steps[:128]
    except TraceLimit as error:
        return [{**flow.step(pc, flow.words(flow.entry(pc))[pc], str(error)), "kind": "limit"}]


def why_unknown(report):
    result = report.get("result") or {}
    flow = report.get("result_flow") or {}
    steps = result.get("evidence") or flow.get("uses") or report.get("evidence") or []
    last = steps[-1] if steps else {}
    stop = last.get("address", report.get("call_site", report.get("site", "unknown")))
    reasons = flow.get("limitations") or report.get("warnings") or []
    reason = (
        result.get("reason")
        or flow.get("replay_limit")
        or (reasons[0] if reasons else "Runtime choice or caller input is unresolved")
    )
    if report.get("analysis_state") == "incomplete":
        reason = "Wait for Hopper analysis to finish"
    if "load" in reason.lower() or "memory" in reason.lower():
        action = "Go to Load and use Explain This Memory → Find Stores"
    elif "call" in reason.lower() or report.get("callers"):
        action = "Choose Caller or Follow Across Calls"
    elif "implementation" in reason.lower() or report.get("dispatch"):
        action = "Follow Dispatch and check the receiver"
    else:
        action = "Inspect the last evidence step and check the incoming definition"
    return f"Why Unknown?  {stop}\n{reason}\n{action}"


def show_unknown(doc, report):
    message = why_unknown(report)
    doc.log(message)
    match = re.search(r"0x[0-9a-f]+", message.splitlines()[0])
    if (
        Document.message(dialog_text(message), ["Back", "Go to stop…"] if match else ["Back"]) == 1
        and match
    ):
        if Document.getCurrentDocument() != doc:
            raise ValueError("Active document changed")
        doc.setCurrentAddress(int(match[0], 16))


def follow_uses(flow, pc, reg=0, after=True, depth=None, returns=None):
    """Follow a register definition through copies up to the first control-flow boundary."""
    active = {reg}
    spills = set()
    flags = False
    uses = []
    words = flow.words(flow.entry(pc))
    start = pc + 4 if after else pc
    for loc in range(start, start + 4 * 64, 4):
        w = words.get(loc)
        if w is None or not (active or flags or spills):
            break
        dst, src, other = w & 31, w >> 5 & 31, w >> 16 & 31

        def add(kind, label, loc=loc, w=w):
            uses.append({**flow.step(loc, w, label), "kind": kind})

        def assign(used, kind, label, dst=dst, add=add):
            active.discard(dst)
            if used and dst != 31:
                active.add(dst)
                add(kind, label)

        if w in (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF):
            if 0 in active:
                add("return", "Return x0")
                if returns is not None:
                    returns.append(loc)
            break
        if depth is not None and w >> 26 in (5, 37):
            target = branch_target(loc, w)
            tail = w >> 26 == 5
            returned = False
            if depth and target in flow.starts and flow.text.location(target)[0] == "__text":
                for arg in sorted(active.intersection(range(8))):
                    child_returns = []
                    nested = follow_uses(flow, target, arg, False, depth - 1, child_returns)
                    if any(s["kind"] not in ("return", "limit") for s in nested):
                        add(
                            "tail" if tail else "argument",
                            f"x{arg} consumed in {flow.text.display(target)}",
                        )
                        uses.extend(nested)
                        returned |= bool(child_returns)
                        if tail and returns is not None:
                            returns.extend(child_returns)
            if tail:
                break
            active.intersection_update(range(19, 30))
            spills.clear()
            flags = False
            if returned:
                active.add(0)
            continue
        if w >> 26 == 37 or indirect_call(w):
            if indirect_call(w) and src in active:
                add("target", f"Indirect call through x{src}")
            args = sorted(active.intersection(range(8)))
            if depth is None and args:
                add("argument", "Possible call argument " + ", ".join(f"x{i}" for i in args))
            break
        if w & 0x7E000000 in (0x34000000, 0x36000000) or w & 0xFF000000 == 0x54000000:
            depends_on_value = flags if w & 0xFF000000 == 0x54000000 else dst in active
            if depends_on_value:
                add("branch", branch_mnemonic(w) + " decision")
            break
        if w & 0x7FE0FFE0 == 0x2A0003E0:
            assign(other in active, "copy", f"Copy x{other} to x{dst}")
        elif w & 0x7FE00800 == 0x1A800000:
            assign(
                flags or src in active or other in active,
                "selection",
                f"Conditional selection into x{dst}",
            )
        elif w & 0x7FE0FC00 in (0x6A000000, 0x6B000000) and dst == 31:
            flags = src in active or other in active
            if flags:
                add("comparison", f"Test x{src} against x{other}")
        elif (operation := result_operation(w)) or w & 0x1F800000 in (
            0x11000000,
            0x12000000,
            0x13000000,
            0x53000000,
        ):
            if depth is not None and dst == 31 and w & 0x1F800000 == 0x11000000 and not w >> 29 & 1:
                spills.clear()
            used = (
                src in active
                or bool(operation and other in active)
                or (operation == "madd" and (w >> 10 & 31) in active)
            )
            if (
                w & 0x1F800000 in (0x11000000, 0x12000000)
                and w >> 29 & 1
                and (w & 0x1F800000 == 0x11000000 or w >> 29 & 3 == 3)
            ):
                flags = used
                if flags:
                    add("comparison", f"Set flags from x{src}")
            assign(used, "arithmetic", f"Calculate x{dst} from tracked input")
        elif w & 0x1F000000 == 0x10000000 or w & 0x7F800000 in (0x12800000, 0x52800000):
            active.discard(dst)
        elif (
            (w & 0x3B000000 == 0x39000000 or w & 0x3F200000 == 0x38000000 and w >> 10 & 3 != 2)
            and not w & 0x04000000
            and w >> 22 & 3 < 2
            or w & 0x3A000000 == 0x28000000
            and not w & 0x04000000
            and w >> 30 in (0, 2)
        ):
            pair = w & 0x3A000000 == 0x28000000
            regs = (dst, w >> 10 & 31) if pair else (dst,)
            if depth is not None and src == 31:
                access = memory_access(w)
                if not access:
                    break
                name, _, offset, size, registers = access
                mode = w >> 23 & 3 if pair else w >> 10 & 3 if w & 0x3F200000 == 0x38000000 else 0
                if mode in (1, 3):
                    spills.clear()
                for i, n in enumerate(registers):
                    pos = offset + i * size
                    if name.startswith("ld"):
                        active.discard(n)
                        if (pos, size) in spills and n != 31:
                            active.add(n)
                            add("reload", f"Reload x{n} at sp {pos:+}")
                    else:
                        spills = {(p, b) for p, b in spills if p + b <= pos or p >= pos + size}
                        if n in active:
                            add("store", f"Spill x{n} at sp {pos:+}")
                            if mode not in (1, 3):
                                spills.add((pos, size))
                continue
            if src in active:
                add("address", f"Memory access through x{src}")
            if w >> 22 & 1:
                active.difference_update(regs)
            else:
                for n in regs:
                    if n in active:
                        add("store", f"Store x{n} through " + ("sp" if src == 31 else f"x{src}"))
        elif w not in (0xD503201F, 0xD503233F, 0xD503237F, 0xD50323BF, 0xD50323FF):
            break
    return uses


def describe_uses(uses):
    return "Forward uses\n" + (
        "\n".join(show_steps(uses)) if uses else "No supported uses before a boundary."
    )


def visit_uses(document, origin, uses, across=None):
    if not uses and not across:
        Document.message(
            "No supported uses before an overwrite or control-flow boundary.", ["Close"]
        )
        return
    document.log(describe_uses(uses))
    buttons = ["Cancel", *[str(i) for i in range(1, min(3 if across else 4, len(uses)) + 1)]]
    preview = ["Follow Uses", *show_steps(uses[:6])]
    if across:
        buttons.append("Follow Across Calls…")
    if len(uses) > (3 if across else 4):
        buttons.append("More…")
        preview.append(f"More… selects any of the {len(uses)} uses in the log.")
    choice = Document.message(dialog_text("\n".join(preview)), buttons)
    if choice is None or not 0 < choice < len(buttons):
        return
    selected = buttons[choice]
    if selected == "Follow Across Calls…":
        return visit_uses(document, origin, across)
    if selected == "More…":
        selected = Document.ask(f"Follow use number from the log (1–{len(uses)})")
    if selected:
        n = int(selected) - 1
        if not 0 <= n < len(uses):
            raise ValueError("Choose a use from the log")
        navigate(document, origin, int(uses[n]["address"], 16))


# End shared ARM64 analysis.


def page_address(pc, word, register):
    if word & 0x9F00001F != 0x90000000 | register:
        raise ValueError("Expected ADRP in the linker stub")
    pages = ((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3)
    return (pc & ~0xFFF) + signed(pages, 21) * 4096


def stub_addresses(text, target, section):
    """Recognize the two standard ld64 import sequences, with an optional selector load."""
    selector = None
    pc = target
    if section == "__objc_stubs":
        page, load = struct.unpack("<II", text.read(pc, 8))
        if load & 0xFFC003FF != 0xF9400021:  # ldr x1, [x1, #imm]
            raise ValueError("Unsupported selector load")
        selector = page_address(pc, page, 1) + ((load >> 10) & 4095) * 8
        pc += 8
    page, op, branch = struct.unpack("<III", text.read(pc, 12))
    if op & 0xFFC003FF == 0xF9400210 and branch == 0xD61F0200:
        slot = page_address(pc, page, 16) + ((op >> 10) & 4095) * 8
        return selector, slot, "br x16", pc + 8
    if (
        op & 0xFFC003FF == 0x91000231
        and branch == 0xF9400230
        and int.from_bytes(text.read(pc + 12, 4), "little") == 0xD71F0A11
    ):
        slot = page_address(pc, page, 17) + ((op >> 10) & 4095)
        return selector, slot, "braa x16, x17", pc + 12
    raise ValueError("Unrecognized import stub")


def add_flow(result, text, header, site, word, document, bindings=None, caller=None):
    registers = ["x0", "x1", "x2"]
    target_reg = None
    if indirect_call(word):
        target_reg = f"x{word >> 5 & 31}"
        if target_reg != "x31":
            registers.append(target_reg)
    try:
        engine = Flow(text, header, document, bindings)
        info = engine.trace(site, registers, None if caller is None else caller - text.slide)
        next_word = engine.words(engine.entry(site)).get(site + 4)
        if next_word and next_word & 0xFF8003FF in (0x91000000, 0xD1000000):
            n = (next_word >> 10 & 4095) << (12 if next_word >> 22 & 1 else 0)
            op = "sub" if next_word >> 30 & 1 else "add"
            info["return_use"] = {
                **engine.step(site + 4, next_word, f"{op} x0, x0, #{n}"),
                "operation": op,
                "immediate": n,
                "status": "confirmed",
            }
    except TraceLimit as error:
        info = {
            "inputs": {reg: unknown(str(error)) for reg in registers},
            "receiver_origins": [],
            "callers": [],
            "scope": str(error),
        }
    if target_reg:
        info["target_register"] = target_reg
    result["flow"] = info


class ObjCBindings:
    """Match class pointers by fixup address, independently of method listing order."""

    def __init__(self, text, fixups, candidates):
        self.fixups = fixups
        self.classes = {}
        names = {c["class"]: c["display_class"] for c in candidates if c["kind"] == "-"}
        if not names:
            return

        def rebase(slot, section):
            row = fixups.get(slot)
            if (
                row
                and row[1] == section
                and row[3] in ("rebase", "auth-rebase")
                and re.fullmatch(r"0x[0-9a-fA-F]+", row[4])
            ):
                return int(row[4], 16)
            return 0

        for slot, row in fixups.items():
            if row[1] != "__objc_classlist":
                continue
            cls = rebase(slot, "__objc_classlist")
            # class_t.bits contains a tagged class_ro_t pointer. Its name
            # field follows four 32-bit words and the ivar layout pointer.
            ro = rebase(cls + 32, "__objc_data") & ~7
            name = rebase(ro + 24, "__objc_const") or rebase(ro + 24, "__objc_data")
            section, _, size = text.location(name)
            if not (cls and ro and section in ("__objc_classname", "__cstring")):
                continue
            raw, zero, _ = text.read(name, min(size, 1024)).partition(b"\0")
            key = raw.decode("utf8", errors="replace")
            if zero and key in names:
                self.classes[cls] = {
                    "class": names[key],
                    "class_address": text.display(cls),
                    "class_name_address": text.display(name),
                }

    def symbol(self, flow, target):
        text = flow.text
        section = text.location(target)[0]
        if section not in STUB_SECTIONS:
            return None
        try:
            selector, slot, _, last = stub_addresses(text, target, section)
        except ValueError:
            return None
        flow.checked(target, last - target + 4)
        row = self.fixups.get(slot)
        if not row or row[3] not in ("auth-bind", "bind"):
            return None
        if row[4] == "libobjc/_objc_msgSend" and selector:
            row = self.fixups.get(selector)
            if (
                row
                and row[1] == "__objc_selrefs"
                and row[3] in ("rebase", "auth-rebase")
                and re.fullmatch(r"0x[0-9a-fA-F]+", row[4])
            ):
                literal = int(row[4], 16)
                section, _, size = text.location(literal)
                if (
                    section in ("__objc_methname", "__cstring")
                    and size >= 5
                    and flow.checked(literal, 5) == b"init\0"
                ):
                    return "init"
            return None
        return row[4]

    def accessor(self, flow, target):
        # A short, straight-line class accessor with a single return.
        try:
            if flow.text.location(target)[0] != "__text" or flow.entry(target) != target:
                return None
            words = flow.words(target)
        except TraceLimit:
            return None
        if len(words) > 16 or list(words.values())[-1] not in (
            0xD65F03C0,
            0xD65F0FFF,
            0xD65F0BFF,
        ):
            return None
        regs = Registers(flow)
        for pc, w in list(words.items())[:-1]:
            if w >> 26 == 0x25:
                dest = branch_target(pc, w)
                if self.symbol(flow, dest) != "libobjc/_objc_opt_self":
                    return None
                arg = regs.read(0)
                regs.regs = {
                    0: {
                        **arg,
                        "evidence": arg["evidence"] + [flow.step(pc, w, "bl _objc_opt_self")],
                    }
                }
            elif branch_edges(pc, w) == (pc + 4,) and not indirect_call(w):
                regs.execute(pc, w, pc + 4)
            else:
                return None
        return regs.read(0)

    def returned(self, flow, target, first, condition, step):
        if not self.classes:
            return None
        symbol = self.symbol(flow, target)
        if symbol in ("libobjc/_objc_allocWithZone", "libobjc/_objc_alloc"):
            if first.get("kind") == "address":
                info = self.classes.get(first["value"] - flow.text.slide)
                if info:
                    first = {
                        **info,
                        "kind": "class",
                        "status": "candidate",
                        "evidence": first["evidence"],
                    }
            if first.get("kind") == "class":
                return {
                    **first,
                    "kind": "object",
                    "condition": first.get("condition") or condition,
                    "evidence": first["evidence"] + [{**step, "instruction": "bl " + symbol}],
                }
        elif symbol == "init" and first.get("kind") == "object":
            # Initializers may substitute a different object.
            return {
                **first,
                "evidence": first["evidence"] + [{**step, "instruction": "send init"}],
            }
        elif symbol is None:
            value = self.accessor(flow, target)
            if value and value.get("kind") == "address":
                info = self.classes.get(value["value"] - flow.text.slide)
                if info:
                    return {
                        **info,
                        "status": "candidate",
                        "kind": "class",
                        "condition": condition,
                        "evidence": [step] + value["evidence"],
                    }
        return None


def flow_steps(flow):
    by_address = {}
    for origin in flow["receiver_origins"]:
        branch = origin.get("condition")
        if branch:
            for step in [*branch.get("evidence", []), branch]:
                by_address[step["address"]] = step
        for step in evidence_steps(origin):
            by_address[step["address"]] = step
    for value in flow["inputs"].values():
        for step in evidence_steps(value):
            by_address[step["address"]] = step
    if "return_use" in flow:
        step = flow["return_use"]
        by_address[step["address"]] = step
    return list(by_address.values())


def describe_origins(flow):
    lines = []
    lines.append("  x0  possible receiver origins")
    for origin in flow["receiver_origins"]:
        branch = origin.get("condition")
        label = "    " + value_label(origin)
        if branch:
            outcome = "taken" if branch["taken"] else "fallthrough"
            op = branch["instruction"]
            if "register" in branch:
                op += " " + branch["register"]
            if "bit" in branch:
                op += f", #{branch['bit']}"
            label += f" via {op} at {branch['address']} ({outcome})"
            if "input_text" in branch:
                label += f" · possible helper input {branch['input_text']!r}"
        lines.append(label)
    if flow["inputs"]["x0"]["status"] == "unknown":
        lines.append("    Additional unresolved path")
    return lines


def describe_flow(report):
    flow = report["flow"]
    lines = ["Register inputs before the call (" + flow["scope"] + ")"]
    if flow["callers"]:
        lines.append("Callers  " + ", ".join(flow["callers"]))
    for reg, value in flow["inputs"].items():
        if reg == "x0" and flow["receiver_origins"]:
            lines.extend(describe_origins(flow))
        else:
            role = " (target register)" if reg == flow.get("target_register") else ""
            lines.append(f"  {reg}{role}  {value_label(value)}")
    if "selector" in report:
        lines.append(f"Stub replaces x1 with selector {report['selector']}")
    if "return_use" in flow:
        effect = flow["return_use"]
        lines.append(f"After return  {effect['address']}  {effect['instruction']}")
    return lines


def method_candidates(text, selector):
    candidates = []
    for entry, kind, name in text.bindings["methods"].get(selector, ()):
        if text.location(entry)[0] != "__text":
            continue
        method = {"class": name, "kind": kind, "entry": text.display(entry)}
        # Only follow a recognizable argument adapter or an immediate tail branch.
        if text.location(entry)[2] >= 8:
            first, second = struct.unpack("<II", text.read(entry, 8))
            pc, word = (entry + 4, second) if first == 0xAA0203E0 else (entry, first)
            if word & 0xFC000000 == 0x14000000:
                body = branch_target(pc, word)
                if text.location(body)[0] == "__text":
                    method["tail_target"] = text.display(body)
        candidates.append(method)
    names = swift_names(m["class"] for m in candidates)
    for method in candidates:
        method["display_class"] = names.get(method["class"], method["class"])
    return candidates


def read_bindings(path, text):
    output = dyld_info(path, text.image, "-fixups", "-objc")
    fixups, methods = {}, {}
    method = re.compile(r"\s*(0x[\dA-Fa-f]+)\s+([+-])\[(\S+) ([^\]]+)\]\s*")
    for line in output.splitlines():
        match = method.fullmatch(line)
        if match:
            methods.setdefault(match[4], []).append((int(match[1], 16), match[2], match[3]))
            continue
        fields = line.split()
        if (
            len(fields) >= 5
            and re.fullmatch(r"0x[0-9a-fA-F]+", fields[2])
            and fields[3] in ("bind", "auth-bind", "rebase", "auth-rebase")
        ):
            fixups[int(fields[2], 16)] = fields
    return {"fixups": fixups, "methods": methods, "names": {}, "selectors": {}}


def explain_stub(path, text, target, section, result):
    ref, slot, branch, pc = stub_addresses(text, target, section)
    result["stub"] = {
        "section": section,
        "branch": branch,
        "branch_site": text.display(pc),
        "import_slot": text.display(slot),
    }
    if not text.bindings:
        text.bindings.update(read_bindings(path, text))
    fixups = text.bindings["fixups"]
    binding = fixups.get(slot)
    if not binding or binding[3] not in ("auth-bind", "bind") or "/" not in binding[4]:
        raise ValueError("Import binding unavailable")
    library, symbol = binding[4].rsplit("/", 1)
    names = text.bindings["names"]
    if symbol not in names:
        names[symbol] = swift_names([symbol]).get(symbol, symbol)
    result["import"] = {
        "library": library,
        "symbol": symbol,
        "binding": binding[3],
        "section": binding[1],
        "name": names[symbol],
    }
    result["kind"] = "import"
    if ref is None or symbol != "_objc_msgSend":
        return
    record = fixups.get(ref)
    if not record or record[1] != "__objc_selrefs" or record[3] not in ("rebase", "auth-rebase"):
        raise ValueError("Unresolved selector reference")
    string = int(record[4], 16)
    name, _, size = text.location(string)
    if name not in ("__objc_methname", "__cstring"):
        raise ValueError("Selector is outside the expected string sections")
    value, end, _ = text.read(string, min(size, 4096)).partition(b"\0")
    selector = value.decode("utf-8")
    if not end or not selector or not selector.isprintable():
        raise ValueError("Invalid selector")
    selectors = text.bindings["selectors"]
    if selector not in selectors or text.document is not None:
        selectors[selector] = method_candidates(text, selector)
    result.update(
        kind="objc",
        selector=selector,
        selector_ref=text.display(ref),
        selector_address=text.display(string),
        receiver=None,
        candidates=[m.copy() for m in selectors[selector]],
    )
    return ObjCBindings(text, fixups, result["candidates"])


# Shared Swift metadata (edit in _swift_metadata.py, then run tools/sync_hopper.py).
_SWIFT_DESCRIPTORS = {"__const", "__constg_swiftt"}
_SWIFT_KINDS = {16: "class", 17: "struct", 18: "enum"}


class _SwiftMetadata:
    """Read direct, signed relative offsets in Swift 5 reflection sections."""

    MAX_RECORDS = 4096
    MAX_FIELDS = 8192

    def __init__(self, text):
        self.text = text
        self.warnings = []
        self.remaining_fields = self.MAX_FIELDS

    def warn(self, address, reason):
        if len(self.warnings) < 32:
            self.warnings.append(f"{self.text.display(address)}: {reason}")

    def unpack(self, address, fmt, sections=None):
        import struct

        name = self.text.location(address)[0]
        if address % 4 or name not in (sections or _SWIFT_DESCRIPTORS):
            raise ValueError("Invalid Swift descriptor location or unsupported pointer tag")
        fmt = "<" + fmt
        return struct.unpack(fmt, self.text.read(address, struct.calcsize(fmt)))

    def records(self, section):
        ranges = [(a, b) for a, b, _, name in self.text.sections if name == section]
        if not ranges:
            return
        start, end = ranges[0]
        if len(ranges) != 1 or start % 4:
            self.warn(start, f"Ambiguous or misaligned {section}")
            return
        count, tail = divmod(end - start, 4)
        if tail or count > self.MAX_RECORDS:
            self.warn(start, f"Truncated {section} or record limit reached")
        seen = set()
        for slot in range(start, start + 4 * min(count, self.MAX_RECORDS), 4):
            try:
                (delta,) = self.unpack(slot, "i", {section})
                target = slot + delta
                if not delta or target % 4 or target in seen:
                    raise ValueError(f"Invalid, tagged or duplicate {section} reference")
                seen.add(target)
                yield target
            except ValueError as exc:
                self.warn(slot, exc)

    def name(self, address, sections):
        section, _, remaining = self.text.location(address)
        if section not in sections:
            raise ValueError("Invalid Swift name location")
        data = self.text.read(address, min(remaining, 256))
        raw, nul, _ = data.partition(b"\0")
        value = raw.decode("utf-8")
        if not nul or not value or not value.isprintable():
            raise ValueError("Invalid or oversized Swift name")
        return value

    def context(self, address, kinds):
        parts = []
        for _ in range(8):
            flags, parent, name = self.unpack(address, "Iii")
            kind = flags & 31
            if flags & 0xFF00 or kind not in kinds or not name:
                raise ValueError("Unsupported Swift context kind, version or name")
            if not parts:
                leaf = kind
            parts.append(self.name(address + 8 + name, _SWIFT_DESCRIPTORS | {"__cstring"}))
            if kind == 0 and not parent:
                return leaf, ".".join(reversed(parts))
            if not parent or parent & 1:
                raise ValueError("Missing or indirect Swift parent context")
            address += 4 + parent
            kinds = {0, 3, 16, 17, 18}
        raise ValueError("Swift parent context cycle or depth limit reached")

    def fields(self, address, kind, output):
        section = {"__swift5_fieldmd"}
        tag, stride, count = self.unpack(address, "8xHHI", section)
        expected = {"class": (1, 7), "struct": (0,), "enum": (2, 3)}
        if tag not in expected[kind] or stride != 12:
            raise ValueError("Unsupported Swift field descriptor")
        if 16 + stride * count > self.text.location(address)[2]:
            raise ValueError("Truncated Swift field records")
        if count > self.remaining_fields:
            self.warn(address, "Swift field limit reached")
        for i in range(min(count, self.remaining_fields)):
            self.remaining_fields -= 1
            record = address + 16 + stride * i
            try:
                (relative,) = self.unpack(record, "8xi", section)
                if not relative:
                    raise ValueError("Missing Swift field name")
                name = self.name(record + 8 + relative, {"__swift5_reflstr", "__cstring"})
                output.append({"address": self.text.display(record), "name": name})
            except ValueError as exc:
                self.warn(record, exc)

    def types(self):
        result = {}
        for address in self.records("__swift5_types"):
            try:
                code, name = self.context(address, _SWIFT_KINDS)
                kind = _SWIFT_KINDS[code]
                (fields,) = self.unpack(address, "16xi24x" if code == 16 else "16xi8x")
                row = {
                    "address": self.text.display(address),
                    "name": name,
                    "kind": kind,
                    "fields": [],
                }
                result[address] = row
                if fields:
                    self.fields(address + 16 + fields, kind, row["fields"])
            except ValueError as exc:
                self.warn(address, exc)
        return result

    def protocols(self):
        result = {}
        for address in self.records("__swift5_protos"):
            try:
                _, name = self.context(address, {3})
                signature, count = self.unpack(address, "12xII4x")
                if 24 + 12 * signature + 8 * count > self.text.location(address)[2]:
                    raise ValueError("Truncated Swift protocol requirements")
                result[address] = {
                    "address": self.text.display(address),
                    "name": name,
                    "requirement_count": count,
                }
            except ValueError as exc:
                self.warn(address, exc)
        return result

    def conformances(self, types, protocols):
        result = []
        for address in self.records("__swift5_proto"):
            try:
                proto, nominal, pattern, flags = self.unpack(address, "iiiI")
            except ValueError as exc:
                self.warn(address, exc)
                continue
            # A tagged protocol reference or a non-direct type reference can name
            # a pointer slot or an Objective-C class. Never follow it as a descriptor.
            protocol = protocols.get(address + proto) if proto and not proto & 1 else None
            target = types.get(address + 4 + nominal) if nominal and not flags & 0x38 else None
            if not protocol or not target:
                self.warn(address, "Indirect, external or unknown Swift conformance reference")
            # This is the relative pattern reference only. The table normally
            # lives outside __TEXT. Do not dereference it or infer a method body.
            witness = None
            if pattern:
                candidate = address + 8 + pattern
                ranges = getattr(self.text, "data_ranges", None)
                if ranges is None:  # Older Text readers expose only the slice extent.
                    base = int(self.text.image["preferred_base"], 16)
                    ranges = [(base, base + self.text.image["slice_size"])]
                if candidate % 8 or not any(a <= candidate <= b - 8 for a, b in ranges[:256]):
                    self.warn(address, "Unsupported Swift witness table reference")
                else:
                    witness = self.text.display(candidate)
            result.append(
                {
                    "address": self.text.display(address),
                    "type_address": target and target["address"],
                    "type": target and target["name"],
                    "protocol_address": protocol and protocol["address"],
                    "protocol": protocol and protocol["name"],
                    "witness_table": witness,
                    "witness_table_status": "candidate" if witness else "unknown",
                }
            )
        return result


def swift_metadata(text):
    """Return bounded Swift metadata in displayed image coordinates."""
    reader = _SwiftMetadata(text)
    types, protocols, conformances = {}, {}, []
    if len(text.sections) > 256:
        reader.warnings.append("Swift metadata section limit reached")
    else:
        types = reader.types()
        protocols = reader.protocols()
        conformances = reader.conformances(types, protocols)
    return {
        "types": list(types.values()),
        "protocols": list(protocols.values()),
        "conformances": conformances,
        "partial": bool(reader.warnings),
        "warnings": reader.warnings,
    }


# End shared Swift metadata.


# Shared dispatch (edit in _dispatch.py, then run tools/sync_hopper.py).
def _unique_steps(*groups):
    return list({e["address"]: e for group in groups for e in group}.values())


class _DispatchIndex:
    """All index keys are preferred VAs. Convert to Hopper coordinates only at the boundary."""

    def __init__(self, ctx):
        self.text = ctx.text
        self.path = ctx.path
        self.metadata = swift_metadata(self.text)
        self.witnesses = {}
        self.accessors = {}
        self.classes = {}
        self.types = {self.native(t["address"]): t for t in self.metadata["types"]}
        self.protocols = {self.native(p["address"]): p for p in self.metadata["protocols"]}
        for c in self.metadata["conformances"]:
            if c["witness_table"]:
                self.witnesses.setdefault(self.native(c["witness_table"]), []).append(c)
        for pc, typ in self.types.items():
            if typ["kind"] == "class":
                delta = self.i32(pc + 12)
                if delta and self.text.location(pc + 12 + delta)[0] == "__text":
                    self.accessors.setdefault(pc + 12 + delta, []).append(pc)
        self.allocators = {}
        self.fixups = None

    def native(self, address):
        return int(address, 16) - self.text.slide

    def i32(self, pc):
        return int.from_bytes(self.text.read(pc, 4), "little", signed=True)

    def bindings(self):
        if self.fixups is None:
            if not self.text.bindings:
                self.text.bindings.update(read_bindings(self.path, self.text))
            self.fixups = self.text.bindings["fixups"]
            for slot, row in self.fixups.items():
                if row[1] in ("__data", "__objc_data") and row[3] in ("rebase", "auth-rebase"):
                    pc = int(row[4], 16)
                    if pc in self.types and self.types[pc]["kind"] == "class":
                        self.classes.setdefault(pc, []).append(slot - 64)
        return self.fixups

    def pointer(self, slot, sections):
        row = self.bindings().get(slot)
        if not row or row[1] not in sections or row[3] not in ("rebase", "auth-rebase"):
            raise ValueError(f"No supported local rebase at {self.text.display(slot)}")
        addr = int(row[4], 16)
        raw = self.text.read_slot(slot, row[1], addr)
        step = {
            "address": self.text.display(slot),
            "bytes": raw.hex(),
            "instruction": f"{row[3]} → {self.text.display(addr)}",
        }
        if row[3] == "auth-rebase":
            step["authentication"] = " ".join(row[5:])[:96]
        return addr, step

    def class_metadata(self, desc):
        self.bindings()
        choices = self.classes.get(desc, [])
        if len(choices) != 1 or self.i32(desc) & 0x80:
            raise ValueError("Missing, generic or ambiguous Swift class metadata")
        base = choices[0]
        if self.i32(desc + 28) < 10 or self.i32(desc + 28) > 4096:
            raise ValueError("Unsupported Swift class metadata bounds")
        actual, step = self.pointer(base + 64, {"__data", "__objc_data"})
        if actual != desc:
            raise ValueError("Class descriptor mismatch")
        return base, step

    def class_method(self, desc, offset):
        # A supported fixed-layout class has a bounded vtable. Walk its local
        # superclass chain to find the declaring class of an inherited slot.
        base, step = self.class_metadata(desc)
        data = {"type": self.types[desc]["name"], "metadata_address": self.text.display(base)}
        proof = [step]
        if offset < 80 or offset % 8 or offset // 8 >= self.i32(desc + 28):
            raise ValueError("Class slot outside metadata bounds")
        current = desc
        for _ in range(8):
            flags = self.i32(current)
            if flags & (0x80 | 0x20000000):
                raise ValueError("Unsupported generic or resilient superclass")
            if flags & 0x80000000:
                first, count = struct.unpack("<II", self.text.read(current + 44, 8))
                if first <= offset // 8 < first + count <= self.i32(current + 28):
                    method = current + 52 + 8 * (offset // 8 - first)
                    if self.i32(method) & 15:
                        raise ValueError("Vtable entry is not an ordinary method")
                    data["declaring_type"] = self.types[current]["name"]
                    data["method_index"] = offset // 8 - first
                    proof.append(
                        {
                            "address": self.text.display(method),
                            "instruction": "Swift method descriptor",
                        }
                    )
                    break
            parent, p = self.pointer(self.class_metadata(current)[0] + 8, {"__data", "__objc_data"})
            current, ref = self.pointer(parent + 64, {"__data", "__objc_data"})
            if current not in self.types or self.types[current]["kind"] != "class":
                raise ValueError("External or unsupported superclass")
            proof.extend([p, ref])
        else:
            raise ValueError("Superclass chain depth limit")
        target, slot = self.pointer(base + offset, {"__data", "__objc_data"})
        data["slot_address"] = slot["address"]
        return target, data, proof + [slot]

    def witness(self, base, offset, paired):
        choices = self.witnesses.get(base, [])
        if len(choices) != 1:
            raise ValueError("Missing or ambiguous Swift witness table reference")
        c = choices[0]
        if not c["protocol"] or not c["type"]:
            raise ValueError("Unsupported indirect or external Swift conformance")
        desc = self.native(c["address"])
        proto = self.native(c["protocol_address"])
        typ = self.native(c["type_address"])
        flags = self.i32(desc + 12)
        if flags or self.i32(typ) & 0x80:
            raise ValueError("Unsupported generic, conditional or resilient Swift conformance")
        count = self.protocols[proto]["requirement_count"]
        signature = self.i32(proto + 12)
        index = offset // 8 - 1
        if signature or offset % 8 or not 0 <= index < count <= 1024:
            raise ValueError("Unsupported Swift protocol signature or invalid requirement slot")
        requirement = proto + 24 + index * 8
        if self.i32(requirement) & 15 != 1:
            raise ValueError("Unsupported non-method Swift protocol requirement")
        actual, prefix = self.pointer(base, {"__const"})
        if actual != desc:
            raise ValueError("Witness table header does not match conformance")
        meta, proof = self.pointer(paired + 8, {"__const", "__data"})
        if meta != typ:
            raise ValueError("Paired type metadata disagrees with conformance")
        target, slot = self.pointer(base + offset, {"__const"})
        evidence = [
            proof,
            prefix,
            {"address": c["address"], "instruction": c["type"] + " conforms to " + c["protocol"]},
            {
                "address": self.text.display(requirement),
                "instruction": f"Protocol requirement {index}",
            },
            slot,
        ]
        return (
            target,
            {
                "type": c["type"],
                "witness_table": c["witness_table"],
                "slot_address": slot["address"],
                "protocol": c["protocol"],
                "requirement_index": index,
            },
            evidence,
        )

    def virtual_method(self, base, offset):
        if (
            offset < 0
            or offset % 8
            or offset >= 2048
            or self.text.read_slot(base - 16, "__const") != bytes(8)
        ):
            raise ValueError("Unsupported secondary or out-of-range C++ virtual table")
        rtti, head = self.pointer(base - 8, {"__const"})
        row = self.bindings().get(rtti)
        if (
            not row
            or row[3] not in ("bind", "auth-bind")
            or not row[4].endswith(
                (
                    "__ZTVN10__cxxabiv117__class_type_infoE",
                    "__ZTVN10__cxxabiv120__si_class_type_infoE",
                )
            )
        ):
            raise ValueError("Unsupported or missing C++ RTTI, possibly multiple inheritance")
        addend = int(row[6], 0) if len(row) > 6 and row[5] == "+" else 0
        self.text.read_slot(rtti, "__const", binding=(row[4].rsplit("/", 1)[1], addend))
        name, ref = self.pointer(rtti + 8, {"__const"})
        section, _, remaining = self.text.location(name)
        if section not in ("__cstring", "__const"):
            raise ValueError("Unsupported RTTI name location")
        raw, sep, _ = self.text.read(name, min(remaining, 256)).partition(b"\0")
        match = re.fullmatch(rb"([1-9][0-9]{0,2})([A-Za-z_][A-Za-z0-9_]*)", raw)
        if not sep or not match or len(match[2]) != int(match[1]):
            raise ValueError("Unsupported C++ type name")
        # A gap, data pointer or secondary table header ends a primary table.
        for delta in range(0, offset + 1, 8):
            target, slot = self.pointer(base + delta, {"__const"})
            if self.text.location(target)[0] != "__text":
                raise ValueError("C++ virtual slot is outside local code")
        return (
            target,
            {"type": match[2].decode(), "slot_address": slot["address"]},
            [head, ref, slot],
        )

    def allocation(self, flow, target):
        """Recognize a straight Swift initializer using the receiver metadata in x20."""
        if target in self.allocators and self.text.document is None:
            return self.allocators[target]
        evidence = []
        for _ in range(3):
            if self.text.location(target)[0] != "__text" or flow.entry(target) != target:
                return None
            first = flow.words(target)[target]
            if first >> 26 != 5:
                break
            evidence.append(flow.step(target, first, "Forwarded initializer"))
            target = branch_target(target, first)
        else:
            return None
        if target not in self.allocators or self.text.document is not None:
            # Require metadata forwarding and the actual allocator import.
            alloc = []
            reader = Registers(flow)
            reader.regs[20] = {**unknown("Self metadata"), "self_metadata": True}
            for pc, w in list(flow.words(target).items())[:32]:
                if w >> 26 == 37:
                    stub = branch_target(pc, w)
                    section = self.text.location(stub)[0]
                    if (
                        not reader.read(0).get("self_metadata")
                        or section not in STUB_SECTIONS
                        or alloc
                    ):
                        return None
                    slot = stub_addresses(self.text, stub, section)[1]
                    row = self.bindings().get(slot)
                    if not row or not row[4].endswith("/_swift_allocObject"):
                        return None
                    alloc = reader.read(0)["evidence"] + [
                        flow.step(pc, w, "Allocates Swift instance")
                    ]
                    reader.call(pc, w)
                    reader.regs[0]["allocated"] = True
                elif w in (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF):
                    if not alloc or not reader.read(0).get("allocated"):
                        return None
                    self.allocators[target] = alloc
                    break
                elif branch_edges(pc, w) != (pc + 4,) or indirect_call(w):
                    return None
                else:
                    reader.execute(pc, w, pc + 4)
            else:
                return None
        return evidence + self.allocators[target]


class _DispatchRegisters(Registers):
    """Separate path-local hints from the numeric register trace.

    Stores to an exact address can suggest a receiver after calls. Aliasing
    is possible, so none of these hints may prune paths or confirm targets.
    """

    def __init__(self, flow, index):
        super().__init__(flow)
        self.index = index
        self.cells = {}
        self.frame = 0
        self.boolean_load = None
        self.limits = []

    def enter(self, call):
        super().enter(call)
        for reg in range(8):
            self.regs[reg] = {**self.read(reg), "parameter": reg}
        self.frame += 1

    def flag_result(self, pc, w):
        """Replay a short straight-line calculation for both possible values of a stored bit."""
        if not self.boolean_load or w >> 26 != 37:
            return None
        start, reg, evidence = self.boolean_load
        if not 0 < pc - start <= 32:
            return None
        target = branch_target(pc, w)
        if self.flow.text.location(target)[0] != "__text" or self.flow.entry(target) != target:
            return None
        caller = self.flow.words(self.flow.entry(pc))
        if start not in caller:
            return None
        prefix = [(p, caller[p]) for p in range(start + 4, pc, 4)]
        body = []
        for p, op in list(self.flow.words(target).items())[:12]:
            if op in (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF):
                break
            body.append((p, op))
        else:
            return None
        for p, op in prefix + body:
            if branch_edges(p, op) != (p + 4,) or op >> 26 == 37 or indirect_call(op):
                return None
        values = []
        proof = []
        for bit in (0, 1):
            machine = Registers(self.flow)
            machine.regs[reg] = numeric(bit, 32, evidence, "candidate")
            machine.run(prefix, pc)
            machine.enter(self.flow.step(pc, w, "Evaluate both bit alternatives"))
            machine.run(body, p)
            value = machine.read(0)
            if "value" not in value:
                return None
            proof.extend(value["evidence"])
            values.append(value["value"])
        return {
            "capture_values": sorted(set(values)),
            "capture_map": values,
            "evidence": _unique_steps(evidence, proof),
        }

    def call(self, pc, w):
        meta = self.read(20)
        try:
            alternative = self.flag_result(pc, w)
        except (TraceLimit, ValueError):
            alternative = None
        self.boolean_load = None
        super().call(pc, w)
        if w >> 26 != 37:
            return
        dest = branch_target(pc, w)
        if alternative:
            self.regs[0].update(alternative)
        choices = self.index.accessors.get(dest, [])
        value = self.read(0)
        if len(choices) == 1:
            value.update(class_descriptor=choices[0])
        elif meta.get("class_descriptor") and self.flow.text.location(dest)[0] == "__text":
            try:
                trace = self.index.allocation(self.flow, dest)
                if trace:
                    value.update(
                        instance=meta["class_descriptor"],
                        evidence=_unique_steps(meta["evidence"], value["evidence"], trace),
                    )
            except (OSError, subprocess.SubprocessError, TraceLimit, ValueError) as exc:
                self.limits.append(str(exc))

    def execute(self, pc, w, next_pc):
        dst, src = w & 31, w >> 5 & 31
        if w & 0xFFC00000 == 0x91000000 and dst != 31:
            source = self.read(src)
            if src == 31 or "frame" in source:
                offset = w >> 10 & 4095
                op = self.flow.step(pc, w, f"Add {offset} to stack-relative address")
                self.regs[dst] = {
                    **unknown("Stack address", source["evidence"] + [op]),
                    "frame": source.get("frame", self.frame),
                    "offset": source.get("offset", 0) + offset,
                }
                return
        old = self.read(dst)
        super().execute(pc, w, next_pc)
        if pc in self.flow.unsupported:
            self.cells.clear()
            self.boolean_load = None
        if w & 0xFFFFFC00 == 0x12000000 and dst != 31:
            self.regs[dst]["low_bit"] = True
        if w & 0xFFFFFC00 in (0xDAC10800, 0xDAC10C00, 0xDAC11800, 0xDAC11C00) and dst != 31:
            # Preserve a reference through data signing/authentication only as
            # symbolic evidence. Never materialize an authenticated value.
            for k in ("vtable", "instance_metadata", "witness", "table_hint"):
                if k in old:
                    self.regs[dst][k] = old[k]
        if dst == 31 and w & 0xBF8003FF == 0x910003FF:
            self.frame += 1

    def memory(self, pc, w, base, reg, offset, size):
        addr = self.read(base)
        source = self.read(reg)
        event = self.flow.step(
            pc, w, ("Load" if w >> 22 & 1 else "Store") + f" {size} bytes at offset {offset}"
        )
        key = None
        if base == 31:
            key = (self.frame, offset)
        elif "frame" in addr:
            key = (addr["frame"], addr["offset"] + offset)
        elif addr.get("kind") == "address":
            key = (-1, addr["value"] - self.index.text.slide + offset)
        super().memory(pc, w, base, reg, offset, size)
        if not w >> 22 & 1:
            if key is not None:
                for cell in list(self.cells):
                    if cell[0] == key[0] and cell[1] < key[1] + size and key[1] < cell[1] + 8:
                        del self.cells[cell]
                if size == 1 and source.get("low_bit"):
                    self.cells[key] = {
                        "low_bit": True,
                        "evidence": _unique_steps(source["evidence"], [event]),
                    }
                if size == 8:
                    stored = {
                        **source,
                        "evidence": _unique_steps(source["evidence"], addr["evidence"], [event]),
                    }
                    origin = source.get("value") if source.get("kind") == "address" else None
                    if source.get("signing_key") in ("da", "db"):
                        origin = int(source["unsigned_origin"], 16)
                    if origin is not None:
                        stored["table_hint"] = origin - self.index.text.slide
                    self.cells[key] = stored
            return
        if size == 1 and self.cells.get(key, {}).get("low_bit") and reg != 31:
            self.boolean_load = (pc, reg, self.cells[key]["evidence"] + [event])
        if reg == 31 or size != 8:
            return
        result = self.regs[reg]
        if (
            "witness" not in addr
            and addr.get("kind") == "address"
            and addr["value"] - self.index.text.slide in self.index.witnesses
        ):
            result["reason"] = "Generic witness argument without a verified existential type pair"
            result["evidence"] = _unique_steps(addr["evidence"], [event])
            return
        if key in self.cells:
            stored = self.cells[key]
            # The base tracer knows when the exact stack slot survived. Its
            # value (including a spilled code address) takes precedence. Our
            # longer-lived cell hints alone must never recover a numeric value.
            result = {
                **result,
                "evidence": _unique_steps(stored["evidence"], addr["evidence"], result["evidence"]),
            }
            if "instance" in stored:
                result["instance"] = stored["instance"]
            if "table_hint" in stored:
                table = stored["table_hint"]
                if table in self.index.witnesses:
                    sibling = self.cells.get((key[0], key[1] - 8), {})
                    if sibling.get("table_hint") is not None:
                        result["witness"] = (table, sibling["table_hint"])
                        result["evidence"] = _unique_steps(sibling["evidence"], result["evidence"])
                elif key[0] != -1:
                    result["vtable"] = table
            if "capture_values" in stored:
                result["capture_values"] = stored["capture_values"]
            self.regs[reg] = result
        elif "instance" in addr and offset == 0:
            result["instance_metadata"] = addr["instance"]
            result["evidence"] = _unique_steps(addr["evidence"], [event])
        else:
            for hint, kind in (
                ("instance_metadata", "swift_class"),
                ("witness", "swift_protocol"),
                ("vtable", "cpp_virtual"),
            ):
                if hint in addr:
                    result.update(
                        dispatch_slot=(kind, addr[hint], offset),
                        evidence=_unique_steps(addr["evidence"], [event]),
                    )
                    break


def _dispatch_destination(flow, pc):
    text = flow.text
    steps = []
    seen = set()
    for _ in range(4):
        if pc in seen or pc % 4 or text.location(pc)[0] != "__text" or flow.entry(pc) != pc:
            raise ValueError(f"Unverified function entry at {text.display(pc)}")
        seen.add(pc)
        w = flow.words(pc)[pc]
        if w >> 26 != 5:
            steps.append(flow.step(pc, w, "Candidate implementation"))
            return pc, steps
        steps.append(flow.step(pc, w, "Forwarding branch"))
        pc = branch_target(pc, w)
    raise ValueError("Forwarding chain exceeds three branches")


def _closure_values(machine, body, info):
    """Only compose load/add/return with a captured integer and a proven wrapper adjustment."""
    words = machine.flow.words(body)
    op = words.get(body, 0)
    if op & 0xFFC003E0 != 0xF9400280 or op & 31 in (0, 31) or words.get(body + 8) != 0xD65F03C0:
        return
    reg = op & 31
    if words.get(body + 4) not in (0x8B000000 | reg << 5, 0x8B000000 | reg << 16):
        return
    offset = (op >> 10 & 4095) * 8
    context = machine.read(20)
    stored = machine.cells.get((context["frame"], context["offset"] + offset))
    if not stored or not stored.get("capture_values"):
        return
    info["capture_values"] = stored["capture_values"]
    info["context"]["capture_offset"] = offset
    add = machine.flow.step(body + 4, words[body + 4], "Add captured integer to argument")
    info["evidence"] = _unique_steps(info["evidence"], stored["evidence"], [add])
    arg = machine.read(0).get("value")
    if arg is not None:
        info["closure_results"] = [(arg + x) % (1 << 64) for x in info["capture_values"]]


def _wrapper_results(flow, site, info):
    if not info.get("closure_results"):
        return
    words = flow.words(flow.entry(site))
    add = words.get(site + 4, 0)
    if add & 0xFF8003FF != 0x91000000:
        return
    amount = (add >> 10 & 4095) << (12 if add >> 22 & 1 else 0)
    for pc in range(site + 8, site + 40, 4):
        op = words.get(pc, 0)
        if op in (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF):
            info["possible_results"] = [(n + amount) % (1 << 64) for n in info["closure_results"]]
            info["evidence"].append(flow.step(site + 4, add, f"Wrapper adds {amount}"))
            return
        if op & 0xFE4003E0 != 0xA84003E0 or not (op & 31) or not (op >> 10 & 31):
            return


def _outer_states(flow, index, site, caller):
    """Bound a selected forwarding chain to one additional incoming call."""
    entry = flow.entry(caller)
    parents = flow.callers(entry, None)
    if not parents:
        return []
    paths = flow.paths(caller)
    suffixes = flow.paths(site)
    results = []
    for parent in parents:
        if flow.entry(parent) in (entry, flow.entry(site)):
            continue
        for prefix in flow.paths(parent):
            for path in paths:
                for suffix in suffixes:
                    if len(results) >= 16:
                        raise TraceLimit("Forwarder path budget exceeded")
                    m = _DispatchRegisters(flow, index)
                    for segment, src in ((prefix, parent), (path, caller)):
                        m.run(segment, src)
                        m.enter(
                            flow.step(
                                src, flow.words(flow.entry(src))[src], "Direct forwarding call"
                            )
                        )
                    m.run(suffix, site)
                    if m.feasible:
                        results.append(m)
    return results


def _dispatch_candidate(index, machine, reg):
    v = machine.read(reg)
    text = index.text
    evidence = v["evidence"]
    data = {}
    offset = None
    if "dispatch_slot" in v:
        kind, base, offset = v["dispatch_slot"]
        if kind == "swift_protocol":
            target, data, steps = index.witness(base[0], offset, base[1])
        elif kind == "swift_class":
            target, data, steps = index.class_method(base, offset)
        else:
            target, data, steps = index.virtual_method(base, offset)
        evidence = _unique_steps(evidence, steps)
        data["slot_offset"] = offset
    else:
        if v.get("unsigned_origin") and v.get("signing_key") in ("ia", "ib"):
            target = index.native(v["unsigned_origin"])
            data["signing"] = {
                "key": v["signing_key"],
                "origin": v["unsigned_origin"],
                "modifier": v.get("modifier"),
            }
        elif v.get("kind") == "address":
            target = v["value"] - text.slide
        else:
            raise ValueError(v.get("reason", "No supported code pointer or dispatch table"))
        kind = "indirect"
        if "parameter" in v:
            context = machine.read(20)
            if context.get("parameter") == v["parameter"] + 1 and "frame" in context:
                kind = "swift_closure"
                data["context"] = {
                    "register": "x20",
                    "source": "caller stack",
                    "offset": context["offset"],
                }
                evidence = _unique_steps(evidence, context["evidence"])
            elif machine.read(0).get("parameter") == v["parameter"] + 1:
                kind = "c_callback"
    body, steps = _dispatch_destination(machine.flow, target)
    if body != target:
        data["entry"] = text.display(target)
    data.update(
        implementation=text.display(body),
        confidence="candidate",
        evidence=_unique_steps(evidence, steps),
    )
    if kind == "swift_closure":
        _closure_values(machine, body, data)
    if machine.caller:
        data["caller"] = machine.caller
    return kind, data


def analyze_dispatch(ctx, site, word, report, caller):
    text = ctx.text
    event = {
        "address": text.display(site),
        "bytes": report["bytes"],
        "instruction": report["mnemonic"],
    }
    result = {
        "kind": "indirect",
        "runtime_target": None,
        "candidates": [],
        "evidence": [event],
        "limitations": [],
    }
    if report.get("selector"):
        result.update(kind="objc", selector=report["selector"])
        for method in report.get("candidates", [])[:64]:
            result["candidates"].append(
                {
                    "type": method["display_class"],
                    "entry": method["entry"],
                    "implementation": method.get("tail_target", method["entry"]),
                    "confidence": "candidate",
                    "evidence": [
                        {
                            "address": method["entry"],
                            "instruction": "Responds to " + report["selector"],
                        }
                    ],
                }
            )
        result["limitations"].append("Runtime receiver unknown.")
        return result
    register = word >> 5 & 31
    result["target_register"] = f"x{register}"
    if report["mnemonic"] != "blr":
        result["authentication"] = {
            "instruction": report["mnemonic"],
            "key": "ib" if report["mnemonic"].startswith("blrab") else "ia",
            "modifier": "zero" if report["mnemonic"].endswith("z") else f"x{word & 31}",
        }
    failures = result["limitations"]
    candidates = result["candidates"]
    try:
        if text.dispatch_index is None or text.document is not None:
            text.dispatch_index = _DispatchIndex(ctx)
        index = text.dispatch_index
        flow = ctx.flow()
        _, _, states = flow.states(
            site,
            None if caller is None else caller - text.slide,
            machine_factory=lambda flow: _DispatchRegisters(flow, index),
        )
        if caller is not None and not any(
            "dispatch_slot" in m.read(register)
            or m.read(register).get("kind") == "address"
            or m.read(register).get("unsigned_origin")
            for m in states
        ):
            states = _outer_states(flow, index, site, caller - text.slide) or states
        kinds = set()
        for state in states:
            try:
                kind, c = _dispatch_candidate(index, state, register)
                signing = c.get("signing")
                auth = result.get("authentication")
                if signing and auth:
                    if auth["key"] != signing["key"]:
                        raise ValueError(
                            "Pointer signing key differs from branch authentication key"
                        )
                    modifier = (
                        0 if auth["modifier"] == "zero" else state.read(word & 31).get("value")
                    )
                    if (
                        modifier is not None
                        and signing["modifier"] is not None
                        and modifier != signing["modifier"]
                    ):
                        raise ValueError("Pointer signing and branch modifiers disagree")
                _wrapper_results(flow, site, c)
                kinds.add(kind)
                if c not in candidates:
                    candidates.append(c)
            except (TraceLimit, ValueError) as exc:
                failures.extend(state.limits)
                failures.append(str(exc))
        if len(kinds) == 1:
            result["kind"] = kinds.pop()
        elif kinds:
            failures.append("Caller paths disagree on dispatch mechanism")
        for field in ("protocol", "slot_offset", "requirement_index"):
            values = {c.get(field) for c in candidates}
            if len(values) == 1 and None not in values:
                result[field] = values.pop()
    except (OSError, ValueError, TraceLimit, subprocess.SubprocessError) as exc:
        failures.append(str(exc))
    if candidates:
        failures.append(
            "Static evidence only. Other callers, writes or runtime substitutions may change the destination."
        )
    if "authentication" in result:
        failures.append("Pointer authentication is not evaluated offline.")
    result["limitations"] = list(dict.fromkeys(failures))
    result["evidence"] = _unique_steps(*(c["evidence"] for c in candidates), [event])
    return result


def dispatch_lines(report):
    d = report.get("dispatch")
    if not d or d["kind"] == "objc":
        return []
    label = {
        "swift_protocol": "Swift protocol",
        "swift_class": "Swift class",
        "swift_closure": "Swift closure",
        "cpp_virtual": "C++ virtual method",
        "c_callback": "C callback",
        "indirect": "Indirect call",
    }[d["kind"]]
    lines = [label + " · runtime target unknown"]
    if d.get("protocol"):
        lines.append(f"{d['protocol']} · requirement {d['requirement_index']}")
    if d.get("slot_offset") is not None:
        lines.append(f"Table offset +{d['slot_offset']:#x}")
    for c in d["candidates"]:
        name = c.get("type") or label
        lines.append(f"{name} → {c['implementation']} [candidate]")
        if c.get("possible_results"):
            lines.append(
                f"Captured {c['capture_values']} · possible wrapper results {c['possible_results']}"
            )
    if not d["candidates"]:
        lines.extend(d["limitations"][:2])
    return lines


# End shared dispatch.

# Shared expressions (edit in _expressions.py, then run tools/sync_hopper.py).
_RESULT_RETURNS = (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF)


def _operand(value):
    return value.get("expression", str(value.get("value", "?")))


class _Expressions(Registers):
    """Reuse the path interpreter. Carry arithmetic text only alongside proven integers."""

    def __init__(self, flow, fields=()):
        super().__init__(flow)
        self.fields = {field["offset"]: field for field in fields}
        self.used = []
        self.failure = ""

    def memory(self, pc, w, base, reg, offset, size):
        context = self.read(base).get("context_base")
        super().memory(pc, w, base, reg, offset, size)
        if not context or reg == 31:
            return
        if not w >> 22 & 1:
            raise TraceLimit("Write through the receiver may change stored fields")
        field = self.fields.get(offset)
        if not field or size != field["size"]:
            raise TraceLimit("No verified field for this load")
        label = field["owner"].split(".")[-1] + "." + field["name"]
        step = self.flow.step(pc, w, f"Load {label} at +{offset:#x}")
        self.regs[reg] = {
            **numeric(field["value"], size * 8, field["evidence"] + [step], "candidate"),
            "expression": f"{label}({field['value']})",
        }
        self.used.append(field)

    def execute(self, pc, w, next_pc):
        dst, src, rhs = w & 31, w >> 5 & 31, w >> 16 & 31
        bits = 64 if w >> 31 else 32
        a, b = self.read(src, bits), self.read(rhs, bits)
        op = result_operation(w)
        if op:
            if dst == 31:
                return
            operands = [a, b]
            if op == "madd":
                operands.append(self.read(w >> 10 & 31, bits))
            if not all("value" in v and v.get("kind") != "address" for v in operands):
                raise TraceLimit(f"Unknown {op} operand")
            x, y = a["value"], b["value"]
            if op in ("add", "sub"):
                shift = w >> 10 & 63
                right = f"({_operand(b)} × {1 << shift})" if shift else _operand(b)
                value = x + (y << shift) if op == "add" else x - (y << shift)
                text = f"({_operand(a)} {'+' if op == 'add' else '-'} {right})"
            elif op == "bic":
                value = x & ~y
                text = f"({_operand(a)} & ~{_operand(b)})"
            else:
                value = x * y
                term = ""
                if op == "madd":
                    value += operands[2]["value"]
                    term = " + " + _operand(operands[2])
                text = f"({_operand(a)} × {_operand(b)}{term})"
            if len(text) > 384:
                raise TraceLimit("Arithmetic expression exceeds the display budget")
            proof = list({s["address"]: s for v in operands for s in v["evidence"]}.values())
            proof.append(self.flow.step(pc, w, op + " " + text))
            self.regs[dst] = {
                **numeric(value, bits, proof, "candidate"),
                "expression": f"u32{text}" if bits == 32 else text,
            }
            return
        super().execute(pc, w, next_pc)
        if pc in self.flow.unsupported:
            raise TraceLimit(f"Unsupported instruction at {self.flow.text.display(pc)}")
        if dst == 31 or "value" not in self.read(dst):
            return
        result = self.read(dst)
        text = None
        if w & 0x7FE00800 == 0x1A800000:
            cond = w >> 12 & 15
            holds = self.condition_holds(cond)
            operand = _operand(a if holds else b)
            if not holds and w & 0x400:
                operand = f"({operand} + 1)"
            text = f"select({CONDITIONS[cond]} = {holds}, {operand})"
        elif w & 0x1F800000 == 0x11000000:
            amount = (w >> 10 & 4095) << (12 if w >> 22 & 1 else 0)
            text = f"({_operand(a)} {'-' if w >> 30 & 1 else '+'} {amount})"
        elif w & 0x7F800000 in (0x53000000, 0x13000000):
            r, s = w >> 16 & 63, w >> 10 & 63
            if s == bits - 1:
                text = f"({_operand(a)} {'lsr' if w >> 30 & 1 else 'asr'} {r})"
            else:
                text = f"({_operand(a)} × {1 << (bits - r)})"
        elif w & 0x1F800000 == 0x12000000:
            mask = logical_mask(w, bits)
            text = f"({_operand(a)} {('&', '|', '^', '&')[w >> 29 & 3]} {mask})"
        if text:
            if len(text) > 384:
                raise TraceLimit("Arithmetic expression exceeds the display budget")
            result["expression"] = f"u32{text}" if bits == 32 else text


def _result_body(flow, entry):
    """Cache decoded straight-line summaries per slice, never argument or memory values."""
    text = flow.text
    if text.document is None and entry in text.result_bodies:
        return text.result_bodies[entry]
    if flow.entry(entry) != entry:
        raise TraceLimit("Destination is not a verified function entry")
    ops = []
    for pc, w in flow.words(entry).items():
        if w in _RESULT_RETURNS:
            body = (tuple(ops), pc, w)
            if text.document is None:
                if len(text.result_bodies) >= 64:
                    text.result_bodies.clear()
                text.result_bodies[entry] = body
            return body
        if len(ops) >= 64 or branch_edges(pc, w) != (pc + 4,):
            break
        ops.append((pc, w))
    raise TraceLimit("Destination has no bounded straight-line return")


def _evaluate_body(flow, entry, inputs, fields=(), chain=(), budget=None):
    if entry in chain:
        raise TraceLimit("Recursive result dependency")
    if len(chain) >= 3:
        raise TraceLimit("Call depth limit of three")
    if budget is None:
        budget = [192]
    ops, end, word = _result_body(flow, entry)
    budget[0] -= len(ops) + 1
    if budget[0] < 0:
        raise TraceLimit("Result instruction limit")
    m = _Expressions(flow, fields)
    m.regs = {
        i: dict(v)
        for i, v in inputs.items()
        if i < 8 and "value" in v and v.get("kind") != "address"
    }
    if fields:
        m.regs[20] = {**unknown("Receiver context"), "context_base": True}
    for pc, w in ops:
        if w >> 26 == 37:
            if fields:
                raise TraceLimit("Possible mutation across a nested call")
            child, _ = _evaluate_body(
                flow, branch_target(pc, w), m.regs, chain=(*chain, entry), budget=budget
            )
            m.call(pc, w)
            m.regs[0] = {
                **child,
                "evidence": [flow.step(pc, w, "Nested direct call"), *child["evidence"]],
            }
        elif indirect_call(w):
            raise TraceLimit("Nested indirect call needs separate dispatch evidence")
        else:
            m.execute(pc, w, pc + 4)
    result = m.read(0)
    if "value" not in result or result.get("kind") == "address":
        raise TraceLimit(result.get("reason", "No supported integer return"))
    return {
        **result,
        "evidence": [*result["evidence"], flow.step(end, word, "Return to caller")],
    }, m.used


def _apply_suffix(flow, site, returned):
    words = flow.words(flow.entry(site))
    step = flow.step(site, words[site], "Use candidate result")
    machine = _Expressions(flow)
    machine.regs[0] = {**returned, "evidence": [*returned["evidence"], step]}
    for pc in range(site + 4, site + 4 * 65, 4):
        w = words.get(pc)
        if w in _RESULT_RETURNS:
            value = machine.read(0)
            if "value" not in value or step not in value["evidence"]:
                raise TraceLimit("Caller overwrites the return value")
            return {**value, "evidence": [*value["evidence"], flow.step(pc, w, "Wrapper returns")]}
        if w is None or branch_edges(pc, w) != (pc + 4,) or w >> 26 == 37 or indirect_call(w):
            break
        machine.execute(pc, w, pc + 4)
    raise TraceLimit("Follow uses to inspect the branch or call after this result")


# End shared expressions.
# Shared scenarios (edit in _scenarios.py, then run tools/sync_hopper.py).
class _ForkBit(Exception):
    """Split only when the program actually masks an unknown producer."""


class _Replay(Registers):
    def __init__(self, flow, choices, depth=0):
        super().__init__(flow)
        self.choices = choices
        self.cells = {}
        self.vectors = {}
        self.depth = depth
        self.cost = [768]
        self.crossed = False
        self.paths = []
        self.loaded = []
        self.outputs = {}

    def memory(self, pc, w, base, reg, offset, size):
        pointer = self.read(base)
        if base == 31 or pointer.get("kind") != "address":
            return super().memory(pc, w, base, reg, offset, size)
        addr = pointer["value"] + offset
        load = w >> 22 & 1
        label = ("Load" if load else "Store") + f" {size} bytes at {addr:#x}"
        step = self.flow.step(pc, w, label)
        if load:
            v = self.cells.get((addr, size), unknown("No matching store"))
            if reg != 31:
                self.regs[reg] = {
                    **v,
                    "evidence": _unique_steps(pointer["evidence"], v["evidence"], [step]),
                }
            self.loaded.append(
                {
                    "offset": offset,
                    "size": size,
                    "value": v.get("value"),
                    "address": step["address"],
                    "evidence": v["evidence"],
                }
            )
        else:
            self.invalidate(addr, size)
            v = self.read(reg)
            if "value" in v:
                self.cells[addr, size] = {
                    **numeric(
                        v["value"],
                        size * 8,
                        _unique_steps(pointer["evidence"], v["evidence"], [step]),
                        "candidate",
                    )
                }

    def invalidate(self, addr, size):
        self.cells = {
            (p, n): v for (p, n), v in self.cells.items() if p + n <= addr or p >= addr + size
        }

    def call(self, pc, w):
        args = {k: v for k, v in self.regs.items() if k < 8}
        super().call(pc, w)
        self.vectors.clear()
        self.outputs = {}
        self.regs[0]["producer"] = self.flow.text.display(pc)
        if w >> 26 != 37 or self.depth >= 3:
            self.crossed = True
            return
        target = branch_target(pc, w)
        try:
            if target not in self.flow.starts or self.flow.text.location(target)[0] != "__text":
                raise TraceLimit("Non-local call")
            ops, end, ret = _result_body(self.flow, target)
            if not ops:
                raise TraceLimit("No return definition")
            child = _Replay(self.flow, self.choices, self.depth + 1)
            child.cost = self.cost
            child.cells = self.cells.copy()
            child.regs = args.copy()
            for loc, op in ops:
                child.execute(loc, op, loc + 4)
            self.crossed |= child.crossed
            self.cells = child.cells
            self.loaded.extend(child.loaded)
            start = self.flow.step(pc, w, "Call " + self.flow.text.display(target))
            finish = self.flow.step(end, ret, "Return")
            for r in range(4):
                v = child.read(r)
                if "value" not in v or v.get("kind") == "address" or v is args.get(r):
                    continue
                proof = _unique_steps([start], v["evidence"], [finish])
                self.regs[r] = {**v, "evidence": proof}
                if not r or any(u["kind"] != "argument" for u in follow_uses(self.flow, pc, r)):
                    self.outputs["x" + str(r)] = self.regs[r]
        except TraceLimit:
            self.crossed = True

    def bit(self, v):
        key = v.get("producer")
        if not key:
            return v
        if key not in self.choices:
            raise _ForkBit(key, v.get("input_text"))
        return numeric(self.choices[key][0], 32, v["evidence"], "candidate")

    def execute(self, pc, w, next_pc):
        self.cost[0] -= 1
        if self.cost[0] < 0:
            raise TraceLimit("Replay instruction limit")
        dst, src, rhs = w & 31, w >> 5 & 31, w >> 16 & 31
        if (
            w & 0x1F800000 == 0x12000000
            and w >> 29 & 3 in (0, 3)
            and logical_mask(w, 64 if w >> 31 else 32) == 1
            and self.read(src).get("producer")
        ):
            old = self.read(src)
            self.regs[src] = self.bit(old)
            super().execute(pc, w, next_pc)
            if dst != src:
                self.regs[src] = old
            return
        if (
            w & 0x7FE0FC00 == 0x0A200000
            and self.read(src).get("value") == 1
            and self.read(rhs).get("producer")
        ):
            old = self.read(rhs)
            self.regs[rhs] = self.bit(old)
            super().execute(pc, w, next_pc)
            if dst != rhs:
                self.regs[rhs] = old
            return
        if w & 0xFFE0FC00 == 0x8AA0FC00:
            a, b = self.read(src), self.read(rhs)
            if "value" in a and "value" in b:
                self.regs[dst] = numeric(
                    a["value"] & ~(signed(b["value"], 64) >> 63),
                    64,
                    _unique_steps(
                        a["evidence"], b["evidence"], [self.flow.step(pc, w, "bic asr #63")]
                    ),
                    "candidate",
                )
            else:
                self.regs.pop(dst, None)
            return
        if w & 0xFF800000 == 0x3D800000:
            # One Q-register copy preserves the two independent 64-bit cells.
            p = self.read(src)
            if w >> 22 & 1:
                self.vectors.pop(dst, None)
            if p.get("kind") == "address":
                addr = p["value"] + (w >> 10 & 4095) * 16
                event = self.flow.step(pc, w, "Copy 16 bytes")
                if w >> 22 & 1:
                    self.vectors[dst] = [
                        (
                            {**v, "evidence": _unique_steps(v["evidence"], p["evidence"], [event])}
                            if (v := self.cells.get((addr + d, 8)))
                            else None
                        )
                        for d in (0, 8)
                    ]
                else:
                    self.invalidate(addr, 16)
                    for i, v in enumerate(self.vectors.get(dst, [])):
                        if v:
                            self.cells[addr + 8 * i, 8] = {
                                **v,
                                "evidence": _unique_steps(v["evidence"], p["evidence"], [event]),
                            }
            return
        if result_operation(w):
            m = _Expressions(self.flow)
            m.regs = self.regs
            try:
                m.execute(pc, w, next_pc)
            except TraceLimit:
                self.regs.pop(dst, None)
            return
        super().execute(pc, w, next_pc)
        if pc in self.flow.unsupported:
            raise TraceLimit("Unsupported instruction at " + self.flow.text.display(pc))

    def advance(self, site):
        entry = self.flow.entry(site)
        words = self.flow.words(entry)
        pc = entry
        visited = set()
        while pc != site:
            if pc in visited or pc not in words or len(visited) >= 384:
                raise TraceLimit("Loop, exit or replay limit before selection")
            visited.add(pc)
            w = words[pc]
            edges = branch_edges(pc, w)
            if not edges:
                raise TraceLimit("Path returns before selection")
            if len(edges) > 1:
                if w & 0xFF000000 == 0x54000000:
                    taken = self.condition_holds(w & 15)
                    proof = (self.flags or {}).get("evidence", [])
                else:
                    v = self.read(w & 31, 64 if w >> 31 else 32)
                    proof = v["evidence"]
                    if "value" not in v:
                        raise TraceLimit("Unresolved branch input at " + self.flow.text.display(pc))
                    mask = 1 << ((w >> 19 & 31) + (32 if w >> 31 else 0)) if w & 0x02000000 else -1
                    taken = bool(v["value"] & mask) == bool(w >> 24 & 1)
                if taken is None:
                    raise TraceLimit("Unresolved flags at " + self.flow.text.display(pc))
                self.paths.extend([*proof, self.flow.step(pc, w, branch_mnemonic(w))])
                dest = edges[int(taken)]
            else:
                dest = edges[0]
            self.execute(pc, w, dest)
            pc = dest
        return words[site]


def _scenarios(flow, site, caller=None, purpose="call"):
    entry = flow.entry(site)
    sources = flow.callers(entry, caller) or [None]
    for source in sources:
        pending = [{}]
        while pending:
            choices = pending.pop()
            machine = _Replay(flow, choices)
            try:
                if source is not None:
                    op = machine.advance(source)
                    machine.enter(flow.step(source, op, "Enter selected function"))
                    machine.vectors.clear()
                w = machine.advance(site)
                machine.loaded = []
                if purpose == "call":
                    machine.execute(site, w, site + 4)
                yield machine
            except _ForkBit as fork:
                key, label = fork.args
                if len(choices) >= 2:
                    raise TraceLimit("More than two independent flag producers")
                for bit in (1, 0):
                    pending.append({**choices, key: (bit, label)})
            except TraceLimit:
                if not choices:
                    raise


def _scenario_row(machine, outputs, extra=()):
    proof = _unique_steps(*(v["evidence"] for v in outputs.values()), extra)
    sites = {s["address"] for s in proof}
    guards = []
    for source, (value, label) in machine.choices.items():
        if source in sites:
            item = {"source": source, "bit": 0, "value": value}
            if label:
                item["candidate_label"] = label
            guards.append(item)
    return {
        "outputs": {k: v["value"] for k, v in outputs.items()},
        "guards": guards,
        "evidence": proof,
        "caller": machine.caller,
        "status": "candidate",
        "assumptions": ["Stored values may change across opaque calls or aliases"]
        if machine.crossed
        else [],
    }


def _callee_results(flow, site, selected):
    rows = []
    for m in _scenarios(flow, site, selected):
        if "x0" in m.outputs:
            row = _scenario_row(m, m.outputs)
            if row not in rows:
                rows.append(row)
    return rows


def _format_path(row):
    inputs = ", ".join(f"{g['source']} bit {g['bit']} = {g['value']}" for g in row["guards"])
    outputs = ", ".join(f"{k} = {v}" for k, v in row["outputs"].items())
    return (inputs + " → " if inputs else "") + outputs + " [candidate]"


# End shared scenarios.


# Shared Swift layout (edit in _swift_layout.py, then run tools/sync_hopper.py).
def _field_layout(index, desc, metadata):
    """Match reflection records to the offset vector. Never infer offsets by ordinal."""
    typ = index.types.get(desc)
    if not typ or typ["kind"] not in ("struct", "class") or index.i32(desc) & 0x80:
        raise TraceLimit("Unknown or generic field layout")
    is_class = typ["kind"] == "class"
    if is_class and index.i32(desc) & 0x20000000:
        raise TraceLimit("Resilient field offsets need runtime metadata")
    start = desc + (36 if is_class else 20)
    count, vector = index.i32(start), index.i32(start + 4)
    if not 0 < count <= 32 or count != len(typ["fields"]) or not 1 <= vector <= 4096:
        raise TraceLimit("Missing or incomplete Swift field offset vector")
    if is_class and vector + count > index.i32(desc + 28):
        raise TraceLimit("Class field vector exceeds metadata")
    text = index.text
    result = {}
    for i, rec in enumerate(typ["fields"]):
        pc = index.native(rec["address"])
        ref = pc + 4 + index.i32(pc + 4)
        if text.location(ref)[0] != "__swift5_typeref" or text.read(ref, 3) != b"Si\0":
            raise TraceLimit("Only fixed Swift.Int fields are supported")
        width = 8 if is_class else 4
        slot = metadata + 8 * vector + i * width
        raw = text.read_data(slot, width, {"__data", "__const", "__objc_data"})
        off = int.from_bytes(raw, "little")
        if off in result or off % 8 or not (16 if is_class else 0) <= off <= (1 << 20):
            raise TraceLimit("Invalid or overlapping Swift field offsets")
        result[off] = {
            "name": rec["name"],
            "owner": typ["name"],
            "type_kind": typ["kind"],
            "offset": off,
            "size": 8,
            "evidence": [
                {
                    "address": rec["address"],
                    "instruction": "Stored Swift.Int field " + rec["name"],
                    "bytes": text.read(pc, 12).hex(),
                },
                {
                    "address": text.display(slot),
                    "instruction": f"Field offset +{off:#x}",
                    "bytes": raw.hex(),
                },
            ],
        }
    return result


def _inline_storage(index, metadata, layout):
    """Check the storage decision made by the inline projection before reading payload fields."""
    slot = metadata - 8
    sections = {"__const", "__data"}
    text = index.text
    row = index.bindings().get(slot)
    # A wrapper around a single Swift.Int can import the integer witnesses.
    if (
        row
        and row[1] in sections
        and row[3] in ("bind", "auth-bind")
        and row[4] == "libswiftCore/_$sBi64_WV"
    ):
        if set(layout) != {0}:
            raise TraceLimit("Fields exceed imported integer storage")
        raw = text.read_slot(slot, row[1], binding=("_$sBi64_WV", 0))
        return [
            {
                "address": text.display(slot),
                "bytes": raw.hex(),
                "instruction": "Swift integer value witnesses for inline storage",
            }
        ]
    table, ref = index.pointer(slot, sections)
    proof = [ref]

    def scalar(offset, width, label):
        raw = text.read_data(table + offset, width, sections)
        value = int.from_bytes(raw, "little")
        proof.append(
            {
                "address": text.display(table + offset),
                "bytes": raw.hex(),
                "instruction": f"Value witness {label} {value:#x}",
            }
        )
        return value

    size = scalar(64, 8, "size")
    stride = scalar(72, 8, "stride")
    flags = scalar(80, 4, "flags")
    # The supported fields are all eight-byte integers. Bit 17 is the
    # non-inline case checked by the projection's TBZ.
    if (
        flags & (1 << 17)
        or flags & 0xFF != 7
        or not 0 < size <= 24
        or stride != size
        or any(off + 8 > size for off in layout)
    ):
        raise TraceLimit("Boxed or inconsistent Swift value storage")
    return proof


class _Initializer(Registers):
    def __init__(self, flow):
        super().__init__(flow)
        self.stores = {}
        self.size = 0

    def memory(self, pc, w, base, reg, offset, size):
        if not w >> 22 & 1 and base != 31:
            if (
                not self.read(base).get("object")
                or size != 8
                or offset < 16
                or offset + size > self.size
            ):
                raise TraceLimit("Unverified initializer store")
            stored = self.read(reg)
            self.stores[offset] = {
                **stored,
                "evidence": [
                    *stored["evidence"],
                    self.flow.step(pc, w, f"Initialize field at +{offset:#x}"),
                ],
            }
        super().memory(pc, w, base, reg, offset, size)


def _initialized_fields(index, flow, desc, target, args):
    proof = index.allocation(flow, target)
    if not proof:
        raise TraceLimit("Missing Swift allocator evidence")
    init = _Initializer(flow)
    init.regs = {
        i: v for i, v in args.items() if i < 8 and "value" in v and v.get("kind") != "address"
    }
    for _ in range(3):
        first = flow.words(target)[target]
        if first >> 26 != 5:
            break
        target = branch_target(target, first)
    for pc, w in list(flow.words(target).items())[:32]:
        if w >> 26 == 37:
            init.size = init.read(1).get("value", 0)
            init.call(pc, w)
            init.regs[0] = {**unknown("Allocated object"), "object": True}
        elif w in (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF):
            if not init.read(0).get("object"):
                raise TraceLimit("Initializer returned a different object")
            break
        else:
            init.execute(pc, w, pc + 4)
    else:
        raise TraceLimit("Incomplete initializer")
    return init.stores


def _receiver_fields(state, slot, details):
    """Resolve the very same object or inline payload used for this dispatch."""
    kind, base, _ = slot
    index = state.index
    if kind == "swift_class":
        obj = state.read(20)
        if obj.get("instance") != base:
            raise TraceLimit("Receiver and class metadata disagree")
        desc = base
        owners, layout, proof = set(), {}, []
        for _ in range(8):
            meta, ref = index.class_metadata(desc)
            proof.append(ref)
            owners.add(index.types[desc]["name"])
            if index.i32(desc + 36):
                extra = _field_layout(index, desc, meta)
                if layout.keys() & extra.keys():
                    raise TraceLimit("Overlapping inherited Swift fields")
                layout.update(extra)
            if not index.i32(desc + 20):
                break
            parent, p = index.pointer(meta + 8, {"__data", "__objc_data"})
            desc, ref = index.pointer(parent + 64, {"__data", "__objc_data"})
            if index.types.get(desc, {}).get("kind") != "class":
                raise TraceLimit("Unsupported superclass layout")
            proof.extend([p, ref])
        else:
            raise TraceLimit("Superclass chain depth limit")
        if details.get("declaring_type") not in owners:
            raise TraceLimit("Unknown declaring class")
        stores = obj.get("initial", {})
    else:
        table, meta = base
        desc, ref = index.pointer(meta + 8, {"__const", "__data"})
        if not index.types.get(desc) or index.types[desc]["kind"] != "struct":
            raise TraceLimit("Unsupported existential payload")
        layout = _field_layout(index, desc, meta)
        payload = state.read(20).get("projection")
        if payload is None or payload[1] != table or payload[2] != meta:
            raise TraceLimit("Missing proof of inline existential projection")
        key = payload[0]
        storage = _inline_storage(index, meta, layout)
        stores = {off: state.cells.get((key[0], key[1] + off), {}) for off in layout}
        proof = [ref, *storage, *payload[3]]
    fields = []
    for offset, field in layout.items():
        cell = stores.get(offset, {})
        value = cell.get("initializer", cell)
        if "value" in value and value.get("kind") != "address":
            fields.append(
                {
                    **field,
                    "value": value["value"],
                    "evidence": _unique_steps(
                        field["evidence"], proof, value["evidence"], cell["evidence"]
                    ),
                }
            )
    if not fields:
        raise TraceLimit("No matching integer initialization store")
    return fields


# End shared Swift layout.


# Shared result flow (edit in _result_flow.py, then run tools/sync_hopper.py).
def straight_return(flow, entry):
    """Require one linear body and a real return before evaluating an adapter."""
    if flow.entry(entry) != entry:
        return None
    words = flow.words(entry)
    body = []
    for pc, word in words.items():
        if word in _RESULT_RETURNS:
            return body, pc
        if branch_edges(pc, word) != (pc + 4,) or len(body) >= MAX_STEPS:
            break
        body.append((pc, word))
    return None


def method_calculation(value, proof):
    """Render only shifts and immediate arithmetic proven by the value trace."""
    expression = str(value)
    for step in proof:
        op = step["instruction"]
        if op.startswith("mov x") or op == "return to caller":
            continue
        match = re.fullmatch(r"(lsl|add|sub) x\d+, x\d+, #(\d+)", op)
        if not match:
            return None
        amount = int(match[2])
        if match[1] == "lsl":
            expression = f"({expression})" if " " in expression else expression
            expression += f" × {1 << amount}"
        else:
            expression += (" + " if match[1] == "add" else " - ") + str(amount)
    return expression


def possible_returns(ctx, entry, call):
    """Only propagate through a verified x2 → x0 adapter and straight-line body."""
    if "selector" not in call or call["warnings"] or call["analysis_state"] == "incomplete":
        return []
    arg = call["flow"]["inputs"]["x2"]
    if "value" not in arg or arg["status"] not in ("confirmed", "inferred"):
        return []
    text = ctx.text
    flow = ctx.flow()
    site = int(call["call_site"], 16) - text.slide
    wrapper = straight_return(flow, entry)
    if not wrapper or site not in dict(wrapper[0]):
        return []
    suffix = [item for item in wrapper[0] if item[0] > site]
    results = []
    for method in call["candidates"][:16]:
        if method["kind"] != "-" or "tail_target" not in method:
            continue
        adapter = int(method["entry"], 16) - text.slide
        dest = int(method["tail_target"], 16) - text.slide
        if flow.entry(adapter) != adapter or flow.entry(dest) != dest:
            continue
        pair = flow.words(adapter)
        if (
            pair.get(adapter) != 0xAA0203E0
            or pair.get(adapter + 4, 0) >> 26 != 5
            or branch_target(adapter + 4, pair[adapter + 4]) != dest
        ):
            continue
        body = straight_return(flow, dest)
        if not body:
            continue
        machine = Registers(flow)
        machine.regs[2] = arg.copy()
        machine.execute(adapter, pair[adapter], adapter + 4)
        hop = flow.step(adapter + 4, pair[adapter + 4], "b " + text.display(dest))
        machine.regs[0]["evidence"].append(hop)
        machine.run(body[0], body[1])
        result = machine.read(0)
        if "value" not in result or hop not in result["evidence"]:
            continue
        caller = Registers(flow)
        returned = flow.step(body[1], flow.words(dest)[body[1]], "return to caller")
        sent = flow.step(site, flow.words(entry)[site], "send " + call["selector"])
        caller.regs[0] = {**result, "evidence": [sent, *result["evidence"], returned]}
        caller.run(suffix, wrapper[1])
        final = caller.read(0)
        if "value" not in final or returned not in final["evidence"]:
            continue
        results.append(
            {
                "class": method["display_class"],
                "method": method["entry"],
                "body": method["tail_target"],
                "argument": arg["value"],
                "calculation": method_calculation(
                    arg["value"], final["evidence"][final["evidence"].index(hop) + 1 :]
                ),
                "method_result": result["value"],
                "value": final["value"],
                "status": "candidate",
                "evidence": final["evidence"],
            }
        )
    return results


class _ResultPath(_DispatchRegisters):
    """Attach conditional memory evidence without turning hints into definite registers."""

    def __init__(self, flow, index):
        super().__init__(flow, index)
        self.guard = {}
        self.guard_steps = []
        self.flag_test = None
        self.bit_load = None
        self.assumptions = {}
        self.inputs = set()

    def run(self, path, site):
        # A later branch can constrain the bit passed to an earlier selector.
        # Replay only the current prefix, once, without affecting dispatch discovery.
        super().run(path, site)
        if self.caller is None and self.feasible and self.inputs.intersection(self.guard):
            replay = _ResultPath(self.flow, self.index)
            replay.assumptions = self.guard.copy()
            Registers.run(replay, path, site)
            if replay.guard == self.guard:
                self.__dict__.update(vars(replay))

    def select_fields(self, pc, w, target, arg):
        key = arg.get("stored_bit")
        if not key:
            return False
        self.inputs.add(key)
        if key not in self.assumptions:
            return False
        ops, end, ret = _result_body(self.flow, target)
        # Only recover an aggregate when each result register is defined
        # by a conditional select from the same masked input.
        if not ops or len(ops) > 16 or ops[0][1] != 0x7200001F:
            return False
        if any(
            op & 0x7F800000 != 0x52800000 and op & 0x7FE00C00 != 0x1A800000 for _, op in ops[1:]
        ):
            return False
        outputs = {op & 31 for _, op in ops if op & 0x7FE00C00 == 0x1A800000}
        if outputs != {0, 1, 2}:
            return False
        m = Registers(self.flow)
        proof = [*arg["evidence"], self.flow.step(pc, w, "Select aggregate from stored bit")]
        m.regs[0] = numeric(self.assumptions[key], 32, proof, "candidate")
        m.run(ops, end)
        if any("value" not in m.read(i) for i in outputs):
            return False
        for i in outputs:
            self.regs[i] = {
                **m.read(i),
                "conditional": True,
                "status": "candidate",
                "evidence": [*m.read(i)["evidence"], self.flow.step(end, ret, "Return aggregate")],
            }
        return True

    def constrain(self, source, value, pc, w, evidence):
        if not source:
            return
        if source in self.guard and self.guard[source] != value:
            self.feasible = False
        self.guard[source] = value
        self.guard_steps = _unique_steps(self.guard_steps, evidence)
        self.guard_steps.append(self.flow.step(pc, w, f"Bit 0 of {source} is {value} on this path"))

    def execute(self, pc, w, next_pc):
        dst, src = w & 31, w >> 5 & 31
        origin = self.read(src).get("origin")
        tested = self.read(dst)
        prev_flags = self.flags
        super().execute(pc, w, next_pc)
        if self.flags is not prev_flags:
            self.flag_test = None
            if w & 0x7FC0001F == 0x7100001F and w >> 10 & 4095 in (0, 1):
                key = self.read(src).get("stored_bit")
                if key:
                    self.flag_test = (key, w >> 10 & 1)
        if w & 0xFFFFFC00 == 0x12000000 and dst != 31 and origin:
            self.regs[dst]["masked_origin"] = origin
        if w & 0xFEF80000 == 0x36000000:
            self.constrain(
                tested.get("origin"),
                int((next_pc != pc + 4) == bool(w >> 24 & 1)),
                pc,
                w,
                tested["evidence"],
            )
        if self.flag_test and w & 0xFF00001E == 0x54000000:
            key, compared = self.flag_test
            matched = (next_pc != pc + 4) != bool(w & 1)
            self.constrain(
                key, compared if matched else 1 - compared, pc, w, self.flags["evidence"]
            )

    def memory(self, pc, w, base, reg, offset, size):
        addr = self.read(base)
        source = self.read(reg)
        key = self.address(addr, offset) if base != 31 else (self.frame, offset)
        super().memory(pc, w, base, reg, offset, size)
        if key is None:
            return
        cell = self.cells.get(key)
        if not cell:
            return
        if not w >> 22 & 1:
            if size == 1 and cell.get("low_bit") and source.get("masked_origin"):
                cell["stored_bit"] = source["masked_origin"]
        elif reg != 31:
            if size == 1 and cell.get("low_bit"):
                self.bit_load = cell.get("stored_bit")
                if self.bit_load:
                    self.regs[reg]["stored_bit"] = self.bit_load
                    self.regs[reg]["evidence"] = _unique_steps(
                        cell["evidence"],
                        self.regs[reg]["evidence"],
                        [self.flow.step(pc, w, "Load stored bit")],
                    )
            if size == 8:
                if cell.get("conditional") and "value" in cell:
                    self.regs[reg] = {
                        **cell,
                        "evidence": _unique_steps(
                            cell["evidence"],
                            self.regs[reg]["evidence"],
                            [self.flow.step(pc, w, "Load conditional integer")],
                        ),
                    }
                for k in ("initial", "capture_map", "capture_origin"):
                    if k in cell:
                        self.regs[reg][k] = cell[k]

    def address(self, value, delta=0):
        if "frame" in value:
            return (value["frame"], value["offset"] + delta)
        if value.get("kind") == "address":
            return (-1, value["value"] - self.flow.text.slide + delta)
        return None

    def projection(self, target, key):
        """Require the inline arm of an existential projection and its exact paired metadata."""
        fr, start = key
        meta = self.cells.get((fr, start + 24), {}).get("table_hint")
        table = self.cells.get((fr, start + 32), {}).get("table_hint")
        if not meta or table not in self.index.witnesses:
            return None
        # Accept just the two audited compiler projections. In the authenticated
        # form the conditional transfer skips a trap on the success path.
        words = self.flow.words(target)
        plain = (0xF85F8028, 0xB9405108)
        signed = (
            0xF85F8C30,
            0xAA0103F1,
            0xF2E5C7F1,
            0xDAC11A30,
            0xAA1003F1,
            0xDAC147F1,
            0xEB11021F,
            0x54000040,
            0xD4388E40,
            0xB9405208,
        )
        for prefix in (plain, signed):
            if tuple(words.values())[: len(prefix)] != prefix:
                continue
            p = target + 4 * len(prefix)
            op = words.get(p, 0)
            if op & 0xFFF8001F != 0x36880008:
                return None
            end = branch_edges(p, op)[1]
            if end <= p or words.get(end) != 0xD65F03C0:
                return None
            proof = [
                self.flow.step(loc, words[loc], "Project inline Swift value")
                for loc in [*range(target, p + 4, 4), end]
            ]
            return key, table, meta, proof
        return None

    def call(self, pc, w):
        before = self.regs.copy()
        arg = self.read(0)
        bit = self.bit_load if self.boolean_load else None
        self.bit_load = None
        super().call(pc, w)
        result = self.regs[0]
        if w >> 26 != 37:
            return
        result["origin"] = self.flow.text.display(pc)
        if bit and "capture_map" in result:
            result["capture_origin"] = bit
        target = branch_target(pc, w)
        if self.flow.text.location(target)[0] != "__text":
            return
        try:
            if self.flow.entry(target) != target:
                return
            if self.select_fields(pc, w, target, arg):
                return
            if "instance" in result:
                result["initial"] = _initialized_fields(
                    self.index, self.flow, result["instance"], target, before
                )
            elif "value" in arg and arg.get("kind") != "address":
                proof = [self.flow.step(pc, w, "Pass through integer initializer")]
                first = self.flow.words(target)[target]
                if first >> 26 == 5:
                    proof.append(self.flow.step(target, first, "Forward to initializer"))
                    target = branch_target(target, first)
                    if self.flow.entry(target) != target:
                        return
                    first = self.flow.words(target)[target]
                if first != 0xD65F03C0:
                    return
                for i in (0, 1):
                    v = before.get(i, {})
                    if "value" in v and v.get("kind") != "address":
                        self.regs.setdefault(i, {"status": "unknown", "evidence": proof})[
                            "initializer"
                        ] = {
                            **v,
                            "evidence": [
                                *v["evidence"],
                                *proof,
                                self.flow.step(target, first, f"Return unchanged x{i}"),
                            ],
                        }
            elif (key := self.address(arg)) is not None:
                projection = self.projection(target, key)
                if projection:
                    result["projection"] = projection
        except (ValueError, OSError) as exc:
            self.limits.append(str(exc))


def _guard(state):
    if len(state.guard) == 1:
        key, value = next(iter(state.guard.items()))
        return {"source": key, "bit": 0, "value": value}
    return None


def _calculate_result(
    flow,
    site,
    call,
    body,
    inputs,
    label,
    fields=(),
    condition=None,
    proof=(),
    caller=None,
    outer=False,
    argument_reg=0,
    entry=None,
):
    text = flow.text
    target = int(body, 16) - text.slide
    result, used = _evaluate_body(flow, target, inputs, fields)
    final = _apply_suffix(flow, site, result)
    evidence = _unique_steps(proof, final["evidence"])
    row = {
        "class": label,
        "body": body,
        "method": entry or body,
        "argument": inputs.get(argument_reg, {}).get("value"),
        "method_result": result["value"],
        "value": final["value"],
        "calculation": _operand(final),
        "condition": condition,
        "fields": used,
        "status": "candidate",
        "evidence": evidence,
        "caller": caller,
        "call_site": call["call_site"],
    }
    if outer and caller:
        try:
            last = _apply_suffix(flow, int(caller, 16) - text.slide, final)
            row.update(
                outer_result=last["value"],
                outer_calculation=_operand(last),
                evidence=_unique_steps(evidence, last["evidence"]),
            )
        except TraceLimit as error:
            row["outer_limit"] = str(error)
    return row


# Shared candidate identity (edit in src/hopper_core/identity.py).
def _result_identity(candidate: dict[str, Any]) -> dict[str, Any]:
    """Distinguish destinations within one site's dispatch mechanism."""
    return {
        key: candidate[key]
        for key in (
            "implementation",
            "entry",
            "caller",
            "receiver",
            "type",
            "declaring_type",
            "method_index",
            "protocol",
            "requirement_index",
            "witness_table",
            "slot_address",
            "slot_offset",
            "selector",
            "context",
            "capture_values",
            "signing",
        )
        if key in candidate
    }


# End shared candidate identity.


def _matches_result(row, candidate):
    if row["body"] != candidate["implementation"]:
        return False
    if "candidate_identity" in row:
        return row["candidate_identity"] == _result_identity(candidate)
    # Legacy rows only recorded a subset. The caller must check uniqueness.
    return all(
        row.get(field) is None or value is None or row[field] == value
        for field, value in (
            ("class", candidate.get("type")),
            ("method", candidate.get("entry", candidate["implementation"])),
            ("caller", candidate.get("caller")),
        )
    )


def _result_paths(ctx, flow, site, call, selected, limits):
    text = ctx.text
    dispatch = call.get("dispatch") or {}
    kind = dispatch.get("kind")
    if kind == "objc":
        # A thunk adapting x2 into x0 may call printing helpers before it returns.
        yield from possible_returns(ctx, flow.entry(site), call)
        for c in dispatch["candidates"][:16]:
            if c["entry"] != c["implementation"]:
                continue
            arg = call["flow"]["inputs"].get("x2", {})
            if arg.get("status") not in ("inferred", "confirmed") or "value" not in arg:
                limits.append("Message argument x2 is unresolved")
                continue
            try:
                yield _calculate_result(
                    flow,
                    site,
                    call,
                    c["implementation"],
                    {2: arg},
                    c["type"],
                    proof=c["evidence"],
                    argument_reg=2,
                )
            except TraceLimit as exc:
                limits.append(str(exc))
        return
    if not kind:
        if (
            call["kind"] != "direct"
            or text.location(int(call["target"], 16) - text.slide)[0] != "__text"
        ):
            raise TraceLimit("No local implementation for this call")
        _, _, states = flow.states(site, selected)
        for state in states:
            try:
                yield _calculate_result(
                    flow, site, call, call["target"], state.regs, "Direct call", caller=state.caller
                )
            except TraceLimit as exc:
                limits.append(str(exc))
        return
    if not dispatch.get("candidates"):
        raise TraceLimit("No verified candidate body")
    index = text.dispatch_index
    word = flow.words(flow.entry(site))[site]
    reg = word >> 5 & 31
    _, _, states = flow.states(site, selected, machine_factory=lambda f: _ResultPath(f, index))
    if kind in ("c_callback", "cpp_virtual"):
        # Enter a second time to recover forwarded arguments, keeping each path separate.
        outer = []
        for caller in dict.fromkeys(m.caller for m in states if m.caller):
            outer.extend(_outer_states(flow, index, site, index.native(caller)))
        if len(outer) > 16:
            raise TraceLimit("Too many forwarding paths")
        states = outer or states
    for m in states:
        try:
            mode, c = _dispatch_candidate(index, m, reg)
            identity = _result_identity(c)
            if mode != kind or not any(
                _result_identity(old) == identity for old in dispatch["candidates"]
            ):
                raise TraceLimit("Path does not match an accepted dispatch candidate")
            label = c.get("type") or mode.replace("_", " ")
            proof = c["evidence"]
            condition = None
            groups = [[]]
            if mode in ("swift_protocol", "swift_class", "swift_closure"):
                condition = _guard(m)
                proof = _unique_steps(proof, m.guard_steps)
            if mode in ("swift_protocol", "swift_class"):
                groups = [_receiver_fields(m, m.read(reg)["dispatch_slot"], c)]
            if mode == "swift_closure" and not c.get("capture_values"):
                target = index.native(c["implementation"])
                op = flow.words(target)[target]
                context = m.read(20)
                if op & 0xFFC003E0 != 0xF9400280 or "frame" not in context:
                    raise TraceLimit("Unknown closure context")
                offset = (op >> 10 & 4095) * 8
                cell = m.cells.get((context["frame"], context["offset"] + offset), {})
                if not cell.get("conditional") or "value" not in cell:
                    raise TraceLimit("No verified integer capture")
                groups = [
                    [
                        {
                            "name": "capture",
                            "owner": "Closure",
                            "value": cell["value"],
                            "offset": offset,
                            "size": 8,
                            "evidence": cell["evidence"],
                        }
                    ]
                ]
            if mode == "swift_closure" and c.get("capture_values"):
                offset = c["context"]["capture_offset"]
                context = m.read(20)
                cell = m.cells.get((context["frame"], context["offset"] + offset), {})
                choices = cell.get("capture_map", [])
                key = cell.get("capture_origin")
                if key in m.guard and len(choices) == 2:
                    captures = [choices[m.guard[key]]]
                else:
                    condition = None
                    captures = c["capture_values"]
                groups = [
                    [
                        {
                            "name": "capture",
                            "owner": "Closure",
                            "value": v,
                            "offset": offset,
                            "size": 8,
                            "evidence": cell["evidence"],
                        }
                    ]
                    for v in captures
                ]
            for fields in groups:
                row = _calculate_result(
                    flow,
                    site,
                    call,
                    c["implementation"],
                    m.regs,
                    label,
                    fields,
                    condition,
                    proof,
                    m.caller,
                    mode in ("c_callback", "cpp_virtual"),
                    1 if mode == "cpp_virtual" else 0,
                    c.get("entry"),
                )
                # Keep unambiguous schema 1 reports byte-compatible for replay.
                if any(_matches_result(row, old) and _result_identity(old) != identity
                       for old in dispatch["candidates"]):
                    row["candidate_identity"] = identity
                yield row
        except (TraceLimit, ValueError) as error:
            limits.append(str(error))


def analyze_result(ctx, site, report, caller):
    alternatives = []
    limits = []
    result = {"alternatives": alternatives, "uses": [], "limitations": limits, "status": "unknown"}
    try:
        if report["analysis_state"] == "incomplete":
            raise TraceLimit("Wait for Hopper analysis to finish")
        flow = ctx.flow()
        result["uses"] = follow_uses(flow, site)
        selected = None if caller is None else caller - ctx.text.slide
        for row in _result_paths(ctx, flow, site, report, selected, limits):
            row.setdefault("call_site", report["call_site"])
            if row not in alternatives:
                if len(alternatives) >= AnalysisBudget.alternatives:
                    result["truncations"] = [truncation("alternatives", AnalysisBudget.alternatives)]
                    raise TraceLimit("Result alternative limit")
                alternatives.append(row)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        limits.append(str(error))
    if (
        not alternatives
        and report.get("kind") == "direct"
        and report["analysis_state"] != "incomplete"
    ):
        try:
            rows = _callee_results(
                ctx.flow(), site, None if caller is None else caller - ctx.text.slide
            )
            if rows:
                result["callee_results"] = rows
        except TraceLimit as error:
            result["replay_limit"] = str(error)
    if not alternatives and not limits:
        limits.append("No supported result on the selected paths")
    if alternatives:
        result["status"] = "candidate"
    if report.get("dispatch"):
        limits.append(
            "Conditional on the implementation and incoming values. Runtime target unknown."
        )
    result["limitations"] = list(dict.fromkeys(limits))[:12]
    return result


def describe_results(report):
    result = report.get("result_flow", {})
    lines = [f"Explain Result  {report['call_site']}"]
    if result.get("callee_results"):
        lines.append("Callee returns before the caller continues")
        for row in result["callee_results"]:
            lines.append(_format_path(row))
        lines.extend(
            dict.fromkeys(t for row in result["callee_results"] for t in row["assumptions"])
        )
    for i, alt in enumerate(result.get("alternatives", []), 1):
        clause = alt.get("condition")
        guard = (
            f" · bit {clause['bit']} of {clause['source']} = {clause['value']}" if clause else ""
        )
        lines.append(f"{i}. {alt['class']}{guard}")
        lines.append(
            f"   {alt.get('calculation') or alt['method_result']} → {alt['value']} [candidate]"
        )
        if "outer_result" in alt:
            lines.append(f"   Outer caller {alt['caller']} → {alt['outer_result']}")
    return "\n".join([*lines, *result.get("limitations", [])])


def compare_paths(ctx, report):
    """Align peer wrappers by the same caller function, bit producer and test."""
    rows = report["result_flow"]["alternatives"]
    anchors = {
        (row.get("caller"), guard["source"], guard["bit"])
        for row in rows
        if (guard := row.get("condition")) and row.get("caller")
    }
    if len(anchors) != 1:
        return []
    caller, source, bit = anchors.pop()
    flow, slide = ctx.flow(), ctx.text.slide
    entry = flow.entry(int(caller, 16) - slide)
    if flow.entry(int(source, 16) - slide) != entry:
        return []
    buckets = {0: [], 1: []}

    def collect(peer):
        for row in peer["result_flow"]["alternatives"]:
            guard = row.get("condition")
            if not guard or (guard["source"], guard["bit"]) != (source, bit):
                continue
            item = {
                "kind": peer["dispatch"]["kind"],
                "call_site": peer["call_site"],
                "caller": row["caller"],
                "class": row["class"],
                "value": row["value"],
                "status": "candidate",
            }
            group = buckets[guard["value"]]
            if item not in group:
                group.append(item)

    collect(report)
    remaining = 48
    for pc, word in flow.words(entry).items():
        if word >> 26 != 37 or pc + slide == int(caller, 16):
            continue
        target = branch_target(pc, word)
        if ctx.text.location(target)[0] != "__text":
            continue
        if not remaining:
            break
        remaining -= 1
        try:
            if flow.entry(target) != target:
                continue
            body = flow.words(target)
            if len(body) > 64:
                continue
            sites = [loc for loc, w in body.items() if indirect_call(w)]
            if len(sites) == 1:
                collect(ctx.explain(sites[0] + slide, caller=pc + slide))
        except TraceLimit:
            continue
    ctx.verify()
    return [
        {"condition": {"source": source, "bit": bit, "value": value}, "results": group}
        for value, group in buckets.items()
        if group
    ]


def describe_comparison(report, comparison):
    if not comparison:
        return "No shared condition established.\n" + describe_results(report)
    lines = ["Possible results by path · runtime choices unknown"]
    for path in comparison:
        guard = path["condition"]
        lines.append(f"Bit {guard['bit']} of {guard['source']} = {guard['value']}")
        for item in path["results"]:
            name = item["kind"].replace("swift_", "").replace("_", " ")
            lines.append(f"  {item['call_site']}  {name} → {item['value']}")
    return "\n".join(lines)


# End shared result flow.


class AnalysisContext:
    """One checked slice for a bounded batch. Discard all caches on exit."""

    def __init__(self, path, arch=None, document=None):
        self.document = document
        self.path = Path(document.getExecutableFilePath() if document is not None else path)
        self.arch = arch

    def stamp(self):
        info = self.path.stat()
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def __enter__(self):
        self.original = self.stamp()
        if self.document is None:
            self.image, self.header = select_image(self.path, self.arch)
        else:
            self.image, self.header = document_image(self.document)
        if self.image["architecture"] not in ("arm64", "arm64e"):
            raise ValueError("Select an arm64 or arm64e image")
        self.file = self.path.open("rb")
        try:
            self.text = Text(self.file, self.image, self.header)
            self.text.document = self.document
            self.verify()
            return self
        except BaseException:
            self.file.close()
            raise

    def __exit__(self, *exc):
        self.file.close()
        if exc[0] is None:
            self.verify()

    def verify(self):
        if self.stamp() != self.original:
            raise ValueError("Original image changed during analysis. Reopen the file.")
        if self.document is not None:
            base = int(self.image["image_base"], 16)
            segment = self.document.getSegmentAtAddress(base)
            if (
                self.path != Path(self.document.getExecutableFilePath())
                or not segment
                or segment.readBytes(base, len(self.header)) != self.header
            ):
                raise ValueError("Document mapping changed during analysis")

    def flow(self):
        self.verify()
        return Flow(self.text, self.header, self.document)

    def transfer(self, address):
        self.verify()
        text = self.text
        pc = address - text.slide
        section = text.location(pc)[0]
        if pc % 4 or section not in STUB_SECTIONS | {"__text"}:
            raise ValueError("Expected an aligned instruction in code or stubs")
        data = text.read(pc, 4)
        word = int.from_bytes(data, "little")
        kind, op, dest = "unknown", None, None
        if section in STUB_SECTIONS:
            op = {0xD61F0200: "br", 0xD71F0A11: "braa"}.get(word)
            if op:
                kind = "stub"
        elif word >> 26 in (5, 37):
            target = branch_target(pc, word)
            dest = text.display(target)
            if word >> 26 == 37:
                kind, op = "call", "bl"
            else:
                kind, op = "branch", "b"
                try:
                    flow = self.flow()
                    if text.location(target)[0] in STUB_SECTIONS or (
                        flow.entry(target) == target and flow.entry(pc) != target
                    ):
                        kind = "tail"
                except TraceLimit:
                    pass
        elif indirect_call(word):
            kind, op = "call", indirect_call(word)
        elif len(branch_edges(pc, word)) == 2:
            kind, op = "branch", branch_mnemonic(word)
            dest = text.display(branch_edges(pc, word)[1])
        return {"kind": kind, "mnemonic": op, "target": dest, "bytes": data.hex()}

    def explain_tail(self, address):
        transfer = self.transfer(address)
        if transfer["kind"] != "tail":
            raise ValueError("Expected a cross-function branch")
        report = {"warnings": [], "target": transfer["target"]}
        target = int(transfer["target"], 16) - self.text.slide
        section = self.text.location(target)[0]
        if section in STUB_SECTIONS:
            try:
                explain_stub(self.path, self.text, target, section, report)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                report["warnings"].append(f"Tail stub analysis incomplete: {error}")
        return report

    def explain(self, address, caller=None):
        self.verify()
        path, image, header = self.path, self.image, self.header
        text, document = self.text, self.document
        site = address - text.slide
        section, file_offset, _ = text.location(site)
        if site % 4 or section != "__text":
            raise ValueError("Select an aligned instruction in __text")
        raw = text.read(site, 4)
        word = int.from_bytes(raw, "little")
        direct = word & 0xFC000000 == 0x94000000
        mnemonic = "bl" if direct else indirect_call(word)
        if not mnemonic:
            raise ValueError(f"{address:#x} is not a supported call instruction")
        result = {
            "tool": "hopper_explain_call.py",
            "version": VERSION,
            "schema_version": SCHEMA_VERSION,
            "image": image.copy(),
            "analysis_state": "offline",
            "call_site": hex(address),
            "offset": hex(address - int(image["image_base"], 16)),
            "file_offset": file_offset,
            "bytes": raw.hex(),
            "mnemonic": mnemonic,
            "kind": "direct" if direct else "indirect",
            "target": None,
            "warnings": [],
        }
        if document is not None:
            segment = document.getSegmentAtAddress(address)
            if not segment or segment.readBytes(address, 4) != raw:
                raise ValueError("The selected instruction differs from the original image")
            result["analysis_state"] = (
                "incomplete" if document.backgroundProcessActive() else "ready"
            )
            result["hopper"] = hopper_context(segment, address)
        bindings = None
        if direct:
            target = branch_target(site, word)
            result["target"] = text.display(target)
            target_section = text.location(target)[0]
            if target_section in STUB_SECTIONS:
                try:
                    bindings = explain_stub(path, text, target, target_section, result)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    result["warnings"].append(f"Stub analysis incomplete: {error}")
            elif target_section != "__text":
                result["warnings"].append("Destination outside known code and import sections")
            elif document is not None:
                result["target_name"] = document.getNameAtAddress(target + text.slide)
        if caller is not None:
            result["selected_caller"] = hex(caller)
        add_flow(result, text, header, site, word, document, bindings, caller)
        if not direct or result.get("selector"):
            result["dispatch"] = analyze_dispatch(self, site, word, result, caller)
        result["result_flow"] = analyze_result(self, site, result, caller)

        return result


def explain(path, address, arch=None, document=None, caller=None):
    with AnalysisContext(path, arch, document) as context:
        return context.explain(address, caller)


def hopper_context(segment, address):
    proc = segment.getProcedureAtAddress(address)
    instruction = segment.getInstructionAtAddress(address)
    block = proc.getBasicBlockAtAddress(address) if proc else None
    return {
        "caller": hex(proc.getEntryPoint()) if proc else None,
        "caller_name": segment.getNameAtAddress(proc.getEntryPoint()) if proc else None,
        "caller_demangled": segment.getDemangledNameAtAddress(proc.getEntryPoint())
        if proc
        else None,
        "block": hex(block.getStartingAddress()) if block else None,
        "instruction": instruction.getInstructionString() if instruction else None,
        "operands": [
            str(instruction.getRawArgument(i)) for i in range(instruction.getArgumentCount())
        ]
        if instruction
        else [],
        "references": [hex(x) for x in segment.getReferencesFromAddress(address) or ()],
        "call_references": [
            {
                "type": ref.type(),
                "target": hex(ref.toAddress()) if ref.toAddress() is not None else None,
            }
            for ref in (proc.getAllCallees() or ())
            if ref and ref.fromAddress() == address
        ]
        if proc
        else [],
        "inline_comment": segment.getInlineCommentAtAddress(address) or None,
    }


def proposal(report):
    """Propose only static facts. Never assert a particular receiver from a selector."""
    if report["analysis_state"] == "incomplete" or report["warnings"] or not report["target"]:
        raise ValueError("Incomplete or unresolved call. No annotation proposed.")
    if "selector" in report:
        comment = "Sends " + report["selector"]
    elif "import" in report:
        item = report["import"]
        comment = f"Calls {item['name']} from {item['library']}"
    else:
        comment = f"Calls image offset {int(report['target'], 16) - int(report['image']['image_base'], 16):#x}"
    return _comment_proposal(report, comment)


def _comment_proposal(report, comment):
    return {
        "schema_version": SCHEMA_VERSION,
        "image": report["image"],
        "inline_comments": [
            {
                "address": report["call_site"],
                "offset": report["offset"],
                "expected_bytes": report["bytes"],
                "expected_value": report.get("hopper", {}).get("inline_comment"),
                "comment": comment,
            }
        ],
    }


def describe(report):
    lines = [f"{report['image']['architecture']}  {report['call_site']}  {report['mnemonic']}"]
    context = report.get("hopper", {})
    caller = context.get("caller_demangled") or context.get("caller_name") or context.get("caller")
    if caller:
        lines.append(f"Caller  {caller}")
    if not report["target"]:
        if not report.get("dispatch"):
            lines.append("Indirect call. Runtime destination unverified.")
    else:
        name = report.get("target_name")
        lines.append(f"Direct target  {report['target']}" + (f"  {name}" if name else ""))
    if report.get("dispatch"):
        lines.extend(dispatch_lines(report))
    if "stub" in report:
        stub = report["stub"]
        lines.append(f"{stub['section']}  {stub['branch']} via {stub['import_slot']}")
    if "import" in report:
        item = report["import"]
        lines.append(f"{item['library']} / {item['name']} ({item['binding']})")
    if "selector" in report:
        lines.append(f"Sends {report['selector']} via {report['selector_ref']}. Receiver unknown.")
        lines.append(f"Matching methods in this image ({len(report['candidates'])})")
        for index, m in enumerate(report["candidates"], 1):
            tail = " → " + m["tail_target"] if "tail_target" in m else ""
            lines.append(
                f"  {index}. {m['kind']}[{m['display_class']} {report['selector']}]  {m['entry']}{tail}"
            )
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    lines.extend(report["warnings"])
    if "flow" in report:
        lines.extend(describe_flow(report))
    if report.get("result_flow", {}).get("alternatives"):
        lines.append(describe_results(report))
    return "\n".join(lines)


def call_dialog(report):
    """Fit the branch evidence and return use into Hopper's short message sheet."""
    flow = report["flow"]
    if report.get("dispatch") and report.get("kind") == "indirect":
        lines = [
            f"{report['image']['architecture']}  {report['call_site']}  {report['mnemonic']}  {flow.get('target_register', '')}"
        ]
        lines.extend(dispatch_lines(report))
        arg = flow["inputs"].get("x0", {})
        if "value" in arg:
            lines.append("Input x0  " + value_label(arg))
        if flow.get("return_use"):
            lines.append("After return  " + flow["return_use"]["instruction"])
        if report["analysis_state"] == "incomplete":
            lines.append("Analysis in progress. Repeat after it finishes.")
        return dialog_text("\n".join(lines))
    if not flow["receiver_origins"] or "selector" not in report:
        return dialog_text(describe(report))
    inputs = flow["inputs"]
    lines = [
        f"{report['image']['architecture']}  {report['call_site']}  {report['mnemonic']} → {report['target']}",
        f"{report['stub']['section']}  {report['stub']['branch']} via {report['stub']['import_slot']}",
        f"{report['import']['symbol']} ({report['import']['binding']})  ·  x1 ← {report['selector']}",
        f"Sends {report['selector']} via {report['selector_ref']}. Receiver unknown.",
    ]
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    lines.extend(report["warnings"])
    lines.append(f"x2  {value_label(inputs['x2'])}  ({flow['scope']})")
    if "return_use" in flow:
        effect = flow["return_use"]
        lines.append(f"After return  {effect['address']}  {effect['instruction']}")
    lines.append("Go to method… and Go to evidence… use the numbers in the log.")
    lines.extend(describe_origins(flow))
    if report.get("dispatch"):
        lines.extend(dispatch_lines(report))
    return dialog_text("\n".join(lines))


# Shared investigation record (edit in _investigation.py, then run tools/sync_hopper.py).
# Shared schema reader (edit in src/hopper_core/compat.py).
REPORT_LIMIT = WorkspaceLimits.report_bytes


def require_record(value: object) -> dict[str, Any]:
    from typing import cast

    if not isinstance(value, dict):
        raise ValueError("Expected a JSON record")  # noqa: TRY004 - wire format error
    return cast(dict[str, Any], value)


def validate_header(value: object, tool: str = "hopper_explain_call.py") -> None:
    record = require_record(value)
    if (
        record.get("tool") != tool
        or type(record.get("schema_version")) is not int
        or record["schema_version"] != 1
        or not isinstance(record.get("version"), str)
        or not re.fullmatch(r"\d+\.\d+\.\d+", record["version"])
    ):
        raise ValueError("Expected a versioned Explain This Call investigation (schema 1)")


def compatibility_fields(
    old: dict[str, Any], new: dict[str, Any], key: str, version: str
) -> set[str]:
    """Only allow missing fields added after the saved producer version."""
    ignore: set[str] = set()
    if "schema_version" in new:
        ignore.update(("version", "analysis_state", "hopper", "previous", "target_name"))
        if str(old.get("version")).startswith("1.10."):
            ignore.update({"result_flow", "selected_caller"} - old.keys())
    if key == "result_flow" and version.startswith(("1.10.", "1.11.")):
        ignore.update({"callee_results", "replay_limit"} - old.keys())
    if version.startswith(("1.", "2.0.")):
        if "schema_version" in new:
            ignore.update({"layout", "capture", "representation"} - old.keys())
        if "owner" in new and "offset" in new:
            ignore.update({"type_kind"} - old.keys())
    return ignore


def parse_payload(raw: bytes) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("Duplicate JSON key in investigation")
        return record

    def integer(token: str) -> int:
        if len(token) > 32:
            raise ValueError("Oversized integer in investigation")
        return int(token)

    def invalid_number(token: str) -> int:
        raise ValueError("Expected an integer in investigation")

    check_limit("report_bytes", len(raw), REPORT_LIMIT, "Investigation exceeds 8 MiB")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique,
            parse_int=integer,
            parse_constant=invalid_number,
            parse_float=invalid_number,
        )
    except (RecursionError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Invalid investigation JSON") from error


# End shared schema reader.

_investigation_header = validate_header
_INVESTIGATION_LIMIT = REPORT_LIMIT


def make_investigation(report, candidate=None, destination=None):
    """Keep the original call and its uncertainty separate from the user's selection."""
    _investigation_header(report)
    if report.get("kind") not in ("direct", "import", "objc", "indirect"):
        raise ValueError("Expected a call report")
    target = report.get("target") if report["kind"] == "direct" else None
    if candidate is not None:
        dispatch = report.get("dispatch")
        if (
            not isinstance(candidate, dict)
            or not isinstance(dispatch, dict)
            or not isinstance(dispatch.get("candidates"), list)
            or candidate not in dispatch["candidates"]
            or not candidate.get("implementation")
        ):
            raise ValueError("Selected candidate does not match the call")
        target = candidate["implementation"]
    if destination is not None:
        _investigation_header(destination, "hopper_explain_function.py")
        if (
            not target
            or destination.get("site") != target
            or destination.get("image") != report.get("image")
        ):
            raise ValueError("Destination does not match the selected implementation or image")
    return {
        "tool": report["tool"],
        "version": report["version"],
        "schema_version": SCHEMA_VERSION,
        "kind": "dispatch_investigation",
        "call": report,
        "candidate": candidate,
        "destination": destination,
    }


# End shared investigation record.


def call_steps(report):
    """Keep the original flow numbering, then add dispatch and candidate evidence."""
    steps = flow_steps(report["flow"])
    dispatch = report.get("dispatch") or {}
    seen = {(s["address"], s["instruction"]) for s in steps}
    results = report.get("result_flow", {})
    for item in [
        dispatch,
        *dispatch.get("candidates", []),
        *results.get("alternatives", []),
        *results.get("callee_results", []),
        {"evidence": results.get("uses", [])},
    ]:
        for step in item.get("evidence", []):
            key = (step["address"], step["instruction"])
            if key not in seen:
                steps.append(step)
                seen.add(key)
    return steps


def verify_selection(ctx):
    if Document.getCurrentDocument() != ctx.document:
        raise ValueError("Active document changed")
    ctx.verify()


def dispatch_action(ctx, message, buttons):
    choice = Document.message(dialog_text(message), buttons)
    verify_selection(ctx)
    if choice is None or not 0 <= choice < len(buttons):
        return buttons[0]
    return buttons[choice]


def save_investigation(ctx, report, candidate, destination, summary, steps):
    output = Document.askFile("Save investigation (.json or .md)", str(ctx.path.parent), True)
    if not output:
        return
    verify_selection(ctx)
    check_outputs(ctx.path, ctx.document.getDatabaseFilePath(), output)
    if Path(output).suffix.lower() in (".md", ".markdown"):
        evidence = steps + (destination["evidence"] if destination else [])
        save_markdown(output, "Dispatch investigation", summary, evidence)
    else:
        write_json(output, make_investigation(report, candidate, destination))


def result_proposal(report):
    rows = report["result_flow"]["alternatives"]
    if not rows or report["analysis_state"] == "incomplete" or report["warnings"]:
        raise ValueError("No supported result to propose")
    values = ", ".join(dict.fromkeys(str(row["value"]) for row in rows))
    return _comment_proposal(
        report, f"Possible wrapper results {values} (conditional, runtime choice unknown)"
    )


def selected_results(report, candidate):
    """Filter the dialog only. The saved investigation retains every candidate."""
    if not candidate:
        return report
    result = report["result_flow"]
    candidates = report.get("dispatch", {}).get("candidates", [])
    identity = _result_identity(candidate)
    rows = []
    ambiguous = False
    for row in result["alternatives"]:
        if not _matches_result(row, candidate):
            continue
        if row.get("call_site", report.get("call_site")) != report.get("call_site"):
            continue
        matches = [c for c in candidates if _matches_result(row, c)]
        if candidates and (not matches or any(_result_identity(c) != identity for c in matches)):
            ambiguous = True
            break
        rows.append(row)
    if not candidates and len(rows) > 1:
        # Without the original candidate list we cannot partition legacy paths
        # that disagree about the receiver, entry or caller.
        ambiguous = any(
            row.get(key) != rows[0].get(key)
            for row in rows[1:] for key in ("class", "method", "caller")
        )
    limits = list(result["limitations"])
    if ambiguous:
        rows = []
        limits.insert(0, "Ambiguous candidate identity. Reanalyze before proposing a result.")
    elif not rows:
        limits.insert(0, "No supported result for this implementation.")
    return {
        **report,
        "result_flow": {
            **result,
            "alternatives": rows,
            "limitations": limits,
            "status": "candidate" if rows else "unknown",
        },
    }


def result_menu(ctx, report, origin=None, candidate=None, destination=None):
    """Stay on the selected call unless the user explicitly follows a numbered step."""
    verify_selection(ctx)
    doc = ctx.document
    call = int(report["call_site"], 16)
    origin = call if origin is None else origin
    view = selected_results(report, candidate)
    result = view["result_flow"]
    steps = call_steps(view)
    if destination:
        steps = steps + destination["evidence"]
    message = describe_results(view)
    if candidate:
        message = "Selected " + candidate["implementation"] + "\n" + message
    summary = message
    if destination:
        summary += "\n\nDestination function\n" + destination["summary"]
    doc.log("\n".join([summary, *show_steps(steps)]))
    buttons = ["Back", "Show Evidence…", "Compare Paths…", "Follow Uses…", "Save Investigation…"]
    if result["alternatives"] and report["analysis_state"] == "ready" and not report["warnings"]:
        buttons.append("Save Proposal…")
    if not result["alternatives"] and not candidate and origin == call:
        buttons.append("Why Unknown?")
    if origin != call:
        buttons.append("Go to call…")
    if candidate:
        buttons.append("Go to destination…")
    while True:
        primary = buttons
        if len(buttons) > 6:
            primary = [b for b in buttons if b not in ("Save Proposal…", "Save Investigation…")]
            if len(primary) > 5:
                primary.remove("Compare Paths…")
            primary.append("More…")
        action = dispatch_action(ctx, message, primary)
        if action == "More…":
            action = dispatch_action(
                ctx, "Review and navigation", ["Back", *[b for b in buttons if b not in primary]]
            )
            if action == "Back":
                continue
        if action == "Back":
            return False
        if action == "Compare Paths…":
            comparison = describe_comparison(report, compare_paths(ctx, report))
            doc.log(comparison)
            dispatch_action(ctx, comparison, ["Back"])
        elif action == "Show Evidence…":
            doc.log("\n".join(show_steps(steps)))
            selected = Document.ask("Evidence number from the log")
            if selected:
                index = int(selected) - 1
                if not 0 <= index < len(steps):
                    raise ValueError("Choose an evidence number from the log")
                verify_selection(ctx)
                navigate(doc, origin, int(steps[index]["address"], 16))
            return True
        elif action == "Why Unknown?":
            show_unknown(doc, report)
        elif action == "Follow Uses…":
            visit_uses(
                doc, origin, result["uses"], follow_across_calls(ctx.flow(), call - ctx.text.slide)
            )
            return True
        elif action == "Go to call…":
            navigate(doc, origin, call)
            return True
        elif action == "Go to destination…":
            navigate(doc, origin, int(candidate["implementation"], 16))
            return True
        elif action == "Save Investigation…":
            save_investigation(ctx, report, candidate, destination, summary, call_steps(view))
        elif action == "Save Proposal…":
            output = Document.askFile("Save JSON proposal for review", str(ctx.path.parent), True)
            if output:
                verify_selection(ctx)
                check_outputs(ctx.path, doc.getDatabaseFilePath(), output)
                write_json(output, result_proposal(view))


# End shared call engine.


# Shared destination analysis (generated by tools/sync_hopper.py).
def selection_report(ctx, address, tool):
    text = ctx.text
    pc = address - text.slide
    if pc % 4 or text.location(pc)[0] != "__text":
        raise ValueError("Select an aligned instruction in __text")
    doc = ctx.document
    state = "offline" if doc is None else "incomplete" if doc.backgroundProcessActive() else "ready"
    return {
        "tool": tool,
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "image": ctx.image.copy(),
        "site": hex(address),
        "analysis_state": state,
        "bytes": text.read(pc, 4).hex(),
        "warnings": [],
        "evidence": [],
    }


def _sets_flags(w):
    return (
        w & 0x7FE0FC00 in (0x6A000000, 0x6B000000)
        and w & 31 == 31
        or w & 0x1F800000 in (0x11000000, 0x12000000)
        and w >> 29 & 1
        and (w & 0x1F800000 == 0x11000000 or w >> 29 & 3 == 3)
    )


def _tag_selection(flow, words, choice):
    """A low-byte test and zero/payload select are shared by several Swift representations."""
    mask, compare, select = (words.get(choice + i, 0) for i in (-8, -4, 0))
    if (
        mask & 0xFFC0FC00 != 0x12001C00
        or mask >> 16 & 63
        or compare & 0xFFFFFC1F != 0x7100041F
        or compare >> 5 & 31 != mask & 31
        or select & 0xFFE0FFE0 != 0x9A8003E0
        or select >> 16 & 31 == 31
        or mask & 31 == 31
        or mask >> 5 & 31 == 31
    ):
        return None
    tag = "w" + str(mask >> 5 & 31)
    payload = "x" + str(select >> 16 & 31)
    return {
        "status": "candidate",
        "tag": tag,
        "payload": payload,
        "mask": 255,
        "empty_tag": 1,
        "description": f"Possible Optional or enum representation. Low byte of {tag} equal to 1 selects zero, otherwise {payload}. Type and case unknown.",
        "evidence": [
            flow.step(choice - 8, mask, "Extract low byte of " + tag),
            flow.step(choice - 4, compare, "Compare tag with 1"),
            flow.step(choice, select, "Select zero or " + payload),
        ],
    }


def decision_report(ctx, address, caller=None):
    report = selection_report(ctx, address, "hopper_explain_branch.py")
    flow = ctx.flow()
    pc = address - ctx.text.slide
    entry = flow.entry(pc)
    words = flow.words(entry)
    op = branch_mnemonic(words[pc])
    if not op and not _sets_flags(words[pc]):
        raise ValueError("Select a comparison, conditional branch or csel")
    start = pc
    if op and (op == "csel" or op.startswith("b.")):
        for loc in range(pc - 4, max(pc - 132, entry - 4), -4):
            w = words[loc]
            if _sets_flags(w):
                start = loc
                break
            if branch_edges(loc, w) != (loc + 4,) or w >> 26 == 37 or indirect_call(w):
                break
    effects = []
    choice = None
    for loc in range(start, start + 128, 4):
        w = words.get(loc)
        if w is None or loc != start and _sets_flags(w) or w >> 26 == 37 or indirect_call(w):
            break
        name = branch_mnemonic(w)
        if name:
            if choice is None or loc == pc:
                choice = loc
            label = name
            if name == "csel":
                label += f" {CONDITIONS[w >> 12 & 15]} → x{w & 31}"
            else:
                label += (
                    " → "
                    + ctx.text.display(branch_edges(loc, w)[1])
                    + " or "
                    + ctx.text.display(loc + 4)
                )
            effects.append(flow.step(loc, w, label))
        if branch_edges(loc, w) != (loc + 4,):
            break
    if choice is None:
        raise ValueError("No supported conditional consumer before flags change")
    selected = words[choice]
    op = branch_mnemonic(selected)
    name = CONDITIONS[selected >> 12 & 15] if op == "csel" else op
    inputs = []
    paths = []
    expression = name
    selected_caller = None if caller is None else caller - ctx.text.slide
    report.update(
        kind="decision",
        status="unknown",
        selected_caller=hex(caller) if caller is not None else None,
        callers=[ctx.text.display(c) for c in flow.callers(entry, selected_caller)],
        paths=paths,
        effects=effects,
        inputs=inputs,
    )
    if report["analysis_state"] == "incomplete":
        report["warnings"].append("Wait for Hopper analysis to finish")
    else:
        try:
            for m in _scenarios(flow, choice, selected_caller, "before"):
                if op.startswith(("tb", "cb")):
                    v = m.read(selected & 31, 64 if selected >> 31 else 32)
                    proof = v["evidence"]
                    expression = f"{op} x{selected & 31}"
                    mask = -1
                    if op.startswith("tb"):
                        bit = (selected >> 19 & 31) + (32 if selected >> 31 else 0)
                        expression += f" bit {bit}"
                        mask = 1 << bit
                    truth = (
                        (bool(v["value"] & mask) == bool(selected >> 24 & 1))
                        if "value" in v
                        else None
                    )
                else:
                    proof = (m.flags or {}).get("evidence", [])
                    if proof:
                        expression = proof[-1]["instruction"] + " → " + name
                    truth = m.condition_holds(
                        selected >> 12 & 15 if op == "csel" else selected & 15
                    )
                inputs[:] = _unique_steps(inputs, proof)
                if truth is None:
                    report["warnings"].append(
                        "Unresolved comparison input at " + ctx.text.display(choice)
                    )
                    continue
                outputs = {}
                if op == "csel":
                    for loc in range(choice, choice + 4 * 64, 4):
                        w = words.get(loc)
                        if w in _RESULT_RETURNS:
                            for reg in range(4):
                                value = m.read(reg)
                                if "value" in value and any(
                                    s["address"] == e["address"]
                                    for s in value["evidence"]
                                    for e in effects
                                ):
                                    outputs["x" + str(reg)] = value
                            break
                        if (
                            w is None
                            or branch_edges(loc, w) != (loc + 4,)
                            or w >> 26 == 37
                            or indirect_call(w)
                        ):
                            break
                        m.execute(loc, w, loc + 4)
                    if not outputs:
                        for e in effects:
                            loc = int(e["address"], 16) - ctx.text.slide
                            reg = words[loc] & 31
                            v = m.read(reg)
                            if "value" in v and any(
                                s["address"] == e["address"] for s in v["evidence"]
                            ):
                                outputs["x" + str(reg)] = v
                row = _scenario_row(m, outputs, [*proof, *effects])
                row["outcome"] = truth
                if op != "csel":
                    row["next"] = ctx.text.display(branch_edges(choice, selected)[int(truth)])
                if row not in paths:
                    paths.append(row)
        except TraceLimit as error:
            report["warnings"].append(str(error))
    report.update(
        expression=expression,
        evidence=_unique_steps(inputs, effects, *(p["evidence"] for p in paths)),
    )
    if report["analysis_state"] != "incomplete":
        representation = _tag_selection(flow, words, choice)
        if representation:
            report["representation"] = representation
    if paths:
        report["status"] = "candidate"
    report["warnings"] = list(dict.fromkeys(report["warnings"]))
    return report


def describe_decision(report):
    lines = [
        "Explain This Decision  " + report["site"],
        report["expression"],
        *(e["instruction"] for e in report["effects"]),
    ]
    if "representation" in report:
        lines.append(report["representation"]["description"])
    for p in report["paths"]:
        lines.append(
            str(p["outcome"]) + " · " + (p.get("next", "") + " " + _format_path(p)).strip()
        )
    lines.extend(dict.fromkeys(t for p in report["paths"] for t in p["assumptions"]))
    return "\n".join([*lines, *report["warnings"]])


def explain_decision(path, address, arch=None, document=None, caller=None):
    with AnalysisContext(path, arch, document) as ctx:
        return decision_report(ctx, address, caller)


def allocation_paths(ctx, flow, pc, word, report):
    """Stop at another decision. Look for an allocation on each straight-line arm."""
    text = ctx.text
    if not any(s[3] == "__objc_stubs" for s in text.sections):
        return
    if not text.bindings:
        text.bindings.update(read_bindings(ctx.path, text))
    if "allocations" not in text.bindings:
        classes = {
            name
            for group in text.bindings["methods"].values()
            for _, kind, name in group
            if kind == "-"
        }
        if len(classes) > 4096:
            raise TraceLimit("Class lookup limit reached")
        names = swift_names(sorted(classes))
        candidates = [
            {"class": c, "display_class": names.get(c, c), "kind": "-"} for c in sorted(classes)
        ]
        text.bindings["allocations"] = ObjCBindings(text, text.bindings["fixups"], candidates)
    flow.bindings = text.bindings["allocations"]
    words = flow.words(flow.entry(pc))
    for label, dest in zip(("fallthrough", "taken"), branch_edges(pc, word)):
        machine = Registers(flow)
        seen = set()
        for _ in range(16):
            if dest not in words or dest in seen:
                break
            seen.add(dest)
            w = words[dest]
            edges = branch_edges(dest, w)
            if len(edges) != 1:
                break
            machine.execute(dest, w, edges[0])
            obj = machine.read(0)
            if obj.get("kind") == "object":
                report["outcomes"][label].update(obj)
                break
            dest = edges[0]


def branch_report(ctx, address, caller=None):
    report = selection_report(ctx, address, "hopper_explain_branch.py")
    word = int.from_bytes(bytes.fromhex(report["bytes"]), "little")
    op = branch_mnemonic(word)
    if not op:
        if _sets_flags(word):
            return decision_report(ctx, address, caller)
        raise ValueError("Select a conditional branch or csel in __text")
    text = ctx.text
    pc = address - text.slide
    if caller is not None:
        report["selected_caller"] = hex(caller)
    select = op == "csel"
    flag = select or op.startswith("b.")
    prefix = "x" if word >> 31 else "w"
    reg = word & 31
    code = (word >> 12 if select else word) & 15
    report.update(mnemonic=op, taken=None, target=None, status="unknown", callers=[], outcomes={})
    if select:
        report["destination"] = prefix + str(reg)
        report["outcomes"] = {
            "true": {"register": prefix + str(word >> 5 & 31)},
            "false": {"register": prefix + str(word >> 16 & 31)},
        }
    else:
        report["target"] = text.display(branch_edges(pc, word)[1])
        report["outcomes"] = {
            "taken": {"address": report["target"]},
            "fallthrough": {"address": hex(address + 4)},
        }
    if flag:
        report["condition"] = "flags " + CONDITIONS[code]
    else:
        report["register"] = prefix + str(reg)
        desc = report["register"]
        if op.startswith("tb"):
            report["bit"] = (word >> 19 & 31) + (32 if word >> 31 else 0)
            desc += f" bit {report['bit']}"
        report["condition"] = desc + (" != 0" if "nz" in op else " == 0")
    evidence = {}
    try:
        flow = ctx.flow()
        _, sites, states = flow.states(pc, None if caller is None else caller - text.slide)
        report["callers"] = [text.display(s) for s in sites]
        if flow.caller_limit:
            report["warnings"].append(flow.caller_limit)
        results, values, operations, hints = [], [], set(), set()
        for machine in states:
            if flag:
                flags = machine.flags or {}
                operations.add(flags.get("operation", "flags"))
                proof = flags.get("evidence", [])
                decision = machine.condition_holds(code)
                if select:
                    machine.execute(pc, word, pc + 4)
                    values.append(
                        machine.result(report["destination"])
                        if reg != 31
                        else unknown("Discarded selection")
                    )
            else:
                value = machine.read(reg)
                proof = value["evidence"]
                values.append(machine.result(report["register"]))
                hints.add(value.get("input_text"))
                mask = (
                    (1 << report["bit"])
                    if "bit" in report
                    else (1 << (64 if word >> 31 else 32)) - 1
                )
                decision = (
                    None if "value" not in value else bool(value["value"] & mask) == ("nz" in op)
                )
            results.append(decision)
            for e in [*machine.decisions.values(), *proof]:
                evidence[e["address"]] = e
        if len(operations) == 1:
            report["condition"] = operations.pop() + " · " + CONDITIONS[code]
        if len(hints) == 1 and None not in hints:
            report["input_text"] = hints.pop()
        if values:
            result = combined(values)
            report["selection" if select else "input"] = result
            for event in evidence_steps(result):
                evidence[event["address"]] = event
        if None not in results:
            if len(set(results)) == 1:
                report.update(taken=results[0], status="inferred")
            else:
                report["status"] = "conflicting"
        if not select and branch_edges(pc, word)[0] != branch_edges(pc, word)[1]:
            try:
                allocation_paths(ctx, flow, pc, word, report)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                report["warnings"].append(f"Allocation evidence unavailable: {error}")
        for outcome in report["outcomes"].values():
            for event in outcome.get("evidence", []):
                evidence[event["address"]] = event
    except TraceLimit as error:
        report["warnings"].append(str(error))
    evidence[hex(address)] = {
        "address": hex(address),
        "instruction": op + " " + report["condition"],
        "bytes": report["bytes"],
    }
    report["evidence"] = list(evidence.values())
    return report


def explain_branch(path, address, arch=None, document=None, caller=None):
    with AnalysisContext(path, arch, document) as ctx:
        return branch_report(ctx, address, caller)


def describe_branch(report):
    if report.get("kind") == "decision":
        return describe_decision(report)
    lines = [
        f"{report['image']['architecture']}  {report['site']}  {report['mnemonic']}",
        "Condition  " + report["condition"],
    ]
    if report.get("input_text"):
        lines.append("Possible helper input  " + repr(report["input_text"]))
    for label, item in report["outcomes"].items():
        display = item.get("address") or item["register"]
        if "class" in item:
            display += "  " + item["class"] + " [candidate]"
        lines.append(f"{label.title()}  {display}")
    if "selection" in report:
        lines.append(report["destination"] + " ← " + value_label(report["selection"]))
    if report["taken"] is not None:
        lines.append(f"Condition is {str(report['taken']).lower()} for traced paths [inferred]")
    else:
        lines.append("Outcome  " + report["status"])
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    return "\n".join(lines + report["warnings"])


RETURNS = {0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF}
ARGUMENTS = tuple(f"x{i}" for i in range(8))


def reachable(words, entry):
    pending, visited = [entry], set()
    while pending:
        pc = pending.pop()
        if pc in words and pc not in visited:
            visited.add(pc)
            pending.extend(branch_edges(pc, words[pc]))
    return sorted(visited)


def argument_sources(flow, entry, site):
    """Track only uninterrupted register copies from entry to the call site."""
    words = flow.words(entry)
    labels = {i: f"x{i}" for i in range(8)}
    machine = Registers(flow)
    machine.regs = {
        i: {**unknown("Function argument"), "argument": name} for i, name in labels.items()
    }
    for pc, w in words.items():
        if pc == site:
            return {
                f"x{i}": v["argument"]
                for i, v in machine.regs.items()
                if i < 8 and "argument" in v and v["evidence"]
            }
        if branch_edges(pc, w) != (pc + 4,) or pc - entry >= MAX_STEPS * 4:
            break
        machine.execute(pc, w, pc + 4)
    return {}


def direct_return(ctx, entry, call, exit_pc):
    """Compose a simple local leaf and its caller without assuming an ABI for other registers."""
    if call["kind"] != "direct" or call["warnings"] or call["analysis_state"] == "incomplete":
        return None
    flow = ctx.flow()
    slide = ctx.text.slide
    site = int(call["call_site"], 16) - slide
    target = int(call["target"], 16) - slide
    if target == entry:
        return None
    wrapper = straight_return(flow, entry)
    body = straight_return(flow, target)
    if not wrapper or wrapper[1] != exit_pc or not body:
        return None
    if any(w >> 26 == 37 or indirect_call(w) for pc, w in body[0]):
        return None
    inputs = call["flow"]["inputs"]
    machine = Registers(flow)
    for i in range(3):
        value = inputs[f"x{i}"]
        if value["status"] in ("confirmed", "inferred") and "value" in value:
            machine.regs[i] = value
    machine.run(body[0], body[1])
    returned = machine.read(0)
    if "value" not in returned or flow.unsupported:
        return None
    sent = flow.step(site, flow.words(entry)[site], "bl " + call["target"])
    ret = flow.step(body[1], flow.words(target)[body[1]], "return to caller")
    caller = Registers(flow)
    caller.regs[0] = {**returned, "evidence": [sent, *returned["evidence"], ret]}
    caller.run([item for item in wrapper[0] if item[0] > site], exit_pc)
    result = caller.read(0)
    if "value" in result and ret in result["evidence"] and not flow.unsupported:
        return {**result, "status": "inferred"}
    return None


def describe_call_site(call):
    if call.get("selector"):
        return "Sends " + call["selector"]
    if call.get("import"):
        return "Calls " + call["import"]["name"]
    if call.get("target"):
        return "Calls " + (call.get("target_name") or call["target"])
    return "Indirect call via " + call["flow"].get("target_register", "unknown register")


def references(flow, words, sites):
    """Collect immediate constants and direct address constructions, without dereferencing data."""
    result = []
    for pc in sites:
        word = words[pc]
        if word & 0x1F000000 == 0x10000000:
            machine = Registers(flow)
            machine.execute(pc, word, pc + 4)
            register = word & 31
            second = words.get(pc + 4, 0)
            if word >> 31:
                if second & 0xFF8003E0 != 0x91000000 | register << 5:
                    continue
                register = second & 31
                machine.execute(pc + 4, second, pc + 8)
            value = machine.read(register)
            if "value" not in value:
                continue
            address = value["value"] - flow.text.slide
            section, _, size = flow.text.location(address)
            record = {
                "site": flow.text.display(pc),
                "address": hex(value["value"]),
                "section": section,
                "evidence": value["evidence"],
            }
            if section in ("__cstring", "__objc_methname", "__objc_classname"):
                raw, sep, _ = flow.text.read(address, min(size, 512)).partition(b"\0")
                name = raw.decode("utf8", errors="replace")
                if sep and name.isprintable():
                    record["string"] = name
            result.append(record)
        elif word & 0x7F800000 in (0x12800000, 0x52800000) and word & 31 != 31:
            machine = Registers(flow)
            reg = word & 31
            machine.execute(pc, word, pc + 4)
            for loc in range(pc + 4, pc + 16, 4):
                more = words.get(loc, 0)
                if more & 0x7F80001F != 0x72800000 | reg or more >> 31 != word >> 31:
                    break
                machine.execute(loc, more, loc + 4)
            value = machine.read(reg)
            if "value" in value:
                rec = {
                    "site": flow.text.display(pc),
                    "constant": value["value"],
                    "evidence": value["evidence"],
                }
                if printable(value):
                    rec["text_candidate"] = printable(value)
                result.append(rec)
        if len(result) >= 64:
            break
    return result


def leaf_expression(flow, entry):
    """Describe the register expression of a small integer leaf, independent of caller roles."""
    expr = {i: f"x{i}" for i in range(31)}
    expr[31] = "0"
    steps = []
    for pc, w in list(flow.words(entry).items())[:12]:
        dst, src, other = w & 31, w >> 5 & 31, w >> 16 & 31
        if w in RETURNS:
            if steps and expr[0] != "x0":
                return {"expression": expr[0], "bits": 64, "evidence": steps}
            break
        if dst == 31:
            break
        left, right = expr[src], expr[other]
        if w & 0xFFC00000 == 0xF9400000 and src != 31:
            offset = (w >> 10 & 4095) * 8
            result = f"load64({left}" + (f" + {offset}" if offset else "") + ")"
        elif register_operation(w):
            shift = w >> 10 & 63
            if register_operation(w) == "mul":
                result = f"({left} × {right})"
            elif shift:
                result = f"({left} + ({right} << {shift}))"
            else:
                result = f"({left} + {right})"
        elif w & 0xFFC00000 == 0x91000000 and src != 31:
            result = f"({left} + {w >> 10 & 4095})"
        elif w & 0xFFC00000 == 0xD3400000 and (w >> 16 & 63) == (w >> 10 & 63) + 1:
            result = f"({left} << {64 - (w >> 16 & 63)})"
        else:
            break
        if len(result) > 160:
            break
        expr[dst] = result
        steps.append(flow.step(pc, w, f"x{dst} = {result}"))
    return None


def summarize_function(report):
    facts = []
    if report.get("leaf"):
        facts.append("Returns " + report["leaf"]["expression"] + " using 64-bit arithmetic")
    for call in report["calls"][:4]:
        description = describe_call_site(call)
        if call.get("selector") and ":" in call["selector"]:
            arg = call["flow"]["inputs"]["x2"]
            if "value" in arg:
                description += " with x2 = " + str(arg["value"])
        for dst, source in call["argument_sources"].items():
            if dst == "x2" and call.get("selector") and ":" in call["selector"]:
                description += " from " + source
        facts.append(description)
        effect = call["flow"].get("return_use")
        if effect:
            n = effect["immediate"]
            facts.append(
                f"Adds {n} to the result"
                if effect["operation"] == "add"
                else f"Subtracts {n} from the result"
            )
    if len(report["calls"]) > 4:
        facts.append(f"{len(report['calls']) - 4} more calls")
    if report["tails"]:
        facts.append("Possible tail transfer to " + report["tails"][0]["target"])
    if report["branches"]:
        facts.append(f"Conditional decisions observed · {len(report['branches'])}")
    for ret in report["returns"][:3]:
        if "value" in ret["result"]:
            facts.append("Returns " + value_label(ret["result"]) + " at " + ret["address"])
    return ". ".join(facts or ["No supported behavior recovered"]) + "."


def function_report(ctx, address, caller=None):
    report = selection_report(ctx, address, "hopper_explain_function.py")
    text, doc = ctx.text, ctx.document
    pc = address - text.slide
    selected = None if caller is None else caller - text.slide
    report.update(
        entry=None,
        callers=[],
        inputs={},
        calls=[],
        tails=[],
        branches=[],
        returns=[],
        references=[],
        possibilities=[],
        coverage="partial",
        imports=[],
    )
    warnings = report["warnings"]
    evidence = {}

    def add(steps):
        for step in steps:
            evidence[step["address"]] = step

    try:
        flow = ctx.flow()
        entry = flow.entry(pc)
        report["entry"] = text.display(entry)
        report["entry_bytes"] = text.read(entry, 4).hex()
        if selected is not None:
            flow.callers(entry, selected)
        if doc is not None:
            current = entry + text.slide
            segment = doc.getSegmentAtAddress(current)
            report["previous"] = {
                "name": segment.getNameAtAddress(current) or None,
                "comment": segment.getCommentAtAddress(current) or None,
            }
        words = flow.words(entry)
        sites = reachable(words, entry)
        leaf = leaf_expression(flow, entry)
        if leaf:
            report["leaf"] = leaf
        report["instruction_count"] = len(sites)
        if pc not in sites:
            warnings.append("Selection is outside the reachable instruction set")
        indexed = flow.indexed_callers(entry)
        if len(indexed) > 128:
            warnings.append("Caller list limited to 128 sites")
        for source in indexed[:128]:
            flow.checked(source, 4)
        report["callers"] = [text.display(c) for c in indexed[:128]]
        if selected is not None:
            report["selected_caller"] = hex(caller)
        try:
            trace = flow.trace(entry, ARGUMENTS, selected)
            report["inputs"] = trace["inputs"]
            if flow.caller_limit:
                warnings.append(flow.caller_limit)
        except TraceLimit as error:
            warnings.append(str(error))
        report["references"] = references(flow, words, sites)
        if len(report["references"]) >= 64:
            warnings.append("Reference list limited to 64 records")
        for ref in report["references"]:
            add(ref["evidence"])
        if text.dispatch_index is None or text.document is not None:
            text.dispatch_index = _DispatchIndex(ctx)
        from copy import deepcopy

        report["swift"] = deepcopy(text.dispatch_index.metadata)
        if report["swift"].get("partial"):
            warnings.append("Some Swift metadata is unavailable. See swift.warnings.")
        for loc in sites:
            w = words[loc]
            mapped = loc + text.slide
            if (
                len(report["calls"])
                + len(report["branches"])
                + len(report["returns"])
                + len(report["tails"])
                >= 64
            ):
                warnings.append("Analysis stopped at 64 transfer or decision sites")
                break
            if w >> 26 == 37 or indirect_call(w):
                call = ctx.explain(mapped, caller)
                call["argument_sources"] = argument_sources(flow, entry, loc)
                report["calls"].append(call)
                add([flow.step(loc, w, describe_call_site(call)), *flow_steps(call["flow"])])
                add(call.get("dispatch", {}).get("evidence", []))
                warnings.extend(call["warnings"])
                if "entry" not in call["flow"]:
                    warnings.append(call["flow"]["scope"])
                if call.get("import"):
                    item = call["import"]
                    library = item["library"]
                    kind = (
                        "Swift runtime"
                        if item["symbol"].startswith("_swift_")
                        else (
                            "Swift"
                            if item["symbol"].startswith(("_$s", "_$S"))
                            else ("Objective-C runtime" if library == "libobjc" else "import")
                        )
                    )
                    report["imports"].append({**item, "category": kind, "site": hex(mapped)})
                if len(call.get("candidates", [])) > 16:
                    warnings.append("Return analysis limited to 16 method candidates")
                try:
                    options = call.get("result_flow", {}).get("alternatives", [])
                    report["possibilities"].extend(options)
                    for option in options:
                        add(option["evidence"])
                except TraceLimit as error:
                    warnings.append(str(error))
            elif branch_mnemonic(w):
                item = branch_report(ctx, mapped, caller)
                if any(dest not in words for dest in branch_edges(loc, w)):
                    warnings.append(f"Conditional successor outside function at {mapped:#x}")
                report["branches"].append(item)
                add(item["evidence"])
                warnings.extend(item["warnings"])
            elif w >> 26 == 5:
                transfer = ctx.transfer(mapped)
                if transfer["kind"] == "tail":
                    transfer.update(site=hex(mapped), status="candidate")
                    report["tails"].append(transfer)
                    add([flow.step(loc, w, "b " + transfer["target"])])
                elif branch_target(loc, w) not in words:
                    warnings.append(f"Unresolved branch at {mapped:#x}")
            elif w in RETURNS:
                reader = ctx.flow()
                try:
                    result = reader.trace(loc, ["x0"], selected)["inputs"]["x0"]
                    if result["status"] == "unknown" and len(report["calls"]) == 1:
                        result = direct_return(ctx, entry, report["calls"][0], loc) or result
                    for unsupported in sorted(reader.unsupported):
                        warnings.append("Unsupported instruction at " + text.display(unsupported))
                except TraceLimit as error:
                    result = unknown(str(error))
                    warnings.append(str(error))
                report["returns"].append({"address": hex(mapped), "result": result})
                add([*evidence_steps(result), flow.step(loc, w, "return")])
            elif not branch_edges(loc, w):
                warnings.append(f"Unsupported transfer at {mapped:#x}")
        if leaf:
            add(leaf["evidence"])
        if not report["returns"] and not report["tails"]:
            warnings.append("No supported exit found")
    except TraceLimit as error:
        warnings.append(str(error))
    report["warnings"] = list(dict.fromkeys(warnings))
    if not warnings and report["analysis_state"] != "incomplete":
        report["coverage"] = "bounded"
    report["evidence"] = list(evidence.values())
    report["summary"] = summarize_function(report)
    return report


def explain_function(path, address, arch=None, document=None, caller=None):
    with AnalysisContext(path, arch, document) as ctx:
        return function_report(ctx, address, caller)


def function_proposal(report):
    """Suggest a label and comment only for a single verified message site."""
    if (
        report["coverage"] != "bounded"
        or len(report["calls"]) != 1
        or report["branches"]
        or report["tails"]
        or not report["calls"][0].get("selector")
    ):
        raise ValueError("No unambiguous single-message summary to propose")
    previous = report.get("previous", {})
    selector = report["calls"][0]["selector"]
    label = "sends_" + re.sub("[^A-Za-z0-9_]+", "_", selector).strip("_")[:80]
    base = {
        "address": report["entry"],
        "offset": hex(int(report["entry"], 16) - int(report["image"]["image_base"], 16)),
        "expected_bytes": report["entry_bytes"],
    }
    payload = {
        "schema_version": SCHEMA_VERSION,
        "image": report["image"],
        "comments": [
            {**base, "expected_value": previous.get("comment"), "comment": "Sends " + selector}
        ],
    }
    if not previous.get("name") or re.fullmatch(r"sub_[\da-fA-F]+", previous["name"]):
        payload["labels"] = [{**base, "expected_value": previous.get("name"), "name": label}]
    return payload


def describe_function(report):
    lines = [
        f"{report['image']['architecture']}  {report['entry'] or report['site']}  ·  {report['coverage']}",
        report["summary"],
    ]
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    if report["callers"]:
        lines.append("Direct callers  " + ", ".join(report["callers"][:8]))
    if "selected_caller" in report:
        lines.append("Selected caller  " + report["selected_caller"])
    for reg, value in report["inputs"].items():
        if value["status"] != "unknown":
            lines.append("Input " + reg + "  " + value_label(value))
            for alt in value.get("alternatives", [])[:4]:
                lines.append(f"  {alt.get('caller') or 'Path'}  {value_label(alt)}")
    for case in report["possibilities"]:
        math = case.get("calculation") or str(case["method_result"])
        lines.append(f"{case['class']}  {math} → {case['value']} [candidate]")
    if any("selector" in c for c in report["calls"]):
        lines.append("Runtime receiver unknown.")
    for site in report["branches"]:
        lines.append(site["site"] + "  " + site["condition"] + " [" + site["status"] + "]")
    for call in report["calls"]:
        if call["kind"] == "indirect":
            lines.extend(dispatch_lines(call))
            reg = call["flow"].get("target_register")
            info = call["flow"]["inputs"].get(reg)
            if info:
                lines.append("Target unresolved · " + reg + "  " + value_label(info))
    for item in report["imports"]:
        lines.append(item["category"] + "  " + item["library"] + " / " + item["name"])
    for ref in report["references"]:
        label = ref.get("string") or ref.get("text_candidate")
        if label:
            lines.append(ref["site"] + "  " + repr(label) + " [candidate]")
    return "\n".join(lines + report["warnings"])


# End shared destination analysis.


# Shared investigation (edit in _investigation.py, then run tools/sync_hopper.py).
def _read_record(path):
    import stat

    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Select an investigation JSON file")
    with path.open("rb") as stream:
        raw = stream.read(_INVESTIGATION_LIMIT + 1)
    return parse_payload(raw)


def _read_investigation(path):
    data = path if isinstance(path, dict) else _read_record(path)
    _investigation_header(data)
    if data.get("kind") != "dispatch_investigation":
        return make_investigation(data)
    saved = make_investigation(data.get("call"), data.get("candidate"), data.get("destination"))
    if data.keys() - saved.keys() or data["version"] != saved["version"]:
        raise ValueError("Invalid investigation envelope")
    return saved


def _investigation_address(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{1,16}", value):
        raise ValueError("Invalid address in investigation")
    return int(value, 16)


def _image_mapping(ctx, image):
    if not isinstance(image, dict) or not image:
        raise ValueError("Missing investigation image")
    # Container offsets may differ when the exact slice has been extracted.
    for key in (
        "format",
        "uuid",
        "architecture",
        "cpu_type",
        "cpu_subtype",
        "sha256",
        "preferred_base",
        "slice_size",
    ):
        if type(image.get(key)) is not type(ctx.image[key]) or image[key] != ctx.image[key]:
            raise ValueError(f"Image mismatch ({key}). Select the same build and slice.")
    base = _investigation_address(image.get("image_base"))
    if type(image.get("slice_offset")) is not int or not 0 <= image["slice_offset"] < 1 << 64:
        raise ValueError("Inconsistent investigation slice offset")
    slide = int(ctx.image["image_base"], 16) - base
    return base, slide, ctx.image["slice_offset"] - image["slice_offset"]


def _investigation_mapping(ctx, report):
    image = report.get("image")
    base, slide, file_delta = _image_mapping(ctx, image)
    offset = _investigation_address(report.get("offset"))
    if (
        base + offset != _investigation_address(report.get("call_site"))
        or report.get("file_offset") != image["slice_offset"] + offset
    ):
        raise ValueError("Inconsistent investigation call address or offset")
    return slide, file_delta


def _check_investigation_evidence(saved, fresh, slide, file_delta, field="call"):
    """Match the complete proof, allowing for remapping and mutable Hopper annotations."""

    def normalize_summary(report):
        # Hopper can rename direct callees without changing their code.
        summary=report.get("summary")
        if not isinstance(summary,str) or not isinstance(report.get("calls"),list):
            raise ValueError("Invalid destination summary")  # noqa: TRY004 - malformed JSON record
        for call in report["calls"][:4]:
            if isinstance(call,dict) and isinstance(call.get("target_name"),str) and isinstance(call.get("target"),str):
                summary=summary.replace("Calls "+call["target_name"],"Calls "+call["target"],1)
        return summary

    def check(old, new, key):
        if type(old) is not type(new):
            return False
        if isinstance(new, dict):
            if "schema_version" in new and not isinstance(old.get("version"), str):
                return False
            ignore = compatibility_fields(old, new, key, saved.get("version", ""))
            if old.keys() - ignore != new.keys() - ignore:
                return False
            for name in new.keys() - ignore:
                value = new[name]
                if name=="summary" and new.get("tool")=="hopper_explain_function.py":
                    if not check(normalize_summary(old),normalize_summary(new),name):
                        raise ValueError("Saved function summary changed")
                    continue
                if name == "value" and new.get("kind") == "address" and type(value) is int:
                    value -= slide
                if not check(old[name], value, name):
                    raise ValueError(f"Saved {field} evidence changed ({name})")
            return True
        if isinstance(new, list):
            return len(old) == len(new) and all(check(a, b, key) for a, b in zip(old, new))
        if key in ("file_offset", "slice_offset") and type(new) is int:
            return old + file_delta == new
        if slide and isinstance(new, str):
            if key not in ("offset", "preferred_base") and re.fullmatch(
                r"0x[0-9a-f]{1,16}", new
            ):
                return old == hex(int(new, 16) - slide)
            if old != new and key in (
                "instruction",
                "summary",
                "reason",
                "warnings",
                "limitations",
            ):
                # Embedded branch operands are displayed in document coordinates too.
                return old == re.sub(
                    r"(?<!#)\b0x[0-9a-f]{1,16}\b",
                    lambda m: hex(int(m[0], 16) - slide),
                    new,
                )
        return old == new

    if not check(saved, fresh, field):
        raise ValueError(f"Saved {field} evidence changed")


def reopen_investigation(ctx, path):
    """Resolve saved selections only against fresh analysis of the current, checked image."""
    saved = _read_investigation(path)
    report = saved["call"]
    ctx.verify()
    slide, file_delta = _investigation_mapping(ctx, report)
    origin = _investigation_address(report["call_site"]) + slide
    pc = origin - ctx.text.slide
    if not 0 <= origin < 1 << 64 or ctx.text.read(pc, 4).hex() != report.get("bytes"):
        raise ValueError("Saved call bytes differ from the original image")
    caller = None
    if "selected_caller" in report:
        caller = _investigation_address(report["selected_caller"]) + slide
    elif report["version"].startswith("1.10.") and isinstance(report.get("flow"), dict):
        callers = report["flow"].get("callers")
        if isinstance(callers, list) and len(callers) == 1:
            caller = _investigation_address(callers[0]) + slide
    if caller is not None:
        # A trace can hit a limit before it checks the requested caller.
        flow = ctx.flow()
        flow.callers(flow.entry(pc), caller - ctx.text.slide)
    fresh = ctx.explain(origin, caller)
    if "across_calls" in report:
        fresh["across_calls"] = follow_across_calls(ctx.flow(), pc)
    if "comparison" in report:
        fresh["comparison"] = compare_paths(ctx, fresh)
    if caller is not None:
        fresh["selected_caller"] = hex(caller)
    _check_investigation_evidence(report, fresh, slide, file_delta)
    candidate = destination = None
    if saved["candidate"] is not None:
        index = report["dispatch"]["candidates"].index(saved["candidate"])
        candidate = fresh["dispatch"]["candidates"][index]
        _check_investigation_evidence(
            saved["candidate"], candidate, slide, file_delta, "candidate"
        )
        pc = int(candidate["implementation"], 16) - ctx.text.slide
        if pc % 4 or ctx.text.location(pc)[0] != "__text":
            raise ValueError("Candidate is outside aligned code in this image")
        ctx.text.read(pc, 4)
    if saved["destination"] is not None:
        target = candidate["implementation"] if candidate else fresh["target"]
        destination = explain_function(
            ctx.path,
            int(target, 16),
            document=ctx.document,
            arch=ctx.image["architecture"] if ctx.document is None else None,
        )
        _check_investigation_evidence(
            saved["destination"], destination, slide, file_delta, "destination"
        )
    ctx.verify()
    return make_investigation(fresh, candidate, destination)


# End shared investigation.


def choose_candidate(ctx, candidates, why):
    rows = []
    for i, item in enumerate(candidates, 1):
        name = " ".join((item.get("type") or "").split())
        rows.append(f"{i}. {item['implementation']}  {name}")
    heading = "Possible implementations · runtime target unknown"
    ctx.document.log("\n".join([heading, *rows]))
    buttons = ["Back", *[str(n) for n in range(1, min(len(rows), 3) + 1)]]
    preview = [heading, *(row[:100] for row in rows[:3])]
    if len(rows) > 3:
        buttons.append("More…")
        preview.append(f"More… selects any of the {len(rows)} candidates in the log.")
    buttons.append("Why Unknown?")
    while True:
        action = dispatch_action(ctx, "\n".join(preview), buttons)
        if action == "Back":
            return None
        if action == "Why Unknown?":
            dispatch_action(ctx, why, ["Back"])
            continue
        if action == "More…":
            action = Document.ask(f"Candidate number from the log (1–{len(rows)})")
            verify_selection(ctx)
            if not action or not action.strip():
                continue
        index = int(action) - 1
        if not 0 <= index < len(rows):
            raise ValueError("Choose a candidate number from the log")
        return candidates[index]


def candidate_detail(candidate):
    lines = [f"Candidate  {candidate['implementation']}  {candidate.get('type') or ''}"]
    if candidate.get("entry") and candidate["entry"] != candidate["implementation"]:
        lines.append("Entry  " + candidate["entry"])
    if candidate.get("witness_table"):
        lines.append("Witness table  " + candidate["witness_table"])
    if candidate.get("slot_address"):
        lines.append("Method slot  " + candidate["slot_address"])
    if candidate.get("declaring_type"):
        lines.append("Declared by  " + candidate["declaring_type"])
    return "\n".join(lines)


def copy_summary(ctx, summary):
    try:
        subprocess.run(["/usr/bin/pbcopy"], input=summary, encoding="utf-8", check=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        ctx.document.log(summary)
        dispatch_action(ctx, "Copy failed. Select the summary in the log.", ["Back"])


def follow_dispatch(ctx, report, steps):
    """Return True when the user has finished navigating away from the call sheet."""
    verify_selection(ctx)
    doc = ctx.document
    origin = int(report["call_site"], 16)
    dispatch = report["dispatch"]
    candidates = dispatch.get("candidates", [])
    reasons = []
    reasons.extend(dispatch.get("limitations", []))
    flow = report["flow"]
    value = flow["inputs"].get(flow.get("target_register"), {})
    if not candidates and value.get("reason"):
        reasons.append(flow["target_register"] + "  " + value["reason"])
    if not reasons:
        reasons.append("Static evidence cannot verify which implementation ran.")
    why = "\n".join(dict.fromkeys(reasons + report["warnings"]))
    doc.log(why)
    candidate = destination = None
    detail = function_text = ""
    while True:
        if candidates and candidate is None:
            candidate = choose_candidate(ctx, candidates, why)
            if candidate is None:
                return False
            address = int(candidate["implementation"], 16)
            pc = address - ctx.text.slide
            if pc % 4 or ctx.text.location(pc)[0] != "__text":
                raise ValueError("Candidate is outside aligned code in this image")
            ctx.text.read(pc, 4)
            detail = candidate_detail(candidate)
            doc.log(detail)
        if destination:
            buttons = ["Return to origin", "Stay here"]
            message = function_text + "\n" + detail
        elif candidate:
            buttons = ["Candidates", "Go to destination…", "Explain Destination…"]
            evidence = [
                f"{s['address']}  {s['instruction']}" for s in candidate.get("evidence", [])
            ]
            message = "\n".join([detail, *evidence[-4:], why])
        else:
            buttons = ["Back"]
            message = "No implementation candidates.\n" + why
        if not candidate or destination:
            buttons.append("Why Unknown?")
        buttons.extend(["Copy Summary", "Save Investigation…", "Explain Result…"])
        action = dispatch_action(ctx, message, buttons)
        if action == "Back":
            return False
        if action == "Explain Result…":
            if result_menu(ctx, report, origin, candidate, destination):
                return True
            continue
        if action == "Candidates":
            candidate = None
        elif action == "Return to origin":
            doc.setCurrentAddress(origin)
            return True
        elif action == "Stay here":
            return True
        elif action == "Go to destination…":
            navigate(doc, origin, address)
            return True
        elif action == "Explain Destination…":
            destination = explain_function(ctx.path, address, document=doc)
            verify_selection(ctx)
            function_text = describe_function(destination)
            doc.log("\n".join([function_text, *show_steps(destination["evidence"])]))
            doc.setCurrentAddress(address)
        elif action == "Why Unknown?":
            dispatch_action(ctx, why, ["Back"])
        else:
            parts = [describe(report), why]
            if candidate:
                parts.append(detail)
            if destination:
                parts.append("Destination function\n" + function_text)
            summary = "\n\n".join(parts)
            if action == "Save Investigation…":
                save_investigation(ctx, report, candidate, destination, summary, steps)
            else:
                copy_summary(ctx, summary)


def open_investigation_menu(ctx, address):
    verify_selection(ctx)
    source = Document.askFile("Open investigation JSON", str(ctx.path.parent), False)
    if not source:
        return False
    verify_selection(ctx)
    loaded = reopen_investigation(ctx, source)
    return result_menu(ctx, loaded["call"], address, loaded["candidate"], loaded["destination"])


def run_in_hopper():
    document = Document.getCurrentDocument()
    if document is None:
        raise ValueError("Open a Mach-O document first")
    path = Path(document.getExecutableFilePath())
    address = document.getCurrentAddress()
    caller = None
    with AnalysisContext(path, document=document) as ctx:
        try:
            supported = ctx.transfer(address)["kind"] == "call"
        except ValueError:
            supported = False
        if not supported:
            action = dispatch_action(
                ctx,
                "Select a call in __text or reopen a saved investigation.",
                ["Close", "Open Investigation…"],
            )
            if action == "Open Investigation…":
                open_investigation_menu(ctx, address)
            return
        while True:
            report = ctx.explain(address, caller)
            message = describe(report)
            steps = call_steps(report)
            document.log("\n".join([message, *show_steps(steps)]))
            buttons = ["Close", "Save report…"]
            if report["target"] and not report["warnings"] and report["analysis_state"] == "ready":
                buttons.append("Save comment proposal…")
            if report.get("candidates"):
                buttons.append("Go to method…")
            if steps:
                buttons.append("Go to evidence…")
            if len(report["flow"].get("callers", [])) != 1 or caller is not None:
                buttons.append("Choose caller…")
            if report.get("dispatch"):
                buttons.append("Follow Dispatch…")
            buttons.extend(["Explain Result…", "Open Investigation…"])
            primary = buttons
            if len(buttons) > 6:
                keep = {"Close", "Choose caller…", "Explain Result…"}
                if report.get("dispatch"):
                    keep.update(("Go to evidence…", "Follow Dispatch…"))
                else:
                    keep.update(("Go to evidence…", "Save report…"))
                primary = [label for label in buttons if label in keep] + ["More…"]
            choice = Document.message(call_dialog(report), primary)
            if choice is None or not 0 < choice < len(primary):
                return
            action = primary[choice]
            if action == "More…":
                more = ["Back", *[label for label in buttons if label not in primary]]
                action = dispatch_action(ctx, "Reports and navigation", more)
                if action == "Back":
                    continue
            choice = buttons.index(action)
            if buttons[choice] == "Explain Result…":
                if result_menu(ctx, report):
                    return
                continue
            if buttons[choice] == "Open Investigation…":
                if open_investigation_menu(ctx, address):
                    return
                continue
            if buttons[choice] == "Follow Dispatch…":
                if follow_dispatch(ctx, report, steps):
                    return
                continue
            if buttons[choice] != "Choose caller…":
                break
            if caller is None:
                callers = report["flow"]["callers"]
            caller = choose_caller(document, callers)
            if caller is None:
                return
    if buttons[choice] == "Go to evidence…":
        go_to_step(document, steps)
    elif buttons[choice] == "Go to method…":
        selected = Document.ask("Method number from the report in the log")
        if not selected:
            return
        index = int(selected) - 1
        if not 0 <= index < len(report["candidates"]):
            raise ValueError("Choose a method number from the report")
        document.setCurrentAddress(int(report["candidates"][index]["entry"], 16))
    else:
        output = Document.askFile(
            "Save report (.json or .md)" if choice == 1 else "Save JSON", str(path.parent), True
        )
        if output:
            check_outputs(path, document.getDatabaseFilePath(), output)
            if choice == 1 and Path(output).suffix.lower() in (".md", ".markdown"):
                save_markdown(output, "Explain This Call", message, steps)
            else:
                write_json(output, report if choice == 1 else proposal(report))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument(
        "address", nargs="?", type=lambda s: int(s, 0), help="Unslid virtual address"
    )
    parser.add_argument(
        "--save-investigation", type=Path, help="Save the call and selection as JSON"
    )
    parser.add_argument(
        "--open-investigation", type=Path, help="Verify and reopen a saved investigation"
    )
    parser.add_argument(
        "--result-proposal", type=Path, help="Propose conditional results for review"
    )
    parser.add_argument(
        "--compare-paths", action="store_true", help="Compare peer calls using the same tested bit"
    )
    parser.add_argument(
        "--follow-uses", action="store_true", help="Show forward uses of the returned value"
    )
    parser.add_argument("--arch", choices=("arm64", "arm64e"))
    parser.add_argument(
        "--caller",
        type=lambda s: int(s, 0),
        help="Direct BL into the selected function",
    )
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    parser.add_argument("--annotations", type=Path, help="Save a comment proposal for review")
    args = parser.parse_args()
    try:
        check_outputs(
            args.binary,
            args.open_investigation,
            args.out_json,
            args.annotations,
            args.out_md,
            args.save_investigation,
            args.result_proposal,
        )
        with AnalysisContext(args.binary, args.arch) as ctx:
            if args.open_investigation:
                if args.address is not None or args.caller is not None:
                    parser.error("A saved investigation already selects a call and caller")
                investigation = reopen_investigation(ctx, args.open_investigation)
            else:
                if args.address is None:
                    parser.error("Choose a call address or --open-investigation")
                investigation = make_investigation(ctx.explain(args.address, args.caller))
            report = investigation["call"]
            summary = describe(report)
            if args.compare_paths:
                comparison = compare_paths(ctx, report)
                report = {**report, "comparison": comparison}
                summary += "\n" + describe_comparison(report, comparison)
            if args.follow_uses:
                summary += "\n" + describe_uses(report["result_flow"]["uses"])
        if args.save_investigation:
            write_json(args.save_investigation, investigation)
        if args.result_proposal:
            write_json(args.result_proposal, result_proposal(report))
        if args.out_json:
            write_json(args.out_json, report)
        if args.out_md:
            save_markdown(args.out_md, "Explain This Call", summary, call_steps(report))
        if args.annotations:
            write_json(args.annotations, proposal(report))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(summary)
    print("\n".join(show_steps(call_steps(report))))


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, TypeError, RuntimeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    main()

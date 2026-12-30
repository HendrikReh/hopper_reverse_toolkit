"""Explain an Apple silicon register value in Hopper or on the command line."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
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


def constructed_strings(path, arch=None, document=None):
    """Report contiguous MOVZ/MOVN + MOVK sequences as possible text."""
    if document is None:
        image, header = select_image(path, arch)
    else:
        path = document.getExecutableFilePath()
        image, header = document_image(document)
    if image["architecture"] not in ("arm64", "arm64e"):
        raise ValueError("Select an arm64 or arm64e image")
    strings = []
    with Path(path).open("rb") as file:
        text = Text(file, image, header)
        flow = Flow(text, header, document)
        sections = [(a, b) for a, b, _, s in text.sections if s == "__text"]
        if len(sections) != 1:
            raise ValueError("Expected one __text section")
        start, end = sections[0]
        if (end - start) % 4 or end - start > MAX_CALLER_SCAN:
            raise ValueError("String scan requires aligned __text up to 4 MiB")
        data = flow.checked(start, end - start)
        boundaries = set(flow.starts)
        for offset, (word,) in enumerate(struct.iter_unpack("<I", data)):
            if word & 0x7F800000 not in (0x52800000, 0x12800000) or word & 31 == 31:
                continue
            pc = start + offset * 4
            if not flow.starts or pc < flow.starts[0]:
                continue
            reg = word & 31
            # At most four 16-bit lanes. Ignore longer or mixed-width sequences.
            chain = [word]
            while len(chain) <= 4:
                following = pc + 4 * len(chain)
                if following >= end or following in boundaries:
                    break
                next_word = struct.unpack_from("<I", data, following - start)[0]
                if next_word & 0x7F80001F != (0x72800000 | reg):
                    break
                chain.append(next_word)
            if len(chain) < 2 or len(chain) > 4 or any(w >> 31 != word >> 31 for w in chain):
                continue
            machine = Registers(flow)
            for i, w in enumerate(chain):
                machine.execute(pc + 4 * i, w, pc + 4 * i + 4)
            value = machine.read(reg)
            label = printable(value)
            if label:
                strings.append(
                    {
                        **value,
                        "status": "candidate",
                        "address": text.display(pc),
                        "register": ("x" if word >> 31 else "w") + str(reg),
                        "text_candidate": label,
                    }
                )
                if len(strings) > 1024:
                    raise ValueError("More than 1024 candidates. Select a smaller image.")
    return {
        "tool": "hopper_explain_value.py",
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "image": image,
        "strings": strings,
        "analysis_state": "offline"
        if document is None
        else "incomplete"
        if document.backgroundProcessActive()
        else "ready",
    }


def explain_value(path, address, register, arch=None, document=None, caller=None, after=False):
    """Report one general-purpose register immediately before or after a selected instruction."""
    register = register.lower().strip()
    if not re.fullmatch(r"[xw](?:[0-9]|[12][0-9]|30)", register):
        raise ValueError("Choose a register x0–x30 or w0–w30")
    if document is None:
        image, header = select_image(path, arch)
    else:
        path = document.getExecutableFilePath()
        image, header = document_image(document)
    if image["architecture"] not in ("arm64", "arm64e"):
        raise ValueError("Select an arm64 or arm64e image")
    with Path(path).open("rb") as file:
        text = Text(file, image, header)
        pc = address - text.slide
        if pc % 4 or text.location(pc)[0] != "__text":
            raise ValueError("Select an aligned instruction in __text")
        raw = text.read(pc, 4)
        if document is not None:
            segment = document.getSegmentAtAddress(address)
            if not segment or segment.readBytes(address, 4) != raw:
                raise ValueError("Selected instruction differs from the original image")
        report = {
            "tool": "hopper_explain_value.py",
            "version": VERSION,
            "schema_version": SCHEMA_VERSION,
            "image": image,
            "site": hex(address),
            "register": register,
            "bytes": raw.hex(),
            "position": "after" if after else "before",
            "analysis_state": "offline"
            if document is None
            else "incomplete"
            if document.backgroundProcessActive()
            else "ready",
        }
        if caller is not None:
            report["selected_caller"] = hex(caller)
        report["uses"] = []
        try:
            flow = Flow(text, header, document)
            # A loop can defeat the backwards trace without hiding later consumers.
            report["uses"] = follow_uses(flow, pc, int(register[1:]), after)
            report["across_calls"] = follow_across_calls(flow, pc, int(register[1:]), after)
            details = flow.trace(
                pc, [register], None if caller is None else caller - text.slide, after
            )
            report["result"] = details.pop("inputs")[register]
            details.pop("receiver_origins")
            report.update(details)
        except TraceLimit as error:
            report["result"] = unknown(str(error))
        return report


def describe_value(report):
    if "strings" in report:
        lines = ["Possible ASCII strings in immediate instructions"]
        if report["analysis_state"] == "incomplete":
            lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
        for i, item in enumerate(report["strings"], 1):
            lines.append(f"{i}. {item['address']}  {item['register']}  {item['text_candidate']!r}")
        if not report["strings"]:
            lines.append("No matching constructions found")
        return "\n".join(lines)
    result = report["result"]
    lines = [
        f"{report['image']['architecture']}  {report['register']} {report['position']} {report['site']}",
        value_label(result),
    ]
    if report.get("callers"):
        lines.append("Direct callers  " + ", ".join(report["callers"]))
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    for value in result.get("alternatives", []):
        label = value.get("caller") or "Path"
        lines.append(f"  {label}  {value_label(value)}")
    return "\n".join(lines + show_steps(evidence_steps(result)))


def run_in_hopper():
    document = Document.getCurrentDocument()
    if document is None:
        raise ValueError("Open a Mach-O document first")
    address = document.getCurrentAddress()
    path = Path(document.getExecutableFilePath())
    query = Document.ask(
        "Enter x0 for its incoming value, x2 after for its result, or strings to scan the image"
    )
    if not query or not query.strip():
        return
    register, _, when = query.lower().strip().partition(" ")
    if when.strip() not in ("", "before", "after"):
        raise ValueError("Enter a register followed by before or after")
    caller = None
    while True:
        if register == "strings" and not when:
            report = constructed_strings(path, document=document)
            steps = report["strings"]
        else:
            report = explain_value(
                path,
                address,
                register,
                document=document,
                after=when.strip() == "after",
                caller=caller,
            )
            steps = list(evidence_steps(report["result"]))
        message = describe_value(report)
        buttons = ["Close", "Save report…"]
        if steps:
            buttons.append("Go to evidence…")
        if "strings" not in report:
            buttons.extend(["Choose caller…", "Follow Uses…", "Why Unknown?"])
        document.log(message)
        choice = Document.message(dialog_text(message), buttons)
        if choice is None or not 0 < choice < len(buttons):
            return
        if buttons[choice] == "Why Unknown?":
            show_unknown(document, report)
            return
        if buttons[choice] != "Choose caller…":
            break
        if caller is None:
            callers = report.get("callers", [])
        caller = choose_caller(document, callers)
        if caller is None:
            return
    if choice == 1:
        output = Document.askFile("Save report (.json or .md)", str(path.parent), True)
        if output:
            check_outputs(path, document.getDatabaseFilePath(), output)
            if Path(output).suffix.lower() in (".md", ".markdown"):
                save_markdown(output, "Explain This Value", message, [])
            else:
                write_json(output, report)
    elif buttons[choice] == "Follow Uses…":
        visit_uses(document, address, report.get("uses", []), report.get("across_calls"))
    elif choice == 2 and steps:
        go_to_step(document, steps)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument(
        "address", nargs="?", type=lambda s: int(s, 0), help="Unslid virtual address"
    )
    parser.add_argument(
        "--strings",
        action="store_true",
        help="Scan immediate instructions for possible text",
    )
    parser.add_argument("register", nargs="?", help="x0–x30 or w0–w30")
    parser.add_argument("--arch", choices=("arm64", "arm64e"))
    parser.add_argument(
        "--caller",
        type=lambda s: int(s, 0),
        help="Direct BL into the selected function",
    )
    parser.add_argument("--after", action="store_true", help="Include the selected instruction")
    parser.add_argument(
        "--follow-uses", action="store_true", help="Show forward uses of the selected value"
    )
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    args = parser.parse_args()
    try:
        check_outputs(args.binary, args.out_json, args.out_md)
        if args.strings:
            if (
                args.address is not None
                or args.register
                or args.caller is not None
                or args.after
                or args.follow_uses
            ):
                parser.error("--strings takes only a binary, architecture and optional output")
            report = constructed_strings(args.binary, args.arch)
        else:
            if args.address is None or not args.register:
                parser.error("Choose an address and register, or --strings")
            report = explain_value(
                args.binary,
                args.address,
                args.register,
                args.arch,
                caller=args.caller,
                after=args.after,
            )
        if args.out_json:
            write_json(args.out_json, report)
        summary = describe_value(report)
        if args.follow_uses:
            summary += "\n" + describe_uses(report.get("uses", []))
        if args.out_md:
            save_markdown(args.out_md, "Explain This Value", summary, [])
        print(summary)
    except (ValueError, OSError) as error:
        parser.error(str(error))


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, TypeError, RuntimeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    main()

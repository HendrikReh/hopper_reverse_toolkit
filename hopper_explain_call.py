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
VERSION = "1.8.0"
SCHEMA_VERSION = 1
MACH64 = b"\xcf\xfa\xed\xfe"
FAT_FORMATS = {
    b"\xca\xfe\xba\xbe": ">5I",
    b"\xca\xfe\xba\xbf": ">IIQQII",
    b"\xbe\xba\xfe\xca": "<5I",
    b"\xbf\xba\xfe\xca": "<IIQQII",
}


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
            raise ValueError(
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


def write_json(path: str | Path, payload: Any) -> None:
    with atomic_output(path) as stream:
        stream.write(json.dumps(payload, indent=2, allow_nan=False))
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
        for kind, cmd in mach_commands(header):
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
        return data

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
        self.starts = function_starts(text, header)
        self.document = document
        self.bindings = bindings
        self.functions = {}
        self.budget = 4096
        self.caller_limit = None

    def checked(self, pc, size):
        data = self.text.read(pc, size)
        if self.document is not None:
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
            self.functions[entry] = {
                entry + offset: struct.unpack_from("<I", data, offset)[0]
                for offset in range(0, size, 4)
            }
        return self.functions[entry]

    def paths(self, site):
        entry = self.entry(site)
        words = self.words(entry)
        incoming = {}
        for pc, w in words.items():
            for dest in branch_edges(pc, w):
                if dest in words:
                    incoming.setdefault(dest, []).append(pc)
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
        section = next((s for s in self.text.sections if s[0] <= entry < s[1]), None)
        start, end = section[:2]
        if end - start > MAX_CALLER_SCAN:
            self.caller_limit = "Caller scan exceeds 4 MiB. Select a direct caller with --caller"
            return []
        data = self.text.read(start, (end - start) & ~3)
        callers = []
        for i, (w,) in enumerate(struct.iter_unpack("<I", data)):
            if w >> 26 == 0x25 and branch_target(start + i * 4, w) == entry:
                callers.append(start + i * 4)
                if len(callers) > 8:
                    self.caller_limit = "More than eight callers. Select one with --caller"
                    return []
        return callers

    def step(self, pc, w, instruction):
        return {
            "address": self.text.display(pc),
            "bytes": w.to_bytes(4, "little").hex(),
            "instruction": instruction,
        }

    def trace(self, site, registers, caller=None, after=False):
        entry = self.entry(site)
        paths = self.paths(site)
        caller_sites = self.callers(entry, caller)
        states = []
        for source in caller_sites or [None]:
            for prefix in self.paths(source) if source is not None else [[]]:
                for suffix in paths:
                    if len(states) >= MAX_PATHS:
                        raise TraceLimit("Too many caller paths")
                    machine = Registers(self)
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


class Registers:
    """One path. Keep a short proof with each definition, never merge registers across paths."""

    def __init__(self, flow):
        self.flow = flow
        self.regs = {}
        self.stack = {}
        self.condition = None
        self.zero = None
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
        self.zero = None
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
        self.zero = None
        self.missing = "Caller-saved register clobbered by " + name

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
            if op == "b.cond" and w & 15 in (0, 1) and self.zero is not None:
                expected = self.zero[0] != bool(w & 1)
                condition["evidence"] = self.zero[1]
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
        elif w & 0xFFFFFFE0 in (0xDAC123E0, 0xDAC127E0):
            old = self.read(dst)
            op = "pacizb" if w & 0x400 else "paciza"
            if old.get("kind") == "address":
                put(
                    {
                        "unsigned_origin": hex(old["value"]),
                        "status": "candidate",
                        "evidence": old["evidence"],
                    },
                    f"{op} x{dst}",
                )
            else:
                put(unknown("Unknown input to pointer signing", old["evidence"]), op)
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
        elif w & 0x7FE0FC00 in (0x6A000000, 0x6B000000) and dst == 31:
            a, b = self.read(src, bits), self.read(w >> 16 & 31, bits)
            self.zero = None
            if "value" in a and "value" in b:
                compare = bool(w & 0x01000000)
                zero = (a["value"] == b["value"]) if compare else (a["value"] & b["value"] == 0)
                self.zero = (
                    zero,
                    a["evidence"] + b["evidence"] + [step("cmp" if compare else "tst")],
                )
        elif w & 0x7FE00C00 == 0x1A800000:
            cond = w >> 12 & 15
            if cond not in (0, 1) or self.zero is None:
                put(unknown("Unresolved selection condition"), "csel")
            else:
                selected = self.read(src if self.zero[0] != bool(cond) else w >> 16 & 31, bits)
                # Repeated selects can share definitions. Keep each instruction once.
                proof = {e["address"]: e for e in selected["evidence"] + self.zero[1]}
                put(
                    {**selected, "evidence": list(proof.values())},
                    "csel " + ("ne" if cond else "eq"),
                )
        elif w & 0x1F800000 == 0x11000000:
            old = self.read(src, bits) if src != 31 else unknown("Stack address")
            imm = (w >> 10 & 4095) << (12 if w >> 22 & 1 else 0)
            sub = w >> 30 & 1
            if w >> 29 & 1:
                self.zero = None
                if "value" in old:
                    diff = old["value"] + (-imm if sub else imm)
                    self.zero = (
                        (diff & ((1 << bits) - 1)) == 0,
                        old["evidence"] + [step("subs" if sub else "adds")],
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
        elif w & 0x3A000000 == 0x28000000 and not w & 0x04000000 and w >> 30 in (0, 2):
            size = 8 if w >> 31 else 4
            offset = signed(w >> 15 & 127, 7) * size
            mode = w >> 23 & 3
            if mode in (1, 3):  # post/pre-index changes the base
                self.stack.clear()
                self.regs.pop(src, None)
            for i, reg in enumerate((dst, w >> 10 & 31)):
                self.memory(pc, w, src, reg, offset + i * size, size)
            if mode in (1, 3):
                self.stack.clear()
        elif w & 0x3F000000 == 0x3D000000:  # unsigned SIMD load/store
            if not (w >> 22 & 1):
                self.stack.clear()
        else:
            self.regs.clear()
            self.stack.clear()
            self.condition = None
            self.zero = None
            self.missing = f"Unsupported instruction at {self.flow.text.display(pc)}"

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


def method_candidates(text, output, selector):
    candidates = []
    for line in output.splitlines():
        match = re.fullmatch(r"\s*(0x[\dA-Fa-f]+)\s+([+-])\[(\S+) ([^\]]+)\]\s*", line)
        if not match or match[4] != selector:
            continue
        entry = int(match[1], 16)
        if text.location(entry)[0] != "__text":
            continue
        method = {"class": match[3], "kind": match[2], "entry": text.display(entry)}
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


def explain_stub(path, text, target, section, result):
    ref, slot, branch, pc = stub_addresses(text, target, section)
    result["stub"] = {
        "section": section,
        "branch": branch,
        "branch_site": text.display(pc),
        "import_slot": text.display(slot),
    }
    output = dyld_info(path, text.image, "-fixups", *(["-objc"] if ref is not None else []))
    fixups = {}
    for line in output.splitlines():
        fields = line.split()
        if (
            len(fields) >= 5
            and re.fullmatch(r"0x[0-9a-fA-F]+", fields[2])
            and fields[3] in ("bind", "auth-bind", "rebase", "auth-rebase")
        ):
            fixups[int(fields[2], 16)] = fields
    binding = fixups.get(slot)
    if not binding or binding[3] not in ("auth-bind", "bind") or "/" not in binding[4]:
        raise ValueError("Import binding unavailable")
    library, symbol = binding[4].rsplit("/", 1)
    result["import"] = {
        "library": library,
        "symbol": symbol,
        "binding": binding[3],
        "section": binding[1],
        "name": swift_names([symbol]).get(symbol, symbol),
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
    result.update(
        kind="objc",
        selector=selector,
        selector_ref=text.display(ref),
        selector_address=text.display(string),
        receiver=None,
        candidates=method_candidates(text, output, selector),
    )
    return ObjCBindings(text, fixups, result["candidates"])


def explain(path, address, arch=None, document=None, caller=None):
    if document is None:
        image, header = select_image(path, arch)
    else:
        path = document.getExecutableFilePath()
        image, header = document_image(document)
    if image["architecture"] not in ("arm64", "arm64e"):
        raise ValueError("Select an arm64 or arm64e image")
    with Path(path).open("rb") as file:
        text = Text(file, image, header)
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
            "image": image,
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
        add_flow(result, text, header, site, word, document, bindings, caller)
    return result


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
        lines.append("Indirect call. Runtime destination unverified.")
    else:
        name = report.get("target_name")
        lines.append(f"Direct target  {report['target']}" + (f"  {name}" if name else ""))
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
    return "\n".join(lines)


def call_dialog(report):
    """Fit the branch evidence and return use into Hopper's short message sheet."""
    flow = report["flow"]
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
    return dialog_text("\n".join(lines))


def run_in_hopper():
    document = Document.getCurrentDocument()
    if document is None:
        raise ValueError("Open a Mach-O document first")
    path = Path(document.getExecutableFilePath())
    report = explain(path, document.getCurrentAddress(), document=document)
    message = describe(report)
    steps = flow_steps(report["flow"])
    document.log("\n".join([message, *show_steps(steps)]))
    buttons = ["Close", "Save report…"]
    if report["target"] and not report["warnings"] and report["analysis_state"] == "ready":
        buttons.append("Save comment proposal…")
    if report.get("candidates"):
        buttons.append("Go to method…")
    if steps:
        buttons.append("Go to evidence…")
    choice = Document.message(call_dialog(report), buttons)
    if choice is None or not 0 < choice < len(buttons):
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
        output = Document.askFile("Save JSON", str(path.parent), True)
        if output:
            check_outputs(path, document.getDatabaseFilePath(), output)
            write_json(output, report if choice == 1 else proposal(report))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("address", type=lambda s: int(s, 0), help="Unslid virtual address")
    parser.add_argument("--arch", choices=("arm64", "arm64e"))
    parser.add_argument(
        "--caller",
        type=lambda s: int(s, 0),
        help="Direct BL into the selected function",
    )
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--annotations", type=Path, help="Save a comment proposal for review")
    args = parser.parse_args()
    try:
        check_outputs(args.binary, args.out_json, args.annotations)
        report = explain(args.binary, args.address, args.arch, caller=args.caller)
        if args.out_json:
            write_json(args.out_json, report)
        if args.annotations:
            write_json(args.annotations, proposal(report))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(describe(report))
    print("\n".join(show_steps(flow_steps(report["flow"]))))


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, TypeError, RuntimeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    main()

"""Static Apple Silicon MH_OBJECT inventory. All citations use slice file offsets."""

import hashlib
import json
import struct
from pathlib import Path

from hopper_explain_call import (
    MACH64,
    CONTRACT_FIELDS,
    analysis_contract,
    SCHEMA_VERSION,
    VERSION,
    mach_commands,
    slice_ranges,
)

FORMAT = "Mach-O object"
MAX_SLICE_BYTES = 64 << 20
MAX_COMMANDS = MAX_RELOCATIONS = MAX_SYMBOLS = 4096
MAX_COMMAND_BYTES = 16 << 20
MAX_REPORT_BYTES = 2 << 20
RELOCATIONS = (
    "UNSIGNED",
    "SUBTRACTOR",
    "BRANCH26",
    "PAGE21",
    "PAGEOFF12",
    "GOT_LOAD_PAGE21",
    "GOT_LOAD_PAGEOFF12",
    "POINTER_TO_GOT",
    "TLVP_LOAD_PAGE21",
    "TLVP_LOAD_PAGEOFF12",
    "ADDEND",
    "AUTHENTICATED_POINTER",
)


def identities(path):
    """Return no objects for a linked Mach-O. Leave linked image checks to select_image."""
    objects = {}
    linked = False
    with Path(path).open("rb") as f:
        for start, size, expected in slice_ranges(f):
            f.seek(start)
            prefix = f.read(32)
            if len(prefix) != 32 or prefix[:4] != MACH64:
                raise ValueError("Invalid Mach-O header")
            cpu, subtype, kind = struct.unpack_from("<III", prefix, 4)
            if expected and (cpu, subtype) != expected:
                raise ValueError("Slice disagrees with universal binary table")
            if cpu != 0x0100000C:
                continue
            if kind != 1:
                linked = True
                continue
            arch = "arm64e" if subtype & 0xFFFFFF == 2 else "arm64"
            if arch in objects or size > MAX_SLICE_BYTES:
                raise ValueError("Expected one object per architecture, up to 64 MiB per slice")
            f.seek(start)
            raw = f.read(size)
            if len(raw) != size:
                raise ValueError("Truncated object")
            objects[arch] = {
                "format": FORMAT,
                "architecture": arch,
                "cpu_type": cpu,
                "cpu_subtype": subtype,
                "uuid": None,
                "slice_size": size,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "slice_offset": start,
                "preferred_base": "0x0",
                "image_base": "0x0",
            }
    if objects and linked:
        raise ValueError("Mixed linked and relocatable slices")
    return objects


def inventory(path, image):
    size = image["slice_size"]
    with Path(path).open("rb") as f:
        f.seek(image["slice_offset"])
        raw = f.read(size)
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != image["sha256"]:
        raise ValueError("Object changed during import")

    def block(offset, length):
        if offset < 0 or offset + length > size:
            raise ValueError("Object table or section outside the slice")
        return raw[offset : offset + length]

    def proof(offset, width, text):
        return {"address": hex(offset), "bytes": block(offset, width).hex(), "instruction": text}

    def name(data):
        return data.split(b"\0", 1)[0].decode("utf-8", "replace")

    count, span = struct.unpack_from("<II", raw, 16)
    if count > MAX_COMMANDS or span > MAX_COMMAND_BYTES:
        raise ValueError("Too many object load commands")
    sections = []
    tab = None
    data_end = 0
    cursor = 32
    for cmd, data in mach_commands(block(0, 32 + span)):
        start = cursor
        cursor += len(data)
        if cmd == 2:
            if len(data) != 24 or tab is not None:
                raise ValueError("Invalid symbol table")
            tab = struct.unpack_from("<4I", data, 8)
        if cmd != 0x19:
            continue
        if len(data) < 72 or sections:
            raise ValueError("Expected one object segment")
        nsect = struct.unpack_from("<I", data, 64)[0]
        if len(data) != 72 + 80 * nsect or not 1 <= nsect <= 255:
            raise ValueError("Invalid section count")
        for index in range(nsect):
            fields = struct.unpack_from("<16s16sQQ8I", data, 72 + index * 80)
            sect, seg, addr, length, offset, _, rel, nrel, flags = fields[:9]
            label = name(seg) + "," + name(sect)
            zero = flags & 0xFF in (1, 0xC, 0x12)
            if nrel > MAX_RELOCATIONS or (nrel and (zero or rel < 32 + span)):
                raise ValueError("Invalid relocation table")
            block(rel, 8 * nrel)
            section = {
                "name": label,
                "start": addr,
                "size": length,
                "offset": offset,
                "relocations": nrel,
                "reloff": rel,
                "zero_fill": zero,
            }
            if length and not zero:
                if offset < 32 + span or offset < data_end:
                    raise ValueError("Invalid or overlapping section data")
                payload = block(offset, length)
                data_end = offset + length
                section["sha256"] = hashlib.sha256(payload).hexdigest()
            # A zero-fill section has no payload to cite. Cite the section header
            # for every section, keeping relocation sites and metadata distinct.
            note = "zero fill" if zero else f"file +{offset:#x}"
            section.update(proof(start + 72 + 80 * index, 16, f"{label} · {length} bytes · {note}"))
            sections.append(section)
    if not sections or sum(s["relocations"] for s in sections) > MAX_RELOCATIONS:
        raise ValueError("Expected sections and at most 4096 relocations")

    symbols = []
    if tab:
        symoff, nsyms, stroff, strlen = tab
        if nsyms > MAX_SYMBOLS or symoff < 32 + span or stroff < symoff + 16 * nsyms:
            raise ValueError("Invalid symbol table or more than 4096 symbols")
        strings = block(stroff, strlen)
        entries = struct.iter_unpack("<IBBHQ", block(symoff, nsyms * 16))
        for i, (strx, kind, sect, _, value) in enumerate(entries):
            end = strings.find(b"\0", strx, strx + 1025)
            if end < 0 or sect > len(sections):
                raise ValueError("Invalid or oversized object symbol")
            label = name(strings[strx:end]) or f"symbol #{i}"
            if kind & 0xE0:
                location = "debug"
            elif kind & 0xE == 0xE:
                if not sect:
                    raise ValueError("Missing symbol section")
                section = sections[sect - 1]
                delta = value - section["start"]
                if not 0 <= delta <= section["size"]:
                    raise ValueError("Symbol outside its section")
                location = f"{section['name']}+{delta:#x}"
            elif kind & 0xE == 0:
                location = "common" if value else "undefined"
            else:
                location = f"symbol type {kind:#x}"
            symbols.append(
                {
                    "name": label,
                    "location": location,
                    "external": bool(kind & 1),
                    **proof(symoff + i * 16, 16, f"{label} · {location}"),
                }
            )

    relocs = []
    for s in sections:
        for i in range(s["relocations"]):
            address, bits = struct.unpack_from("<II", raw, s["reloff"] + 8 * i)
            ref, typ = bits & 0xFFFFFF, bits >> 28
            width = 1 << ((bits >> 25) & 3)
            if address + width > s["size"] or typ >= len(RELOCATIONS):
                raise ValueError("Invalid object relocation")
            if typ == 10:
                target = str(ref - (1 << 24) if ref & 0x800000 else ref)
                binding = "addend"
            elif bits & 0x08000000:
                if ref >= len(symbols):
                    raise ValueError("Invalid symbol reference")
                target, binding = symbols[ref]["name"], symbols[ref]["location"]
            else:
                if ref > len(sections):
                    raise ValueError("Invalid section reference")
                target, binding = sections[ref - 1]["name"] if ref else "absolute", "local"
            source = f"{s['name']}+{address:#x}"
            kind = RELOCATIONS[typ]
            offset = s["offset"] + address
            mnemonic = ""
            if typ == 2 and width == 4:
                opcode = int.from_bytes(block(offset, 4), "little") >> 26
                mnemonic = {0b100101: "bl ", 0b000101: "b "}.get(opcode, "")
            text = f"{source} · {mnemonic}{target} · {kind} ({binding})"
            relocs.append(
                {
                    "source": source,
                    "type": kind,
                    "target": target,
                    "binding": binding,
                    "pc_relative": bool(bits & 0x01000000),
                    **proof(offset, width, text),
                }
            )
    relocs.sort(key=lambda r: r["type"] != "BRANCH26")
    first = (relocs or symbols or sections)[0]
    report = {
        "tool": "hopper_object.py",
        "kind": "object",
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        **analysis_contract("hopper.object", {
            "slice_bytes": MAX_SLICE_BYTES, "commands": MAX_COMMANDS, "command_bytes": MAX_COMMAND_BYTES,
            "relocations": MAX_RELOCATIONS, "symbols": MAX_SYMBOLS, "report_bytes": MAX_REPORT_BYTES,
        }),
        "image": image,
        "analysis_state": "offline",
        "site": first["address"],
        "bytes": first["bytes"],
        "summary": f"{len(sections)} sections · {len(symbols)} symbols · {len(relocs)} relocations",
        "warnings": [
            "Offsets are relative to the object slice. Final addresses and external targets require linking."
        ],
        "relocations": relocs,
        "symbols": symbols,
        "sections": sections,
    }
    if len(json.dumps(report, indent=2)) >= MAX_REPORT_BYTES:
        raise ValueError("Object inventory exceeds 2 MiB")
    return report


def verify(path, report):
    image = report["image"]
    current = identities(path).get(image["architecture"])
    if not current or current["sha256"] != image["sha256"]:
        raise ValueError("Stale object. Select the original slice.")
    fresh = inventory(path, current)
    # A thin copy of a universal slice has the same slice-relative evidence.
    fresh["image"]["slice_offset"] = image["slice_offset"]
    fresh["version"] = report["version"]
    if CONTRACT_FIELDS.isdisjoint(report):
        for key in CONTRACT_FIELDS:
            fresh.pop(key)
    if fresh != report:
        raise ValueError("Object inventory changed")

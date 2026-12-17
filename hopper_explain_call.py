"""Explain one Apple silicon call from Hopper or a Mach-O file."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, TextIO

# Shared image identity (edit in _apple.py, then run tools/sync_hopper.py).
VERSION = "1.7.0"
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
            and int(fields[2], 16) in (ref, slot)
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


def explain(path, address, arch=None, document=None):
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
        if direct:
            target = branch_target(site, word)
            result["target"] = text.display(target)
            target_section = text.location(target)[0]
            if target_section in STUB_SECTIONS:
                try:
                    explain_stub(path, text, target, target_section, result)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    result["warnings"].append(f"Stub analysis incomplete: {error}")
            elif target_section != "__text":
                result["warnings"].append("Destination outside known code and import sections")
            elif document is not None:
                result["target_name"] = document.getNameAtAddress(target + text.slide)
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
        lines.append("Indirect call. The destination register is unresolved.")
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
    return "\n".join(lines)


def check_outputs(binary, *paths):
    resolved = [Path(p).resolve() for p in (binary, *paths) if p]
    if len(set(resolved)) != len(resolved):
        raise ValueError("Use separate paths for the input, report and annotation proposal")


def run_in_hopper():
    document = Document.getCurrentDocument()
    if document is None:
        raise ValueError("Open a Mach-O document first")
    path = Path(document.getExecutableFilePath())
    report = explain(path, document.getCurrentAddress(), document=document)
    message = describe(report)
    document.log(message)
    buttons = ["Close", "Save report…"]
    if report["target"] and not report["warnings"] and report["analysis_state"] == "ready":
        buttons.append("Save comment proposal…")
    if report.get("candidates"):
        buttons.append("Go to method…")
    choice = Document.message(message[:1800], buttons)
    if choice is None or not 0 < choice < len(buttons):
        return
    if buttons[choice] == "Go to method…":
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
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--annotations", type=Path, help="Save a comment proposal for review")
    args = parser.parse_args()
    try:
        check_outputs(args.binary, args.out_json, args.annotations)
        report = explain(args.binary, args.address, args.arch)
        if args.out_json:
            write_json(args.out_json, report)
        if args.annotations:
            write_json(args.annotations, proposal(report))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(describe(report))


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, TypeError, RuntimeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    main()

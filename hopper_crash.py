"""Explain an Apple crash report against one selected Apple Silicon binary.

A report keeps three kinds of evidence apart. `recorded` is what macOS wrote in the
crash report. `confirmed` cites bytes in the selected binary. `unchecked` lists frames
in other images, where this toolkit has no bytes to cite.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import stat
import sys
import uuid
from bisect import bisect_right
from pathlib import Path

from hopper_explain_call import (
    CONTRACT_FIELDS,
    analysis_contract,
    SCHEMA_VERSION,
    STUB_SECTIONS,
    VERSION,
    AnalysisContext,
    branch_mnemonic,
    branch_target,
    check_outputs,
    function_starts,
    indirect_call,
    memory_access,
    select_image,
    write_json,
)

MAX_BYTES = 8 << 20
MAX_THREADS = 1024
MAX_FRAMES = 1024
MAX_IMAGES = 8192
MAX_MESSAGES = 16

# A thread that stopped here was ended on purpose. The problem started earlier.
STOPS = {
    "+[NSApplication _crashOnException:]",
    "__abort_with_payload",
    "__assert_rtn",
    "__pthread_kill",
    "__terminate",
    "_objc_terminate()",
    "abort",
    "abort_with_payload",
    "abort_with_reason",
    "pthread_kill",
}
SWIFT_STOPS = ("_assertionFailure(", "_fatalErrorMessage(", "$ss17_assertionFailure")
# Frames that raise an exception for their caller.
THROWS = {
    "+[NSException raise:format:]",
    "+[NSException raise:format:arguments:]",
    "-[NSException raise]",
    "__cxa_throw",
    "__exceptionPreprocess",
    "objc_exception_throw",
}
PATH = re.compile(r"(?<![\w.…])~?(?:/[^/\s\"'<>:,;()\[\]][^/\n\"'<>:,;()\[\]]*)+/?")


# Reading the crash report. Every value below comes from an untrusted file.
def number(value, limit=1 << 64):
    if type(value) is not int or not 0 <= value < limit:
        raise ValueError("Invalid number in the crash report")
    return value


def table(value, limit, name):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"Expected at most {limit} {name} in the crash report")
    return value


def record(value, name):
    if not isinstance(value, dict):
        raise ValueError(f"Invalid {name} in the crash report")  # noqa: TRY004 - malformed JSON
    return value


def words(value, limit=512):
    """One printable line. Control and direction characters could disguise text."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Invalid text in the crash report")  # noqa: TRY004 - malformed JSON
    def shorten(match):
        parts = match[0].strip("/").split("/")
        if len(parts) == 1:
            return match[0]
        # The second component names a person or a disk.
        if len(parts) == 2 and parts[0] in ("Users", "home", "Volumes"):
            return "…"
        return "…/" + parts[-1]

    # Free text can also occur in thread labels, symbols and register descriptions.
    # This heuristic cannot identify every path or other sensitive value.
    value = PATH.sub(shorten, value[: 8 << 10])
    line = " ".join("".join(c if c.isprintable() else " " for c in value[: limit * 4]).split())
    return (line if len(line) <= limit else line[: limit - 1] + "…") or None


def message(value):
    return words(value, 1024)


def split(raw):
    """Return the header and body of an .ips file or of pasted report text."""
    if len(raw) > MAX_BYTES:
        raise ValueError("The crash report exceeds 8 MiB")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Expected a crash report in UTF-8") from None
    full = list(re.finditer(r"(?m)^[ \t]*Full Report[ \t]*\r?$", text))
    if full:
        # Hardware details can follow the pasted JSON. They are never read.
        text = re.sub(r"\A[\s-]*", "", text[full[-1].end() :])
    elif re.search(r"(?m)^[ \t]*(Translated Report|Process:)", text[:4096]):
        raise ValueError("Paste the complete text, including the Full Report section")
    text = text.lstrip("\ufeff \t\r\n")
    if not text.startswith("{"):
        raise ValueError("Expected an Apple crash report (.ips)")
    decoder = json.JSONDecoder()
    try:
        header, end = decoder.raw_decode(text)
        while end < len(text) and text[end].isspace():
            end += 1
        body, _ = decoder.raw_decode(text, end)
    except (ValueError, RecursionError):
        raise ValueError("Expected a JSON header followed by a JSON report") from None
    header, body = record(header, "header"), record(body, "body")
    if str(header.get("bug_type")) != "309" or str(body.get("bug_type", "309")) != "309":
        raise ValueError("Expected a crash report (bug type 309)")
    return header, body


def read_images(body):
    cache = record(body.get("sharedCache") or {}, "shared cache")
    start = number(cache.get("base", 0))
    end = start + number(cache.get("size", 0))
    main = body.get("procPath"), body.get("procName")
    images = []
    for item in table(body.get("usedImages"), MAX_IMAGES, "images"):
        item = record(item, "image")
        base = number(item.get("base", 0))
        path = item.get("path") or ""
        words(path)
        name = item.get("name")
        try:
            build = uuid.UUID(item["uuid"]) if item.get("uuid") else None
        except (ValueError, AttributeError, TypeError):
            raise ValueError("Invalid image UUID in the crash report") from None
        images.append(
            {
                "name": (words(name, 256) or "unknown image").rpartition("/")[2],
                "uuid": str(build).upper() if build and build.int else None,
                "arch": words(item.get("arch"), 32),
                "base": base,
                "size": number(item.get("size", 0)),
                "main": bool(name) and (path == main[0] or name == main[1]),
                "system": start <= base < end
                or path.startswith(("/usr/lib/", "/System/Library/")),
            }
        )
    return images, (start, end)


def make_frame(index, image, runtime, offset, symbol, symbol_offset, exact):
    symbol = words(symbol)
    if symbol is not None:
        symbol_offset = number(symbol_offset or 0)
    return {
        "index": index,
        "image": image["name"],
        "uuid": image["uuid"],
        "system": image["system"],
        "runtime": hex(number(runtime)),
        "offset": None if offset is None else hex(offset),
        "symbol": symbol,
        "symbol_offset": None if symbol is None else symbol_offset,
        "exact": exact,
    }


def code(value):
    """Exception and termination codes are 64-bit values, signed or unsigned."""
    if type(value) is not int or not -(1 << 63) <= value < 1 << 64:
        raise ValueError("Invalid code in the crash report")
    return hex(value % (1 << 64))


def read_frames(rows, images, thread):
    """Only the top frame of a thread holds the PC. Other frames hold return addresses."""
    frames = []
    exact = thread
    for i, row in enumerate(table(rows, MAX_FRAMES, "frames per backtrace")):
        row = record(row, "frame")
        image = images[number(row.get("imageIndex"), len(images))]
        offset = number(row.get("imageOffset"))
        frame = make_frame(
            i,
            image,
            image["base"] + offset,
            offset,
            row.get("symbol"),
            row.get("symbolLocation"),
            exact,
        )
        if row.get("sourceFile") is not None:
            name = (words(row["sourceFile"], 1024) or "").rpartition("/")[2]
            line = number(row.get("sourceLine", 0), 1 << 32)
            frame["file"] = f"{name}:{line}"
        frames.append(frame)
        # An inlined frame shares the address of the frame that contains it. A signal
        # handler interrupts its caller at an exact PC as well.
        inlined = exact and row.get("inline") is True
        exact = thread and (inlined or frame["symbol"] == "_sigtramp")
    return frames


def read_backtrace_text(text, images, cache):
    """Read an application-specific backtrace. It holds runtime addresses as text."""
    if not isinstance(text, str):
        raise ValueError("Invalid backtrace text in the crash report")  # noqa: TRY004
    frames = []
    for line in table(text.splitlines(), MAX_FRAMES, "frames per backtrace"):
        # "3   Shop   0x0000000104000210 main + 4". Split first, so a long line stays cheap.
        parts = line.split()
        if not parts:
            continue
        i = next((i for i, p in enumerate(parts) if re.fullmatch("0x[0-9a-fA-F]{1,16}", p)), 0)
        if i < 2 or len(parts) < i + 4 or parts[-2] != "+" or not re.fullmatch("[0-9]{1,19}", parts[-1]):
            raise ValueError("Unreadable backtrace text in the crash report")
        name, symbol = " ".join(parts[1:i]), " ".join(parts[i + 1 : -2])
        runtime, delta = int(parts[i], 16), int(parts[-1])
        image = next((i for i in images if i["base"] <= runtime < i["base"] + i["size"]), None)
        offset = None
        if image:
            offset = runtime - image["base"]
        else:
            image = {
                "name": words(name, 256).rpartition("/")[2],
                "uuid": None,
                "system": cache[0] <= runtime < cache[1],
            }
        if symbol == "0x0" or symbol == name or symbol == image["name"] and delta == offset:
            symbol = None  # The image name stands in for a missing symbol.
        frames.append(make_frame(len(frames), image, runtime, offset, symbol, delta, False))
    return frames


def read_registers(state):
    state = record(state or {}, "thread state")
    if state.get("flavor") != "ARM_THREAD_STATE64":
        return []
    items = [(f"x{i}", v) for i, v in enumerate(table(state.get("x"), 29, "registers"))]
    names = ("fp", "lr", "sp", "pc", "cpsr", "far", "esr")
    items.extend((name, state[name]) for name in names if name in state)
    registers = []
    for name, item in items:
        item = record(item, "register")
        row = {"name": name, "value": hex(number(item.get("value")))}
        if item.get("symbol") is not None:
            row["symbol"] = f"{words(item['symbol'])} + {number(item.get('symbolLocation', 0))}"
        for key, label in (("objc-selector", "selector"), ("description", "meaning")):
            if item.get(key) is not None:
                row[label] = words(item[key])
        registers.append(row)
    return registers


def read_bytes_at_pc(stream):
    """Four bytes of code that macOS read from memory at the crash."""
    encoded = record(stream or {}, "instruction bytes").get("atPC")
    if encoded is None:
        return None
    if not isinstance(encoded, str) or len(encoded) > 4096:
        raise ValueError("Invalid instruction bytes in the crash report")
    data = base64.b64decode(encoded, validate=True)
    return data[:4].hex() if len(data) >= 4 else None


def read_exception(body):
    item = record(body.get("exception") or {}, "exception")
    end = record(body.get("termination") or {}, "termination")
    reasons = table(end.get("reasons"), MAX_MESSAGES, "termination reasons")
    return {
        "exception": {
            "type": words(item.get("type"), 64) or "Unknown exception",
            "signal": words(item.get("signal"), 64),
            "subtype": message(item.get("subtype")),
            "codes": [code(c) for c in table(item.get("rawCodes"), 8, "exception codes")],
        },
        "termination": {
            "namespace": words(end.get("namespace"), 64),
            "code": None if end.get("code") is None else code(end["code"]),
            "indicator": message(end.get("indicator")),
            "reasons": [text for text in map(message, reasons) if text],
        },
    }


def parse(raw):
    """Keep the facts used for an explanation. Retained text can identify people.

    The crash reporter key, incident and boot session IDs, user ID, process IDs, times,
    hardware, parent and responsible process fields are omitted. Review before sharing.
    """
    header, body = split(raw)
    images, cache = read_images(body)
    threads = [record(t, "thread") for t in table(body.get("threads"), MAX_THREADS, "threads")]
    for thread in threads:
        table(thread.get("frames"), MAX_FRAMES, "frames per backtrace")
    marked = [i for i, thread in enumerate(threads) if thread.get("triggered") is True]
    index = body.get("faultingThread", marked[0] if len(marked) == 1 else None)
    if not threads or index is None:
        raise ValueError("The crash report does not identify a crashed thread")
    index = number(index, len(threads))
    if marked and marked != [index]:
        raise ValueError("The crash report names two different crashed threads")
    thread = threads[index]

    messages = []
    for name, texts in record(body.get("asi") or {}, "application information").items():
        for text in table(texts, MAX_MESSAGES, "messages"):
            if message(text):
                source = (words(name, 256) or "unknown image").rpartition("/")[2]
                messages.append({"image": source, "text": message(text)})
    if len(messages) > MAX_MESSAGES:
        raise ValueError("Too many messages in the crash report")

    problems = []
    backtrace = None
    texts = table(body.get("asiBacktraces"), MAX_MESSAGES, "application backtraces")
    if body.get("lastExceptionBacktrace"):
        backtrace = {
            "from": "lastExceptionBacktrace",
            "frames": read_frames(body["lastExceptionBacktrace"], images, False),
        }
    elif texts:
        try:
            frames = read_backtrace_text(texts[0], images, cache)
            backtrace = {"from": "asiBacktraces", "frames": frames}
        except ValueError as error:
            problems.append(str(error) + ". It was left out.")
        if len(texts) > 1:
            problems.append(f"{len(texts) - 1} more application backtraces were left out.")

    system = record(body.get("osVersion") or {}, "system version")
    return {
        "process": (words(body.get("procName"), 256) or "unknown process").rpartition("/")[2],
        "app_version": words(header.get("app_version"), 64),
        "app_build": words(header.get("build_version"), 64),
        "os": words(system.get("train"), 64),
        "os_build": words(system.get("build"), 64),
        **read_exception(body),
        "messages": messages,
        "thread": {
            "index": index,
            "name": words(thread.get("name"), 128),
            "queue": words(thread.get("queue"), 128),
        },
        "exception_backtrace": backtrace,
        "frames": read_frames(thread.get("frames"), images, True),
        "registers": read_registers(thread.get("threadState")),
        "bytes_at_pc": read_bytes_at_pc(body.get("instructionByteStream")),
        "problems": problems,
        "images": images,
    }


# Matching the selected binary.
def slices(path):
    found = []
    for arch in ("arm64", "arm64e"):
        try:
            found.append(select_image(path, arch)[0])
        except ValueError as error:
            if not str(error).startswith("Expected one matching"):
                raise
    if not found:
        raise ValueError("Select a linked arm64 or arm64e binary")
    return found


def match(images, candidates):
    """Only the build UUID and architecture select a slice. Names never do."""
    for image in candidates:
        for loaded in images:
            if (loaded["uuid"], loaded["arch"]) == (image["uuid"], image["architecture"]):
                return image, loaded
    main = next((i for i in images if i["main"]), {})
    same_arch = (i for i in candidates if i["architecture"] == main.get("arch"))
    return next(same_arch, candidates[0]), None


def instruction(ctx, pc, word):
    """Name the few instructions this report draws on. Others stay a plain word."""
    if word >> 26 in (5, 37):
        return ("bl " if word >> 26 == 37 else "b ") + ctx.text.display(branch_target(pc, word))
    if indirect_call(word):
        return f"{indirect_call(word)} x{word >> 5 & 31}"
    if word & 0xFFE0001F == 0xD4200000:
        return f"brk #{word >> 5 & 0xFFFF:#x}"
    access = memory_access(word)
    if access:
        op, base, offset, width, _ = access
        return f"{op} {width} bytes per register at [{'sp' if base == 31 else f'x{base}'}, {offset:+}]"
    return branch_mnemonic(word) or f"instruction word {word:#010x}"


def check_frames(path, image, loaded, backtraces):
    """Cite the PC of an exact frame, and the call before every return address."""
    confirmed = {}
    unchecked = {}
    with AnalysisContext(path, image["architecture"]) as ctx:
        if ctx.image != image:
            raise ValueError("The binary changed during analysis")
        try:
            starts = function_starts(ctx.text, ctx.header)
        except ValueError:
            starts = []
        for name, frames in backtraces:
            for frame in frames:
                where = {"backtrace": name, "frame": frame["index"]}
                reason = "No bytes to cite. The code is in the dyld shared cache."
                if not frame["system"]:
                    reason = "Not in the selected binary."
                    if frame["uuid"] is None:
                        reason = "Not in an image that the crash report identifies."
                if loaded and frame["uuid"] == loaded["uuid"]:
                    pc = int(image["preferred_base"], 16) + int(frame["offset"], 16)
                    pc -= 0 if frame["exact"] else 4
                    section, _, room = ctx.text.location(pc)
                    code = section and (section.startswith("__text") or section in STUB_SECTIONS)
                    if code and pc % 4 == 0 and room >= 4:
                        data = ctx.text.read(pc, 4)
                        word = int.from_bytes(data, "little")
                        call = word >> 26 == 37 or indirect_call(word)
                        role = "pc" if frame["exact"] else "call" if call else "not a call"
                        i = bisect_right(starts, pc)
                        row = {
                            "address": hex(pc),
                            "bytes": data.hex(),
                            "instruction": instruction(ctx, pc, word),
                            "role": role,
                            "function": hex(starts[i - 1]) if i else None,
                            "frames": [],
                        }
                        confirmed.setdefault((pc, role), row)["frames"].append(where)
                        continue
                    reason = "No instruction at this offset in the selected binary."
                key = frame["image"], reason
                row = {"image": key[0], "reason": reason, "frames": []}
                unchecked.setdefault(key, row)["frames"].append(where)
    return list(confirmed.values()), list(unchecked.values())


# Explaining what the report supports.
def step(row):
    return {key: row[key] for key in ("address", "bytes", "instruction")}


def stopped_on_purpose(frame):
    name = frame["symbol"] or ""
    return frame["system"] and (name in STOPS or name.startswith(SWIFT_STOPS))


def stopped_by_exception(recorded):
    frames = recorded["frames"]
    return bool(frames) and frames[0]["symbol"] == "+[NSApplication _crashOnException:]"


def throwing_frames(backtrace):
    """The frames below the ones that raise the exception, or none without a throw."""
    frames = backtrace["frames"] if backtrace else []
    start = next((i for i, f in enumerate(frames) if f["symbol"] in THROWS), None)
    if start is None:
        return frames if backtrace and backtrace["from"] == "lastExceptionBacktrace" else []
    while start < len(frames) and frames[start]["symbol"] in THROWS:
        start += 1
    return frames[start:]


def after_call(frame):
    """A call can end a function. Its return address is then the start of the next one."""
    return not frame["exact"] and frame["symbol"] and not frame["symbol_offset"]


class Names:
    """Label frames without repeating a name that belongs to the next function."""

    def __init__(self, frames):
        # The crashed thread is symbolicated from the call, so its name is the caller.
        self.known = {f["runtime"]: self.plain(f) for f in frames if f["symbol_offset"]}

    @staticmethod
    def plain(frame):
        if frame["symbol"]:
            return f"{frame['symbol']} + {frame['symbol_offset']}"
        return f"{frame['image']} + {frame['offset'] or frame['runtime']}"

    def __call__(self, frame):
        if after_call(frame):
            return self.known.get(frame["runtime"], f"the function before {frame['symbol']}")
        return self.plain(frame)


def fault_findings(recorded, row):
    """Relate the recorded registers and fault address to the instruction at the PC."""
    codes = recorded["exception"]["codes"]
    if recorded["exception"]["type"] != "EXC_BAD_ACCESS" or len(codes) < 2:
        return
    registers = {r["name"]: int(r["value"], 16) for r in recorded["registers"]}
    word = int.from_bytes(bytes.fromhex(row["bytes"]), "little")
    access = memory_access(word)
    if not access:
        return
    _, base, offset, width, used = access
    name = {29: "fp", 30: "lr", 31: "sp"}.get(base, f"x{base}")
    if name not in registers:
        return
    fault = int(codes[1], 16)
    reached = (registers[name] + offset) % (1 << 64)
    if not reached <= fault < reached + width * len(used):
        yield (
            "unknown",
            f"The recorded {name} = {registers[name]:#x} does not lead to the recorded address "
            f"{fault:#x} through this instruction.",
        )
        return
    yield (
        "inferred",
        f"The recorded {name} = {registers[name]:#x} plus {offset} gives {reached:#x}, "
        f"which matches the recorded address {fault:#x}.",
    )
    if registers[name] == 0:
        yield (
            "candidate",
            f"{name} may hold a null pointer. The report does not show where its value came from.",
        )


def place(frame, names, backtrace):
    image = f" in {frame['image']}" if frame["symbol"] else ", which has no symbol"
    return f"{names(frame)}{image} ({backtrace} frame {frame['index']})"


def at_pc(confirmed):
    """The cited instruction where the crashed thread stopped, if it is in the binary."""
    top = {"backtrace": "thread", "frame": 0}
    return next((row for row in confirmed if top in row["frames"]), None)


def interrupted_frame(frames):
    """The frame a signal handler interrupted. It holds an exact PC, like the top frame."""
    pairs = zip(frames, frames[1:])
    return next((after for handler, after in pairs if handler["symbol"] == "_sigtramp"), None)


def leading_frame(recorded, loaded):
    """Choose the frame to read first. A deliberate stop is never the place to start."""
    frames = recorded["frames"]
    thrown = throwing_frames(recorded["exception_backtrace"])
    interrupted = interrupted_frame(frames)
    if thrown:
        frames = thrown
    elif interrupted and stopped_on_purpose(frames[0]):
        frames = frames[interrupted["index"] :]
    # Prefer the selected binary, then any image that is not part of macOS.
    selected = (f for f in frames if loaded and f["uuid"] == loaded["uuid"])
    others = (f for f in frames if f["uuid"] and not f["system"])
    return "exception" if thrown else "thread", next(selected, None) or next(others, None)


def explain_frames(recorded, name, lead, confirmed):
    """State what the report supports, the most useful frames first."""
    frames = recorded["frames"]
    names = Names(frames)
    thrown = throwing_frames(recorded["exception_backtrace"])
    interrupted = interrupted_frame(frames)
    top = frames[0] if frames else None
    stopped = top is not None and stopped_on_purpose(top)
    findings = []

    def add(status, text, *rows):
        findings.append({"text": text, "status": status, "evidence": [step(r) for r in rows]})

    if thrown:
        add("recorded", "Exception thrown from " + place(thrown[0], names, name) + ".")
        if lead and lead is not thrown[0]:
            add("recorded", "It was reached from " + place(lead, names, name) + ".")
    else:
        if top and not stopped:
            add("recorded", "The thread stopped at " + place(top, names, name) + ".")
        if interrupted:
            add("recorded", f"A signal handler interrupted {place(interrupted, names, name)}.")
        if lead and lead is not top and lead is not interrupted:
            point = "The stop" if stopped else "That point"
            add("recorded", f"{point} was reached from {place(lead, names, name)}.")
    for row in confirmed[:6]:
        cited = ", ".join(f"{f['backtrace']} frame {f['frame']}" for f in row["frames"][:4])
        role = {
            "pc": "is the instruction at the recorded PC",
            "call": "is the call before the return address",
            "not a call": "comes before the return address and is not a call",
        }[row["role"]]
        start = f" The function starts at {row['function']}." if row["function"] else ""
        add("confirmed", f"{row['address']} {row['instruction']} {role} ({cited}).{start}", row)
    if stopped:
        reason = "The exception was thrown earlier." if thrown else "The problem started earlier."
        add(
            "inferred",
            f"The process was stopped on purpose in {top['symbol']}. {reason} "
            "This instruction does not show the cause.",
        )
    if top and top["uuid"] is None and recorded["exception"]["codes"][1:2] == [top["runtime"]]:
        add(
            "inferred",
            f"The process tried to run code at {top['runtime']}, outside every listed image. "
            "The call before the next frame may have used a bad function pointer.",
        )
    pc = at_pc(confirmed)
    if pc:
        for status, text in fault_findings(recorded, pc):
            add(status, text, pc)
        if pc["instruction"].startswith("brk"):
            add(
                "candidate",
                "Compilers place brk where a check failed, such as an unexpected nil, an "
                "overflow or an index out of range. The report does not say which check.",
                pc,
            )
    return findings


def describe_exception(recorded):
    item = recorded["exception"]
    parts = [item["type"], item["signal"], item["subtype"]]
    if item["codes"]:
        parts.append("codes " + " ".join(item["codes"]))
    yield "Exception: " + ", ".join(p for p in parts if p) + "."
    end = recorded["termination"]
    reason = [end["namespace"], end["code"], end["indicator"], *end["reasons"]]
    if any(reason):
        yield "Termination: " + ", ".join(p for p in reason if p) + "."
    for row in recorded["messages"]:
        yield f"Message from {row['image']}: {row['text']}"


def limits(recorded, image, loaded, confirmed, unchecked):
    if not loaded:
        main = next((i for i in recorded["images"] if i["main"]), None)
        ran = f" The process ran {main['name']} {main['arch']} {main['uuid']}." if main else ""
        yield (
            f"Different build. The selected {image['architecture']} slice has UUID "
            f"{image['uuid']}, which the crash report does not list.{ran} No addresses were mapped."
        )
    elif not confirmed:
        yield "No frame in these backtraces is in the selected binary."
    yield from recorded["problems"]
    if any(row["role"] == "not a call" for row in confirmed):
        yield "The instruction before a return address is not a call. That frame may be wrong."
    pc = at_pc(confirmed)
    if pc and recorded["bytes_at_pc"] not in (None, pc["bytes"]):
        yield (
            f"macOS recorded bytes {recorded['bytes_at_pc']} at the PC. The binary has "
            f"{pc['bytes']}. The code in memory was different."
        )
    backtrace = recorded["exception_backtrace"]
    if stopped_by_exception(recorded) and not throwing_frames(backtrace):
        yield "The crash report has no exception backtrace. It does not show where the throw was."
    shifted = [f for f in backtrace["frames"] if after_call(f)] if backtrace else []
    for frame in shifted[:4]:
        yield (
            f"Exception frame {frame['index']} is recorded as {frame['symbol']} + 0. A return "
            "address at the start of a function belongs to the function before it."
        )
    cache = [r for r in unchecked if "shared cache" in r["reason"]]
    if cache:
        count = sum(len(r["frames"]) for r in cache)
        names = ", ".join(sorted({r["image"] for r in cache})[:8])
        subject = "1 frame is" if count == 1 else f"{count} frames are"
        yield (
            f"{subject} in system libraries ({names}). Their code is in the dyld shared cache, "
            "so there are no bytes to cite."
        )
    others = sorted({r["image"] for r in unchecked if r["reason"].startswith("Not in the")})
    if others and loaded:
        yield f"Frames in {', '.join(others[:8])} need their own binary to be checked."
    yield "Recorded facts come from the crash report. The binary cannot confirm them."
    yield "The backtraces show where the process was. They do not prove the cause."


def build(recorded, source, path, sha256=None):
    candidates = [i for i in slices(path) if sha256 in (None, i["sha256"])]
    if not candidates:
        raise ValueError("Stale image. Select the original build and slice.")
    image, loaded = match(recorded["images"], candidates)
    backtrace = recorded["exception_backtrace"]
    groups = [("thread", recorded["frames"])]
    thrown = throwing_frames(backtrace)
    if backtrace:
        groups.insert(0 if thrown else 1, ("exception", backtrace["frames"]))
    # Other loaded images say nothing about this crash, so leave them out.
    used = {f["uuid"] for _, frames in groups for f in frames}
    images = [
        i for i in recorded["images"] if i["uuid"] and (i["uuid"] in used or i["main"] or i is loaded)
    ]
    recorded = {**recorded, "images": images}
    confirmed, unchecked = check_frames(path, image, loaded, groups)
    name, lead = leading_frame(recorded, loaded)
    if lead:
        leading = {"backtrace": name, "frame": lead["index"]}
        confirmed.sort(key=lambda row: leading not in row["frames"])
    findings = explain_frames(recorded, name, lead, confirmed)
    findings.extend(
        {"text": text, "status": "recorded", "evidence": []}
        for text in describe_exception(recorded)
    )
    said = " ".join(m["text"] for m in recorded["messages"]).casefold()
    named = "uncaught exception" in said or "crashing on exception" in said
    if (thrown or stopped_by_exception(recorded)) and not named:
        text = "The crash report does not include the name or reason of the exception."
        findings.append({"text": text, "status": "unknown", "evidence": []})
    first = confirmed[0] if confirmed else None
    names = Names(recorded["frames"])
    summary = recorded["exception"]["type"]
    if lead:
        summary += f" · {'thrown via ' if thrown else ''}{names(lead)}"
    if not loaded:
        summary = "Different build · " + summary
    return {
        "tool": "hopper_crash.py",
        "kind": "crash",
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        **analysis_contract("hopper.crash", {
            "input_bytes": MAX_BYTES, "threads": MAX_THREADS, "frames": MAX_FRAMES,
            "images": MAX_IMAGES, "messages_limit": MAX_MESSAGES,
        }),
        "image": image,
        "analysis_state": "offline",
        "build": "same" if loaded else "different",
        "site": first["address"] if first else None,
        "bytes": first["bytes"] if first else None,
        "summary": summary,
        "warnings": list(dict.fromkeys(limits(recorded, image, loaded, confirmed, unchecked))),
        "findings": findings,
        "confirmed": confirmed,
        "recorded": recorded,
        "unchecked": unchecked,
        "source": source,
    }


def explain(raw, path):
    """Explain the bytes of a crash report against the binary at path."""
    source = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
    return build(parse(raw), source, path)


def read(path):
    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Select a crash report file")
    with path.open("rb") as file:
        return file.read(MAX_BYTES + 1)


def semantic_rows(report):
    """What two crashes can share across builds. Addresses move, so leave them out."""

    def settled(text):
        return re.sub(r"\b0x[0-9a-fA-F]+\b", "<address>", text) if text else text

    recorded = report["recorded"]
    item = recorded["exception"]
    exception = {"name": item["type"], "signal": item["signal"], "subtype": settled(item["subtype"])}
    yield {"exception": exception}
    for row in recorded["messages"]:
        yield {"messages": {"name": settled(row["text"]), "image": row["image"]}}
    backtrace = recorded["exception_backtrace"]
    groups = [("exception", backtrace["frames"])] if backtrace else []
    for name, frames in [*groups, ("thread", recorded["frames"])]:
        for frame in frames:
            symbol = frame["symbol"] or "without a symbol"
            if after_call(frame):
                symbol = f"in the function before {symbol}"
            yield {"frames": {"name": symbol, "image": frame["image"], "backtrace": name}}
    for row in report["confirmed"]:
        yield {"instructions": {"name": settled(row["instruction"]), "role": row["role"]}}


def check(path, report):
    """Rebuild every claim about the binary from the saved recorded facts."""
    image = report["image"]
    try:
        fresh = build(report["recorded"], report["source"], path, image["sha256"])
    except (ValueError, OSError) as error:
        return {"status": "stale", "message": str(error)}
    # A thin copy of a universal slice holds the same evidence.
    fresh["image"]["slice_offset"] = image["slice_offset"]
    fresh["version"] = report["version"]
    if CONTRACT_FIELDS.isdisjoint(report):
        for key in CONTRACT_FIELDS:
            fresh.pop(key)
    if fresh != report:
        return {"status": "changed", "message": "The crash evidence changed"}
    if report["build"] == "different":
        return {
            "status": "different build",
            "message": "Different build. Nothing in this crash report was checked.",
        }
    count = len(report["confirmed"])
    return {
        "status": "verified",
        "message": f"Slice identity and {count} cited instructions reproduced. "
        "Facts recorded by macOS were not checked.",
    }


def verify(path, report):
    result = check(path, report)
    if result["status"] in ("stale", "changed"):
        raise ValueError(result["message"])
    return result


def describe(report):
    image = report["image"]
    lines = [
        "Explain This Crash  " + report["summary"],
        f"{report['recorded']['process']} · {image['architecture']} · {report['build']} build"
        f" · {image['uuid']}",
    ]
    lines.extend(f"{f['status']:<10} {f['text']}" for f in report["findings"])
    lines.extend(f"{'limit':<10} {text}" for text in report["warnings"])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("report", help="An .ips file, or - to read pasted report text from stdin")
    parser.add_argument("binary", type=Path, help="The Mach-O file that crashed")
    parser.add_argument("--out-json", type=Path, help="Save the explanation for a workspace")
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1) if args.report == "-" else read(args.report)
        report = explain(raw, args.binary)
        if args.out_json:
            inputs = [args.binary] if args.report == "-" else [args.binary, args.report]
            check_outputs(*inputs, args.out_json)
            write_json(args.out_json, report)
        print(describe(report))
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

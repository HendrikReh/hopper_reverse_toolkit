"""Canonical static dispatch analysis. Embedded into the standalone menu scripts."""

import re
import struct
import subprocess

from _swift_metadata import swift_metadata
from hopper_explain_call import (
    STUB_SECTIONS,
    overlaps,
    Registers,
    TraceLimit,
    branch_edges,
    branch_target,
    indirect_call,
    numeric,
    read_bindings,
    stub_addresses,
    unknown,
)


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
                    width = 1 if self.cells[cell].get("low_bit") and "stored_byte" in self.cells[cell] else 8
                    if cell[0] == key[0] and overlaps(cell[1], width, key[1], size):
                        del self.cells[cell]
                if size == 1 and source.get("low_bit"):
                    self.cells[key] = {
                        "low_bit": True,
                        "stored_byte": pc,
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

"""Field offsets and stores for a bounded subset of Swift's fixed layouts."""

from _dispatch import _unique_steps
from hopper_explain_call import Region, Span, Storage, Registers, TraceLimit, branch_target, unknown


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
        self.storage = Storage()
        self.allocation = None
        self.size = 0

    def memory(self, pc, w, base, reg, offset, size):
        if not w >> 22 & 1 and base != 31:
            if (
                self.allocation is None
                or self.read(base).get("object") != self.allocation
                or size != 8
                or offset < 16
                or offset + size > self.size
            ):
                raise TraceLimit("Unverified initializer store")
            stored = self.read(reg)
            self.storage.write(Span(self.allocation, offset, size), pc, {
                **stored,
                "evidence": [
                    *stored["evidence"],
                    self.flow.step(pc, w, f"Initialize field at +{offset:#x}"),
                ],
            })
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
            init.allocation = Region("allocation", pc)
            init.regs[0] = {**unknown("Allocated object"), "object": init.allocation}
        elif w in (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF):
            if not init.read(0).get("object"):
                raise TraceLimit("Initializer returned a different object")
            break
        else:
            init.execute(pc, w, pc + 4)
    else:
        raise TraceLimit("Incomplete initializer")
    return {span.offset: item.value for span, item in init.storage.cells.items()
            if span.region == init.allocation and not item.conditional}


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

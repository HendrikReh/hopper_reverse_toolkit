"""Static Swift descriptor reader shared with the standalone Hopper script."""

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

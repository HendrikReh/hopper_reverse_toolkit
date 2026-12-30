"""Byte-range facts for a single execution path. Offsets are relative to one lifetime."""

from typing import Any, NamedTuple


class Region(NamedTuple):
    kind: str
    identity: int
    lifetime: int = 0


class Span(NamedTuple):
    region: Region
    offset: int
    size: int

    def alias(self, other: "Span") -> str:
        if self.size <= 0 or other.size <= 0:
            raise ValueError("Invalid storage width")
        if "unknown" in (self.region.kind, other.region.kind):
            return "may"
        if self.region != other.region or not overlaps(
            self.offset, self.size, other.offset, other.size
        ):
            return "none"
        return "must" if self == other else "partial"


def overlaps(left: int, width: int, right: int, size: int) -> bool:
    return left < right + size and right < left + width


class StoredValue(NamedTuple):
    writer: int
    value: dict[str, Any]
    conditional: bool = False


class Storage:
    """Keep candidate evidence separate from facts that can support an exact load."""

    def __init__(self) -> None:
        self.cells: dict[Span, StoredValue] = {}

    def copy(self) -> "Storage":
        child = Storage()
        child.cells = self.cells.copy()
        return child

    def write(self, span: Span, pc: int, value: dict[str, Any] | None = None) -> None:
        if span.size <= 0:
            raise ValueError("Invalid storage width")
        for old in tuple(self.cells):
            if span.alias(old) != "none":
                del self.cells[old]
        if value is not None and span.region.kind != "unknown":
            self.cells[span] = StoredValue(pc, dict(value))

    def load(self, span: Span, *, candidate: bool = False) -> dict[str, Any] | None:
        item = self.cells.get(span)
        if item is None or (item.conditional and not candidate):
            return None
        if item.conditional:
            return {**item.value, "status": "candidate"}
        return dict(item.value)

    def opaque_call(self, exposed: frozenset[Region] | None = None) -> None:
        for key, item in self.cells.items():
            if exposed is None or key.region in exposed:
                self.cells[key] = StoredValue(item.writer, item.value, True)


def global_span(address: int, size: int) -> Span:
    return Span(Region("global", 0), address, size)

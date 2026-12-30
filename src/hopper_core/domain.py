"""Immutable schema 1 values. Preserve unknown extensions in the original wire bytes."""

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .reports import checked_id


class Space(str, Enum):
    DOCUMENT = "document"
    PREFERRED = "preferred"
    SLICE = "slice_offset"
    CONTAINER = "container_offset"


def unsigned(value: object, bits: int = 64) -> int:
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError("Invalid unsigned coordinate or size")
    return value


@dataclass(frozen=True)
class Address:
    value: int
    space: Space

    def __post_init__(self) -> None:
        unsigned(self.value)
        if type(self.space) is not Space:
            raise ValueError("Unknown address space")


@dataclass(frozen=True)
class ImageIdentity:
    sha256: str
    uuid: str | None
    architecture: str
    format: str
    preferred_base: int
    slice_size: int
    cpu_type: int
    cpu_subtype: int

    def __post_init__(self) -> None:
        checked_id(self.sha256)
        unsigned(self.cpu_type, 32)
        unsigned(self.cpu_subtype, 32)
        unsigned(self.preferred_base)
        if not unsigned(self.slice_size) or self.architecture not in ("arm64", "arm64e"):
            raise ValueError("Invalid Apple Silicon slice")
        if self.format not in ("Mach-O", "Mach-O object"):
            raise ValueError("Unknown image format")


@dataclass(frozen=True)
class Mapping:
    """One validated, contiguous file-backed span. Never infer a segment across a gap."""

    image: ImageIdentity
    document_base: int
    container_offset: int
    virtual_offset: int
    file_offset: int
    length: int

    def __post_init__(self) -> None:
        for value in (
            self.document_base,
            self.container_offset,
            self.virtual_offset,
            self.file_offset,
        ):
            unsigned(value)
        if not unsigned(self.length) or self.file_offset + self.length > self.image.slice_size:
            raise ValueError("Mapping exceeds slice")
        unsigned(self.container_offset + self.image.slice_size - 1)
        for base in (self.document_base, self.image.preferred_base):
            unsigned(base + self.virtual_offset + self.length - 1)

    def convert(self, source: Address, target: Space, width: int = 1) -> Address:
        origins = {
            Space.DOCUMENT: self.document_base + self.virtual_offset,
            Space.PREFERRED: self.image.preferred_base + self.virtual_offset,
            Space.SLICE: self.file_offset,
            Space.CONTAINER: self.container_offset + self.file_offset,
        }
        if self.image.format == "Mach-O object" and {source.space, target} & {
            Space.DOCUMENT,
            Space.PREFERRED,
        }:
            raise ValueError("Object records require file offsets")
        delta = source.value - origins[source.space]
        if not unsigned(width) or delta < 0 or delta + width > self.length:
            raise ValueError("Address outside mapped span")
        return Address(origins[target] + delta, target)


@dataclass(frozen=True)
class Versions:
    toolkit: str
    schema: int
    analysis: str | None
    workspace: str | None


@dataclass(frozen=True)
class Finding:
    text: str
    status: str


@dataclass(frozen=True)
class Outcome:
    outputs: tuple[tuple[str, int], ...]
    guards: tuple[tuple[str, int, int], ...]
    assumptions: tuple[str, ...]


@dataclass(frozen=True)
class Candidate:
    mechanism: str
    implementation: Address
    receiver: str | None
    identity: str


@dataclass(frozen=True)
class Investigation:
    versions: Versions
    image: ImageIdentity
    site: Address | None
    findings: tuple[Finding, ...]
    outcomes: tuple[Outcome, ...]
    candidates: tuple[Candidate, ...]
    selected: Candidate | None
    report_id: str
    original: bytes

    def record(self) -> dict[str, Any]:
        """A new mutable copy for legacy callers. Mutations never affect this investigation."""
        from .compat import parse_payload

        return parse_payload(self.original)

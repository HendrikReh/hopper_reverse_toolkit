"""Independent dimensions of a saved claim and its checks."""

from dataclasses import dataclass

from .presentation import Coverage, Origin, coverage, origin, unknown_fields


@dataclass(frozen=True)
class Unknown:
    reason: str
    last_fact: str | None
    affected: tuple[str, ...]
    supporting_refs: tuple[int, ...]
    next_evidence: str


@dataclass(frozen=True)
class Verification:
    structure: bool
    integrity: bool | None = None
    image_match: bool | None = None
    reproduction: str = "unverified"
    provenance: str = "unknown"
    authenticity: str = "unknown"


def verification(status: str, *, integrity: bool | None = None) -> Verification:
    reproduction = {
        "verified": "reproduced",
        "stale": "stale",
        "changed": "changed",
        "incompatible": "incompatible",
        "different build": "incompatible",
    }.get(status, "unverified")
    match = True if status == "verified" else False if status == "different build" else None
    return Verification(True, integrity, match, reproduction)


def unknown(
    reason: str, affected: tuple[str, ...], refs: tuple[int, ...] = (), last_fact: str | None = None
) -> Unknown:
    return Unknown(**unknown_fields(reason, affected, refs, last_fact))


__all__ = [
    "Coverage",
    "Origin",
    "Unknown",
    "Verification",
    "coverage",
    "origin",
    "unknown",
    "verification",
]

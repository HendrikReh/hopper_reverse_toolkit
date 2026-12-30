"""Independent dimensions of a saved claim and its checks."""

from dataclasses import dataclass
from enum import Enum
from typing import Any


class Origin(str, Enum):
    CONFIRMED = "observed"
    RECORDED = "recorded"
    INFERRED = "derived"
    CANDIDATE = "hypothesis"
    UNKNOWN = "unknown"


class Coverage(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    TRUNCATED = "truncated"
    UNAVAILABLE = "unavailable"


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


def origin(status: str) -> Origin:
    return Origin.__members__.get(status.upper(), Origin.UNKNOWN)


def coverage(report: dict[str, Any]) -> Coverage:
    flow: dict[str, Any] = report.get("result_flow", {})
    facts = (
        report.get("paths")
        or report.get("findings")
        or flow.get("alternatives")
        or flow.get("callee_results")
    )
    limits = [
        *report.get("warnings", []),
        *flow.get("limitations", []),
        *report.get("unresolved", []),
    ]
    if report.get("truncations") or flow.get("truncations") or flow.get("replay_limit"):
        return Coverage.TRUNCATED
    if (
        report.get("analysis_state") == "incomplete"
        or limits
        or report.get("unchecked")
        or report.get("status") == "unknown"
    ):
        return Coverage.PARTIAL if facts or report.get("evidence") else Coverage.UNAVAILABLE
    if facts and any(row.get("status") == "unknown" for row in facts):
        return Coverage.PARTIAL
    # Completeness requires a declared scope. Historical success alone is insufficient.
    if report.get("scope") and report.get("complete") is True and facts:
        return Coverage.COMPLETE
    return (
        Coverage.PARTIAL
        if facts or report.get("evidence") or report.get("site") or report.get("call_site")
        else Coverage.UNAVAILABLE
    )


def unknown(
    reason: str, affected: tuple[str, ...], refs: tuple[int, ...] = (), last_fact: str | None = None
) -> Unknown:
    guidance = {
        "opaque_call": "Obtain a matching callee summary or supported runtime observation.",
        "budget": "Narrow the selected scope or increase the named limit.",
        "missing_input": "Supply the original slice and selected caller.",
    }
    return Unknown(
        reason,
        last_fact,
        affected,
        refs,
        guidance.get(reason, "Inspect the cited steps and unresolved paths."),
    )

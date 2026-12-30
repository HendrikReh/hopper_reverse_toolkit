"""Conservative identity for predicates and per-site dispatch choices."""

from dataclasses import dataclass
from typing import Any

from .reports import report_digest


@dataclass(frozen=True)
class Predicate:
    context: str
    producer: str | None
    definitions: tuple[str, ...]
    lifetime: str | None
    flag_producer: str | None = None
    bit: int | None = None

    def equivalent(self, other: "Predicate") -> bool | None:
        for predicate in (self, other):
            if (
                not predicate.context
                or not predicate.producer
                or predicate.flag_producer == ""
                or not predicate.definitions
                or not all(predicate.definitions)
                or not predicate.lifetime
            ):
                return None
            if (predicate.flag_producer is None) == (predicate.bit is None):
                return None
            if predicate.bit is not None and (
                type(predicate.bit) is not int or not 0 <= predicate.bit < 64
            ):
                return None
        return self == other


# Shared candidate identity (edit in src/hopper_core/identity.py).
def _result_identity(candidate: dict[str, Any]) -> dict[str, Any]:
    """Distinguish destinations within one site's dispatch mechanism."""
    return {
        key: candidate[key]
        for key in (
            "implementation",
            "entry",
            "caller",
            "receiver",
            "type",
            "declaring_type",
            "method_index",
            "protocol",
            "requirement_index",
            "witness_table",
            "slot_address",
            "slot_offset",
            "selector",
            "context",
            "capture_values",
            "signing",
        )
        if key in candidate
    }


# End shared candidate identity.


def dispatch_id(
    image_id: str, site: int, mechanism: str, candidate: dict[str, Any], selector: str | None = None
) -> str:
    return report_digest(
        ["dispatch/1", image_id, site, mechanism, selector, _result_identity(candidate)]
    )

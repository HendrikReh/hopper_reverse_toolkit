"""Schema 1 candidate keys shared by all clients."""

from typing import Any


def result_identity(candidate: dict[str, Any]) -> dict[str, Any]:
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

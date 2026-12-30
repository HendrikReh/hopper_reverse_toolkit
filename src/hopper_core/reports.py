"""Schema 1 report identifiers shared with the standalone workspace reader."""

import hashlib
import json
import re


# Shared report identity (edit in src/hopper_core/reports.py).
def report_digest(report: object) -> str:
    """Preserve schema 1's exact sorted JSON encoding, including spaces and ASCII escapes."""
    encoded = json.dumps(report, sort_keys=True, allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def checked_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError("Expected a SHA-256 identifier")
    return value


# End shared report identity.

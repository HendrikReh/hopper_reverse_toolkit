"""Schema 1 compatibility rules shared with the dependency-free Hopper scripts."""

import json
import re
from typing import Any

from .limits import WorkspaceLimits, check_limit

REPORT_LIMIT = WorkspaceLimits.report_bytes


def require_record(value: object) -> dict[str, Any]:
    from typing import cast

    if not isinstance(value, dict):
        raise ValueError("Expected a JSON record")  # noqa: TRY004 - wire format error
    return cast(dict[str, Any], value)


def validate_header(value: object, tool: str = "hopper_explain_call.py") -> None:
    record = require_record(value)
    if (
        record.get("tool") != tool
        or type(record.get("schema_version")) is not int
        or record["schema_version"] != 1
        or not isinstance(record.get("version"), str)
        or not re.fullmatch(r"\d+\.\d+\.\d+", record["version"])
    ):
        raise ValueError("Expected a versioned Explain This Call investigation (schema 1)")


CONTRACT_FIELDS = frozenset({"analysis_version", "provider", "options", "budgets"})


def compatibility_fields(
    old: dict[str, Any], new: dict[str, Any], key: str, version: str
) -> set[str]:
    """Only allow missing fields added after the saved producer version."""
    ignore: set[str] = set()
    if "schema_version" in new:
        # Schema 1 predates contract metadata. Reject partial or altered contracts.
        if CONTRACT_FIELDS.isdisjoint(old):
            ignore.update(CONTRACT_FIELDS)
        ignore.update(("version", "analysis_state", "hopper", "previous", "target_name"))
        if str(old.get("version")).startswith("1.10."):
            ignore.update({"result_flow", "selected_caller"} - old.keys())
    if key == "result_flow" and version.startswith(("1.10.", "1.11.")):
        ignore.update({"callee_results", "replay_limit"} - old.keys())
    if version.startswith(("1.", "2.0.")):
        if "schema_version" in new:
            ignore.update({"layout", "capture", "representation"} - old.keys())
        if "owner" in new and "offset" in new:
            ignore.update({"type_kind"} - old.keys())
    return ignore


def parse_payload(raw: bytes) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("Duplicate JSON key in investigation")
        return record

    def integer(token: str) -> int:
        if len(token) > 32:
            raise ValueError("Oversized integer in investigation")
        return int(token)

    def invalid_number(token: str) -> int:
        raise ValueError("Expected an integer in investigation")

    check_limit("report_bytes", len(raw), REPORT_LIMIT, "Investigation exceeds 8 MiB")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique,
            parse_int=integer,
            parse_constant=invalid_number,
            parse_float=invalid_number,
        )
    except (RecursionError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Invalid investigation JSON") from error

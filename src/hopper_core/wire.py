"""Schema 1 field checks shared by the typed reader and standalone workspace."""

import re
from typing import Any, cast
from uuid import UUID

from .compat import require_record
from .reports import checked_id


def unsigned(value: object, bits: int = 64) -> int:
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError("Invalid unsigned coordinate or size")
    return value


def wire_address(value: object) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{1,16}", value):
        raise ValueError("Invalid address in investigation")
    return int(value, 16)


def wire_text(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("Expected report text")  # noqa: TRY004 - wire format error
    return value


def wire_rows(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(
        isinstance(item, dict) for item in cast(list[object], value)
    ):
        raise ValueError("Expected report rows")
    return cast(list[dict[str, Any]], value)


def validate_wire_fields(report: dict[str, Any]) -> None:
    """Check fields before workspace publication or conversion to typed records."""
    try:
        _validate_wire_fields(report)
    except (AttributeError, IndexError, KeyError, TypeError, RecursionError) as exc:
        raise ValueError("Invalid schema 1 report") from exc


def _validate_wire_fields(report: dict[str, Any]) -> None:
    if report.get("analysis_version") is not None:
        wire_text(report["analysis_version"])
    image = require_record(report["image"])
    checked_id(image["sha256"])
    if image["uuid"] is not None:
        UUID(wire_text(image["uuid"]))
    unsigned(image["cpu_type"], 32)
    unsigned(image["cpu_subtype"], 32)
    size = unsigned(image["slice_size"])
    if not size or image["architecture"] not in ("arm64", "arm64e"):
        raise ValueError("Invalid Apple Silicon slice")
    if image["format"] not in ("Mach-O", "Mach-O object"):
        raise ValueError("Unknown image format")
    base = wire_address(image["image_base"])
    preferred = wire_address(image["preferred_base"])
    container = unsigned(image["slice_offset"])
    unsigned(container + size - 1)
    value = report.get("call_site") or report.get("site")
    if value is None:
        if report.get("kind") != "crash" or report.get("confirmed"):
            raise ValueError("Missing address or image")
    else:
        coordinate = wire_address(value)
        if image["format"] == "Mach-O object":
            if coordinate >= size:
                raise ValueError("Object site outside slice")
        else:
            if coordinate < base:
                raise ValueError("Site below document base")
            offset = coordinate - base
            unsigned(preferred + offset)
            if "call_site" in report:
                unsigned(base + size - 1)
                unsigned(preferred + size - 1)
                if offset + 4 > size:
                    raise ValueError("Address outside mapped span")
                if (
                    offset != wire_address(report["offset"])
                    or unsigned(report["file_offset"]) != container + offset
                ):
                    raise ValueError("Inconsistent investigation call address or offset")
    for path in wire_rows(report.get("paths", [])):
        if any(type(v) is not int for v in require_record(path.get("outputs", {})).values()):
            raise ValueError("Invalid outcome tuple")
        for guard in wire_rows(path.get("guards", [])):
            wire_address(guard["source"])
            unsigned(guard["bit"], 6)
            unsigned(guard["value"], 1)
        for assumption in path.get("assumptions", []):
            wire_text(assumption)
    dispatch = require_record(report.get("dispatch", {}))
    for candidate in wire_rows(dispatch.get("candidates", [])):
        wire_text(dispatch["kind"])
        wire_address(candidate["implementation"])
        if candidate.get("type") is not None:
            wire_text(candidate["type"])
    for finding in wire_rows(report.get("findings", [])):
        wire_text(finding["text"])
        wire_text(finding["status"])

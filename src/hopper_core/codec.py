"""Read the original schema without rewriting the file or upgrading its semantics."""

import re
from pathlib import Path
from typing import Any, cast
from uuid import UUID

from .compat import REPORT_LIMIT, parse_payload, require_record, validate_header
from .domain import (
    Address,
    Candidate,
    Finding,
    ImageIdentity,
    Investigation,
    Mapping,
    Outcome,
    Space,
    Versions,
    unsigned,
)
from .identity import dispatch_id
from .reports import report_digest

WORKSPACE_FORMAT = "hopper-workspace-2"


def address(value: object) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{1,16}", value):
        raise ValueError("Invalid address in investigation")
    return int(value, 16)


def text(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("Expected report text")  # noqa: TRY004 - wire format error
    return value


def rows(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(
        isinstance(item, dict) for item in cast(list[object], value)
    ):
        raise ValueError("Expected report rows")
    return cast(list[dict[str, Any]], value)


def image_identity(data: dict[str, Any]) -> ImageIdentity:
    uid = data["uuid"]
    if uid is not None:
        UUID(text(uid))
    return ImageIdentity(
        data["sha256"],
        uid,
        data["architecture"],
        data["format"],
        address(data["preferred_base"]),
        data["slice_size"],
        data["cpu_type"],
        data["cpu_subtype"],
    )


def outcome(row: dict[str, Any]) -> Outcome:
    outputs = require_record(row.get("outputs", {}))
    if any(type(v) is not int for v in outputs.values()):
        raise ValueError("Invalid outcome tuple")
    guards = tuple(
        (hex(address(g["source"])), unsigned(g["bit"], 6), unsigned(g["value"], 1))
        for g in rows(row.get("guards", []))
    )
    return Outcome(
        tuple(sorted(outputs.items())), guards, tuple(text(a) for a in row.get("assumptions", []))
    )


def _schema_one(data: dict[str, Any], raw: bytes, workspace: str | None) -> Investigation:
    validate_header(data, text(data["tool"]))
    if not re.fullmatch(
        r"hopper_(explain_(branch|call|function|value|memory)|toolkit|object|crash)\.py",
        data["tool"],
    ):
        raise ValueError("Unsupported report tool")
    envelope = data.get("kind") == "dispatch_investigation"
    report: dict[str, Any] = data["call"] if envelope else data
    validate_header(report, "hopper_explain_call.py" if envelope else data["tool"])
    if report["version"] != data["version"] or report["tool"] != data["tool"]:
        raise ValueError("Inconsistent investigation envelope")
    analysis = report.get("analysis_version")
    versions = Versions(
        report["version"], 1, None if analysis is None else text(analysis), workspace
    )
    desc = report["image"]
    image = image_identity(desc)
    base = address(desc["image_base"])
    container = unsigned(desc["slice_offset"])
    unsigned(container + image.slice_size - 1)
    value = report.get("call_site") or report.get("site")
    site = None
    if value is not None:
        coordinate = address(value)
        if image.format == "Mach-O object":
            if coordinate >= image.slice_size:
                raise ValueError("Object site outside slice")
            site = Address(coordinate, Space.SLICE)
        else:
            site = Address(coordinate, Space.DOCUMENT)
            if coordinate < base:
                raise ValueError("Site below document base")
            unsigned(image.preferred_base + coordinate - base)
            if "call_site" in report:
                span = Mapping(image, base, container, 0, 0, image.slice_size)
                offset = span.convert(site, Space.SLICE, 4)
                if (
                    offset.value != address(report["offset"])
                    or unsigned(report["file_offset"]) != container + offset.value
                ):
                    raise ValueError("Inconsistent investigation call address or offset")
    elif report.get("kind") != "crash" or report.get("confirmed"):
        raise ValueError("Missing address or image")
    dispatch = require_record(report.get("dispatch", {}))
    choices = rows(dispatch.get("candidates", []))
    candidates = tuple(
        Candidate(
            text(dispatch["kind"]),
            Address(address(c["implementation"]), Space.DOCUMENT),
            None if c.get("type") is None else text(c["type"]),
            dispatch_id(
                image.sha256,
                address(value) - base + image.preferred_base,
                dispatch["kind"],
                c,
                report.get("selector"),
            ),
        )
        for c in choices
    )
    selected = None
    if envelope:
        if data.get("candidate") is not None:
            selected = candidates[choices.index(data["candidate"])]
        dest = data.get("destination")
        if dest is not None:
            validate_header(dest, "hopper_explain_function.py")
            target = selected.implementation.value if selected else address(report.get("target"))
            if dest["image"] != desc or address(dest["site"]) != target:
                raise ValueError("Destination does not match the selected implementation or image")
    return Investigation(
        versions,
        image,
        site,
        tuple(
            Finding(text(r["text"]), text(r["status"])) for r in rows(report.get("findings", []))
        ),
        tuple(outcome(r) for r in rows(report.get("paths", []))),
        candidates,
        selected,
        report_digest(data),
        raw,
    )


def decode(raw: bytes, *, workspace: str | None = None) -> Investigation:
    if workspace is not None and workspace not in ("hopper-workspace-1", WORKSPACE_FORMAT):
        raise ValueError("Incompatible workspace format")
    data = require_record(parse_payload(raw))
    if type(data.get("schema_version")) is not int or data.get("schema_version") != 1:
        raise ValueError("Unsupported report schema. Open with a compatible reader.")
    try:
        return _schema_one(data, raw, workspace)
    except (AttributeError, IndexError, KeyError, TypeError, RecursionError) as exc:
        raise ValueError("Invalid schema 1 report") from exc


def read_report(path: Path) -> Investigation:
    if not path.is_file():
        raise ValueError("Select an investigation JSON file")
    with path.open("rb") as stream:
        return decode(stream.read(REPORT_LIMIT + 1))

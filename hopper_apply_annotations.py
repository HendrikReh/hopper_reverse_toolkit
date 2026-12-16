"""Apply a reviewed JSON file to the active Hopper document."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

VERSION = "1.6.0"
try:
    HAS_HOPPER = Document is not None
except NameError:
    Document = None
    HAS_HOPPER = False

FIELDS = {
    "labels": "name",
    "comments": "comment",
    "inline_comments": "comment",
    "tags": "tag",
    "colors": "color",
    "bookmarks": "name",
}


def parse_address(value: object) -> int:
    if isinstance(value, str):
        text = value.strip().lower()
        if re.fullmatch(r"0x[0-9a-f]+|[0-9]+", text):
            value = int(text, 16 if text.startswith("0x") else 10)
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("Expected an unsigned 64-bit address")
    return value


def parse_color(value: object) -> int:
    if isinstance(value, str):
        text = value.strip().lower()
        if re.fullmatch(r"(?:#|0x)?[0-9a-f]{1,8}", text):
            value = int(text.removeprefix("#"), 16)
    if type(value) is not int or not 0 <= value < 2**32:
        raise ValueError("Expected a 32-bit color")
    return value


def validated_annotations(document: Any, payload: dict):
    """Validate the entire payload before making any change to the live document."""
    if not isinstance(payload, dict) or payload.keys() - FIELDS.keys():
        raise ValueError("Expected an object with known annotation categories")
    for kind, field in FIELDS.items():
        records = payload.get(kind, [])
        if not isinstance(records, list):
            raise TypeError(f"{kind} must be a list")
        for index, record in enumerate(records):
            try:
                if not isinstance(record, dict):
                    raise TypeError("Expected an object")
                address = parse_address(record.get("address"))
                segment = document.getSegmentAtAddress(address)
                if segment is None:
                    raise ValueError(f"Unmapped address {address:#x}")
                value = record.get(field)
                if kind == "colors":
                    value = parse_color(value)
                elif kind != "bookmarks" or value is not None:
                    if not isinstance(value, str) or not value.strip() or "\0" in value:
                        raise ValueError(f"Expected non-empty text for {field}")
                    value.encode("utf-8")
            except (TypeError, ValueError, OverflowError) as error:
                raise ValueError(f"{kind}[{index}] {error}") from error
            yield kind, address, segment, value


def apply_annotations(document: Any, payload: dict[str, Any]) -> dict[str, int]:
    changes = list(validated_annotations(document, payload))
    summary = dict.fromkeys(FIELDS, 0)
    try:
        for kind, address, segment, value in changes:
            if kind == "labels":
                result = document.setNameAtAddress(address, value)
            elif kind == "comments":
                result = segment.setCommentAtAddress(address, value)
            elif kind == "inline_comments":
                result = segment.setInlineCommentAtAddress(address, value)
            elif kind == "tags":
                result = document.addTagAtAddress(document.buildTag(value), address)
            elif kind == "colors":
                result = document.setColorAtAddress(value, address)
            else:
                result = document.setBookmarkAtAddress(address, value)
            if result is False:
                raise RuntimeError(f"Hopper rejected {kind} at {address:#x}")
            summary[kind] += 1
    finally:
        if any(summary.values()):
            document.refreshView()
    return summary


def run() -> None:
    document = Document.getCurrentDocument()
    if document is None:
        raise RuntimeError("No active Hopper document.")
    try:
        executable = document.getExecutableFilePath()
    except (AttributeError, RuntimeError, OSError):
        executable = None
    start_dir = Path(executable).parent if executable else Path.home()
    selected = Document.askFile("Select annotations JSON", str(start_dir), False)
    if not selected:
        return
    with Path(selected).open(encoding="utf-8") as stream:
        summary = apply_annotations(document, json.load(stream))
    document.log(f"Applied annotations from {selected}: {summary}")


if HAS_HOPPER:
    run()

"""Shared file, graph and label helpers for the command-line tools."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from hopper_export_callgraph import atomic_output
from hopper_export_rust_analysis import guess_crate

SUBSYSTEMS = {
    "tokio": "async-runtime",
    "axum": "http-routing",
    "hyper": "http-core",
    "serde": "serialization",
    "tracing": "observability",
    "rustls": "tls",
    "ring": "crypto",
    "sqlx": "database",
    "reqwest": "http-client",
    "tower": "middleware",
    "std": "std",
}


def load_json(path: str | Path, *collections: str) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict):
        raise TypeError(f"{path} must contain a JSON object")
    if collections and not data.keys() & set(collections):
        raise ValueError(f"{path} has none of the expected fields {', '.join(collections)}")
    for key in collections:
        records = data.get(key, [])
        if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
            raise TypeError(f"{path} must contain a list of objects for {key}")
    return data


def load_enriched(path: str | Path) -> dict[str, Any]:
    data = load_json(path, "functions", "calls")
    if "functions" not in data:
        raise ValueError("Missing functions in enriched JSON")
    for function in data["functions"]:
        for field in ("interesting_score", "in_degree", "out_degree"):
            value = function.get(field, 0)
            if type(value) not in (int, float) or (
                isinstance(value, float) and not math.isfinite(value)
            ):
                raise ValueError(f"Expected a finite number for {field}")
        if not isinstance(function.get("callees", []), list):
            raise TypeError("Expected a list of callees")
    return data


def write_text(path: str | Path, content: str) -> None:
    with atomic_output(path) as stream:
        stream.write(content)


def guess_subsystem(name: str) -> str:
    for module in (
        "Foundation",
        "AppKit",
        "UIKit",
        "SwiftUI",
        "Combine",
        "CoreData",
        "Metal",
        "Swift",
    ):
        if name.startswith(module + "."):
            return module
    if name.startswith(("_objc_", "objc_")):
        return "Objective-C runtime"
    if name.startswith(("_swift_", "swift_")):
        return "Swift runtime"
    return SUBSYSTEMS.get(guess_crate(name), "application-or-unknown")


def identifier(record: dict, *keys: str) -> str:
    """Preserve zero addresses and skip missing IDs."""
    for key in keys:
        value = record.get(key)
        if value is not None and value != "":
            return str(value)
    return ""


def links(functions: list[dict], calls: list[dict] | None) -> Iterator[tuple[str, str]]:
    """Only fall back to bounded previews when the full call list is absent."""
    if calls is not None:
        for call in calls:
            yield identifier(call, "source"), identifier(call, "target")
    else:
        for function in functions:
            source = identifier(function, "address")
            for target in function.get("callees", []):
                yield source, str(target)


def label_for(function: dict) -> str:
    return identifier(function, "name_demangled", "name_mangled", "address") or "unknown"


def sanitize_id(value: object) -> str:
    # Preserve common addresses while keeping distinct punctuation from colliding.
    text = str(value)
    if text.isascii() and text.isalnum():
        return f"fn_{text}"
    return "fn_encoded_" + text.encode("utf-8", "surrogatepass").hex()


# Quoted diagram labels still interpret markup, escapes and preprocessor syntax.
_LABEL_ESCAPES = str.maketrans({char: chr(ord(char) + 0xFEE0) for char in '"\\<>[]{}&\x60!@%$#'})
_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def single_line(value: object) -> str:
    return _CONTROLS.sub(" ", str(value))


def sanitize_label(value: object) -> str:
    return single_line(value).translate(_LABEL_ESCAPES)


def short_label(value: object, limit: int = 36) -> str:
    text = sanitize_label(value)
    return text if len(text) <= limit else f"{text[: limit - 3]}..."

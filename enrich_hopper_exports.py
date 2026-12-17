from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Callable
from heapq import nlargest
from typing import Any

from _apple import SCHEMA_VERSION, VERSION, swift_names
from _hopper_utils import (
    guess_subsystem,
    identifier,
    label_for,
    load_json,
    single_line,
    write_text,
)
from hopper_export_callgraph import write_json
from hopper_export_rust_analysis import demangle_symbols

INTERESTING_TOKENS = (
    "auth",
    "token",
    "login",
    "verify",
    "router",
    "handler",
    "service",
    "query",
    "request",
    "response",
)
MAX_NEIGHBORS = 25
TOP_FUNCTIONS = 20


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Merge Hopper metadata and callgraph exports into enriched JSON.",
    )
    parser.add_argument("metadata_json", help="Path to *.hopper_export.json")
    parser.add_argument("callgraph_json", help="Path to *.callgraph.json")
    parser.add_argument("--out-json", default="enriched_analysis.json")
    parser.add_argument("--out-md", default="architecture_summary.md")
    return parser.parse_args()


FUNCTION_FIELDS = (
    "entry_point",
    "hopper_demangled",
    "annotation_context",
    "start",
    "end",
    "signature",
    "heap_size",
    "local_variables",
    "basic_block_count",
    "basic_blocks",
    "tags",
    "size",
    "crate",
    "local_variable_count",
)
CALL_FIELDS = ("call_site", "call_type", "call_type_name", "target_name")


def aligned_graph(metadata, graph):
    """Match verified slices and express graph addresses in the metadata document."""
    for data in (metadata, graph):
        version = data.get("schema_version")
        if "schema_version" in data and (type(version) is not int or version != SCHEMA_VERSION):
            raise ValueError("Unsupported export schema")
    first, second = metadata.get("image"), graph.get("image")
    if first is None and second is None:
        return graph
    if not isinstance(first, dict) or not isinstance(second, dict):
        raise TypeError("Cannot combine identified and unidentified images")
    for key in (
        "uuid",
        "cpu_type",
        "cpu_subtype",
        "architecture",
        "sha256",
        "preferred_base",
    ):
        if first.get(key) is None or first[key] != second.get(key):
            raise ValueError(f"Different Mach-O images ({key})")
    delta = int(first.get("image_base", ""), 16) - int(second.get("image_base", ""), 16)
    if not delta:
        return graph

    def shifted(item, keys):
        copy = item.copy()
        for key in keys:
            if copy.get(key) is not None:
                copy[key] = hex(int(copy[key], 16) + delta)
        return copy

    return {
        "nodes": [
            shifted(n, ("id", "entry_point", "start", "end")) for n in graph.get("nodes", [])
        ],
        "edges": [shifted(e, ("source", "target", "call_site")) for e in graph.get("edges", [])],
    }


def call_sites(edges):
    """Hopper can return the stub and multiple Objective-C methods for one instruction."""
    groups = {}
    for index, edge in enumerate(edges):
        site = identifier(edge, "call_site")
        key = (identifier(edge, "source"), site) if site else index
        groups.setdefault(key, []).append(edge)
    for group in groups.values():
        direct = [
            e for e in group if e.get("call_type") == 2 or e.get("call_type_name") == "direct"
        ]
        if (
            len(group) == 1
            and group[0].get("call_type") != 3
            and group[0].get("call_type_name") != "objc"
        ):
            yield group[0]
            continue
        if len(direct) == 1:
            call = direct[0].copy()
        else:
            call = {
                **group[0],
                "target": None,
                "call_type": 1,
                "call_type_name": "unknown",
            }
            call.pop("target_name", None)
        call["references"] = group
        yield call


def normalize(
    metadata: dict[str, Any],
    callgraph: dict[str, Any],
    demangle_fn: Callable[[str], str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    callgraph = aligned_graph(metadata, callgraph)
    # Calls use entry points. A procedure's first block can start elsewhere.
    records = {}
    for items, keys in (
        (metadata.get("procedures", []), ("entry_point", "start")),
        (callgraph.get("nodes", []), ("id", "entry_point", "start")),
    ):
        for item in items:
            address = identifier(item, *keys)
            if not address:
                continue
            if address not in records:
                records[address] = {
                    "address": address,
                    "name_mangled": "",
                    "in_degree": 0,
                    "out_degree": 0,
                    "callers": [],
                    "callees": [],
                }
            record = records[address]
            if item.get("name"):
                record["name_mangled"] = str(item["name"])
            for key in FUNCTION_FIELDS:
                if key in item and record.get(key) is None:
                    record[key] = item[key]

    for segment in metadata.get("segments", []):
        for string in segment.get("strings", []):
            for ref in string.get("references", []):
                proc = records.get(ref.get("procedure"))
                if proc is not None:
                    proc.setdefault("string_references", []).append(
                        {
                            "site": ref.get("site"),
                            "address": string.get("address"),
                            "value": string.get("value"),
                        }
                    )

    edges = []
    for edge in call_sites(callgraph.get("edges", [])):
        source = identifier(edge, "source")
        target = identifier(edge, "target")
        if not source or (not target and not identifier(edge, "call_site")):
            continue
        if source in records:
            caller = records[source]
            caller["out_degree"] += 1
            if target and len(caller["callees"]) < MAX_NEIGHBORS:
                caller["callees"].append(target)
        if target in records:
            callee = records[target]
            callee["in_degree"] += 1
            if len(callee["callers"]) < MAX_NEIGHBORS:
                callee["callers"].append(source)
        normalized = {"source": source, "target": target or None}
        for key in (*CALL_FIELDS, "references"):
            if key in edge:
                normalized[key] = edge[key]
        edges.append(normalized)

    names = {}
    if demangle_fn is None:
        symbols = [f["name_mangled"] for f in records.values()]
        names = demangle_symbols(symbols)
        names.update(swift_names(symbols))
    functions = []
    for address in sorted(records):
        record = records[address]
        name = record["name_mangled"]
        demangled = demangle_fn(name) if demangle_fn else record.get("hopper_demangled")
        if not demangled or demangled == name:
            demangled = names.get(name, name)
        if metadata.get("image"):
            record["offset"] = hex(int(address, 16) - int(metadata["image"]["image_base"], 16))
        record["name_demangled"] = demangled
        record["subsystem"] = guess_subsystem(demangled)
        record["interesting_score"] = score_function(record)
        functions.append(record)
    return functions, edges


def score_function(function: dict[str, Any]) -> float:
    score = min(function.get("in_degree", 0), 20) * 1.2
    score += min(function.get("out_degree", 0), 20)

    subsystem = function.get("subsystem", "")
    if subsystem == "application-or-unknown":
        score += 4.0
    if subsystem in {"tls", "crypto", "database", "http-routing", "middleware"}:
        score += 3.0

    name = str(function.get("name_demangled") or "").lower()
    for token in INTERESTING_TOKENS:
        if token in name:
            score += 1.5

    return round(score, 2)


def markdown_code(value: object) -> str:
    text = single_line(value).replace("`", "'")
    return f"`{text}`"


def render_summary(functions: list[dict[str, Any]], edges: list[dict[str, Any]]) -> str:
    subsystem_counts = Counter(function["subsystem"] for function in functions)
    ranked = nlargest(
        TOP_FUNCTIONS,
        (
            (
                f["interesting_score"] if "interesting_score" in f else score_function(f),
                f,
            )
            for f in functions
        ),
        key=lambda pair: pair[0],
    )

    lines = [
        "# Architecture Summary\n\n",
        f"- Functions: {len(functions)}\n",
        f"- Calls: {len(edges)}\n\n",
        "## Subsystem distribution\n\n",
    ]
    for subsystem, count in subsystem_counts.most_common():
        lines.append(f"- {markdown_code(subsystem)}: {count}\n")

    lines.append("\n## Top interesting functions\n\n")
    for score, function in ranked:
        lines.append(
            f"- {markdown_code(function['address'])} — **{markdown_code(label_for(function))}** "
            f"(subsystem: {markdown_code(function['subsystem'])}, in: {function['in_degree']}, "
            f"out: {function['out_degree']}, score: {score})\n",
        )
    return "".join(lines)


def enrich(metadata, graph):
    functions, calls = normalize(metadata, graph)
    result = {
        key: metadata[key]
        for key in (
            "document",
            "image",
            "segments",
            "symbols",
            "libraries",
            "imports",
            "entry_points",
        )
        if key in metadata
    }
    states = {data.get("analysis_state", "unknown") for data in (metadata, graph)}
    result.update(
        tool="enrich_hopper_exports.py",
        version=VERSION,
        schema_version=SCHEMA_VERSION,
        analysis_state="incomplete"
        if "incomplete" in states
        else ("ready" if states == {"ready"} else "unknown"),
        functions=functions,
        calls=calls,
        warnings=metadata.get("warnings", []) + graph.get("warnings", []),
    )
    if not result.get("image"):
        result["warnings"].append("Unverified address-only join. No image identity available.")
    return result


def main() -> int:
    args = parse_args()
    try:
        payload = enrich(
            load_json(args.metadata_json, "procedures"),
            load_json(args.callgraph_json, "nodes", "edges"),
        )
        write_json(args.out_json, payload)
        write_text(args.out_md, render_summary(payload["functions"], payload["calls"]))
    except (OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Failed to enrich Hopper exports: {error}") from error

    print("Enriched JSON written:", args.out_json)
    print("Architecture summary written:", args.out_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Callable
from heapq import nlargest
from typing import Any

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

VERSION = "1.6.1"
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


def normalize(
    metadata: dict[str, Any],
    callgraph: dict[str, Any],
    demangle_fn: Callable[[str], str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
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

    edges = []
    for edge in callgraph.get("edges", []):
        source = identifier(edge, "source")
        target = identifier(edge, "target")
        if not source or not target:
            continue
        if source in records:
            caller = records[source]
            caller["out_degree"] += 1
            if len(caller["callees"]) < MAX_NEIGHBORS:
                caller["callees"].append(target)
        if target in records:
            callee = records[target]
            callee["in_degree"] += 1
            if len(callee["callers"]) < MAX_NEIGHBORS:
                callee["callers"].append(source)
        normalized = {"source": source, "target": target}
        for key in CALL_FIELDS:
            if key in edge:
                normalized[key] = edge[key]
        edges.append(normalized)

    names = {}
    if demangle_fn is None:
        names = demangle_symbols(f["name_mangled"] for f in records.values())
    functions = []
    for address in sorted(records):
        record = records[address]
        name = record["name_mangled"]
        demangled = names.get(name, name) if demangle_fn is None else demangle_fn(name)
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
            (f["interesting_score"] if "interesting_score" in f else score_function(f), f)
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


def main() -> int:
    args = parse_args()
    try:
        functions, edges = normalize(
            load_json(args.metadata_json, "procedures"),
            load_json(args.callgraph_json, "nodes", "edges"),
        )
        payload = {
            "tool": "enrich_hopper_exports.py",
            "version": VERSION,
            "functions": functions,
            "calls": edges,
        }
        write_json(args.out_json, payload)
        write_text(args.out_md, render_summary(functions, edges))
    except (OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Failed to enrich Hopper exports: {error}") from error

    print("Enriched JSON written:", args.out_json)
    print("Architecture summary written:", args.out_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

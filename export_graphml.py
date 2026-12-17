from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterator
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from _hopper_utils import atomic_output, identifier, label_for, load_json
from _semantic_graph import endpoint, view_edges

VERSION = "1.9.0"
INVALID_XML = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert a Hopper callgraph JSON export into GraphML."
    )
    parser.add_argument("input_json", help="Path to raw callgraph or enriched JSON")
    parser.add_argument("output_graphml", help="Destination GraphML file")
    parser.add_argument("--view", choices=("physical", "logical"), help="Show labeled call sites")
    return parser.parse_args()


def attribute(value: str) -> str:
    if INVALID_XML.search(value):
        raise ValueError("Invalid XML character in a GraphML identifier")
    return quoteattr(value)


def graphml_lines(data: dict[str, Any], view=None) -> Iterator[str]:
    seen_nodes = set()
    seen_edges = set()

    yield '<?xml version="1.0" encoding="UTF-8"?>\n'
    yield '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">\n'
    yield '  <key id="name" for="node" attr.name="name" attr.type="string"/>\n'
    fields = ("kind", "confidence", "call_site", "evidence")
    if view:
        for field in fields:
            yield f'  <key id="{field}" for="edge" attr.name="{field}" attr.type="string"/>\n'
    yield '  <graph id="G" edgedefault="directed">\n'

    for node in data.get("nodes", data.get("functions", [])):
        node_id = identifier(node, "id", "address", "entry_point", "start")
        if not node_id or node_id in seen_nodes:
            continue
        seen_nodes.add(node_id)
        label = node.get("name") or (label_for(node) if "address" in node else "")
        name = escape(INVALID_XML.sub("\ufffd", str(label)))
        yield f'    <node id={attribute(node_id)}><data key="name">{name}</data></node>\n'

    edges = view_edges(data, view) if view else data.get("edges", data.get("calls", []))
    for index, edge in enumerate(edges):
        source = identifier(edge, "source")
        target = endpoint(edge, index) if view else identifier(edge, "target")
        if not source or not target:
            continue
        if not view:
            if (source, target) in seen_edges:
                continue
            seen_edges.add((source, target))
        for node_id in (source, target):
            if node_id not in seen_nodes:
                yield f"    <node id={attribute(node_id)}/>\n"
                seen_nodes.add(node_id)
        opening = f"    <edge source={attribute(source)} target={attribute(target)}"
        if not view:
            yield opening + "/>\n"
            continue
        yield opening + ">\n"
        for field in fields:
            value = edge.get(field)
            if value is not None:
                if field == "evidence":
                    value = json.dumps(value, sort_keys=True)
                text = escape(INVALID_XML.sub("\ufffd", str(value)))
                yield f'      <data key="{field}">{text}</data>\n'
        yield "    </edge>\n"

    yield "  </graph>\n</graphml>\n"


def render_graphml(data: dict[str, Any], view=None) -> str:
    return "".join(graphml_lines(data, view))


def main() -> int:
    args = parse_args()
    try:
        data = load_json(args.input_json, "nodes", "edges", "functions", "calls")
        with atomic_output(args.output_graphml) as stream:
            stream.writelines(graphml_lines(data, args.view))
    except (OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Failed to export GraphML: {error}") from error
    print("GraphML written:", args.output_graphml)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

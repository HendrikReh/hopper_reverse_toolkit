from __future__ import annotations

import argparse
import re
from collections.abc import Iterator
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from _hopper_utils import atomic_output, identifier, links, load_json

VERSION = "1.6.0"
INVALID_XML = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert a Hopper callgraph JSON export into GraphML."
    )
    parser.add_argument("input_json", help="Path to *.callgraph.json")
    parser.add_argument("output_graphml", help="Destination GraphML file")
    return parser.parse_args()


def attribute(value: str) -> str:
    if INVALID_XML.search(value):
        raise ValueError("Invalid XML character in a GraphML identifier")
    return quoteattr(value)


def graphml_lines(data: dict[str, Any]) -> Iterator[str]:
    seen_nodes = set()
    seen_edges = set()

    yield '<?xml version="1.0" encoding="UTF-8"?>\n'
    yield '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">\n'
    yield '  <key id="name" for="node" attr.name="name" attr.type="string"/>\n'
    yield '  <graph id="G" edgedefault="directed">\n'

    for node in data.get("nodes", []):
        node_id = identifier(node, "id", "entry_point", "start")
        if not node_id or node_id in seen_nodes:
            continue
        seen_nodes.add(node_id)
        name = escape(INVALID_XML.sub("\ufffd", str(node.get("name") or "")))
        yield f'    <node id={attribute(node_id)}><data key="name">{name}</data></node>\n'

    for source, target in links([], data.get("edges", [])):
        if not source or not target or (source, target) in seen_edges:
            continue
        seen_edges.add((source, target))
        for endpoint in (source, target):
            if endpoint not in seen_nodes:
                yield f"    <node id={attribute(endpoint)}/>\n"
                seen_nodes.add(endpoint)
        yield f"    <edge source={attribute(source)} target={attribute(target)}/>\n"

    yield "  </graph>\n</graphml>\n"


def render_graphml(data: dict[str, Any]) -> str:
    return "".join(graphml_lines(data))


def main() -> int:
    args = parse_args()
    try:
        data = load_json(args.input_json, "nodes", "edges")
        with atomic_output(args.output_graphml) as stream:
            stream.writelines(graphml_lines(data))
    except (OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Failed to export GraphML: {error}") from error
    print("GraphML written:", args.output_graphml)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

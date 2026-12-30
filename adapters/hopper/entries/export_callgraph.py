"""Export a standalone Hopper call graph with call-site metadata."""

def collect_callgraph(document: Any) -> dict[str, Any]:
    nodes, edges = [], []
    warnings = []
    context = export_context(document, warnings)
    seen = set()
    for segment in document.getSegmentsList():
        for proc, node in procedures(segment, warnings):
            node["id"] = node["entry_point"]
            nodes.append(node)
            edges.extend(collect_calls(proc, node["id"], seen, warnings))

    result = {
        "tool": "hopper_export_callgraph.py",
        **context,
        "nodes": nodes,
        "edges": edges,
    }
    if warnings:
        result["warnings"] = warnings
    return result


def export_callgraph(document: Any = None) -> Path:
    path, _ = export(document, collect_callgraph, ".callgraph.json", "hopper_callgraph.json")
    return path


if HAS_HOPPER:
    export_callgraph()

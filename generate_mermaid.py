from __future__ import annotations

import argparse
from collections import Counter
from heapq import nlargest

from _hopper_utils import (
    identifier,
    label_for,
    links,
    load_enriched,
    sanitize_id,
    sanitize_label,
    write_text,
)
from _semantic_graph import endpoint, view_edges

VERSION = "1.9.0"
MAX_VIEW_EDGES = 100


def render_subsystem_diagram(functions: list[dict], top_n: int = 12) -> str:
    counts = Counter(str(f.get("subsystem") or "application-or-unknown") for f in functions)
    lines = ["flowchart TD", "    A[Binary] --> B[Function Clusters]"]
    for index, (subsystem, count) in enumerate(counts.most_common(top_n)):
        lines.append(f'    B --> group_{index}["{sanitize_label(subsystem)} ({count})"]')
    return "\n".join(lines) + "\n"


def render_hotspot_diagram(functions: list[dict], top_n: int = 15) -> str:
    ranked = nlargest(top_n, functions, key=lambda f: f.get("interesting_score", 0))
    lines = ["flowchart TD", "    Root[Interesting Functions]"]
    for index, function in enumerate(ranked):
        label = sanitize_label(label_for(function))
        score = sanitize_label(function.get("interesting_score", 0))
        lines.append(f'    Root --> hotspot_{index}["{label} · score={score}"]')
    return "\n".join(lines) + "\n"


def render_callflow_diagram(
    functions: list[dict],
    top_n: int = 10,
    *,
    calls: list[dict] | None = None,
    logical_calls: list[dict] | None = None,
    view: str | None = None,
) -> str:
    # Prioritize dispatch sites in the logical view. A single important message
    # send would otherwise disappear behind high-degree import stubs.
    dispatch = set()
    if view == "logical" and logical_calls:
        dispatch = {e.get("source") for e in logical_calls if e.get("kind") in ("objc", "indirect")}
    ranked = nlargest(
        top_n,
        functions,
        key=lambda f: (
            f.get("address") in dispatch,
            f.get("in_degree", 0) + f.get("out_degree", 0),
        ),
    )
    selected = {}
    lines = ["flowchart LR"]
    for function in ranked:
        address = identifier(function, "address")
        if address and address not in selected:
            selected[address] = sanitize_id(address)
            lines.append(f'    {selected[address]}["{sanitize_label(label_for(function))}"]')

    if view:
        data = {"functions": functions}
        if calls is not None:
            data["calls"] = calls
        if logical_calls is not None:
            data["logical_calls"] = logical_calls
        labels = {identifier(f, "address"): label_for(f) for f in functions}
        sources = set(selected)
        count = 0
        for index, edge in enumerate(view_edges(data, view)):
            source = identifier(edge, "source")
            if source not in sources:
                continue
            if count == MAX_VIEW_EDGES:
                lines.append(f"    %% Truncated after {MAX_VIEW_EDGES} edges")
                break
            count += 1
            target = endpoint(edge, index)
            if target not in selected:
                selected[target] = sanitize_id(target)
                lines.append(
                    f'    {selected[target]}["{sanitize_label(labels.get(target, target))}"]'
                )
            evidence = edge["evidence"]
            proof = [
                evidence.get(key)
                for key in ("source", "mnemonic", "bytes", "register", "class", "selector", "via")
            ]
            parts = [edge["kind"], edge["confidence"], edge.get("call_site"), *proof]
            label = sanitize_label(" · ".join(str(p) for p in parts if p)).replace("|", "｜")
            arrow = "-.->" if edge["confidence"] == "candidate" else "-->"
            lines.append(f'    {selected[source]} {arrow}|"{label}"| {selected[target]}')
        return "\n".join(lines) + "\n"

    seen = set()
    for source, target in links(ranked, calls):
        if source in selected and target in selected and (source, target) not in seen:
            seen.add((source, target))
            lines.append(f"    {selected[source]} --> {selected[target]}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate Mermaid diagrams from enriched Hopper analysis JSON.",
    )
    parser.add_argument("enriched_json", help="Path to enriched_analysis.json")
    parser.add_argument("--subsystems", default="subsystems.mmd")
    parser.add_argument("--hotspots", default="hotspots.mmd")
    parser.add_argument("--callflow", default="callflow.mmd")
    parser.add_argument("--view", choices=("physical", "logical"), help="Show labeled call sites")
    args = parser.parse_args()

    try:
        data = load_enriched(args.enriched_json)
        functions = data["functions"]
        diagram = render_callflow_diagram(
            functions,
            calls=data.get("calls"),
            logical_calls=data.get("logical_calls"),
            view=args.view,
        )
        write_text(args.subsystems, render_subsystem_diagram(functions))
        write_text(args.hotspots, render_hotspot_diagram(functions))
        write_text(args.callflow, diagram)
    except (OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Failed to generate Mermaid diagrams: {error}") from error

    for path in (args.subsystems, args.hotspots, args.callflow):
        print("Mermaid written:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

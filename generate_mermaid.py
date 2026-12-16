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

VERSION = "1.6.1"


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
) -> str:
    ranked = nlargest(
        top_n,
        functions,
        key=lambda f: f.get("in_degree", 0) + f.get("out_degree", 0),
    )
    selected = {}
    lines = ["flowchart LR"]
    for function in ranked:
        address = identifier(function, "address")
        if address and address not in selected:
            selected[address] = sanitize_id(address)
            lines.append(f'    {selected[address]}["{sanitize_label(label_for(function))}"]')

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
    args = parser.parse_args()

    try:
        data = load_enriched(args.enriched_json)
        functions = data["functions"]
        write_text(args.subsystems, render_subsystem_diagram(functions))
        write_text(args.hotspots, render_hotspot_diagram(functions))
        write_text(args.callflow, render_callflow_diagram(functions, calls=data.get("calls")))
    except (OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Failed to generate Mermaid diagrams: {error}") from error

    for path in (args.subsystems, args.hotspots, args.callflow):
        print("Mermaid written:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

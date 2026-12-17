from __future__ import annotations

import argparse

from _architecture import Architecture
from _hopper_utils import load_enriched, write_text

VERSION = "1.15.0"


def render_mermaid(
    functions: list[dict],
    max_groups: int = 8,
    max_edges: int = 14,
    *,
    calls: list[dict] | None = None,
) -> str:
    return Architecture(functions, max_groups, max_edges, calls).mermaid(c4=True)


def render_plantuml(
    functions: list[dict],
    max_groups: int = 8,
    max_edges: int = 14,
    *,
    calls: list[dict] | None = None,
) -> str:
    return Architecture(functions, max_groups, max_edges, calls).plantuml()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate C4-style Mermaid and PlantUML diagrams from enriched Hopper JSON.",
    )
    parser.add_argument("enriched_json", help="Path to enriched_analysis.json")
    parser.add_argument("--mermaid-out", default="c4_architecture.mmd")
    parser.add_argument("--plantuml-out", default="c4_architecture.puml")
    parser.add_argument("--max-groups", type=int, default=8)
    parser.add_argument("--max-edges", type=int, default=14)
    args = parser.parse_args()

    try:
        data = load_enriched(args.enriched_json)
        if not data.get("functions"):
            raise ValueError("No functions found in enriched JSON.")
        architecture = Architecture(
            data["functions"],
            args.max_groups,
            args.max_edges,
            data.get("calls"),
        )
        write_text(args.mermaid_out, architecture.mermaid(c4=True))
        write_text(args.plantuml_out, architecture.plantuml())
    except (OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Failed to generate C4 diagrams: {error}") from error

    print("Mermaid C4 written:", args.mermaid_out)
    print("PlantUML C4 written:", args.plantuml_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

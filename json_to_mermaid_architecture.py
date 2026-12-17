from __future__ import annotations

import argparse

from _architecture import Architecture
from _hopper_utils import load_enriched, write_text

VERSION = "1.12.0"


def render_architecture(
    functions: list[dict],
    max_groups: int = 8,
    max_edges: int = 16,
    *,
    calls: list[dict] | None = None,
) -> str:
    return Architecture(functions, max_groups, max_edges, calls).mermaid()


def synthesize(
    enriched_json_path: str,
    out_path: str,
    max_groups: int = 8,
    max_edges: int = 16,
) -> str:
    data = load_enriched(enriched_json_path)
    rendered = render_architecture(
        data["functions"], max_groups, max_edges, calls=data.get("calls")
    )
    write_text(out_path, rendered)
    return rendered


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Synthesize a high-level Mermaid architecture diagram from enriched Hopper JSON.",
    )
    parser.add_argument("enriched_json")
    parser.add_argument("--out", default="architecture_synthesized.mmd")
    parser.add_argument("--max-groups", type=int, default=8)
    parser.add_argument("--max-edges", type=int, default=16)
    args = parser.parse_args()

    try:
        synthesize(args.enriched_json, args.out, args.max_groups, args.max_edges)
    except (OSError, TypeError, ValueError) as error:
        raise SystemExit(f"Failed to synthesize architecture Mermaid: {error}") from error

    print("Architecture Mermaid written:", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

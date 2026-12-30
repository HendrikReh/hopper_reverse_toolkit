"""Review saved Hopper investigations without loading or running the original program."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

# Historical Python API and CLI share the same service implementations.
from _services import (
    AnalysisContext,
    TOOLS,
    addresses,
    atomic_output,
    batch,
    check_outputs,
    cited_steps,
    compare,
    conditions,
    describe_record,
    evidence,
    facts,
    graph,
    guard_keys,
    images,
    initialize,
    limits,
    nodes,
    normalized,
    observations,
    page,
    primary_report,
    print_rows,
    read,
    records,
    report_digest,
    search,
    semantic_rows,
    site,
    steps,
    summarize,
    valid_site,
    verify,
    verify_one,
    verify_record,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    view = commands.add_parser("graph", help="Graph a saved investigation")
    view.add_argument("input", type=Path)
    view.add_argument("output", type=Path)
    view.add_argument("--format", choices=("mermaid", "graphml"))
    find = commands.add_parser("search", help="Search saved explanations and evidence addresses")
    find.add_argument("inputs", nargs="+", type=Path)
    find.add_argument("--arch", choices=("arm64", "arm64e"))
    find.add_argument("--address", type=lambda s: int(s, 0))
    find.add_argument("--kind", choices=sorted([*TOOLS.values(), "decision"]))
    find.add_argument("--query", default="")
    find.add_argument("--unresolved", action="store_true")
    find.add_argument("--json", action="store_true")
    diff = commands.add_parser("compare", help="Compare two explicitly paired reports")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    diff.add_argument("--fail-on-change", action="store_true")
    verify_cmd = commands.add_parser(
        "verify", help="Recompute saved evidence against the original binary"
    )
    verify_cmd.add_argument("binary", type=Path)
    verify_cmd.add_argument("inputs", nargs="+", type=Path)
    html = commands.add_parser("html", help="Save an offline HTML review")
    html.add_argument("inputs", nargs="+", type=Path)
    html.add_argument("--out", required=True, type=Path)
    build = commands.add_parser("batch", help="Analyze and verify a new collection of sites")
    build.add_argument("binary", type=Path)
    build.add_argument("addresses", nargs="+", type=lambda s: int(s, 0))
    build.add_argument("--arch", choices=("arm64", "arm64e"))
    build.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "batch":
            batch(args.binary, args.addresses, args.arch, args.out)
            print(args.out / "index.html")
            return
        if args.command == "search":
            print_rows(
                search(
                    args.inputs,
                    query=args.query,
                    arch=args.arch,
                    address=args.address,
                    kind=args.kind,
                    unresolved=args.unresolved,
                ),
                args.json,
            )
            return
        if args.command == "compare":
            delta = compare(read(args.before, preserve=True), read(args.after, preserve=True))
            print(json.dumps(delta, indent=2, ensure_ascii=False))
            if args.fail_on_change and delta["changed"]:
                raise SystemExit(1)
            return
        if args.command == "verify":
            print(json.dumps(verify(args.binary, args.inputs), indent=2))
            return
        if args.command == "html":
            output = page(args.inputs, args.out)
            with atomic_output(args.out) as file:
                file.write(output)
            return
        check_outputs(args.input, args.output)
        text = graph(
            read(args.input),
            args.format or ("graphml" if args.output.suffix == ".graphml" else "mermaid"),
        )
        with atomic_output(args.output) as stream:
            stream.write(text)
    except (ValueError, OSError, KeyError, AttributeError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

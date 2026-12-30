"""Review saved Hopper investigations without loading or running the original program."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET

import hopper_crash as crashes
import hopper_object as objects
from _review_page import card, render_page
from _workspace import evidence, primary_report, project, report_digest
from src.hopper_core.codec import read_report
from src.hopper_core.comparison import comparability
from src.hopper_core.limits import WorkspaceLimits
from hopper_explain_call import (
    AnalysisContext,
    _check_investigation_evidence,
    _format_path,
    _image_mapping,
    _investigation_address,
    _investigation_header,
    atomic_output,
    branch_report,
    check_outputs,
    decision_report,
    function_report,
    reopen_investigation,
    write_json,
)

TOOLS = {
    f"hopper_explain_{name}.py": name for name in ("branch", "call", "memory", "value", "function")
}


TOOLS["hopper_toolkit.py"] = "authentication"
TOOLS["hopper_object.py"] = "object"
TOOLS["hopper_crash.py"] = "crash"


def read(path, *, preserve=False):
    data = read_report(Path(path)).record()
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("tool"), str)
        or data["tool"] not in TOOLS
    ):
        raise ValueError("Expected a saved explanation or investigation")
    _investigation_header(data, data["tool"])
    report = primary_report(data)
    image = report.get("image")
    if (
        not isinstance(image, dict)
        or not image.get("architecture")
        or not valid_site(report)
    ):
        raise ValueError("Missing address or image")
    return data if preserve else report


def site(report):
    return str(report.get("call_site") or report.get("site") or "")


def valid_site(report):
    """Only a crash report may lack an address, when no frame is in the selected binary."""
    address = site(report)
    if not address:
        return report.get("kind") == "crash" and not report["confirmed"]
    return re.fullmatch(r"0x[0-9a-f]{1,16}", address) is not None


def facts(report):
    """Emit one path at a time. Never combine unrelated alternatives."""
    if report.get("kind") == "crash":
        for row in report["findings"]:
            yield row["text"], row
        return
    if report.get("kind") == "object":
        yield report["summary"], {"status": "confirmed"}
        for row in report["relocations"] + report["symbols"] + report["sections"]:
            yield row["instruction"], {"status": "confirmed", "evidence": [row]}
        return
    flow = report.get("result_flow", {})
    for row in flow.get("alternatives", []):
        yield f"{row['class']} → {row['value']}", row
    for row in [*flow.get("callee_results", []), *report.get("paths", [])]:
        yield _format_path(row), row
    for f in report.get("fields", []):
        yield f"{f['owner']}.{f['name']} = {f['value']}", f
    if "representation" in report:
        yield report["representation"]["description"], report["representation"]
    if "capture" in report:
        capture = report["capture"]
        yield (
            f"Possible capture +{capture['offset']} read by {capture['body']}. Runtime target unknown.",
            capture,
        )
    if "register" in report and "result" in report:
        value = report["result"]
        yield f"{report['register']} = {value.get('value', '?')}", value
    for step in report.get("across_calls", flow.get("uses", [])):
        yield step["instruction"], {"evidence": [step], "status": "inferred"}
    if report.get("summary"):
        yield report["summary"], report
    if report.get("origin") and report.get("kind") == "authentication":
        yield (
            "Unsigned origin " + report["origin"],
            {"status": "candidate", "evidence": report["evidence"]},
        )
    if report.get("condition") and not report.get("paths"):
        yield str(report["condition"]), report


def limits(report):
    return list(
        dict.fromkeys(
            [
                *report.get("warnings", []),
                *report.get("result_flow", {}).get("limitations", []),
                *([report["result"]["reason"]] if report.get("result", {}).get("reason") else []),
            ]
        )
    )


def nodes(report):
    addr = site(report)
    yield [
        addr,
        report.get("expression") or TOOLS[report["tool"]],
        report.get("status", "observed"),
        addr,
        "",
    ]
    for label, row in facts(report):
        steps = row.get("evidence", [])
        refs = " ".join(dict.fromkeys(s["address"] for s in steps))
        yield [
            steps[-1]["address"] if steps else addr,
            label,
            row.get("status", "candidate"),
            refs,
            " ".join(row.get("assumptions", [])),
        ]
    for reason in limits(report):
        yield [addr, "unresolved", "unknown", addr, reason]


def graph(report, fmt):
    items = list(nodes(report))
    if len(items) > 4096:
        raise ValueError("Too many graph nodes")
    if fmt == "mermaid":
        lines = ["flowchart TD"]
        for i, row in enumerate(items):
            text = " · ".join(str(item) for item in row if item)
            # Do not let saved text create Mermaid directives or HTML.
            safe = re.sub(r"[^\w .,:=+?→·-]", lambda m: f"#{ord(m[0])};", text)
            lines.append(f'  n{i}["{safe}"]')
            if i:
                lines.append(f"  n0 --> n{i}")
        return "\n".join(lines) + "\n"
    root = ET.Element("graphml", xmlns="http://graphml.graphdrawing.org/xmlns")
    keys = ("address", "label", "confidence", "evidence", "unresolved")
    for key in keys:
        ET.SubElement(
            root, "key", {"id": key, "for": "node", "attr.name": key, "attr.type": "string"}
        )
    g = ET.SubElement(root, "graph", edgedefault="directed")
    for i, row in enumerate(items):
        node = ET.SubElement(g, "node", id=f"n{i}")
        for key, value in zip(keys, row):
            ET.SubElement(node, "data", key=key).text = str(value)
        if i:
            ET.SubElement(g, "edge", source="n0", target=f"n{i}")
    text = ET.tostring(root, encoding="unicode")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", text):
        raise ValueError("Invalid XML character")
    return text + "\n"


def records(inputs, *, preserve=False):
    """Expand explicit files or one level of a report directory, deterministically."""
    seen = set()
    total = 0
    for name in inputs:
        path = Path(name)
        for file in sorted(path.glob("*.json")) if path.is_dir() else [path]:
            resolved = file.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            total += file.stat().st_size
            if len(seen) > WorkspaceLimits.reports or total > WorkspaceLimits.workspace_bytes:
                raise ValueError("Select at most 256 records and 64 MiB per review")
            try:
                yield file, read(file, preserve=preserve)
            except (TypeError, KeyError, AttributeError, ValueError) as error:
                raise ValueError(f"{file}: {error}") from error
    if not seen:
        raise ValueError("No JSON reports selected")


def addresses(report):
    """Index structured instruction references, never substrings of display text."""
    found = {site(report)} - {""}
    pending = [report]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if (
                    key
                    in (
                        "address",
                        "call_site",
                        "site",
                        "source",
                        "implementation",
                        "body",
                        "target",
                        "caller",
                    )
                    and isinstance(value, str)
                    and re.fullmatch("0x[0-9a-f]{1,16}", value)
                ):
                    found.add(value)
                elif isinstance(value, (dict, list)):
                    pending.append(value)
        elif isinstance(item, list):
            pending.extend(item)
    return sorted(found, key=lambda v: int(v, 16))


def describe_record(path, report):
    image = report["image"]
    kind = "decision" if report.get("kind") == "decision" else TOOLS[report["tool"]]
    return {
        "file": str(path),
        "kind": kind,
        "site": site(report),
        "arch": image["architecture"],
        "sha256": image.get("sha256"),
        "title": report.get("expression")
        or report.get("selector")
        or report.get("summary")
        or report.get("mnemonic")
        or kind,
        "observations": [
            # Keep what macOS recorded apart from what the binary confirms.
            f"{row['status']}: {label}" if report.get("kind") == "crash" else label
            for label, row in facts(report)
        ],
        "references": addresses(report),
        "unresolved": limits(report),
    }


def search(inputs, *, query="", arch=None, address=None, kind=None, unresolved=False):
    hits = []
    for path, report in records(inputs):
        row = describe_record(path, report)
        if (arch and arch != row["arch"]) or (kind and kind != row["kind"]):
            continue
        if address is not None and hex(address) not in row["references"]:
            continue
        if unresolved and not row["unresolved"]:
            continue
        if query and query.casefold() not in json.dumps(row, ensure_ascii=False).casefold():
            continue
        hits.append(row)
    return hits


def print_rows(rows, as_json):
    if as_json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for row in rows:
            print(row["arch"], row["site"], row["kind"], row["title"], row["file"], sep="  ")
            for item in row["observations"] + row["unresolved"]:
                print("   ", item)


def normalized(text):
    """Alpha-rename temporaries. Compare bounded arithmetic syntax without evaluating it."""
    import ast

    if not isinstance(text, str) or len(text) > 512:
        return text
    names = {}

    def reg(m):
        return m[1] + "temp" + str(names.setdefault(m[2], len(names)))

    value = re.sub(r"\b([wx])([89]|1\d|2[0-8])\b", reg, text)
    value = re.sub(r"(?<!#)\b0x[0-9a-f]{8,16}\b", "<address>", value)

    def tree(node):
        if isinstance(node, ast.BinOp):
            left, right = tree(node.left), tree(node.right)
            op = type(node.op).__name__
            if (
                isinstance(node.op, ast.LShift)
                and isinstance(node.right, ast.Constant)
                and type(node.right.value) is int
                and 0 <= node.right.value <= 63
            ):
                op, right = "Mult", str(1 << node.right.value)
            if op in ("Add", "Mult", "BitAnd", "BitOr", "BitXor"):
                left, right = sorted([left, right])
            return f"{op}({left},{right})"
        if isinstance(node, ast.Call) and not node.keywords:
            return tree(node.func) + "(" + ",".join(tree(a) for a in node.args) + ")"
        if isinstance(node, (ast.Name, ast.Attribute, ast.Constant)):
            return ast.unparse(node)
        raise ValueError("Non-arithmetic term")

    try:
        return tree(ast.parse(value.replace("×", "*"), mode="eval").body)
    except (SyntaxError, ValueError, RecursionError):
        return value


def conditions(row):
    return row.get("guards", []) or ([row["condition"]] if row.get("condition") else [])


def guard_keys(rows, ambiguities, same_slice):
    """Match producers by their instruction and the operations consuming their result."""
    profiles = {}
    for row in rows:
        guards = conditions(row)
        sites = {g["source"] for g in guards}
        steps = row.get("evidence", [])
        for g in guards:
            source = g["source"]
            profile = profiles.setdefault(source, set())
            # Preserve the producer and its first uses in proof order. Addresses,
            # argument labels and the order in which producers occur are incidental.
            start = next((i for i, s in enumerate(steps) if s["address"] == source), None)
            if start is not None:
                chain = []
                for step in steps[start : start + 4]:
                    if chain and step["address"] in sites:
                        break
                    chain.append(step["instruction"])
                profile.add(normalized(" | ".join(chain)))
    keys = {src: tuple(sorted(values)) for src, values in profiles.items()}
    duplicates = Counter(keys.values())
    for source, key in keys.items():
        if duplicates[key] > 1:
            # Distinct effects can disambiguate otherwise identical producers.
            dependencies = set()
            indexed = {}
            for row in rows:
                guards = conditions(row)
                for g in guards:
                    if g["source"] != source:
                        continue
                    others = tuple(
                        sorted((v["source"], v["bit"], v["value"]) for v in guards if v != g)
                    )
                    values = {
                        **row.get("outputs", {}),
                        "outcome": row.get("outcome"),
                        "class": row.get("class"),
                    }
                    group = indexed.setdefault((others, g["bit"]), {})
                    opposite = group.get(1 - g["value"])
                    if opposite:
                        dependencies.update(k for k in values if values[k] != opposite.get(k))
                    group[g["value"]] = values
            keys[source] = (key, tuple(sorted(dependencies)))
    duplicates = Counter(keys.values())
    for source, key in keys.items():
        if duplicates[key] > 1:
            if same_slice:
                keys[source] = (key, source)
            else:
                ambiguities.append(source)
    return keys


def semantic_rows(report, ambiguities=None, same_slice=False):
    """Compare visible values, producer dependencies and normalized calculations."""
    if report.get("kind") == "object":
        for key in ("sections", "symbols", "relocations"):
            for row in report[key]:
                ignored = {"address", "offset", "reloff", "instruction"}
                yield {key: {k: v for k, v in row.items() if k not in ignored}}
        return
    if report.get("kind") == "crash":
        yield from crashes.semantic_rows(report)
        return
    if ambiguities is None:
        ambiguities = []
    flow = report.get("result_flow", {})
    rows = [
        *report.get("paths", []),
        *flow.get("callee_results", []),
        *flow.get("alternatives", []),
    ]

    sources = guard_keys(rows, ambiguities, same_slice)

    def fields(items):
        return sorted(
            [[f.get("owner"), f["name"], f["offset"], f["size"], f["value"]] for f in items],
            key=str,
        )

    for row in rows:
        guards = sorted(
            ([sources[g["source"]], g["bit"], g["value"]] for g in conditions(row)), key=str
        )
        yield {
            "guards": guards,
            **{k: normalized(row[k]) for k in ("calculation", "outer_calculation") if k in row},
            "fields": fields(row.get("fields", [])),
            **{
                key: row[key]
                for key in (
                    "class",
                    "status",
                    "outputs",
                    "method_result",
                    "value",
                    "outer_result",
                    "outcome",
                    "assumptions",
                )
                if key in row
            },
        }
    if report.get("fields"):
        yield {"fields": fields(report["fields"])}
    if "result" in report:
        result = report["result"]
        yield {
            "register": report.get("register"),
            "status": result.get("status"),
            "value": result.get("value"),
        }
    signature = {
        key: normalized(report[key]) if key == "expression" else report[key]
        for key in (
            "kind",
            "mnemonic",
            "status",
            "condition",
            "expression",
            "selector",
            "modifier",
            "pointer",
            "key",
            "modifier_value",
            "base",
            "width",
            "offset",
            "registers",
            "position",
        )
        if key in report
    }
    if "call_site" in report:
        signature.pop("offset", None)
        if signature.get("mnemonic") in ("blraa", "blrab", "blraaz", "blrabz"):
            signature["mnemonic"] = "blr"
    if signature:
        yield signature
    for reason in limits(report):
        yield {"unresolved": re.sub("0x[0-9a-f]{8,16}", "<address>", reason)}
    for c in report.get("calls", []):
        yield {
            "call": c.get("selector") or c.get("target_name") or c["mnemonic"],
            "kind": c["kind"],
        }
        for observation in semantic_rows(c, ambiguities, same_slice):
            yield {"callee": observation}


def compare(before, after):
    """Show added/removed observations separately from movement in the binary."""
    if before["tool"] != after["tool"] or (before.get("kind") == "decision") != (
        after.get("kind") == "decision"
    ):
        raise ValueError("Choose two reports of the same kind")

    ambiguous = []
    same = bool(before["image"].get("sha256")) and before["image"]["sha256"] == after["image"].get(
        "sha256"
    )

    def index(r):
        return Counter(json.dumps(row, sort_keys=True) for row in semantic_rows(r, ambiguous, same))

    def unpack(delta):
        return [json.loads(k) for k in sorted(delta.elements())]

    a, b = index(before), index(after)
    assessment = comparability(before, after, bool(ambiguous))
    return {
        "before": site(before),
        "after": site(after),
        "architectures": [r["image"]["architecture"] for r in (before, after)],
        "same_slice": same,
        "ambiguous": sorted(set(ambiguous)),
        **(
            {"call_instructions": [before["mnemonic"], after["mnemonic"]]}
            if "call_site" in before
            else {}
        ),
        "relocated": site(before) != site(after),
        "changed": a != b or assessment["review_required"],
        "observations_changed": a != b,
        "comparability": assessment,
        "added": unpack(b - a),
        "removed": unpack(a - b),
    }


def verify_one(ctx, path, report):
    if report.get("analysis_state") == "incomplete":
        raise ValueError("Saved analysis was incomplete")
    if report["tool"] == "hopper_explain_call.py":
        reopen_investigation(ctx, path)
        return
    _, slide, file_delta = _image_mapping(ctx, report["image"])
    address = _investigation_address(site(report)) + slide
    caller = report.get("selected_caller")
    if caller is not None:
        caller = _investigation_address(caller) + slide
    if "bytes" not in report or ctx.text.read(address - ctx.text.slide, 4).hex() != report["bytes"]:
        raise ValueError("Saved instruction bytes differ")
    kind = TOOLS[report["tool"]]
    if kind == "value":
        from hopper_explain_value import explain_value

        fresh = explain_value(
            ctx.path,
            address,
            report["register"],
            ctx.image["architecture"],
            caller=caller,
            after=report["position"] == "after",
        )
    elif kind == "authentication":
        from hopper_toolkit import AnalysisContext as ToolkitContext
        from hopper_toolkit import authentication_report

        with ToolkitContext(ctx.path, ctx.image["architecture"]) as verified:
            fresh = authentication_report(verified, address, caller)
    elif kind == "memory":
        from hopper_explain_memory import explain_memory

        fresh = explain_memory(
            ctx.path,
            address,
            ctx.image["architecture"],
            caller=caller,
            include_capture=not report["version"].startswith(("1.", "2.0.")),
        )
    else:
        analyze = (
            function_report
            if kind == "function"
            else decision_report
            if report.get("kind") == "decision"
            else branch_report
        )
        fresh = analyze(ctx, address, caller)
    _check_investigation_evidence(report, fresh, slide, file_delta, kind)


def verify(binary, inputs):
    result = []
    contexts = {}
    with ExitStack() as stack:
        for path, report in records(inputs):
            arch = report["image"]["architecture"]
            if arch not in ("arm64", "arm64e"):
                raise ValueError("Expected arm64 or arm64e")
            try:
                status = "verified"
                if report.get("kind") == "object":
                    objects.verify(binary, report)
                elif report.get("kind") == "crash":
                    status = crashes.verify(binary, report)["status"]
                else:
                    if arch not in contexts:
                        contexts[arch] = stack.enter_context(AnalysisContext(binary, arch))
                    verify_one(contexts[arch], path, report)
            except (TypeError, KeyError, AttributeError, ValueError) as error:
                raise ValueError(f"{path}: {error}") from error
            result.append(
                {"file": str(path), "site": site(report), "arch": arch, "status": status}
            )
    return result


def page(inputs, output=None):
    """Render a portable review. No filenames or saved values enter the script."""
    cards = []
    for path, record in records(inputs, preserve=True):
        if output is not None:
            check_outputs(path, output)
        view, omitted = project(record, "html")
        row = describe_record(report_digest(record), primary_report(view))
        if omitted:
            row["unresolved"].append("Withheld " + ", ".join(omitted))
        cards.append(card(row, list(evidence(view)), len(cards) + 1))
    return render_page(cards)


def batch(binary, addresses, arch, out):
    """Build and check a new report directory before making it visible."""
    from hopper_toolkit import AnalysisContext as ToolkitContext
    from hopper_toolkit import inspect_site

    out = Path(out)
    if out.exists() or out.is_symlink():
        raise ValueError("Choose a new output directory")
    if not 1 <= len(addresses) <= 128 or len(set(addresses)) != len(addresses):
        raise ValueError("Select 1–128 distinct addresses")
    with TemporaryDirectory(dir=out.parent) as temp:
        stage = Path(temp) / "reports"
        stage.mkdir()
        with ToolkitContext(binary, arch) as ctx:
            for address in addresses:
                kind, report, _, _ = inspect_site(ctx, address)
                write_json(stage / f"{address:#x}-{kind}.json", report)
        verify(binary, [stage])
        (stage / "index.html").write_text(page([stage]), encoding="utf-8")
        if out.exists() or out.is_symlink():
            raise ValueError("Output directory appeared during analysis")
        stage.rename(out)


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
            delta = compare(read(args.before), read(args.after))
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

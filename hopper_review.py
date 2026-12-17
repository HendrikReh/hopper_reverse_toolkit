"""Review saved Hopper investigations without loading or running the original program."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from xml.etree import ElementTree as ET

from hopper_explain_call import (
    _format_path,
    _investigation_header,
    _read_record,
    atomic_output,
    check_outputs,
    make_investigation,
)

TOOLS = {
    f"hopper_explain_{name}.py": name for name in ("branch", "call", "memory", "value", "function")
}


def read(path):
    data = _read_record(path)
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("tool"), str)
        or data["tool"] not in TOOLS
    ):
        raise ValueError("Expected a saved explanation or investigation")
    _investigation_header(data, data["tool"])
    if data.get("kind") == "dispatch_investigation":
        saved = make_investigation(data.get("call"), data.get("candidate"), data.get("destination"))
        if data != saved:
            raise ValueError("Invalid investigation envelope")
        report = data["call"]
    else:
        report = data
    image = report.get("image")
    if (
        not isinstance(image, dict)
        or not image.get("architecture")
        or not re.fullmatch(r"0x[0-9a-f]{1,16}", site(report))
    ):
        raise ValueError("Missing address or image")
    return report


def site(report):
    return str(report.get("call_site") or report.get("site") or "")


def facts(report):
    """Emit one path at a time. Never combine unrelated alternatives."""
    flow = report.get("result_flow", {})
    for row in flow.get("alternatives", []):
        yield f"{row['class']} → {row['value']}", row
    for row in [*flow.get("callee_results", []), *report.get("paths", [])]:
        yield _format_path(row), row
    for f in report.get("fields", []):
        yield f"{f['owner']}.{f['name']} = {f['value']}", f
    if "register" in report and "result" in report:
        value = report["result"]
        yield f"{report['register']} = {value.get('value', '?')}", value
    for step in report.get("across_calls", []) or flow.get("uses", []):
        yield step["instruction"], {"evidence": [step], "status": "inferred"}
    if report.get("summary"):
        yield report["summary"], report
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    view = commands.add_parser("graph", help="Graph a saved investigation")
    view.add_argument("input", type=Path)
    view.add_argument("output", type=Path)
    view.add_argument("--format", choices=("mermaid", "graphml"))
    args = parser.parse_args()
    try:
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

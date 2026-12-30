"""Bind core services to the packaged legacy readers, analyzers and workspace."""

from __future__ import annotations

import json
import re
from collections import Counter
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET

import hopper_crash as crashes
import hopper_object as objects
from _review_page import card, render_page
from _workspace import evidence, primary_report, project, report_digest
from src.hopper_core.codec import read_report
from src.hopper_core.comparison import comparability
from src.hopper_core.candidates import result_identity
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

import hopper_toolkit as h
from _workspace import Workspace, image_identity, facts, limits
from src.hopper_core import services
from src.hopper_core.services import explain_claims
from src.hopper_core.evidence import citations
from src.hopper_core.providers import TOOLS, Operation, for_report


from src.hopper_core.operations import Interrupted, operation_scope


@contextmanager
def engine_scope(budget):
    """Bind the same request to each independently generated engine and restore on exit."""
    import hopper_explain_call
    import hopper_explain_memory
    import hopper_explain_value

    with ExitStack() as stack:
        stack.enter_context(operation_scope(budget))
        for engine in (h, hopper_explain_call, hopper_explain_memory, hopper_explain_value):
            stack.enter_context(engine.operation_scope(budget))
        yield


def read(path, *, preserve=False):
    path = Path(path)
    if _managed_reports(path.parent):
        return _workspace_record(Workspace(path.parent.parent), path, preserve)
    data = read_report(path).record()
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("tool"), str)
        or data["tool"] not in TOOLS
    ):
        raise ValueError("Expected a saved explanation or investigation")
    for_report(data, Operation.VALIDATE)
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


def _managed_reports(folder):
    return folder.name == "reports" and (
        (folder.parent / "manifest.json").exists() or (folder.parent / "generations").exists()
    )


def _workspace_record(ws, path, preserve):
    if path.suffix != ".json":
        raise ValueError("Select a saved JSON report")
    record = ws.load(path.stem)
    return record if preserve else primary_report(record)


def records(inputs, *, preserve=False):
    """Expand explicit files or one level of a report directory, deterministically."""
    seen = set()
    total = 0
    for name in inputs:
        path = Path(name)
        if path.is_dir() and _managed_reports(path):
            ws = Workspace(path.parent)
            for rid, record in ws.records():
                file = path / (rid + ".json")
                if file.resolve() in seen:
                    continue
                seen.add(file.resolve())
                total += file.stat().st_size
                if len(seen) > WorkspaceLimits.reports or total > WorkspaceLimits.workspace_bytes:
                    raise ValueError("Select at most 256 records and 64 MiB per review")
                yield file, record if preserve else primary_report(record)
            continue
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
    kind = for_report(report, Operation.SUMMARIZE).kind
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


def _choice_key(candidate, same_slice):
    identity = result_identity(candidate)
    if not same_slice:
        # Machine addresses move across builds. Pair semantic names and slots,
        # and signal ambiguity below when that collapses distinct candidates.
        for key in ("implementation", "entry", "caller", "witness_table", "slot_address"):
            identity.pop(key, None)
    return identity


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

    dispatch = report.get("dispatch") or {}
    candidates = dispatch.get("candidates", [])
    identities = {}
    for candidate in candidates:
        key = _choice_key(candidate, same_slice)
        marker = json.dumps(key, sort_keys=True)
        if not same_slice and (not key or (marker in identities and identities[marker] != result_identity(candidate))):
            ambiguities.append("dispatch candidate")
        identities[marker] = result_identity(candidate)
        yield {"dispatch": dispatch.get("kind"), "candidate": key}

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
        binding = {}
        if "candidate_identity" in row:
            binding = {"candidate_identity": _choice_key(row["candidate_identity"], same_slice)}
        elif candidates and "body" in row:
            matches = [c for c in candidates if h._matches_result(row, c)]
            if len(matches) == 1:
                binding = {"candidate_identity": _choice_key(matches[0], same_slice)}
            elif len(matches) > 1:
                ambiguities.append("legacy candidate binding")
        yield {
            **binding,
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
    original = before, after
    before, after = map(primary_report, original)
    if before["tool"] != after["tool"] or (before.get("kind") == "decision") != (
        after.get("kind") == "decision"
    ):
        raise ValueError("Choose two reports of the same kind")

    ambiguous = []
    same = bool(before["image"].get("sha256")) and before["image"]["sha256"] == after["image"].get(
        "sha256"
    )

    def index(record, report):
        observations = Counter(json.dumps(row, sort_keys=True) for row in semantic_rows(report, ambiguous, same))
        if record is not report:
            if record["candidate"] is not None:
                selection = _choice_key(record["candidate"], same)
                observations[json.dumps({"selection": selection}, sort_keys=True)] += 1
            if record["destination"] is not None:
                for row in semantic_rows(record["destination"], ambiguous, same):
                    observations[json.dumps({"destination": row}, sort_keys=True)] += 1
        return observations

    def unpack(delta):
        return [json.loads(k) for k in sorted(delta.elements())]

    a, b = index(original[0], before), index(original[1], after)
    assessment = comparability(before, after, bool(ambiguous))
    left, right = (record.get("destination") if record is not report else None
                   for record, report in zip(original, (before, after)))
    if left is not None and right is not None:
        destination = comparability(left, right, bool(ambiguous))
        assessment["destination"] = destination
        assessment["review_required"] |= destination["review_required"]
        if destination["attribution"] == "indeterminate" or assessment["attribution"] == "same_contract":
            assessment["attribution"] = destination["attribution"]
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
        cards.append(Workspace.index_card(report_digest(record), record, len(cards) + 1))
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


def images(paths):
    for path in paths:
        relocatable = objects.identities(path)
        if relocatable:
            for image in relocatable.values():
                yield path, image
            continue
        found = False
        for arch in ("arm64", "arm64e"):
            try:
                image, _ = h.select_image(path, arch)
            except h.SliceUnavailable:
                continue
            found = True
            yield path, image
        if not found:
            raise ValueError("Select an arm64 or arm64e image")


def initialize(root, paths, extra_reports=()):
    items = list(images(paths))
    h.check_limit("images",len(items),h.WorkspaceLimits.images,"Register at most 32 Apple Silicon slices")
    reports = [
        objects.inventory(path, image)
        for path, image in items
        if image["format"] == objects.FORMAT
    ]
    return Workspace.create(root, [image for _, image in items], [*reports, *extra_reports])


def steps(record):
    report = primary_report(record)
    for_report(report, Operation.EVIDENCE)
    return services.ordered_steps(report, evidence(record))


def cited_steps(record):
    return citations(primary_report(record), steps(record))


def summarize(report, proof):
    return services.summarize(report, proof, facts(report), limits(report))


def observations(report):
    return services.observations(report, facts(report))


def verify_record(record, binary, *, strict=False):
    report = primary_report(record)
    provider = for_report(report, Operation.VERIFY)
    arch = report["image"]["architecture"]
    try:
        if provider.kind == "object":
            objects.verify(binary, report)
            return {"status": "verified", "message": "Object slice and inventory reproduced."}
        if provider.kind == "crash":
            return (crashes.verify if strict else crashes.check)(binary, report)
        with AnalysisContext(binary, arch) as ctx:
            if image_identity(ctx.image) != image_identity(report["image"]):
                if strict:
                    raise ValueError("Different build or slice")
                return {
                    "status": "stale",
                    "message": "Different build or slice. Saved evidence is unchanged.",
                }
            try:
                verify_one(ctx, record, report)
            except Interrupted:
                raise
            except ValueError as exc:
                if strict:
                    raise
                return {"status": "changed", "message": str(exc)}
    except Interrupted:
        raise
    except (ValueError, OSError) as exc:
        if strict:
            raise
        return {"status": "stale", "message": str(exc)}
    return {"status": "verified", "message": "Slice identity, bytes and findings reproduced."}

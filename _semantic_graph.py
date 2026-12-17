"""Physical call-site annotations and alternate logical edges for the CLI tools."""

from __future__ import annotations

from _hopper_utils import identifier, links
from hopper_explain_call import STUB_SECTIONS

MAX_SITES = 8192
MAX_EXPLANATIONS = 128
MAX_METHODS = 64


def verify_image(first, second):
    for key in (
        "uuid",
        "cpu_type",
        "cpu_subtype",
        "architecture",
        "sha256",
        "preferred_base",
    ):
        if first.get(key) is None or first[key] != second.get(key):
            raise ValueError(f"Different Mach-O images ({key})")


def call_sites(edges):
    """Hopper can return the stub and multiple Objective-C methods for one instruction."""
    groups = {}
    for index, edge in enumerate(edges):
        site = identifier(edge, "call_site")
        key = (identifier(edge, "source"), site) if site else index
        groups.setdefault(key, []).append(edge)
    for group in groups.values():
        direct = [
            e for e in group if e.get("call_type") == 2 or e.get("call_type_name") == "direct"
        ]
        if (
            len(group) == 1
            and group[0].get("call_type") != 3
            and group[0].get("call_type_name") != "objc"
        ):
            yield group[0]
            continue
        if len(direct) == 1:
            call = direct[0].copy()
        else:
            call = {
                **group[0],
                "target": None,
                "call_type": 1,
                "call_type_name": "unknown",
            }
            call.pop("target_name", None)
        call["references"] = group
        yield call


def hopper_edge(call, stubs):
    """Describe exported evidence without interpreting a name as a binding."""
    target = identifier(call, "target")
    direct = call.get("call_type") == 2 or call.get("call_type_name") == "direct"
    evidence = {"source": "Hopper", "type": call.get("call_type_name", call.get("call_type"))}
    if not target:
        kind, confidence = "unresolved", "unknown"
    elif direct:
        kind, confidence = "direct", "reported"
        for start, end, name in stubs:
            if start <= int(target, 16) < end:
                kind, evidence["section"] = "stub", name
                break
    else:
        kind, confidence = "reference", "candidate"
    call.update(kind=kind, confidence=confidence, evidence=evidence)


def logical_edges(call, report, ctx, slide):
    """Project a site through recognized adapters. Dispatch stays conditional."""
    base = {
        key: call.get(key)
        for key in ("source", "call_site", "target", "kind", "confidence", "evidence")
    }
    evidence = base["evidence"]
    candidates = {}

    def shown(address):
        return hex(int(address, 16) + slide)

    if call["kind"] == "indirect" and base["target"]:
        target = base["target"]
        candidates[target] = ("indirect", target, {"reference": "Hopper"})
    for ref in call.get("references", []):
        target = identifier(ref, "target")
        if target and (ref.get("call_type") == 3 or ref.get("call_type_name") == "objc"):
            candidates[target] = ("objc", target, {"reference": "Hopper objc"})

    if report.get("selector"):
        evidence["selector"] = report["selector"]
        for method in report.get("candidates", [])[:MAX_METHODS]:
            entry = shown(method["entry"])
            target = shown(method["tail_target"]) if method.get("tail_target") else entry
            proof = {"method_entry": entry}
            if method.get("display_class"):
                proof["class"] = method["display_class"]
            if target != entry:
                proof["tail_target"] = target
            candidates[entry] = ("objc", target, proof)
    flow = report.get("flow", {})
    register = flow.get("target_register")
    if register:
        value = flow["inputs"].get(register, {})
        for item in value.get("alternatives", [value]):
            addr = item.get("value")
            if item.get("unsigned_origin"):
                addr = int(item["unsigned_origin"], 16)
            if isinstance(addr, int) and not addr % 4 and ctx.text.location(addr)[0] == "__text":
                target = hex(addr + slide)
                candidates[target] = ("indirect", target, {"register": register})

    if "import" in report:
        binding = report["import"]
        evidence["import"] = binding["library"] + "/" + binding["symbol"]
    if candidates or report.get("selector") or register:
        # Keep a null destination as well: other receivers or paths may exist.
        if base["target"] and call["kind"] != "indirect":
            evidence = {**evidence, "via": base["target"]}
        yield dict(base, target=None, kind="unresolved", confidence="unknown", evidence=evidence)
        for kind, target, proof in candidates.values():
            yield dict(
                base,
                target=target,
                kind=kind,
                confidence="candidate",
                evidence={**evidence, **proof},
            )
    elif "import" in report:
        yield dict(
            base,
            kind="import",
            target="import:" + evidence["import"],
            evidence={**evidence, "via": base["target"]},
        )
    elif "forward_to" in report:
        yield dict(
            base,
            kind="forward",
            target=shown(report["forward_to"]),
            evidence={
                **evidence,
                "via": base["target"],
                "branch_bytes": report["branch_bytes"],
            },
        )
    else:
        yield base


def check_site(ctx, call, slide, entries):
    """Check the instruction. Return None to request a full call explanation."""
    site = int(call["call_site"], 16) - slide
    transfer = ctx.transfer(site)
    kind, target = transfer["kind"], transfer.get("target")
    evidence = {
        "source": "binary",
        "mnemonic": transfer.get("mnemonic"),
        "bytes": transfer.get("bytes"),
    }
    call.update(evidence=evidence, confidence="unknown")
    if not target:
        if kind == "call":
            call["kind"] = "indirect"
            if call.get("target"):
                call["confidence"] = "candidate"
            return None
        call["kind"] = kind if kind == "stub" else "unresolved"
        return {}
    address = int(target, 16)
    evidence["destination"] = hex(address + slide)
    section = ctx.text.location(address)[0]
    if section in STUB_SECTIONS:
        evidence["section"] = section
    if call.get("target") and evidence["destination"] != call["target"]:
        call["kind"] = "reference"
        raise ValueError("Hopper target differs from binary")
    if kind == "unknown":
        return {}
    if call.get("target"):
        call["confidence"] = "confirmed"
    if kind != "call":
        call["kind"] = kind
        if kind == "tail" and section in STUB_SECTIONS:
            return None
        return {}
    if "section" in evidence:
        call["kind"] = "stub"
        return None
    call["kind"] = "direct"
    if call.get("target") in entries and section == "__text":
        onward = ctx.transfer(address)
        if onward["kind"] == "tail" and onward.get("target"):
            return {"forward_to": onward["target"], "branch_bytes": onward["bytes"]}
    return {}


def analyze_sites(data, ctx=None):
    """Bound binary work independently of the size of the input graph."""
    image = data.get("image")
    slide = int(image["image_base"], 16) - int(image["preferred_base"], 16) if ctx else 0
    stubs = []
    for segment in data.get("segments", []):
        for section in segment.get("sections", []):
            if section.get("name") in STUB_SECTIONS and section.get("start"):
                start = int(section["start"], 16)
                stubs.append((start, start + section["length"], section["name"]))
    entries = {f["address"] for f in data["functions"]} if ctx else set()
    warnings = data.setdefault("warnings", [])
    explanations = 0
    for i, call in enumerate(data["calls"]):
        hopper_edge(call, stubs)
        report = {}
        if ctx and i == MAX_SITES:
            warnings.append(f"Binary analysis limited to {MAX_SITES} grouped calls")
        if ctx and i < MAX_SITES and call.get("call_site"):
            try:
                report = check_site(ctx, call, slide, entries)
                if report is None:
                    explanations += 1
                    if explanations <= MAX_EXPLANATIONS:
                        if call["kind"] == "tail":
                            report = ctx.explain_tail(int(call["call_site"], 16) - slide)
                        else:
                            report = ctx.explain(int(call["call_site"], 16) - slide)
                        warnings.extend(
                            f"{call['call_site']}: {w}" for w in report.get("warnings", [])
                        )
                        if len(report.get("candidates", [])) > MAX_METHODS:
                            warnings.append(
                                f"Method list limited to {MAX_METHODS} at {call['call_site']}"
                            )
                    elif explanations == MAX_EXPLANATIONS + 1:
                        warnings.append(
                            f"Stub and register analysis limited to {MAX_EXPLANATIONS} calls"
                        )
            except (OSError, ValueError) as error:
                warnings.append(f"{call['call_site']}: {error}")
        # A stub’s own branch is already represented by the originating transfer.
        if call["kind"] == "stub" and call["evidence"].get("mnemonic") in ("br", "braa"):
            continue
        yield from logical_edges(call, report or {}, ctx, slide)


def enrich_views(data, binary=None):
    if binary is None:
        data["logical_calls"] = list(analyze_sites(data))
        return
    image = data.get("image")
    if not image:
        raise ValueError("--binary requires identified exports")
    from hopper_explain_call import AnalysisContext

    with AnalysisContext(binary, arch=image["architecture"]) as ctx:
        verify_image(image, ctx.image)
        data["logical_calls"] = list(analyze_sites(data, ctx))


def view_edges(data, view):
    """Accept raw exports, older enriched files and both current views."""
    if view not in ("physical", "logical"):
        raise ValueError("Expected a physical or logical view")
    key = "calls" if view == "physical" else "logical_calls"
    if key in data:
        edges = data[key]
        if not isinstance(edges, list) or not all(isinstance(edge, dict) for edge in edges):
            raise TypeError(f"Expected a list of objects for {key}")
        if key == "logical_calls" or any("confidence" in edge for edge in edges):
            for edge in edges:
                if (
                    not isinstance(edge.get("evidence"), dict)
                    or not {"kind", "confidence"} <= edge.keys()
                ):
                    raise TypeError(f"Expected kind, confidence and an evidence object for {key}")
            return edges
    calls = data.get("calls")
    if calls is None:
        calls = (
            call_sites(data["edges"])
            if "edges" in data
            else (
                {"source": source, "target": target}
                for source, target in links(data.get("functions", []), None)
            )
        )
    converted = {"calls": [call.copy() for call in calls], "segments": data.get("segments", [])}
    enrich_views(converted)
    return converted[key]


def endpoint(edge, index):
    return identifier(edge, "target") or f"unresolved:{index}"

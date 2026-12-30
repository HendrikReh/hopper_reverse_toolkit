"""Physical call-site annotations and alternate logical edges for the CLI tools."""

from __future__ import annotations

from _hopper_utils import identifier, links
from hopper_explain_call import STUB_SECTIONS, TraceLimit, indirect_call, reachable

from src.hopper_core.limits import AnalysisBudget, truncation

MAX_SITES = AnalysisBudget.sites
MAX_EXPLANATIONS = AnalysisBudget.explanations
MAX_METHODS = AnalysisBudget.candidates


def exhausted(data, name, maximum):
    limits = data.setdefault("truncations", [])
    item = truncation(name, maximum)
    if item not in limits:
        limits.append(item)

DISPATCH_ROLES = {
    "swift_protocol": "protocol witness",
    "swift_class": "class method",
    "swift_closure": "Swift closure",
    "c_callback": "C callback",
    "cpp_virtual": "virtual method",
    "objc": "Objective-C method",
    "indirect": "indirect target",
    "forward": "forwarding thunk",
}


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


def dispatch_evidence(record, slide):
    """Move structured addresses to the export base. Preserve offsets and instruction text."""
    result = {}
    for key, value in record.items():
        if key == "candidates":
            continue
        if key == "signing" and isinstance(value, dict):
            value = dispatch_evidence(value, slide)
        elif key == "evidence":
            value = [dispatch_evidence(step, slide) for step in value]
        elif (
            isinstance(value, str)
            and value.startswith("0x")
            and (
                key.endswith("_address")
                or key
                in (
                    "address",
                    "entry",
                    "implementation",
                    "witness_table",
                    "caller",
                    "target",
                    "origin",
                )
            )
        ):
            value = hex(int(value, 16) + slide)
        result[key] = value
    return result


def legacy_candidates(call, report, ctx, slide):
    """Keep earlier register reports and entries identified by Objective-C metadata."""
    dispatch = report.get("dispatch")
    flow = report.get("flow", {})
    register = flow.get("target_register")
    candidates = {}

    def shown(address):
        return hex(int(address, 16) + slide)

    # A classified site owns its candidate set, even when it is empty.
    # A Hopper target or register hint must not bypass the analysis.
    if not dispatch:
        if call["kind"] == "indirect" and call["target"]:
            target = call["target"]
            candidates[target] = ("indirect", target, {"reference": "Hopper"})
        if register:
            value = flow["inputs"].get(register, {})
            for item in value.get("alternatives", [value]):
                addr = item.get("value")
                if item.get("unsigned_origin"):
                    addr = int(item["unsigned_origin"], 16)
                if (
                    isinstance(addr, int)
                    and not addr % 4
                    and ctx.text.location(addr)[0] == "__text"
                ):
                    target = hex(addr + slide)
                    candidates[target] = ("indirect", target, {"register": register})

    if not dispatch or dispatch["kind"] == "objc":
        for ref in call.get("references", []):
            target = identifier(ref, "target")
            if target and (ref.get("call_type") == 3 or ref.get("call_type_name") == "objc"):
                candidates[target] = ("objc", target, {"reference": "Hopper objc"})
        if report.get("selector"):
            for method in report.get("candidates", [])[:MAX_METHODS]:
                entry = shown(method["entry"])
                target = shown(method["tail_target"]) if method.get("tail_target") else entry
                proof = {"method_entry": entry}
                if method.get("display_class"):
                    proof["class"] = method["display_class"]
                if target != entry:
                    proof["tail_target"] = target
                candidates[entry] = ("objc", target, proof)

    return candidates


def logical_edges(call, report, ctx, slide):
    """Project a site through recognized adapters. Dispatch stays conditional."""
    base = {
        key: call.get(key)
        for key in ("source", "call_site", "target", "kind", "confidence", "evidence")
    }
    evidence = base["evidence"]
    dispatch = report.get("dispatch") or {}
    register = report.get("flow", {}).get("target_register")
    candidates = legacy_candidates(call, report, ctx, slide)
    if report.get("selector"):
        evidence["selector"] = report["selector"]
    if "import" in report:
        binding = report["import"]
        evidence["import"] = binding["library"] + "/" + binding["symbol"]

    if dispatch:
        evidence = {**evidence, "dispatch": dispatch_evidence(dispatch, slide)}
        if register:
            evidence["register"] = register
        for index, item in enumerate(dispatch.get("candidates", [])[:MAX_METHODS]):
            if not item.get("implementation") or item.get("confidence") != "candidate":
                continue
            candidate = dispatch_evidence(item, slide)
            target = candidate["implementation"]
            entry = candidate.get("entry") or target
            # Merge a legacy Objective-C method by entry. Distinct conformers
            # or callers may share both an entry and an implementation.
            previous = candidates.pop(entry, None)
            proof = previous[2] if previous else {}
            candidates[index] = (dispatch["kind"], target, {**proof, "candidate": candidate})

    if dispatch or candidates or report.get("selector") or register:
        kind = dispatch.get("kind")
        if not kind:
            objc = report.get("selector") or any(k == "objc" for k, _, _ in candidates.values())
            kind = "objc" if objc else "indirect"
        base["dispatch_kind"] = call["dispatch_kind"] = kind
        # Keep a null destination as well: other receivers or paths may exist.
        if base["target"] and call["kind"] != "indirect":
            evidence = {**evidence, "via": base["target"]}
        yield dict(base, target=None, kind="unresolved", confidence="unknown", evidence=evidence)
        for kind, target, proof in candidates.values():
            yield dict(
                base,
                target=target,
                kind=kind,
                dispatch_kind=kind,
                role=DISPATCH_ROLES.get(kind, kind),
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
        call["dispatch_kind"] = "forward"
        yield dict(
            base,
            kind="forward",
            dispatch_kind="forward",
            role=DISPATCH_ROLES["forward"],
            target=hex(int(report["forward_to"], 16) + slide),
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


def discover_calls(data, ctx, slide):
    """Hopper can omit calls with no xrefs. Require both a verified start and a reported block."""
    known = {e["call_site"] for e in data["calls"] if e.get("call_site")}
    warnings = data.setdefault("warnings", [])
    budget = AnalysisBudget.discovery_bytes
    count = 0
    for i, func in enumerate(data["functions"]):
        if i >= AnalysisBudget.discovery_functions or budget <= 0 or count >= AnalysisBudget.discovery_sites:
            name = ("discovery_functions" if i >= AnalysisBudget.discovery_functions else
                    "discovery_bytes" if budget <= 0 else "discovery_sites")
            exhausted(data, name, getattr(AnalysisBudget, name))
            warnings.append("Additional indirect call discovery reached its scan limit")
            return
        blocks = func.get("basic_blocks")
        if not blocks or not isinstance(blocks, list):
            continue
        try:
            entry = int(func["address"], 16) - slide
            if ctx.text.location(entry)[0] != "__text":
                continue
            flow = ctx.flow()
            if flow.entry(entry) != entry:
                continue
            words = flow.words(entry)
            budget -= 4 * len(words)
            if budget < 0:
                exhausted(data, "discovery_bytes", AnalysisBudget.discovery_bytes)
                warnings.append("Additional indirect call discovery reached its byte limit")
                return
            spans = [
                (int(b["start"], 16) - slide, int(b["end"], 16) - slide)
                for b in blocks[:4096]
                if isinstance(b, dict) and b.get("start") and b.get("end")
            ]
            for pc in reachable(words, entry):
                if not indirect_call(words[pc]):
                    continue
                site = hex(pc + slide)
                if site in known or not any(a <= pc and pc + 4 <= b for a, b in spans):
                    continue
                if count >= AnalysisBudget.discovery_sites:
                    exhausted(data, "discovery_sites", AnalysisBudget.discovery_sites)
                    warnings.append("Additional indirect call discovery reached its site limit")
                    return
                known.add(site)
                count += 1
                yield {
                    "source": func["address"],
                    "call_site": site,
                    "target": None,
                    "references": [],
                    "kind": "indirect",
                    "confidence": "unknown",
                    "evidence": {
                        "source": "binary",
                        "bytes": words[pc].to_bytes(4, "little").hex(),
                        "mnemonic": indirect_call(words[pc]),
                    },
                    "discovered": True,
                }
        except (TraceLimit, ValueError, TypeError):
            # Missing or oversized boundaries are not evidence of another call.
            continue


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
    data.pop("discovered_calls", None)
    data.pop("truncations", None)
    discovered = []
    if ctx:
        discovered = list(discover_calls(data, ctx, slide))
        if discovered:
            data["discovered_calls"] = discovered
    for i, call in enumerate([*data["calls"], *discovered]):
        call.pop("dispatch_kind", None)
        from_binary = i >= len(data["calls"])
        if not from_binary:
            call.pop("discovered", None)
            hopper_edge(call, stubs)
        report = {}
        if ctx and i == MAX_SITES:
            exhausted(data, "sites", MAX_SITES)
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
                        if (
                            max(
                                len(report.get("candidates", [])),
                                len((report.get("dispatch") or {}).get("candidates", [])),
                            )
                            > MAX_METHODS
                        ):
                            exhausted(data, "candidates", MAX_METHODS)
                            warnings.append(
                                f"Candidate list limited to {MAX_METHODS} at {call['call_site']}"
                            )
                    elif explanations == MAX_EXPLANATIONS + 1:
                        exhausted(data, "explanations", MAX_EXPLANATIONS)
                        warnings.append(
                            f"Stub and register analysis limited to {MAX_EXPLANATIONS} calls"
                        )
            except (OSError, ValueError) as error:
                warnings.append(f"{call['call_site']}: {error}")
        if from_binary:
            call["evidence"]["discovered"] = True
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
                for field in ("dispatch", "candidate"):
                    if not isinstance(edge["evidence"].get(field, {}), dict):
                        raise TypeError(f"Expected an evidence.{field} object for {key}")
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


def add_view_arguments(parser):
    parser.add_argument("--view", choices=("physical", "logical"), help="Show labeled call sites")
    filters = parser.add_argument_group("Edge filters", "Filters default to the logical view.")
    filters.add_argument(
        "--dispatch-kind", choices=DISPATCH_ROLES, help="Include unknown alternatives"
    )
    filters.add_argument("--confidence", choices=("candidate", "unknown", "reported", "confirmed"))
    filters.add_argument("--source", help="Originating function address in the export")


def select_edges(data, view, dispatch_kind, confidence, source):
    """Apply the same filters to both graph formats before ranking or emitting nodes."""
    filtered = any(value is not None for value in (dispatch_kind, confidence, source))
    if filtered and not view:
        view = "logical"
    if not view:
        return None, data.get("edges", data.get("calls", [])), False
    edges = view_edges(data, view)
    if dispatch_kind is not None:
        # Older logical graphs tag the candidates but leave their unresolved
        # counterpart unclassified. Match those by caller and instruction.
        sites = {
            (identifier(e, "source"), identifier(e, "call_site"))
            for e in edges
            if e.get("kind") == dispatch_kind
            and identifier(e, "call_site")
            and "dispatch_kind" not in e
        }
        edges = [
            e
            for e in edges
            if e.get("dispatch_kind", e["kind"]) == dispatch_kind
            or (
                e["kind"] == "unresolved"
                and "dispatch_kind" not in e
                and (identifier(e, "source"), identifier(e, "call_site")) in sites
            )
        ]
    if confidence is not None or source is not None:
        edges = [
            edge
            for edge in edges
            if (confidence is None or edge["confidence"] == confidence)
            and (source is None or identifier(edge, "source") == source)
        ]
    return view, edges, filtered


def endpoint(edge, index):
    return identifier(edge, "target") or f"unresolved:{index}"

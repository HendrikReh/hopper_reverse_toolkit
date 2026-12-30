def _matching_fields(ctx, flow, entry, offsets, size):
    # A displacement alone cannot identify a Swift field. Require a dispatch
    # candidate whose exact method body, width and displacement all match.
    remaining = 32768
    calls = 24
    for start in flow.starts:
        if flow.text.location(start)[0] != "__text":
            continue
        try:
            words = flow.words(start)
        except TraceLimit:
            continue
        remaining -= len(words)
        if remaining < 0:
            raise TraceLimit("Field search instruction limit")
        for pc, w in words.items():
            if not indirect_call(w):
                continue
            calls -= 1
            if calls < 0:
                raise TraceLimit("Field search call limit")
            report = ctx.explain(pc + flow.text.slide)
            for row in report.get("result_flow", {}).get("alternatives", []):
                if row["body"] != flow.text.display(entry):
                    continue
                for field in row["fields"]:
                    if field["size"] == size and field["offset"] in offsets:
                        yield field, row["class"]


def _capture_context(ctx, flow, words, pc, base, offset, width, regs):
    """Require a Swift allocation, a returned code/context pair and a matching body load."""
    if (
        base != 0
        or offset < 16
        or width != 8
        or len(regs) != 1
        or words.get(pc - 4) != 0xAA0003E1
        or words.get(pc - 8, 0) >> 26 != 37
    ):
        return None
    alloc = ctx.explain(pc - 8 + ctx.text.slide)
    if alloc.get("import", {}).get("symbol") != "_swift_allocObject":
        return None
    machine = Registers(flow)
    machine.regs[1] = {**unknown("Context"), "context": True}
    for loc in range(pc + 4, pc + 48, 4):
        word = words.get(loc)
        if word in _RESULT_RETURNS:
            break
        if (
            word is None
            or branch_edges(loc, word) != (loc + 4,)
            or indirect_call(word)
            or word >> 26 == 37
        ):
            return None
        machine.execute(loc, word, loc + 4)
    else:
        return None
    ptr = machine.read(0)
    if not machine.read(1).get("context"):
        return None
    target = ptr.get("unsigned_origin")
    if not target and ptr.get("kind") == "address":
        target = hex(ptr["value"])
    if not target:
        return None
    body = int(target, 16) - ctx.text.slide
    if flow.entry(body) != body:
        return None
    first = flow.words(body)[body]
    load = memory_access(first)
    if not load or load[:4] != ("ldr", 20, offset, width):
        return None
    proof = [
        flow.step(pc - 8, words[pc - 8], "Swift object allocation"),
        flow.step(pc - 4, words[pc - 4], "Return context in x1"),
        flow.step(pc, words[pc], f"Store capture candidate at +{offset}"),
        *ptr["evidence"],
        flow.step(loc, words[loc], "Return code and context"),
        flow.step(body, first, f"Load through x20 at +{offset}"),
    ]
    return {
        "body": target,
        "offset": offset,
        "runtime_target": None,
        "evidence": proof,
        "status": "candidate",
    }


def memory_report(ctx, address, caller=None, *, include_capture=True):
    report = selection_report(ctx, address, "hopper_explain_memory.py")
    report["options"]["include_capture"] = include_capture
    flow = ctx.flow()
    pc = address - ctx.text.slide
    entry = flow.entry(pc)
    words = flow.words(entry)
    w = words[pc]
    access = memory_access(w)
    if not access:
        raise ValueError("Select an integer ldr, str, ldp or stp")
    op, base, offset, width, regs = access
    offsets = [offset + i * width for i in range(len(regs))]
    read = op.startswith("ld")
    label = "sp" if base == 31 else f"x{base}"
    step = flow.step(pc, w, f"{op} {width} bytes per register at [{label}, {offset:+}]")
    fields = []
    joined = OutcomeJoin(AnalysisBudget.alternatives)
    paths = joined.rows
    reads = []
    stores = []
    report.update(
        kind="memory",
        mnemonic=op,
        base=label,
        offset=offset,
        width=width,
        registers=[f"x{i}" if i != 31 else "zr" for i in regs],
        layout=[],
        fields=fields,
        paths=paths,
        status="unknown",
        stores=stores,
        reads=reads,
        evidence=[step],
        selected_caller=hex(caller) if caller is not None else None,
    )
    if report["analysis_state"] == "incomplete":
        report["warnings"].append("Wait for Hopper analysis to finish")
        return report
    if base == 20 and read:
        try:
            for field, receiver in _matching_fields(ctx, flow, entry, offsets, width):
                item = {
                    "receiver": receiver,
                    "owner": field["owner"],
                    "offset": field["offset"],
                    "name": field["name"],
                    "type_kind": field["type_kind"],
                    "inherited": field["owner"] != receiver,
                    "basis": "metadata",
                    "status": "candidate",
                }
                if item not in report["layout"]:
                    report["layout"].append(item)
                if field not in fields:
                    fields.append(field)
        except TraceLimit as error:
            report["warnings"].append(str(error))
    try:
        for m in _scenarios(
            flow, pc, None if caller is None else caller - ctx.text.slide, "memory", joined
        ):
            if read:
                m.execute(pc, w, pc + 4)
            values = {}
            for r in regs:
                v = m.read(r)
                if "value" in v and v.get("kind") != "address" and (r != 31 or not read):
                    values[f"x{r}" if r != 31 else "zr"] = numeric(
                        v["value"], width * 8, v["evidence"], "candidate"
                    )
            if values:
                row = _scenario_row(m, values, [step])
                if not joined.add(row, reachable=m.feasible):
                    break
    except TraceLimit as error:
        report["warnings"].append(str(error))
    report["warnings"].extend(joined.remainder)
    if joined.truncated:
        report["truncations"] = [truncation("alternatives", joined.maximum)]
    # Nearby offsets are navigation hints only. Never assign a value by proximity.
    for loc, opword in words.items():
        other = memory_access(opword)
        if (
            other
            and other[1] == base
            and other[3] == width
            and loc != pc
            and any(other[2] + i * width in offsets for i in range(len(other[4])))
        ):
            dest = reads if other[0].startswith("ld") else stores
            if len(dest) < 32:
                dest.append(
                    flow.step(loc, opword, other[0] + " matching displacement (possible alias)")
                )
    if not read and include_capture:
        try:
            capture = _capture_context(ctx, flow, words, pc, base, offset, width, regs)
            if capture:
                report["capture"] = capture
        except ValueError as error:
            report["warnings"].append(str(error))
    proof = _unique_steps(
        *(f["evidence"] for f in fields),
        *(p["evidence"] for p in paths),
        report.get("capture", {}).get("evidence", []),
    )
    for e in proof:
        if (
            e["instruction"].lower().startswith(("initialize field", "store ", "spill "))
            and e not in stores
        ):
            stores.append(e)
    report["evidence"] = _unique_steps(proof, stores, reads, [step])
    if fields or paths:
        report["status"] = "candidate"
    else:
        report["warnings"].append("Unresolved memory load or store. No proven matching value")
    return report


def explain_memory(path, address, arch=None, document=None, caller=None, *, include_capture=True):
    with AnalysisContext(path, arch, document) as ctx:
        return memory_report(ctx, address, caller, include_capture=include_capture)


def describe_memory(r):
    lines = [
        "Explain This Memory  " + r["site"],
        next(s["instruction"] for s in r["evidence"] if s["address"] == r["site"])
        + " · "
        + ", ".join(r["registers"]),
    ]
    for f in r["fields"]:
        lines.append(f"+{f['offset']}  {f['owner']}.{f['name']} = {f['value']} [candidate]")
    for item in r.get("layout", []):
        relation = "inherited" if item["inherited"] else "declared"
        lines.append(
            f"{item['type_kind']} {item['receiver']} · {relation} {item['name']} · metadata offset"
        )
    if "capture" in r:
        lines.append(
            f"Possible closure capture at +{r['offset']} read by {r['capture']['body']}. Runtime target unknown."
        )
    lines.extend(_format_path(p) for p in r["paths"])
    lines.append(f"{len(r['stores'])} possible stores · {len(r['reads'])} nearby reads")
    lines.extend(dict.fromkeys(t for p in r["paths"] for t in p["assumptions"]))
    return "\n".join([*lines, *r["warnings"]])


def memory_menu():
    doc = Document.getCurrentDocument()
    if not doc:
        raise ValueError("Open a Mach-O document first")
    address = doc.getCurrentAddress()
    with AnalysisContext(Path(doc.getExecutableFilePath()), document=doc) as ctx:
        r = memory_report(ctx, address)
        summary = describe_memory(r)
        doc.log(summary)
        while True:
            action = dispatch_action(
                ctx,
                summary,
                ["Close", "Go to Store…", "Find Reads…", "Explain Value…", "Show Layout…", "More…"],
            )
            if action == "More…":
                action = dispatch_action(
                    ctx,
                    "Reports and evidence",
                    ["Back", "Save Report…", "Why Unknown?", "Find Stores…"],
                )
                if action == "Back":
                    continue
            if action == "Close":
                return
            if action == "Why Unknown?":
                show_unknown(doc, r)
                return
            if action == "Save Report…":
                path = Document.askFile("Save report (.json or .md)", str(ctx.path.parent), True)
                if path:
                    verify_selection(ctx)
                    check_outputs(ctx.path, doc.getDatabaseFilePath(), path)
                    if Path(path).suffix.lower() in (".md", ".markdown"):
                        save_markdown(path, "Explain This Memory", summary, r["evidence"])
                    else:
                        write_json(path, r)
                continue
            if action == "Show Layout…":
                dispatch_action(
                    ctx,
                    "Candidate layout\n"
                    + summary
                    + ("\nNo verified field names" if not r["fields"] else ""),
                    ["Back"],
                )
                continue
            key = {"Find Reads…": "reads", "Explain Value…": "evidence"}.get(action, "stores")
            steps = r[key]
            if steps:
                doc.log("\n".join(show_steps(steps)))
                visit_uses(doc, address, steps)
                return
            dispatch_action(ctx, "No supported matches in this scope", ["Back"])

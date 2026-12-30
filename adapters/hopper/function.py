RETURNS = {0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF}
ARGUMENTS = tuple(f"x{i}" for i in range(8))


def reachable(words, entry):
    pending, visited = [entry], set()
    while pending:
        pc = pending.pop()
        if pc in words and pc not in visited:
            visited.add(pc)
            pending.extend(branch_edges(pc, words[pc]))
    return sorted(visited)


def argument_sources(flow, entry, site):
    """Track only uninterrupted register copies from entry to the call site."""
    words = flow.words(entry)
    labels = {i: f"x{i}" for i in range(8)}
    machine = Registers(flow)
    machine.regs = {
        i: {**unknown("Function argument"), "argument": name} for i, name in labels.items()
    }
    for pc, w in words.items():
        if pc == site:
            return {
                f"x{i}": v["argument"]
                for i, v in machine.regs.items()
                if i < 8 and "argument" in v and v["evidence"]
            }
        if branch_edges(pc, w) != (pc + 4,) or pc - entry >= MAX_STEPS * 4:
            break
        machine.execute(pc, w, pc + 4)
    return {}


def direct_return(ctx, entry, call, exit_pc):
    """Compose a simple local leaf and its caller without assuming an ABI for other registers."""
    if call["kind"] != "direct" or call["warnings"] or call["analysis_state"] == "incomplete":
        return None
    flow = ctx.flow()
    slide = ctx.text.slide
    site = int(call["call_site"], 16) - slide
    target = int(call["target"], 16) - slide
    if target == entry:
        return None
    wrapper = straight_return(flow, entry)
    body = straight_return(flow, target)
    if not wrapper or wrapper[1] != exit_pc or not body:
        return None
    if any(w >> 26 == 37 or indirect_call(w) for pc, w in body[0]):
        return None
    inputs = call["flow"]["inputs"]
    machine = Registers(flow)
    for i in range(3):
        value = inputs[f"x{i}"]
        if value["status"] in ("confirmed", "inferred") and "value" in value:
            machine.regs[i] = value
    machine.run(body[0], body[1])
    returned = machine.read(0)
    if "value" not in returned or flow.unsupported:
        return None
    sent = flow.step(site, flow.words(entry)[site], "bl " + call["target"])
    ret = flow.step(body[1], flow.words(target)[body[1]], "return to caller")
    caller = Registers(flow)
    caller.regs[0] = {**returned, "evidence": [sent, *returned["evidence"], ret]}
    caller.run([item for item in wrapper[0] if item[0] > site], exit_pc)
    result = caller.read(0)
    if "value" in result and ret in result["evidence"] and not flow.unsupported:
        return {**result, "status": "inferred"}
    return None


def describe_call_site(call):
    if call.get("selector"):
        return "Sends " + call["selector"]
    if call.get("import"):
        return "Calls " + call["import"]["name"]
    if call.get("target"):
        return "Calls " + (call.get("target_name") or call["target"])
    return "Indirect call via " + call["flow"].get("target_register", "unknown register")


def references(flow, words, sites):
    """Collect immediate constants and direct address constructions, without dereferencing data."""
    result = []
    for pc in sites:
        word = words[pc]
        if word & 0x1F000000 == 0x10000000:
            machine = Registers(flow)
            machine.execute(pc, word, pc + 4)
            register = word & 31
            second = words.get(pc + 4, 0)
            if word >> 31:
                if second & 0xFF8003E0 != 0x91000000 | register << 5:
                    continue
                register = second & 31
                machine.execute(pc + 4, second, pc + 8)
            value = machine.read(register)
            if "value" not in value:
                continue
            address = value["value"] - flow.text.slide
            section, _, size = flow.text.location(address)
            record = {
                "site": flow.text.display(pc),
                "address": hex(value["value"]),
                "section": section,
                "evidence": value["evidence"],
            }
            if section in ("__cstring", "__objc_methname", "__objc_classname"):
                raw, sep, _ = flow.text.read(address, min(size, 512)).partition(b"\0")
                name = raw.decode("utf8", errors="replace")
                if sep and name.isprintable():
                    record["string"] = name
            result.append(record)
        elif word & 0x7F800000 in (0x12800000, 0x52800000) and word & 31 != 31:
            machine = Registers(flow)
            reg = word & 31
            machine.execute(pc, word, pc + 4)
            for loc in range(pc + 4, pc + 16, 4):
                more = words.get(loc, 0)
                if more & 0x7F80001F != 0x72800000 | reg or more >> 31 != word >> 31:
                    break
                machine.execute(loc, more, loc + 4)
            value = machine.read(reg)
            if "value" in value:
                rec = {
                    "site": flow.text.display(pc),
                    "constant": value["value"],
                    "evidence": value["evidence"],
                }
                if printable(value):
                    rec["text_candidate"] = printable(value)
                result.append(rec)
        if len(result) >= 64:
            break
    return result


def leaf_expression(flow, entry):
    """Describe the register expression of a small integer leaf, independent of caller roles."""
    expr = {i: f"x{i}" for i in range(31)}
    expr[31] = "0"
    steps = []
    for pc, w in list(flow.words(entry).items())[:12]:
        dst, src, other = w & 31, w >> 5 & 31, w >> 16 & 31
        if w in RETURNS:
            if steps and expr[0] != "x0":
                return {"expression": expr[0], "bits": 64, "evidence": steps}
            break
        if dst == 31:
            break
        left, right = expr[src], expr[other]
        if w & 0xFFC00000 == 0xF9400000 and src != 31:
            offset = (w >> 10 & 4095) * 8
            result = f"load64({left}" + (f" + {offset}" if offset else "") + ")"
        elif register_operation(w):
            shift = w >> 10 & 63
            if register_operation(w) == "mul":
                result = f"({left} × {right})"
            elif shift:
                result = f"({left} + ({right} << {shift}))"
            else:
                result = f"({left} + {right})"
        elif w & 0xFFC00000 == 0x91000000 and src != 31:
            result = f"({left} + {w >> 10 & 4095})"
        elif w & 0xFFC00000 == 0xD3400000 and (w >> 16 & 63) == (w >> 10 & 63) + 1:
            result = f"({left} << {64 - (w >> 16 & 63)})"
        else:
            break
        if len(result) > 160:
            break
        expr[dst] = result
        steps.append(flow.step(pc, w, f"x{dst} = {result}"))
    return None


def summarize_function(report):
    facts = []
    if report.get("leaf"):
        facts.append("Returns " + report["leaf"]["expression"] + " using 64-bit arithmetic")
    for call in report["calls"][:4]:
        description = describe_call_site(call)
        if call.get("selector") and ":" in call["selector"]:
            arg = call["flow"]["inputs"]["x2"]
            if "value" in arg:
                description += " with x2 = " + str(arg["value"])
        for dst, source in call["argument_sources"].items():
            if dst == "x2" and call.get("selector") and ":" in call["selector"]:
                description += " from " + source
        facts.append(description)
        effect = call["flow"].get("return_use")
        if effect:
            n = effect["immediate"]
            facts.append(
                f"Adds {n} to the result"
                if effect["operation"] == "add"
                else f"Subtracts {n} from the result"
            )
    if len(report["calls"]) > 4:
        facts.append(f"{len(report['calls']) - 4} more calls")
    if report["tails"]:
        facts.append("Possible tail transfer to " + report["tails"][0]["target"])
    if report["branches"]:
        facts.append(f"Conditional decisions observed · {len(report['branches'])}")
    for ret in report["returns"][:3]:
        if "value" in ret["result"]:
            facts.append("Returns " + value_label(ret["result"]) + " at " + ret["address"])
    return ". ".join(facts or ["No supported behavior recovered"]) + "."


def function_report(ctx, address, caller=None):
    report = selection_report(ctx, address, "hopper_explain_function.py")
    text, doc = ctx.text, ctx.document
    pc = address - text.slide
    selected = None if caller is None else caller - text.slide
    report.update(
        entry=None,
        callers=[],
        inputs={},
        calls=[],
        tails=[],
        branches=[],
        returns=[],
        references=[],
        possibilities=[],
        coverage="partial",
        imports=[],
    )
    warnings = report["warnings"]
    evidence = {}

    def add(steps):
        for step in steps:
            evidence[step["address"]] = step

    try:
        flow = ctx.flow()
        entry = flow.entry(pc)
        report["entry"] = text.display(entry)
        report["entry_bytes"] = text.read(entry, 4).hex()
        if selected is not None:
            flow.callers(entry, selected)
        if doc is not None:
            current = entry + text.slide
            segment = doc.getSegmentAtAddress(current)
            report["previous"] = {
                "name": segment.getNameAtAddress(current) or None,
                "comment": segment.getCommentAtAddress(current) or None,
            }
        words = flow.words(entry)
        sites = reachable(words, entry)
        leaf = leaf_expression(flow, entry)
        if leaf:
            report["leaf"] = leaf
        report["instruction_count"] = len(sites)
        if pc not in sites:
            warnings.append("Selection is outside the reachable instruction set")
        indexed = flow.indexed_callers(entry)
        if len(indexed) > 128:
            warnings.append("Caller list limited to 128 sites")
        for source in indexed[:128]:
            flow.checked(source, 4)
        report["callers"] = [text.display(c) for c in indexed[:128]]
        if selected is not None:
            report["selected_caller"] = hex(caller)
        try:
            trace = flow.trace(entry, ARGUMENTS, selected)
            report["inputs"] = trace["inputs"]
            if flow.caller_limit:
                warnings.append(flow.caller_limit)
        except TraceLimit as error:
            warnings.append(str(error))
        report["references"] = references(flow, words, sites)
        if len(report["references"]) >= 64:
            warnings.append("Reference list limited to 64 records")
        for ref in report["references"]:
            add(ref["evidence"])
        if text.dispatch_index is None or text.document is not None:
            text.dispatch_index = _DispatchIndex(ctx)
        from copy import deepcopy

        report["swift"] = deepcopy(text.dispatch_index.metadata)
        if report["swift"].get("partial"):
            warnings.append("Some Swift metadata is unavailable. See swift.warnings.")
        for loc in sites:
            w = words[loc]
            mapped = loc + text.slide
            if (
                len(report["calls"])
                + len(report["branches"])
                + len(report["returns"])
                + len(report["tails"])
                >= 64
            ):
                warnings.append("Analysis stopped at 64 transfer or decision sites")
                break
            if w >> 26 == 37 or indirect_call(w):
                call = ctx.explain(mapped, caller)
                call["argument_sources"] = argument_sources(flow, entry, loc)
                report["calls"].append(call)
                add([flow.step(loc, w, describe_call_site(call)), *flow_steps(call["flow"])])
                add(call.get("dispatch", {}).get("evidence", []))
                warnings.extend(call["warnings"])
                if "entry" not in call["flow"]:
                    warnings.append(call["flow"]["scope"])
                if call.get("import"):
                    item = call["import"]
                    library = item["library"]
                    kind = (
                        "Swift runtime"
                        if item["symbol"].startswith("_swift_")
                        else (
                            "Swift"
                            if item["symbol"].startswith(("_$s", "_$S"))
                            else ("Objective-C runtime" if library == "libobjc" else "import")
                        )
                    )
                    report["imports"].append({**item, "category": kind, "site": hex(mapped)})
                if len(call.get("candidates", [])) > 16:
                    warnings.append("Return analysis limited to 16 method candidates")
                try:
                    options = call.get("result_flow", {}).get("alternatives", [])
                    report["possibilities"].extend(options)
                    for option in options:
                        add(option["evidence"])
                except TraceLimit as error:
                    warnings.append(str(error))
            elif branch_mnemonic(w):
                item = branch_report(ctx, mapped, caller)
                if any(dest not in words for dest in branch_edges(loc, w)):
                    warnings.append(f"Conditional successor outside function at {mapped:#x}")
                report["branches"].append(item)
                add(item["evidence"])
                warnings.extend(item["warnings"])
            elif w >> 26 == 5:
                transfer = ctx.transfer(mapped)
                if transfer["kind"] == "tail":
                    transfer.update(site=hex(mapped), status="candidate")
                    report["tails"].append(transfer)
                    add([flow.step(loc, w, "b " + transfer["target"])])
                elif branch_target(loc, w) not in words:
                    warnings.append(f"Unresolved branch at {mapped:#x}")
            elif w in RETURNS:
                reader = ctx.flow()
                try:
                    result = reader.trace(loc, ["x0"], selected)["inputs"]["x0"]
                    if result["status"] == "unknown" and len(report["calls"]) == 1:
                        result = direct_return(ctx, entry, report["calls"][0], loc) or result
                    for unsupported in sorted(reader.unsupported):
                        warnings.append("Unsupported instruction at " + text.display(unsupported))
                except TraceLimit as error:
                    result = unknown(str(error))
                    warnings.append(str(error))
                report["returns"].append({"address": hex(mapped), "result": result})
                add([*evidence_steps(result), flow.step(loc, w, "return")])
            elif not branch_edges(loc, w):
                warnings.append(f"Unsupported transfer at {mapped:#x}")
        if leaf:
            add(leaf["evidence"])
        if not report["returns"] and not report["tails"]:
            warnings.append("No supported exit found")
    except TraceLimit as error:
        warnings.append(str(error))
    report["warnings"] = list(dict.fromkeys(warnings))
    if not warnings and report["analysis_state"] != "incomplete":
        report["coverage"] = "bounded"
    report["evidence"] = list(evidence.values())
    report["summary"] = summarize_function(report)
    return report


def explain_function(path, address, arch=None, document=None, caller=None):
    with AnalysisContext(path, arch, document) as ctx:
        return function_report(ctx, address, caller)


def function_proposal(report):
    """Suggest a label and comment only for a single verified message site."""
    if (
        report["coverage"] != "bounded"
        or len(report["calls"]) != 1
        or report["branches"]
        or report["tails"]
        or not report["calls"][0].get("selector")
    ):
        raise ValueError("No unambiguous single-message summary to propose")
    previous = report.get("previous", {})
    selector = report["calls"][0]["selector"]
    label = "sends_" + re.sub("[^A-Za-z0-9_]+", "_", selector).strip("_")[:80]
    base = {
        "address": report["entry"],
        "offset": hex(int(report["entry"], 16) - int(report["image"]["image_base"], 16)),
        "expected_bytes": report["entry_bytes"],
    }
    payload = {
        "schema_version": SCHEMA_VERSION,
        "image": report["image"],
        "comments": [
            {**base, "expected_value": previous.get("comment"), "comment": "Sends " + selector}
        ],
    }
    if not previous.get("name") or re.fullmatch(r"sub_[\da-fA-F]+", previous["name"]):
        payload["labels"] = [{**base, "expected_value": previous.get("name"), "name": label}]
    return payload


def describe_function(report):
    lines = [
        f"{report['image']['architecture']}  {report['entry'] or report['site']}  ·  {report['coverage']}",
        report["summary"],
    ]
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    if report["callers"]:
        lines.append("Direct callers  " + ", ".join(report["callers"][:8]))
    if "selected_caller" in report:
        lines.append("Selected caller  " + report["selected_caller"])
    for reg, value in report["inputs"].items():
        if value["status"] != "unknown":
            lines.append("Input " + reg + "  " + value_label(value))
            for alt in value.get("alternatives", [])[:4]:
                lines.append(f"  {alt.get('caller') or 'Path'}  {value_label(alt)}")
    for case in report["possibilities"]:
        math = case.get("calculation") or str(case["method_result"])
        lines.append(f"{case['class']}  {math} → {case['value']} [candidate]")
    if any("selector" in c for c in report["calls"]):
        lines.append("Runtime receiver unknown.")
    for site in report["branches"]:
        lines.append(site["site"] + "  " + site["condition"] + " [" + site["status"] + "]")
    for call in report["calls"]:
        if call["kind"] == "indirect":
            lines.extend(dispatch_lines(call))
            reg = call["flow"].get("target_register")
            info = call["flow"]["inputs"].get(reg)
            if info:
                lines.append("Target unresolved · " + reg + "  " + value_label(info))
    for item in report["imports"]:
        lines.append(item["category"] + "  " + item["library"] + " / " + item["name"])
    for ref in report["references"]:
        label = ref.get("string") or ref.get("text_candidate")
        if label:
            lines.append(ref["site"] + "  " + repr(label) + " [candidate]")
    return "\n".join(lines + report["warnings"])

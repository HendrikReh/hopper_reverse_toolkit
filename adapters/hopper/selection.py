def selection_report(ctx, address, tool):
    text = ctx.text
    pc = address - text.slide
    if pc % 4 or text.location(pc)[0] != "__text":
        raise ValueError("Select an aligned instruction in __text")
    doc = ctx.document
    state = "offline" if doc is None else "incomplete" if doc.backgroundProcessActive() else "ready"
    return {
        "tool": tool,
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        **flow_contract(),
        "image": ctx.image.copy(),
        "site": hex(address),
        "analysis_state": state,
        "bytes": text.read(pc, 4).hex(),
        "warnings": [],
        "evidence": [],
    }


def _sets_flags(w):
    return (
        w & 0x7FE0FC00 in (0x6A000000, 0x6B000000)
        and w & 31 == 31
        or w & 0x1F800000 in (0x11000000, 0x12000000)
        and w >> 29 & 1
        and (w & 0x1F800000 == 0x11000000 or w >> 29 & 3 == 3)
    )


def _tag_selection(flow, words, choice):
    """A low-byte test and zero/payload select are shared by several Swift representations."""
    mask, compare, select = (words.get(choice + i, 0) for i in (-8, -4, 0))
    if (
        mask & 0xFFC0FC00 != 0x12001C00
        or mask >> 16 & 63
        or compare & 0xFFFFFC1F != 0x7100041F
        or compare >> 5 & 31 != mask & 31
        or select & 0xFFE0FFE0 != 0x9A8003E0
        or select >> 16 & 31 == 31
        or mask & 31 == 31
        or mask >> 5 & 31 == 31
    ):
        return None
    tag = "w" + str(mask >> 5 & 31)
    payload = "x" + str(select >> 16 & 31)
    return {
        "status": "candidate",
        "tag": tag,
        "payload": payload,
        "mask": 255,
        "empty_tag": 1,
        "description": f"Possible Optional or enum representation. Low byte of {tag} equal to 1 selects zero, otherwise {payload}. Type and case unknown.",
        "evidence": [
            flow.step(choice - 8, mask, "Extract low byte of " + tag),
            flow.step(choice - 4, compare, "Compare tag with 1"),
            flow.step(choice, select, "Select zero or " + payload),
        ],
    }


def decision_report(ctx, address, caller=None):
    report = selection_report(ctx, address, "hopper_explain_branch.py")
    flow = ctx.flow()
    pc = address - ctx.text.slide
    entry = flow.entry(pc)
    words = flow.words(entry)
    op = branch_mnemonic(words[pc])
    if not op and not _sets_flags(words[pc]):
        raise ValueError("Select a comparison, conditional branch or csel")
    start = pc
    if op and (op == "csel" or op.startswith("b.")):
        for loc in range(pc - 4, max(pc - 132, entry - 4), -4):
            w = words[loc]
            if _sets_flags(w):
                start = loc
                break
            if branch_edges(loc, w) != (loc + 4,) or w >> 26 == 37 or indirect_call(w):
                break
    effects = []
    choice = None
    for loc in range(start, start + 128, 4):
        w = words.get(loc)
        if w is None or loc != start and _sets_flags(w) or w >> 26 == 37 or indirect_call(w):
            break
        name = branch_mnemonic(w)
        if name:
            if choice is None or loc == pc:
                choice = loc
            label = name
            if name == "csel":
                label += f" {CONDITIONS[w >> 12 & 15]} → x{w & 31}"
            else:
                label += (
                    " → "
                    + ctx.text.display(branch_edges(loc, w)[1])
                    + " or "
                    + ctx.text.display(loc + 4)
                )
            effects.append(flow.step(loc, w, label))
        if branch_edges(loc, w) != (loc + 4,):
            break
    if choice is None:
        raise ValueError("No supported conditional consumer before flags change")
    selected = words[choice]
    op = branch_mnemonic(selected)
    name = CONDITIONS[selected >> 12 & 15] if op == "csel" else op
    inputs = []
    joined = OutcomeJoin(AnalysisBudget.alternatives)
    paths = joined.rows
    expression = name
    selected_caller = None if caller is None else caller - ctx.text.slide
    report.update(
        kind="decision",
        status="unknown",
        selected_caller=hex(caller) if caller is not None else None,
        callers=[ctx.text.display(c) for c in flow.callers(entry, selected_caller)],
        paths=paths,
        effects=effects,
        inputs=inputs,
    )
    if report["analysis_state"] == "incomplete":
        report["warnings"].append("Wait for Hopper analysis to finish")
    else:
        try:
            for m in _scenarios(flow, choice, selected_caller, "before", joined):
                if op.startswith(("tb", "cb")):
                    v = m.read(selected & 31, 64 if selected >> 31 else 32)
                    proof = v["evidence"]
                    expression = f"{op} x{selected & 31}"
                    mask = -1
                    if op.startswith("tb"):
                        bit = (selected >> 19 & 31) + (32 if selected >> 31 else 0)
                        expression += f" bit {bit}"
                        mask = 1 << bit
                    truth = (
                        (bool(v["value"] & mask) == bool(selected >> 24 & 1))
                        if "value" in v
                        else None
                    )
                else:
                    proof = (m.flags or {}).get("evidence", [])
                    if proof:
                        expression = proof[-1]["instruction"] + " → " + name
                    truth = m.condition_holds(
                        selected >> 12 & 15 if op == "csel" else selected & 15
                    )
                inputs[:] = _unique_steps(inputs, proof)
                if truth is None:
                    report["warnings"].append(
                        "Unresolved comparison input at " + ctx.text.display(choice)
                    )
                    continue
                outputs = {}
                if op == "csel":
                    for loc in range(choice, choice + 4 * 64, 4):
                        w = words.get(loc)
                        if w in _RESULT_RETURNS:
                            for reg in range(4):
                                value = m.read(reg)
                                if "value" in value and any(
                                    s["address"] == e["address"]
                                    for s in value["evidence"]
                                    for e in effects
                                ):
                                    outputs["x" + str(reg)] = value
                            break
                        if (
                            w is None
                            or branch_edges(loc, w) != (loc + 4,)
                            or w >> 26 == 37
                            or indirect_call(w)
                        ):
                            break
                        m.execute(loc, w, loc + 4)
                    if not outputs:
                        for e in effects:
                            loc = int(e["address"], 16) - ctx.text.slide
                            reg = words[loc] & 31
                            v = m.read(reg)
                            if "value" in v and any(
                                s["address"] == e["address"] for s in v["evidence"]
                            ):
                                outputs["x" + str(reg)] = v
                row = _scenario_row(m, outputs, [*proof, *effects])
                row["outcome"] = truth
                if op != "csel":
                    row["next"] = ctx.text.display(branch_edges(choice, selected)[int(truth)])
                if not joined.add(row, reachable=m.feasible):
                    break
        except TraceLimit as error:
            report["warnings"].append(str(error))
    report["warnings"].extend(joined.remainder)
    if joined.truncated:
        report["truncations"] = [truncation("alternatives", joined.maximum)]
    report.update(
        expression=expression,
        evidence=_unique_steps(inputs, effects, *(p["evidence"] for p in paths)),
    )
    if report["analysis_state"] != "incomplete":
        representation = _tag_selection(flow, words, choice)
        if representation:
            report["representation"] = representation
    if paths:
        report["status"] = "candidate"
    report["warnings"] = list(dict.fromkeys(report["warnings"]))
    return report


def describe_decision(report):
    lines = [
        "Explain This Decision  " + report["site"],
        report["expression"],
        *(e["instruction"] for e in report["effects"]),
    ]
    if "representation" in report:
        lines.append(report["representation"]["description"])
    for p in report["paths"]:
        lines.append(
            str(p["outcome"]) + " · " + (p.get("next", "") + " " + _format_path(p)).strip()
        )
    lines.extend(dict.fromkeys(t for p in report["paths"] for t in p["assumptions"]))
    return "\n".join([*lines, *report["warnings"]])


def explain_decision(path, address, arch=None, document=None, caller=None):
    with AnalysisContext(path, arch, document) as ctx:
        return decision_report(ctx, address, caller)


def allocation_paths(ctx, flow, pc, word, report):
    """Stop at another decision. Look for an allocation on each straight-line arm."""
    text = ctx.text
    if not any(s[3] == "__objc_stubs" for s in text.sections):
        return
    if not text.bindings:
        text.bindings.update(read_bindings(ctx.path, text))
    if "allocations" not in text.bindings:
        classes = {
            name
            for group in text.bindings["methods"].values()
            for _, kind, name in group
            if kind == "-"
        }
        if len(classes) > 4096:
            raise TraceLimit("Class lookup limit reached")
        names = swift_names(sorted(classes))
        candidates = [
            {"class": c, "display_class": names.get(c, c), "kind": "-"} for c in sorted(classes)
        ]
        text.bindings["allocations"] = ObjCBindings(text, text.bindings["fixups"], candidates)
    flow.bindings = text.bindings["allocations"]
    words = flow.words(flow.entry(pc))
    for label, dest in zip(("fallthrough", "taken"), branch_edges(pc, word)):
        machine = Registers(flow)
        seen = set()
        for _ in range(16):
            if dest not in words or dest in seen:
                break
            seen.add(dest)
            w = words[dest]
            edges = branch_edges(dest, w)
            if len(edges) != 1:
                break
            machine.execute(dest, w, edges[0])
            obj = machine.read(0)
            if obj.get("kind") == "object":
                report["outcomes"][label].update(obj)
                break
            dest = edges[0]


def branch_report(ctx, address, caller=None):
    report = selection_report(ctx, address, "hopper_explain_branch.py")
    word = int.from_bytes(bytes.fromhex(report["bytes"]), "little")
    op = branch_mnemonic(word)
    if not op:
        if _sets_flags(word):
            return decision_report(ctx, address, caller)
        raise ValueError("Select a conditional branch or csel in __text")
    text = ctx.text
    pc = address - text.slide
    if caller is not None:
        report["selected_caller"] = hex(caller)
    select = op == "csel"
    flag = select or op.startswith("b.")
    prefix = "x" if word >> 31 else "w"
    reg = word & 31
    code = (word >> 12 if select else word) & 15
    report.update(mnemonic=op, taken=None, target=None, status="unknown", callers=[], outcomes={})
    if select:
        report["destination"] = prefix + str(reg)
        report["outcomes"] = {
            "true": {"register": prefix + str(word >> 5 & 31)},
            "false": {"register": prefix + str(word >> 16 & 31)},
        }
    else:
        report["target"] = text.display(branch_edges(pc, word)[1])
        report["outcomes"] = {
            "taken": {"address": report["target"]},
            "fallthrough": {"address": hex(address + 4)},
        }
    if flag:
        report["condition"] = "flags " + CONDITIONS[code]
    else:
        report["register"] = prefix + str(reg)
        desc = report["register"]
        if op.startswith("tb"):
            report["bit"] = (word >> 19 & 31) + (32 if word >> 31 else 0)
            desc += f" bit {report['bit']}"
        report["condition"] = desc + (" != 0" if "nz" in op else " == 0")
    evidence = {}
    try:
        flow = ctx.flow()
        _, sites, states = flow.states(pc, None if caller is None else caller - text.slide)
        report["callers"] = [text.display(s) for s in sites]
        if flow.caller_limit:
            report["warnings"].append(flow.caller_limit)
        results, values, operations, hints = [], [], set(), set()
        for machine in states:
            if flag:
                flags = machine.flags or {}
                operations.add(flags.get("operation", "flags"))
                proof = flags.get("evidence", [])
                decision = machine.condition_holds(code)
                if select:
                    machine.execute(pc, word, pc + 4)
                    values.append(
                        machine.result(report["destination"])
                        if reg != 31
                        else unknown("Discarded selection")
                    )
            else:
                value = machine.read(reg)
                proof = value["evidence"]
                values.append(machine.result(report["register"]))
                hints.add(value.get("input_text"))
                mask = (
                    (1 << report["bit"])
                    if "bit" in report
                    else (1 << (64 if word >> 31 else 32)) - 1
                )
                decision = (
                    None if "value" not in value else bool(value["value"] & mask) == ("nz" in op)
                )
            results.append(decision)
            for e in [*machine.decisions.values(), *proof]:
                evidence[e["address"]] = e
        if len(operations) == 1:
            report["condition"] = operations.pop() + " · " + CONDITIONS[code]
        if len(hints) == 1 and None not in hints:
            report["input_text"] = hints.pop()
        if values:
            result = combined(values)
            report["selection" if select else "input"] = result
            for event in evidence_steps(result):
                evidence[event["address"]] = event
        if None not in results:
            if len(set(results)) == 1:
                report.update(taken=results[0], status="inferred")
            else:
                report["status"] = "conflicting"
        if not select and branch_edges(pc, word)[0] != branch_edges(pc, word)[1]:
            try:
                allocation_paths(ctx, flow, pc, word, report)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                report["warnings"].append(f"Allocation evidence unavailable: {error}")
        for outcome in report["outcomes"].values():
            for event in outcome.get("evidence", []):
                evidence[event["address"]] = event
    except TraceLimit as error:
        report["warnings"].append(str(error))
    evidence[hex(address)] = {
        "address": hex(address),
        "instruction": op + " " + report["condition"],
        "bytes": report["bytes"],
    }
    report["evidence"] = list(evidence.values())
    return report


def explain_branch(path, address, arch=None, document=None, caller=None):
    with AnalysisContext(path, arch, document) as ctx:
        return branch_report(ctx, address, caller)


def describe_branch(report):
    if report.get("kind") == "decision":
        return describe_decision(report)
    lines = [
        f"{report['image']['architecture']}  {report['site']}  {report['mnemonic']}",
        "Condition  " + report["condition"],
    ]
    if report.get("input_text"):
        lines.append("Possible helper input  " + repr(report["input_text"]))
    for label, item in report["outcomes"].items():
        display = item.get("address") or item["register"]
        if "class" in item:
            display += "  " + item["class"] + " [candidate]"
        lines.append(f"{label.title()}  {display}")
    if "selection" in report:
        lines.append(report["destination"] + " ← " + value_label(report["selection"]))
    if report["taken"] is not None:
        lines.append(f"Condition is {str(report['taken']).lower()} for traced paths [inferred]")
    else:
        lines.append("Outcome  " + report["status"])
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    return "\n".join(lines + report["warnings"])

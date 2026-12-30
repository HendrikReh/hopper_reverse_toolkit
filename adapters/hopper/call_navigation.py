def choose_candidate(ctx, candidates, why):
    rows = []
    for i, item in enumerate(candidates, 1):
        name = " ".join((item.get("type") or "").split())
        rows.append(f"{i}. {item['implementation']}  {name}")
    heading = "Possible implementations · runtime target unknown"
    ctx.document.log("\n".join([heading, *rows]))
    buttons = ["Back", *[str(n) for n in range(1, min(len(rows), 3) + 1)]]
    preview = [heading, *(row[:100] for row in rows[:3])]
    if len(rows) > 3:
        buttons.append("More…")
        preview.append(f"More… selects any of the {len(rows)} candidates in the log.")
    buttons.append("Why Unknown?")
    while True:
        action = dispatch_action(ctx, "\n".join(preview), buttons)
        if action == "Back":
            return None
        if action == "Why Unknown?":
            dispatch_action(ctx, why, ["Back"])
            continue
        if action == "More…":
            action = Document.ask(f"Candidate number from the log (1–{len(rows)})")
            verify_selection(ctx)
            if not action or not action.strip():
                continue
        index = int(action) - 1
        if not 0 <= index < len(rows):
            raise ValueError("Choose a candidate number from the log")
        return candidates[index]


def candidate_detail(candidate):
    lines = [f"Candidate  {candidate['implementation']}  {candidate.get('type') or ''}"]
    if candidate.get("entry") and candidate["entry"] != candidate["implementation"]:
        lines.append("Entry  " + candidate["entry"])
    if candidate.get("witness_table"):
        lines.append("Witness table  " + candidate["witness_table"])
    if candidate.get("slot_address"):
        lines.append("Method slot  " + candidate["slot_address"])
    if candidate.get("declaring_type"):
        lines.append("Declared by  " + candidate["declaring_type"])
    return "\n".join(lines)


def copy_summary(ctx, summary):
    try:
        subprocess.run(["/usr/bin/pbcopy"], input=summary, encoding="utf-8", check=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        ctx.document.log(summary)
        dispatch_action(ctx, "Copy failed. Select the summary in the log.", ["Back"])


def follow_dispatch(ctx, report, steps):
    """Return True when the user has finished navigating away from the call sheet."""
    verify_selection(ctx)
    doc = ctx.document
    origin = int(report["call_site"], 16)
    dispatch = report["dispatch"]
    candidates = dispatch.get("candidates", [])
    reasons = []
    reasons.extend(dispatch.get("limitations", []))
    flow = report["flow"]
    value = flow["inputs"].get(flow.get("target_register"), {})
    if not candidates and value.get("reason"):
        reasons.append(flow["target_register"] + "  " + value["reason"])
    if not reasons:
        reasons.append("Static evidence cannot verify which implementation ran.")
    why = "\n".join(dict.fromkeys(reasons + report["warnings"]))
    doc.log(why)
    candidate = destination = None
    detail = function_text = ""
    while True:
        if candidates and candidate is None:
            candidate = choose_candidate(ctx, candidates, why)
            if candidate is None:
                return False
            address = int(candidate["implementation"], 16)
            pc = address - ctx.text.slide
            if pc % 4 or ctx.text.location(pc)[0] != "__text":
                raise ValueError("Candidate is outside aligned code in this image")
            ctx.text.read(pc, 4)
            detail = candidate_detail(candidate)
            doc.log(detail)
        if destination:
            buttons = ["Return to origin", "Stay here"]
            message = function_text + "\n" + detail
        elif candidate:
            buttons = ["Candidates", "Go to destination…", "Explain Destination…"]
            evidence = [
                f"{s['address']}  {s['instruction']}" for s in candidate.get("evidence", [])
            ]
            message = "\n".join([detail, *evidence[-4:], why])
        else:
            buttons = ["Back"]
            message = "No implementation candidates.\n" + why
        if not candidate or destination:
            buttons.append("Why Unknown?")
        buttons.extend(["Copy Summary", "Save Investigation…", "Explain Result…"])
        action = dispatch_action(ctx, message, buttons)
        if action == "Back":
            return False
        if action == "Explain Result…":
            if result_menu(ctx, report, origin, candidate, destination):
                return True
            continue
        if action == "Candidates":
            candidate = None
        elif action == "Return to origin":
            doc.setCurrentAddress(origin)
            return True
        elif action == "Stay here":
            return True
        elif action == "Go to destination…":
            navigate(doc, origin, address)
            return True
        elif action == "Explain Destination…":
            destination = explain_function(ctx.path, address, document=doc)
            verify_selection(ctx)
            function_text = describe_function(destination)
            doc.log("\n".join([function_text, *show_steps(destination["evidence"])]))
            doc.setCurrentAddress(address)
        elif action == "Why Unknown?":
            dispatch_action(ctx, why, ["Back"])
        else:
            parts = [describe(report), why]
            if candidate:
                parts.append(detail)
            if destination:
                parts.append("Destination function\n" + function_text)
            summary = "\n\n".join(parts)
            if action == "Save Investigation…":
                save_investigation(ctx, report, candidate, destination, summary, steps)
            else:
                copy_summary(ctx, summary)


def open_investigation_menu(ctx, address):
    verify_selection(ctx)
    source = Document.askFile("Open investigation JSON", str(ctx.path.parent), False)
    if not source:
        return False
    verify_selection(ctx)
    loaded = reopen_investigation(ctx, source)
    return result_menu(ctx, loaded["call"], address, loaded["candidate"], loaded["destination"])

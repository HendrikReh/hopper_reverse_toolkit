def analysis_cli(analyze, title, describe_report, propose=None):
    parser = argparse.ArgumentParser(description=title)
    if analyze == explain_branch:
        parser.add_argument("--decision", action="store_true", help="Compare conditional results")
    parser.add_argument("binary", type=Path)
    parser.add_argument("address", type=lambda s: int(s, 0), help="Unslid virtual address")
    parser.add_argument("--arch", choices=("arm64", "arm64e"))
    parser.add_argument(
        "--caller", type=lambda s: int(s, 0), help="Direct BL into the selected function"
    )
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    if propose:
        parser.add_argument("--annotations", type=Path)
    args = parser.parse_args()
    try:
        proposal_path = getattr(args, "annotations", None)
        check_outputs(args.binary, args.out_json, args.out_md, proposal_path)
        if getattr(args, "decision", False):
            analyze, describe_report, title = (
                explain_decision,
                describe_decision,
                "Explain This Decision",
            )
        result = analyze(args.binary, args.address, args.arch, caller=args.caller)
        output = describe_report(result)
        if proposal_path:
            write_json(proposal_path, propose(result))
        if args.out_json:
            write_json(args.out_json, result)
        if args.out_md:
            save_markdown(args.out_md, title, output, result["evidence"])
        print(output)
        print("\n".join(show_steps(result["evidence"])))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


def navigation_steps(report):
    """Put actionable destinations before supporting instructions in the log."""
    rows = {}

    def add(address, label):
        if address:
            rows.setdefault(address, {"address": address, "instruction": label})

    for caller in report["callers"]:
        add(caller, "Direct caller")
    for item in report.get("calls", []):
        add(item["call_site"], "Call site")
        add(item["target"], "Direct callee")
        for candidate in item.get("candidates", []):
            add(candidate["entry"], candidate["display_class"] + " [candidate]")
            add(candidate.get("tail_target"), "Forwarded method body [candidate]")
    for item in report.get("tails", []):
        add(item["target"], "Possible tail destination")
    for branch in report.get("branches", [report]):
        for key, dest in branch.get("outcomes", {}).items():
            add(dest.get("address"), key.title() + " path")
    for step in report["evidence"]:
        rows.setdefault(step["address"], step)
    return list(rows.values())


def analysis_menu(analyze, title, describe_report, propose=None):
    doc = Document.getCurrentDocument()
    if doc is None:
        raise ValueError("Open a Mach-O document first")
    path = Path(doc.getExecutableFilePath())
    address = doc.getCurrentAddress()
    caller = None
    while True:
        report = analyze(path, address, document=doc, caller=caller)
        message = describe_report(report)
        steps = report["evidence"] if report.get("kind") == "decision" else navigation_steps(report)
        doc.log("\n".join([message, *show_steps(steps)]))
        buttons = ["Close", "Save report…", "Go to evidence…", "Choose caller…"]
        if analyze == explain_branch:
            buttons.extend(["Explain Decision…", "Why Unknown?"])
        payload = None
        if propose:
            try:
                payload = propose(report)
            except ValueError:
                pass
            if payload:
                buttons.append("Save proposal…")
        if report.get("calls"):
            buttons.append("Explain Result…")
        if analyze != explain_branch and len(buttons) < 6:
            buttons.append("Why Unknown?")
        choice = Document.message(dialog_text(message), buttons)
        if choice is None or not 0 < choice < len(buttons):
            return
        if Document.getCurrentDocument() != doc:
            raise ValueError("Active document changed")
        if buttons[choice] == "Explain Decision…":
            with AnalysisContext(path, document=doc) as ctx:
                if decision_menu(ctx, address, caller):
                    return
            continue
        if buttons[choice] == "Why Unknown?":
            show_unknown(doc, report)
            continue
        if buttons[choice] == "Explain Result…":
            calls = report["calls"]
            selected = next((c for c in calls if int(c["call_site"], 16) == address), None)
            if not selected and len(calls) > 1:
                doc.log(
                    "\n".join(
                        f"{i}. {c['call_site']}  {c['mnemonic']}" for i, c in enumerate(calls, 1)
                    )
                )
                number = Document.ask("Call number from the log")
                if not number:
                    continue
                if not 1 <= int(number) <= len(calls):
                    raise ValueError("Choose a call number from the log")
                selected = calls[int(number) - 1]
            with AnalysisContext(path, document=doc) as ctx:
                verify_selection(ctx)
                current = ctx.explain(int((selected or calls[0])["call_site"], 16), caller)
                if result_menu(ctx, current, address):
                    return
            continue
        if choice == 3:
            if caller is None:
                callers = report["callers"]
            caller = choose_caller(doc, callers)
            if caller is None:
                return
            continue
        if choice == 2:
            index = Document.ask("Number of the caller, destination or instruction from the log")
            if index:
                n = int(index) - 1
                if not 0 <= n < len(steps):
                    raise ValueError("Choose a number from the log")
                navigate(doc, address, int(steps[n]["address"], 16))
            return
        output = Document.askFile(
            "Save JSON proposal" if choice == 4 else "Save report (.json or .md)",
            str(path.parent),
            True,
        )
        if output:
            check_outputs(path, doc.getDatabaseFilePath(), output)
            if choice == 1 and Path(output).suffix.lower() in (".md", ".markdown"):
                save_markdown(output, title, message, report["evidence"])
            else:
                write_json(output, payload if choice == 4 else report)
        return

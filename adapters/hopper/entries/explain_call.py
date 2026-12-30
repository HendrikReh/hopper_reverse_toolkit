"""Explain one Apple silicon call from Hopper or a Mach-O file."""

def run_in_hopper():
    document = Document.getCurrentDocument()
    if document is None:
        raise ValueError("Open a Mach-O document first")
    path = Path(document.getExecutableFilePath())
    address = document.getCurrentAddress()
    caller = None
    with AnalysisContext(path, document=document) as ctx:
        try:
            supported = ctx.transfer(address)["kind"] == "call"
        except ValueError:
            supported = False
        if not supported:
            action = dispatch_action(
                ctx,
                "Select a call in __text or reopen a saved investigation.",
                ["Close", "Open Investigation…"],
            )
            if action == "Open Investigation…":
                open_investigation_menu(ctx, address)
            return
        while True:
            report = ctx.explain(address, caller)
            message = describe(report)
            steps = call_steps(report)
            document.log("\n".join([message, *show_steps(steps)]))
            buttons = ["Close", "Save report…"]
            if report["target"] and not report["warnings"] and report["analysis_state"] == "ready":
                buttons.append("Save comment proposal…")
            if report.get("candidates"):
                buttons.append("Go to method…")
            if steps:
                buttons.append("Go to evidence…")
            if len(report["flow"].get("callers", [])) != 1 or caller is not None:
                buttons.append("Choose caller…")
            if report.get("dispatch"):
                buttons.append("Follow Dispatch…")
            buttons.extend(["Explain Result…", "Open Investigation…"])
            primary = buttons
            if len(buttons) > 6:
                keep = {"Close", "Choose caller…", "Explain Result…"}
                if report.get("dispatch"):
                    keep.update(("Go to evidence…", "Follow Dispatch…"))
                else:
                    keep.update(("Go to evidence…", "Save report…"))
                primary = [label for label in buttons if label in keep] + ["More…"]
            choice = Document.message(call_dialog(report), primary)
            if choice is None or not 0 < choice < len(primary):
                return
            action = primary[choice]
            if action == "More…":
                more = ["Back", *[label for label in buttons if label not in primary]]
                action = dispatch_action(ctx, "Reports and navigation", more)
                if action == "Back":
                    continue
            choice = buttons.index(action)
            if buttons[choice] == "Explain Result…":
                if result_menu(ctx, report):
                    return
                continue
            if buttons[choice] == "Open Investigation…":
                if open_investigation_menu(ctx, address):
                    return
                continue
            if buttons[choice] == "Follow Dispatch…":
                if follow_dispatch(ctx, report, steps):
                    return
                continue
            if buttons[choice] != "Choose caller…":
                break
            if caller is None:
                callers = report["flow"]["callers"]
            caller = choose_caller(document, callers)
            if caller is None:
                return
    if buttons[choice] == "Go to evidence…":
        go_to_step(document, steps)
    elif buttons[choice] == "Go to method…":
        selected = Document.ask("Method number from the report in the log")
        if not selected:
            return
        index = int(selected) - 1
        if not 0 <= index < len(report["candidates"]):
            raise ValueError("Choose a method number from the report")
        document.setCurrentAddress(int(report["candidates"][index]["entry"], 16))
    else:
        output = Document.askFile(
            "Save report (.json or .md)" if choice == 1 else "Save JSON", str(path.parent), True
        )
        if output:
            check_outputs(path, document.getDatabaseFilePath(), output)
            if choice == 1 and Path(output).suffix.lower() in (".md", ".markdown"):
                save_markdown(output, "Explain This Call", message, steps)
            else:
                write_json(output, report if choice == 1 else proposal(report))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument(
        "address", nargs="?", type=lambda s: int(s, 0), help="Unslid virtual address"
    )
    parser.add_argument(
        "--save-investigation", type=Path, help="Save the call and selection as JSON"
    )
    parser.add_argument(
        "--open-investigation", type=Path, help="Verify and reopen a saved investigation"
    )
    parser.add_argument(
        "--result-proposal", type=Path, help="Propose conditional results for review"
    )
    parser.add_argument(
        "--compare-paths", action="store_true", help="Compare peer calls using the same tested bit"
    )
    parser.add_argument(
        "--follow-uses", action="store_true", help="Show forward uses of the returned value"
    )
    parser.add_argument("--arch", choices=("arm64", "arm64e"))
    parser.add_argument(
        "--caller",
        type=lambda s: int(s, 0),
        help="Direct BL into the selected function",
    )
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    parser.add_argument("--annotations", type=Path, help="Save a comment proposal for review")
    args = parser.parse_args()
    try:
        check_outputs(
            args.binary,
            args.open_investigation,
            args.out_json,
            args.annotations,
            args.out_md,
            args.save_investigation,
            args.result_proposal,
        )
        with AnalysisContext(args.binary, args.arch) as ctx:
            if args.open_investigation:
                if args.address is not None or args.caller is not None:
                    parser.error("A saved investigation already selects a call and caller")
                investigation = reopen_investigation(ctx, args.open_investigation)
            else:
                if args.address is None:
                    parser.error("Choose a call address or --open-investigation")
                investigation = make_investigation(ctx.explain(args.address, args.caller))
            report = investigation["call"]
            summary = describe(report)
            if args.compare_paths:
                comparison = compare_paths(ctx, report)
                report = {**report, "comparison": comparison}
                summary += "\n" + describe_comparison(report, comparison)
            if args.follow_uses:
                summary += "\n" + describe_uses(report["result_flow"]["uses"])
        if args.save_investigation:
            write_json(args.save_investigation, investigation)
        if args.result_proposal:
            write_json(args.result_proposal, result_proposal(report))
        if args.out_json:
            write_json(args.out_json, report)
        if args.out_md:
            save_markdown(args.out_md, "Explain This Call", summary, call_steps(report))
        if args.annotations:
            write_json(args.annotations, proposal(report))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(summary)
    print("\n".join(show_steps(call_steps(report))))


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, TypeError, RuntimeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    main()

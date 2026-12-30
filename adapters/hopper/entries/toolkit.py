"""Inspect a selection using the same analysis in Hopper and on the command line."""

def authentication_instruction(word):
    """Describe the encoded operation only. No signing key material is available."""
    if word in (0xD503233F, 0xD503237F, 0xD50323BF, 0xD50323FF):
        key = "ib" if word & 64 else "ia"
        op = ("aut" if word & 128 else "pac") + key + "sp"
        pointer, modifier = "x30", "sp"
    elif word in (0xD65F0BFF, 0xD65F0FFF):
        key = "ib" if word & 1024 else "ia"
        op, pointer, modifier = "reta" + key[-1], "x30", "sp"
    elif word & 0xFFFFC000 == 0xDAC10000:
        key = ("ia", "ib", "da", "db")[word >> 10 & 3]
        prefix = "aut" if word & 0x1000 else "pac"
        zero = bool(word & 0x2000)
        reg = word >> 5 & 31
        if word & 31 == 31 or (zero and reg != 31):
            return None
        op = prefix + (key[0] + "z" + key[1] if zero else key)
        pointer = f"x{word & 31}"
        modifier = "zero" if zero else "sp" if reg == 31 else f"x{reg}"
    elif word & 0xFFDFF800 == 0xD71F0800 or word & 0xFFDFF81F == 0xD61F081F:
        key = "ib" if word & 1024 else "ia"
        zero = not word & 0x01000000
        op = ("blra" if word & 0x200000 else "bra") + key[-1] + ("z" if zero else "")
        pointer = f"x{word >> 5 & 31}"
        modifier = "zero" if zero else "sp" if word & 31 == 31 else f"x{word & 31}"
    else:
        return None
    return {"mnemonic": op, "pointer": pointer, "key": key, "modifier": modifier}


def authentication_report(ctx, address, caller=None):
    report = selection_report(ctx, address, "hopper_toolkit.py")
    pc = address - ctx.text.slide
    flow = ctx.flow()
    word = int.from_bytes(flow.checked(pc, 4), "little")
    spec = authentication_instruction(word)
    if not spec:
        raise ValueError("Select a supported signing or authentication instruction")
    report.update(
        **spec,
        kind="authentication",
        status="confirmed",
        origin=None,
        runtime_success=None,
        modifier_value=None,
        selected_caller=hex(caller) if caller is not None else None,
    )
    pointer, modifier = spec["pointer"], spec["modifier"]
    label = f"{spec['mnemonic']} · {pointer} · {spec['key'].upper()} key · modifier {modifier}"
    step = flow.step(pc, word, label)
    report["warnings"].append(
        "Static operands only. Authentication success and runtime target are unknown."
    )
    if modifier == "zero":
        report["modifier_value"] = "0x0"
    if report["analysis_state"] != "incomplete":
        regs = [pointer] + ([modifier] if modifier.startswith("x") else [])
        try:
            values = flow.trace(pc, regs, None if caller is None else caller - ctx.text.slide)[
                "inputs"
            ]
            source = values[pointer]
            if source.get("unsigned_origin"):
                report["origin"] = source["unsigned_origin"]
            elif spec["mnemonic"].startswith("pac") and source.get("kind") == "address":
                report["origin"] = hex(source["value"])
            if "value" in values.get(modifier, {}):
                report["modifier_value"] = hex(values[modifier]["value"])
            report["evidence"] = _unique_steps(*(v["evidence"] for v in values.values()))
        except TraceLimit as error:
            report["warnings"].append(str(error))
    report["evidence"].append(step)
    report["summary"] = label
    return report


def describe_authentication(report):
    lines = ["Explain Authentication  " + report["site"], report["summary"]]
    if report["modifier_value"]:
        lines.append("Modifier value " + report["modifier_value"])
    if report["origin"]:
        lines.append("Unsigned origin " + report["origin"] + " [candidate]")
    return "\n".join([*lines, *report["warnings"]])


def open_investigations(manifest):
    """Offer the selected manifest to the local viewer. Sharing works without it."""
    try:
        result = subprocess.run(
            ["/usr/bin/open", "-b", "com.hendrikreh.HopperInvestigations", str(manifest.resolve())],
            capture_output=True,
            timeout=4,
            check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def selection_kind(ctx, address):
    pc = address - ctx.text.slide
    if pc % 4 or ctx.text.location(pc)[0] != "__text":
        raise ValueError("Select an aligned instruction in __text")
    word = int.from_bytes(ctx.flow().checked(pc, 4), "little")
    if word >> 26 == 37 or indirect_call(word):
        return "call"
    if authentication_instruction(word):
        return "authentication"
    if branch_mnemonic(word) or _sets_flags(word):
        return "decision"
    if memory_access(word):
        return "memory"
    return "function"


def inspect_site(ctx, address, mode="auto", caller=None, register=None, after=False):
    """Preserve each explainer's wire format, address mapping and uncertainty."""
    automatic = mode == "auto"
    if automatic:
        mode = selection_kind(ctx, address)
    if mode == "call":
        report = ctx.explain(address, caller)
        return mode, report, describe(report), call_steps(report)
    if mode == "value":
        if not register:
            raise ValueError("Choose a register for value analysis")
        report = explain_value(ctx.path, address, register, ctx.arch, ctx.document, caller, after)
        return mode, report, describe_value(report), list(evidence_steps(report["result"]))
    analyses = {
        "authentication": (authentication_report, describe_authentication),
        "function": (function_report, describe_function),
        "decision": (decision_report, describe_decision),
        "memory": (memory_report, describe_memory),
        "branch": (branch_report, describe_branch),
    }
    if mode not in analyses:
        raise ValueError("Unknown analysis kind")
    analyze, describe_report = analyses[mode]
    try:
        report = analyze(ctx, address, caller)
    except ValueError as error:
        if (
            not automatic
            or mode != "decision"
            or not str(error).startswith("No supported conditional consumer")
        ):
            raise
        report = function_report(ctx, address, caller)
        mode = "function"
        describe_report = describe_function
    return mode, report, describe_report(report), report["evidence"]


def run_in_hopper():
    doc = Document.getCurrentDocument()
    if not doc:
        raise ValueError("Open a Mach-O document first")
    address = doc.getCurrentAddress()
    mode = "auto"
    register = caller = None
    with AnalysisContext(Path(doc.getExecutableFilePath()), document=doc) as ctx:
        while True:
            kind, report, message, steps = inspect_site(ctx, address, mode, caller, register)
            title = "Hopper Toolkit  ·  " + kind.title()
            doc.log("\n".join([title, message, *show_steps(steps)]))
            action_label = {
                "call": "Explain Result…",
                "decision": "Explain Decision…",
                "memory": "Explore Memory…",
                "authentication": "Explain Authentication…",
                "function": "Inspect Calls…",
                "value": "Follow Uses…",
            }[kind]
            buttons = ["Close", action_label, "Evidence…", "Save Report…", "Change View…", "More…"]
            action = dispatch_action(ctx, title + "\n" + message, buttons)
            if action == "Close":
                return
            if action == "More…":
                more = [
                    "Back",
                    "Why Unknown?",
                    "Choose caller…",
                    "Open Call Investigation…",
                    "Ask About This…",
                ]
                if report.get("dispatch"):
                    more.append("Follow Dispatch…")
                action = dispatch_action(ctx, "Inspect the selected context", more)
                if action == "Back":
                    continue
                if action == "Ask About This…":
                    output = Document.askFile(
                        "Select the local workspace manifest.json to share this report",
                        str(ctx.path.parent),
                        False,
                    )
                    if output:
                        verify_selection(ctx)
                        manifest = Path(output)
                        if manifest.name != "manifest.json":
                            raise ValueError("Select the workspace manifest.json")
                        workspace = Workspace(manifest.parent)
                        rid = workspace.share(report)
                        if workspace.warning:
                            doc.log(workspace.warning)
                        doc.log("Shared with the local workspace. Report ID " + rid)
                        open_investigations(manifest)
                    continue
                if action == "Choose caller…":
                    selected = choose_caller(
                        doc, report.get("callers") or report.get("flow", {}).get("callers", [])
                    )
                    if selected is not None:
                        caller = selected
                    continue
                if action == "Open Call Investigation…":
                    if open_investigation_menu(ctx, address):
                        return
                    continue
                if action == "Follow Dispatch…":
                    if follow_dispatch(ctx, report, steps):
                        return
                    continue
                show_unknown(doc, report)
                return
            if action == "Change View…":
                selected = dispatch_action(
                    ctx,
                    "Choose the analysis for this instruction",
                    ["Back", "Automatic", "Function", "Register…", "Authentication"],
                )
                if selected == "Register…":
                    query = Document.ask("Register before this instruction, e.g. x0")
                    if query:
                        register = query.strip()
                        mode = "value"
                elif selected != "Back":
                    mode = "auto" if selected == "Automatic" else selected.lower()
                continue
            if action == "Evidence…" or action == "Explain Authentication…":
                if steps:
                    go_to_step(doc, steps)
                    return
                show_unknown(doc, report)
                return
            if action == "Save Report…":
                output = Document.askFile("Save JSON report", str(ctx.path.parent), True)
                if output:
                    verify_selection(ctx)
                    check_outputs(ctx.path, doc.getDatabaseFilePath(), output)
                    write_json(output, report)
                continue
            if kind == "call":
                if result_menu(ctx, report):
                    return
            elif kind == "decision":
                if decision_menu(ctx, address, caller):
                    return
            elif kind == "memory":
                memory_menu()
                return
            elif kind == "value":
                visit_uses(doc, address, report["uses"], report.get("across_calls"))
                return
            elif report.get("calls"):
                calls = report["calls"]
                doc.log(
                    "\n".join(
                        f"{i}. {item['call_site']} {item['mnemonic']}"
                        for i, item in enumerate(calls, 1)
                    )
                )
                answer = Document.ask("Call number from the log")
                if answer:
                    if not 1 <= int(answer) <= len(calls):
                        raise ValueError("Choose a listed call")
                    if result_menu(ctx, calls[int(answer) - 1], address):
                        return
            else:
                dispatch_action(ctx, "No calls in the supported function scope", ["Back"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("address", type=lambda s: int(s, 0))
    parser.add_argument("--arch", choices=("arm64", "arm64e"))
    parser.add_argument("--caller", type=lambda s: int(s, 0))
    parser.add_argument(
        "--kind",
        choices=(
            "auto",
            "call",
            "memory",
            "decision",
            "branch",
            "function",
            "value",
            "authentication",
        ),
        default="auto",
    )
    parser.add_argument("--register", help="Inspect this register instead of automatic routing")
    parser.add_argument("--after", action="store_true")
    parser.add_argument("--out-json", type=Path)
    args = parser.parse_args()
    try:
        check_outputs(args.binary, args.out_json)
        if args.after and not args.register or args.register and args.kind not in ("auto", "value"):
            raise ValueError(
                "Use --register with automatic or value mode and --after only with a register"
            )
        with AnalysisContext(args.binary, args.arch) as ctx:
            _, report, summary, steps = inspect_site(
                ctx,
                args.address,
                "value" if args.register else args.kind,
                args.caller,
                args.register,
                args.after,
            )
        if args.out_json:
            write_json(args.out_json, report)
        print("\n".join([summary, *show_steps(steps)]))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, RuntimeError, TypeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    main()

"""Explain an Apple silicon register value in Hopper or on the command line."""

def run_in_hopper():
    document = Document.getCurrentDocument()
    if document is None:
        raise ValueError("Open a Mach-O document first")
    address = document.getCurrentAddress()
    path = Path(document.getExecutableFilePath())
    query = Document.ask(
        "Enter x0 for its incoming value, x2 after for its result, or strings to scan the image"
    )
    if not query or not query.strip():
        return
    register, _, when = query.lower().strip().partition(" ")
    if when.strip() not in ("", "before", "after"):
        raise ValueError("Enter a register followed by before or after")
    caller = None
    while True:
        if register == "strings" and not when:
            report = constructed_strings(path, document=document)
            steps = report["strings"]
        else:
            report = explain_value(
                path,
                address,
                register,
                document=document,
                after=when.strip() == "after",
                caller=caller,
            )
            steps = list(evidence_steps(report["result"]))
        message = describe_value(report)
        buttons = ["Close", "Save report…"]
        if steps:
            buttons.append("Go to evidence…")
        if "strings" not in report:
            buttons.extend(["Choose caller…", "Follow Uses…", "Why Unknown?"])
        document.log(message)
        choice = Document.message(dialog_text(message), buttons)
        if choice is None or not 0 < choice < len(buttons):
            return
        if buttons[choice] == "Why Unknown?":
            show_unknown(document, report)
            return
        if buttons[choice] != "Choose caller…":
            break
        if caller is None:
            callers = report.get("callers", [])
        caller = choose_caller(document, callers)
        if caller is None:
            return
    if choice == 1:
        output = Document.askFile("Save report (.json or .md)", str(path.parent), True)
        if output:
            check_outputs(path, document.getDatabaseFilePath(), output)
            if Path(output).suffix.lower() in (".md", ".markdown"):
                save_markdown(output, "Explain This Value", message, [])
            else:
                write_json(output, report)
    elif buttons[choice] == "Follow Uses…":
        visit_uses(document, address, report.get("uses", []), report.get("across_calls"))
    elif choice == 2 and steps:
        go_to_step(document, steps)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument(
        "address", nargs="?", type=lambda s: int(s, 0), help="Unslid virtual address"
    )
    parser.add_argument(
        "--strings",
        action="store_true",
        help="Scan immediate instructions for possible text",
    )
    parser.add_argument("register", nargs="?", help="x0–x30 or w0–w30")
    parser.add_argument("--arch", choices=("arm64", "arm64e"))
    parser.add_argument(
        "--caller",
        type=lambda s: int(s, 0),
        help="Direct BL into the selected function",
    )
    parser.add_argument("--after", action="store_true", help="Include the selected instruction")
    parser.add_argument(
        "--follow-uses", action="store_true", help="Show forward uses of the selected value"
    )
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    args = parser.parse_args()
    try:
        check_outputs(args.binary, args.out_json, args.out_md)
        if args.strings:
            if (
                args.address is not None
                or args.register
                or args.caller is not None
                or args.after
                or args.follow_uses
            ):
                parser.error("--strings takes only a binary, architecture and optional output")
            report = constructed_strings(args.binary, args.arch)
        else:
            if args.address is None or not args.register:
                parser.error("Choose an address and register, or --strings")
            report = explain_value(
                args.binary,
                args.address,
                args.register,
                args.arch,
                caller=args.caller,
                after=args.after,
            )
        if args.out_json:
            write_json(args.out_json, report)
        summary = describe_value(report)
        if args.follow_uses:
            summary += "\n" + describe_uses(report.get("uses", []))
        if args.out_md:
            save_markdown(args.out_md, "Explain This Value", summary, [])
        print(summary)
    except (ValueError, OSError) as error:
        parser.error(str(error))


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, TypeError, RuntimeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    main()

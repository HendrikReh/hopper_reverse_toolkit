def decision_menu(ctx, address, caller):
    report = decision_report(ctx, address, caller)
    message = describe_decision(report)
    ctx.document.log(message)
    while True:
        action = dispatch_action(
            ctx,
            message,
            [
                "Back",
                "Follow Inputs…",
                "Follow Effects…",
                "Compare Paths…",
                "Save Investigation…",
                "Why Unknown?",
            ],
        )
        if action == "Back":
            return False
        if action == "Compare Paths…":
            dispatch_action(ctx, "Compare Decisions\n" + message, ["Back"])
        elif action == "Why Unknown?":
            show_unknown(ctx.document, report)
        elif action == "Save Investigation…":
            path = Document.askFile("Save decision (.json)", str(ctx.path.parent), True)
            if path:
                verify_selection(ctx)
                check_outputs(ctx.path, ctx.document.getDatabaseFilePath(), path)
                write_json(path, report)
        else:
            steps = report["inputs" if action == "Follow Inputs…" else "effects"]
            if steps:
                ctx.document.log("\n".join(show_steps(steps)))
                go_to_step(ctx.document, steps)
                return True
            show_unknown(ctx.document, report)

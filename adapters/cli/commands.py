"""Checkout CLI. Keep launch options separate from report and workspace operations."""

import argparse
import io
import json
import sys
from contextlib import redirect_stdout
from dataclasses import asdict
from pathlib import Path

import _recovery
import _services as services
from _workspace import Workspace, primary_report, report_digest
from src.hopper_core.claims import verification
from src.hopper_core.diagnostics import LocalLog
from src.hopper_core.limits import DomainError, LimitExceeded, UnsupportedPattern
from src.hopper_core.operations import RequestBudget, counter_scope
from src.hopper_core.providers import PROVIDERS
from tools.install_hopper import install


def fail(code, recovery, **details):
    print(json.dumps({"error": code, "recovery": recovery, **details}), file=sys.stderr)
    raise SystemExit(2)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        fail("invalid_request", "Check the arguments and supported choices with --help.")


def address(raw):
    number = int(raw, 0)
    if not 0 <= number < 1 << 64:
        raise ValueError
    return number


def arguments():
    parser = Parser(
        prog="hrt", description="Inspect Apple Silicon images and review saved evidence."
    )
    parser.add_argument("--version", action="version", version=f"hrt {services.h.VERSION}")
    parser.add_argument(
        "--diagnostics", type=Path, help="Opt in to a local directory for event counts"
    )
    groups = parser.add_subparsers(dest="command", required=True)
    for name in ("inspect", "explain"):
        cmd = groups.add_parser(name, help="Inspect a linked image at a virtual address")
        if name == "explain":
            cmd.add_argument("kind", choices=sorted(PROVIDERS.keys() - {"object", "crash"}))
        else:
            cmd.set_defaults(kind="auto")
        cmd.add_argument("binary", type=Path)
        cmd.add_argument("address", type=address)
        cmd.add_argument("--arch", choices=("arm64", "arm64e"))
        cmd.add_argument("--caller", type=address)
        cmd.add_argument("--register")
        cmd.add_argument("--after", action="store_true")
        cmd.add_argument("--out-json", type=Path, help="Save the original schema-one report")
        cmd.add_argument("--format", choices=("text", "json"), default="text")
    workspace = _recovery.add_commands(
        groups.add_parser("workspace", help="Publish, verify and recover investigations")
    )
    init = workspace.add_parser("init")
    init.add_argument("source", type=Path)
    init.add_argument("--binary", action="append", type=Path, required=True)
    add = workspace.add_parser("add")
    add.add_argument("source", type=Path)
    add.add_argument("inputs", nargs="+", type=Path)
    report = groups.add_parser("report", help="Review a saved report").add_subparsers(
        dest="action", required=True
    )
    show = report.add_parser("show")
    show.add_argument("input", type=Path)
    search = report.add_parser("search")
    search.add_argument("inputs", nargs="+", type=Path)
    search.add_argument("--query", default="")
    compare = report.add_parser("compare")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    verify = report.add_parser("verify")
    verify.add_argument("input", type=Path)
    verify.add_argument("--binary", type=Path, required=True)
    graph = groups.add_parser("graph", help="Render a saved report as a graph")
    graph.add_argument("input", type=Path)
    graph.add_argument("--format", choices=("mermaid", "graphml"), default="mermaid")
    groups.add_parser("mcp", help="Run or probe the local MCP adapter")
    setup = groups.add_parser("install", help="Install or check standalone scripts")
    setup.add_argument(
        "--directory", type=Path, default=Path.home() / "Library/Application Support/Hopper/Scripts"
    )
    mode = setup.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--upgrade", action="store_true")
    doctor = groups.add_parser(
        "doctor", help="Check a local workspace without reproducing analysis"
    )
    doctor.add_argument("source", type=Path)
    doctor.add_argument("--review-diagnostics", type=Path)
    doctor.add_argument("--export", type=Path)
    doctor.add_argument("--approve", help="Digest of reviewed diagnostic events")
    doctor.set_defaults(action="doctor")
    return parser.parse_args()


def describe(record):
    report = primary_report(record)
    proof = services.cited_steps(record)
    findings, limits = services.summarize(report, proof)
    return {
        "report_id": report_digest(record),
        "checks": asdict(verification("unverified")),
        "coverage": services.explain_claims(report, findings),
        "findings": findings,
        "limitations": limits,
        "steps": proof,
    }


def execute(args):
    if args.command in ("inspect", "explain"):
        mode = "value" if args.register and args.kind == "auto" else args.kind
        if bool(args.register) != (mode == "value") or args.after and not args.register:
            raise UnsupportedPattern("Register required for value mode")
        services.check_outputs(args.binary, args.out_json)
        with services.h.AnalysisContext(args.binary, args.arch) as ctx:
            _, record, summary, steps = services.h.inspect_site(
                ctx, args.address, mode, args.caller, args.register, args.after
            )
        result = describe(record)
        if args.out_json:
            services.h.write_json(args.out_json, record)
        if args.format == "text":
            print("\n".join([summary, *services.h.show_steps(steps)]))
            return
        return result
    if args.command == "graph":
        print(services.graph(services.read(args.input), args.format), end="")
        return
    if args.command == "install":
        with redirect_stdout(io.StringIO()):
            matched = install(args.directory, check=args.check, upgrade=args.upgrade)
        print(json.dumps({"installed": matched}))
        if not matched:
            raise SystemExit(1)
        return
    if args.command == "doctor":
        if (args.export or args.approve) and not (
            args.review_diagnostics and args.export and args.approve
        ):
            raise ValueError("Review events before exporting")
        report = _recovery.inspect_workspace(Workspace(args.source))[0]
        if args.review_diagnostics:
            log = LocalLog(args.review_diagnostics, args.source)
            report["diagnostics"] = log.review(args.export, args.approve)
        return report
    if args.command == "workspace":
        if args.action == "init":
            ws = services.initialize(args.source, args.binary)
        elif args.action == "add":
            ws = Workspace(args.source)
            ids = ws.share_many(
                record for _, record in services.records(args.inputs, preserve=True)
            )
            return {"report_ids": ids, "generation": ws.generation, "warning": ws.warning}
        else:
            return _recovery.run(args)
        return {"generation": ws.generation, "warning": ws.warning}
    if args.action == "show":
        return describe(services.read(args.input, preserve=True))
    if args.action == "compare":
        return services.compare(services.read(args.before, preserve=True), services.read(args.after, preserve=True))
    if args.action == "verify":
        status = services.verify_record(services.read(args.input, preserve=True), args.binary)[
            "status"
        ]
        print(json.dumps({"status": status, "checks": asdict(verification(status))}))
        if status != "verified":
            raise SystemExit(1)
        return
    return services.search(args.inputs, query=args.query)


def main():
    args = arguments()
    try:
        if args.diagnostics:
            for name in ("source", "backup", "destination"):
                root = getattr(args, name, None)
                if root is not None and args.diagnostics.resolve().is_relative_to(root.resolve()):
                    raise ValueError("Choose a separate diagnostics directory")
            log = LocalLog(args.diagnostics)
            budget = RequestBudget(120)
            name = {
                "add": "import",
                "compare": "compare",
                "verify": "verify",
                "rebuild-index": "export",
            }.get(getattr(args, "action", None), "cli")
            try:
                with counter_scope(budget.counts):
                    result = execute(args)
            except BaseException:
                name = "failure"
                raise
            finally:
                if not log.append(name, budget):
                    print("Diagnostic event could not be saved.", file=sys.stderr)
        else:
            result = execute(args)
        if result is not None:
            print(json.dumps(result, allow_nan=False))
    except LimitExceeded as exc:
        fail(exc.code, exc.recovery, limit=exc.limit, maximum=exc.maximum)
    except DomainError as exc:
        fail(exc.code, exc.recovery)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        OverflowError,
        RecursionError,
    ):
        fail(
            f"{args.command}.invalid_input",
            "Check inputs, permissions and supported formats with --help.",
        )

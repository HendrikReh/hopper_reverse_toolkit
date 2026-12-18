"""Persist static call investigations for the standalone Explain This Call script."""

import json
import re
from pathlib import Path

from hopper_explain_call import (
    SCHEMA_VERSION,
    compare_paths,
    explain_function,
    follow_across_calls,
)

# Shared investigation record (edit in _investigation.py, then run tools/sync_hopper.py).
_INVESTIGATION_LIMIT = 8 << 20


def _investigation_header(record, tool="hopper_explain_call.py"):
    if (
        not isinstance(record, dict)
        or record.get("tool") != tool
        or type(record.get("schema_version")) is not int
        or record["schema_version"] != SCHEMA_VERSION
        or not isinstance(record.get("version"), str)
        or not re.fullmatch(r"\d+\.\d+\.\d+", record["version"])
    ):
        raise ValueError("Expected a versioned Explain This Call investigation")


def make_investigation(report, candidate=None, destination=None):
    """Keep the original call and its uncertainty separate from the user's selection."""
    _investigation_header(report)
    if report.get("kind") not in ("direct", "import", "objc", "indirect"):
        raise ValueError("Expected a call report")
    target = report.get("target") if report["kind"] == "direct" else None
    if candidate is not None:
        dispatch = report.get("dispatch")
        if (
            not isinstance(candidate, dict)
            or not isinstance(dispatch, dict)
            or not isinstance(dispatch.get("candidates"), list)
            or candidate not in dispatch["candidates"]
            or not candidate.get("implementation")
        ):
            raise ValueError("Selected candidate does not match the call")
        target = candidate["implementation"]
    if destination is not None:
        _investigation_header(destination, "hopper_explain_function.py")
        if (
            not target
            or destination.get("site") != target
            or destination.get("image") != report.get("image")
        ):
            raise ValueError("Destination does not match the selected implementation or image")
    return {
        "tool": report["tool"],
        "version": report["version"],
        "schema_version": SCHEMA_VERSION,
        "kind": "dispatch_investigation",
        "call": report,
        "candidate": candidate,
        "destination": destination,
    }


# End shared investigation record.

# Shared investigation (edit in _investigation.py, then run tools/sync_hopper.py).
def _read_record(path):
    import stat

    def unique(pairs):
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("Duplicate JSON key in investigation")
        return record

    def integer(token):
        if len(token) > 32:
            raise ValueError("Oversized integer in investigation")
        return int(token)

    def invalid_number(token):
        raise ValueError("Expected an integer in investigation")

    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Select an investigation JSON file")
    with path.open("rb") as stream:
        raw = stream.read(_INVESTIGATION_LIMIT + 1)
    if len(raw) > _INVESTIGATION_LIMIT:
        raise ValueError("Investigation exceeds 8 MiB")
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique,
            parse_int=integer,
            parse_constant=invalid_number,
            parse_float=invalid_number,
        )
    except (RecursionError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Invalid investigation JSON") from error
    return data


def _read_investigation(path):
    data = path if isinstance(path, dict) else _read_record(path)
    _investigation_header(data)
    if data.get("kind") != "dispatch_investigation":
        return make_investigation(data)
    saved = make_investigation(data.get("call"), data.get("candidate"), data.get("destination"))
    if data.keys() - saved.keys() or data["version"] != saved["version"]:
        raise ValueError("Invalid investigation envelope")
    return saved


def _investigation_address(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{1,16}", value):
        raise ValueError("Invalid address in investigation")
    return int(value, 16)


def _image_mapping(ctx, image):
    if not isinstance(image, dict) or not image:
        raise ValueError("Missing investigation image")
    # Container offsets may differ when the exact slice has been extracted.
    for key in (
        "format",
        "uuid",
        "architecture",
        "cpu_type",
        "cpu_subtype",
        "sha256",
        "preferred_base",
        "slice_size",
    ):
        if type(image.get(key)) is not type(ctx.image[key]) or image[key] != ctx.image[key]:
            raise ValueError(f"Image mismatch ({key}). Select the same build and slice.")
    base = _investigation_address(image.get("image_base"))
    if type(image.get("slice_offset")) is not int or not 0 <= image["slice_offset"] < 1 << 64:
        raise ValueError("Inconsistent investigation slice offset")
    slide = int(ctx.image["image_base"], 16) - base
    return base, slide, ctx.image["slice_offset"] - image["slice_offset"]


def _investigation_mapping(ctx, report):
    image = report.get("image")
    base, slide, file_delta = _image_mapping(ctx, image)
    offset = _investigation_address(report.get("offset"))
    if (
        base + offset != _investigation_address(report.get("call_site"))
        or report.get("file_offset") != image["slice_offset"] + offset
    ):
        raise ValueError("Inconsistent investigation call address or offset")
    return slide, file_delta


def _check_investigation_evidence(saved, fresh, slide, file_delta, field="call"):
    """Match the complete proof, allowing for remapping and mutable Hopper annotations."""

    def normalize_summary(report):
        # Hopper can rename direct callees without changing their code.
        summary=report.get("summary")
        if not isinstance(summary,str) or not isinstance(report.get("calls"),list):
            raise ValueError("Invalid destination summary")  # noqa: TRY004 - malformed JSON record
        for call in report["calls"][:4]:
            if isinstance(call,dict) and isinstance(call.get("target_name"),str) and isinstance(call.get("target"),str):
                summary=summary.replace("Calls "+call["target_name"],"Calls "+call["target"],1)
        return summary

    def check(old, new, key):
        if type(old) is not type(new):
            return False
        if isinstance(new, dict):
            ignore = set()
            if "schema_version" in new:
                ignore.update(
                    ("version", "analysis_state", "hopper", "previous", "target_name")
                )
                # 1.10 predates result_flow and the explicit caller field.
                if not isinstance(old.get("version"), str):
                    return False
                if old["version"].startswith("1.10."):
                    ignore.update({"result_flow", "selected_caller"} - old.keys())
            if key=="result_flow" and saved.get("version","").startswith(("1.10.","1.11.")):
                ignore.update({"callee_results","replay_limit"} - old.keys())
            if saved.get("version","").startswith(("1.","2.0.")):
                if "schema_version" in new:
                    # Rich layout and tag evidence was added in 2.1.
                    ignore.update({"layout","capture","representation"} - old.keys())
                if "owner" in new and "offset" in new:
                    ignore.update({"type_kind"} - old.keys())
            if old.keys() - ignore != new.keys() - ignore:
                return False
            for name in new.keys() - ignore:
                value = new[name]
                if name=="summary" and new.get("tool")=="hopper_explain_function.py":
                    if not check(normalize_summary(old),normalize_summary(new),name):
                        raise ValueError("Saved function summary changed")
                    continue
                if name == "value" and new.get("kind") == "address" and type(value) is int:
                    value -= slide
                if not check(old[name], value, name):
                    raise ValueError(f"Saved {field} evidence changed ({name})")
            return True
        if isinstance(new, list):
            return len(old) == len(new) and all(check(a, b, key) for a, b in zip(old, new))
        if key in ("file_offset", "slice_offset") and type(new) is int:
            return old + file_delta == new
        if slide and isinstance(new, str):
            if key not in ("offset", "preferred_base") and re.fullmatch(
                r"0x[0-9a-f]{1,16}", new
            ):
                return old == hex(int(new, 16) - slide)
            if old != new and key in (
                "instruction",
                "summary",
                "reason",
                "warnings",
                "limitations",
            ):
                # Embedded branch operands are displayed in document coordinates too.
                return old == re.sub(
                    r"(?<!#)\b0x[0-9a-f]{1,16}\b",
                    lambda m: hex(int(m[0], 16) - slide),
                    new,
                )
        return old == new

    if not check(saved, fresh, field):
        raise ValueError(f"Saved {field} evidence changed")


def reopen_investigation(ctx, path):
    """Resolve saved selections only against fresh analysis of the current, checked image."""
    saved = _read_investigation(path)
    report = saved["call"]
    ctx.verify()
    slide, file_delta = _investigation_mapping(ctx, report)
    origin = _investigation_address(report["call_site"]) + slide
    pc = origin - ctx.text.slide
    if not 0 <= origin < 1 << 64 or ctx.text.read(pc, 4).hex() != report.get("bytes"):
        raise ValueError("Saved call bytes differ from the original image")
    caller = None
    if "selected_caller" in report:
        caller = _investigation_address(report["selected_caller"]) + slide
    elif report["version"].startswith("1.10.") and isinstance(report.get("flow"), dict):
        callers = report["flow"].get("callers")
        if isinstance(callers, list) and len(callers) == 1:
            caller = _investigation_address(callers[0]) + slide
    if caller is not None:
        # A trace can hit a limit before it checks the requested caller.
        flow = ctx.flow()
        flow.callers(flow.entry(pc), caller - ctx.text.slide)
    fresh = ctx.explain(origin, caller)
    if "across_calls" in report:
        fresh["across_calls"] = follow_across_calls(ctx.flow(), pc)
    if "comparison" in report:
        fresh["comparison"] = compare_paths(ctx, fresh)
    if caller is not None:
        fresh["selected_caller"] = hex(caller)
    _check_investigation_evidence(report, fresh, slide, file_delta)
    candidate = destination = None
    if saved["candidate"] is not None:
        index = report["dispatch"]["candidates"].index(saved["candidate"])
        candidate = fresh["dispatch"]["candidates"][index]
        _check_investigation_evidence(
            saved["candidate"], candidate, slide, file_delta, "candidate"
        )
        pc = int(candidate["implementation"], 16) - ctx.text.slide
        if pc % 4 or ctx.text.location(pc)[0] != "__text":
            raise ValueError("Candidate is outside aligned code in this image")
        ctx.text.read(pc, 4)
    if saved["destination"] is not None:
        target = candidate["implementation"] if candidate else fresh["target"]
        destination = explain_function(
            ctx.path,
            int(target, 16),
            document=ctx.document,
            arch=ctx.image["architecture"] if ctx.document is None else None,
        )
        _check_investigation_evidence(
            saved["destination"], destination, slide, file_delta, "destination"
        )
    ctx.verify()
    return make_investigation(fresh, candidate, destination)


# End shared investigation.

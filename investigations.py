"""Private, one-request JSON interface for the native macOS app.

Run in isolated mode. The only import directory added here is the signed app's
own engine directory (or this source checkout), never a workspace.
"""

import functools
import json
import sys
import time
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import hopper_crash as crashes
from dataclasses import asdict
from src.hopper_core.claims import verification
import _services as review
from _services import verify_record as verify
from _workspace import Workspace, checked_id, primary_report
from src.hopper_core.workspace import durable_write

from src.hopper_core.limits import DomainError, WorkspaceLimits
from src.hopper_core.operations import RequestBudget, DeadlineExceeded, checkpoint
from src.hopper_core.compat import parse_payload
from src.hopper_core.diagnostics import LocalLog

NOTE_LIMIT = WorkspaceLimits.note_bytes
RESPONSE_LIMIT = 32 << 20
# The normal previews can consume 16 MiB. Keep space for headers and the envelope.
SEARCH_SUPPLEMENT_BYTES = 6 << 20


class ImageMismatch(DomainError):
    code = "workspace.image_mismatch"
    recovery = "This binary is not registered. Save the crash report in a new investigation."


class NoteConflict(DomainError):
    code = "workspace.note_conflict"
    recovery = "This note changed on disk. Copy your draft before reloading."


def read_note(path):
    if not path.exists():
        return ""
    with path.open("rb") as f:
        data = f.read(NOTE_LIMIT + 1)
    if len(data) > NOTE_LIMIT:
        raise ValueError("This note exceeds 64 KiB. Edit it outside the app.")
    return data.decode("utf-8")


def save_note(ws, rid, text, previous):
    if not isinstance(text, str) or len(text.encode()) > NOTE_LIMIT:
        raise ValueError("Notes are limited to 64 KiB per report")
    with ws.writer():
        ws.load(rid)
        path = ws.file(rid + ".md", "notes")
        if read_note(path) != previous:
            raise NoteConflict(NoteConflict.recovery)
        checkpoint()
        durable_write(path, text.encode())


def headline(report, info, proof):
    """Name a report by what it selects. A bare mnemonic tells two stores apart poorly."""
    if info["title"] != report.get("mnemonic"):
        return info["title"][:300]
    return proof[0]["instruction"][:300]


def preview(report, proof):
    """Summarize saved results for the list. Values on one path stay together."""
    if report.get("kind") == "object":
        return ""
    if report.get("kind") == "crash":
        return report["findings"][0]["text"][:300]
    findings, _ = review.summarize(report, proof)
    paths = [f["outputs"] for f in findings if f.get("outputs")]
    names = sorted({name for path in paths for name in path})
    if len(names) == 1:
        values = [str(path[names[0]]) for path in paths]
        label = names[0]
    elif names:
        values = ["(" + ", ".join(str(p.get(n, "?")) for n in names) + ")" for p in paths]
        label = "(" + ", ".join(names) + ")"
    else:
        known = [f["text"] for f in findings if f["status"] in ("confirmed", "candidate")]
        return (known or ["Unresolved"])[0][:300]
    values = list(dict.fromkeys(values))
    text = " or ".join(values[:3])
    if len(values) > 3:
        text += f" or {len(values) - 3} more"
    return f"{label} = {text}"[:300]


def phrase(value):
    if isinstance(value, dict):
        return ", ".join(f"{k} = {phrase(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return ", ".join(phrase(v) for v in value)
    return str(value)


def describe(row):
    """Turn one compared observation into a title and the details behind it."""
    if "callee" in row:
        inner = describe(row["callee"])
        return {**inner, "title": "In the called function: " + inner["title"]}
    for key, name in (
        ("sections", "Section"),
        ("symbols", "Symbol"),
        ("relocations", "Relocation"),
        ("exception", "Exception"),
        ("frames", "Frame"),
        ("messages", "Message"),
        ("instructions", "Instruction"),
    ):
        if key in row:
            rest = dict(row[key])
            title = rest.pop("name", None) or rest.pop("symbol", None) or rest.pop("type", None)
            facts = [f"{k.replace('_', ' ').capitalize()}: {phrase(v)}" for k, v in rest.items()]
            return {"title": f"{name} {phrase(title or '')}".strip(), "details": [" · ".join(facts)]}
    rest = {k: v for k, v in row.items() if v not in (None, "", [], {})}
    fields = [
        f"{owner + '.' if owner else ''}{name} = {phrase(value)} (offset {offset}, {size} bytes)"
        for owner, name, offset, size, value in rest.pop("fields", [])
    ]
    if "outputs" in rest:
        title = phrase(rest.pop("outputs"))
    elif "class" in rest:
        title = f"{rest.pop('class')} → {phrase(rest.pop('value', '?'))}"
    elif "register" in rest:
        title = f"{rest.pop('register')} = {phrase(rest.pop('value', '?'))}"
    elif "unresolved" in rest:
        title = f"Unresolved: {rest.pop('unresolved')}"
    elif "call" in rest:
        title = f"Call {rest.pop('call')}"
    elif "expression" in rest or "mnemonic" in rest:
        title = f"Instruction {phrase(rest.pop('expression', None) or rest.pop('mnemonic'))}"
    elif fields:
        title = fields.pop(0)
    else:
        title = "Observation"
    details = []
    for source, bit, value in rest.pop("guards", []):
        details.append(f"When bit {bit} = {value}, from {phrase(source).replace(' | ', '; ')}")
    details.extend("Field " + field for field in fields)
    details.extend(str(text) for text in rest.pop("assumptions", []))
    facts = [f"{k.replace('_', ' ').capitalize()}: {phrase(v)}" for k, v in rest.items()]
    # A path keeps each fact apart so context shared by every path can be stated once.
    details.extend(facts if "guards" in row else [" · ".join(facts)] if facts else [])
    return {"title": title, "details": details}


def differences(delta):
    """Readable differences. State context common to every row once and hide nothing."""
    rows = {side: [describe(row) for row in delta[side]] for side in ("removed", "added")}
    # Wording that looks identical on both sides would conceal a real difference.
    for side, other in (("removed", "added"), ("added", "removed")):
        for row, raw in zip(rows[side], delta[side]):
            if any(row["title"] == r["title"] and row["details"] == r["details"] for r in rows[other]):
                row["raw"] = json.dumps(raw, ensure_ascii=False, sort_keys=True)
    everything = rows["removed"] + rows["added"]
    for row in everything:
        if "raw" in row:
            row["details"] = [*row["details"], row.pop("raw")]
    context = [r["details"] for r, raw in zip(everything, delta["removed"] + delta["added"]) if "guards" in raw]
    shared = [d for d in context[0] if all(d in c for c in context)] if len(context) > 1 else []
    for row in everything:
        row["details"] = [d for d in row["details"] if d not in shared]
    return {**rows, "shared": shared}


def search_text(info, proof):
    terms = [*info["observations"], *info["unresolved"], *info["references"]]
    terms.extend(f"{s['address']} {s['instruction']} {s['bytes']} #{s['ref']}" for s in proof)
    return " ".join(dict.fromkeys(terms))


def search_fields(rid, info, title, summary, full):
    return " ".join([rid, info["title"], info["kind"], info["site"] or "", info["sha256"],
                     info["arch"], title, summary, full]).casefold()


@functools.lru_cache(maxsize=1)
def search_folds():
    """Only scalars changed by this interpreter's casefold and whitespace split."""
    return {
        str(ord(char)): folded
        for char in map(chr, range(sys.maxunicode + 1))
        if (folded := " " if char.isspace() else char.casefold()) != char
    }


def search_reports(ws, ids, query):
    """Scan only truncated previews. Return at most one ID per report, never notes."""
    if not isinstance(ids, list) or len(ids) > 256 or not isinstance(query, str) or len(query) > 256:
        raise ValueError("Search up to 256 reports with at most 256 characters")
    terms = query.casefold().split()
    hits = []
    for rid in dict.fromkeys(ids):
        checkpoint()
        record = ws.load(checked_id(rid))
        report = primary_report(record)
        info = review.describe_record(rid, report)
        proof = review.steps(record)
        text = search_fields(rid, info, headline(report, info, proof), preview(report, proof),
                             search_text(info, proof))
        if all((term == info["arch"] if term in ("arm64", "arm64e") else term in text)
               for term in terms):
            hits.append(rid)
    return hits


def snapshot(ws, refresh=False):
    with ws.pin():
        return _snapshot(ws, refresh and not ws.legacy)


def _snapshot(ws, refresh):
    rows, cards = [], []
    remaining = SEARCH_SUPPLEMENT_BYTES
    has_supplement = False
    generation = ws.generation
    issues = []
    warnings = [ws.warning] if ws.warning else []
    if ws.legacy:
        warnings.append("Legacy workspace is read-only. Migrate to a separate copy to edit.")
    try:
        selected = ws.selected()
    except ValueError:
        selected = None
        warnings.append("Invalid shared selection. Choose a verified report.")
    for rid, record in ws.records(issues):
        if refresh:
            cards.append(ws.index_card(rid, record, len(cards) + 1))
        report = primary_report(record)
        if not review.valid_site(report):
            raise ValueError("Invalid report address")
        info = review.describe_record(rid, report)
        proof = review.steps(record)
        # Keep the list light. Load full findings and bytes only on selection.
        full = search_text(info, proof)
        keywords = full[:32768]
        # The bridge uses ASCII JSON escapes. Keep even non-ASCII previews
        # comfortably within the response budget across all 256 reports.
        while len(json.dumps(keywords)) > 65536:
            keywords = keywords[:len(keywords) // 2]
        try:
            has_note = ws.file(rid + ".md", "notes").exists()
        except (OSError, ValueError):
            has_note = False
        rows.append(
            {
                "id": rid,
                "title": info["title"][:300],
                "headline": headline(report, info, proof),
                "preview": preview(report, proof),
                "site": info["site"],
                "kind": info["kind"],
                "arch": info["arch"],
                "image": info["sha256"],
                "keywords": keywords,
                "searchTruncated": len(keywords) < len(full),
                "count": len(proof),
                "modified": ws.file(rid + ".json", "reports").stat().st_mtime_ns,
                "hasNote": has_note,
            }
        )
        # Only the native local snapshot sees this transient index. Reuse the
        # already verified record. Keep the helper fallback for oversized sets.
        row = rows[-1]
        if row["searchTruncated"] and len(full) <= remaining:
            content = search_fields(rid, info, row["headline"], row["preview"], full)
            size = len(json.dumps({"completeSearch": content}))
            if size <= remaining:
                row["completeSearch"] = content
                remaining -= size
                has_supplement = True
    if selected and not any(r["id"] == selected for r in rows):
        selected = None
    if issues:
        warnings.append(f"Skipped {len(issues)} damaged reports. Run workspace doctor for IDs.")
    if refresh:
        try:
            ws.refresh_index(cards, generation)
        except (ValueError, OSError):
            warnings.append("HTML may be stale. Rebuild the workspace index before sharing.")
    # Preserve ASCII coverage. Only add the shared fold table if it fits
    # alongside the existing search text within the same byte budget.
    search = {}
    if has_supplement:
        folds = {"searchFolds": search_folds()}
        if len(json.dumps(folds)) <= remaining:
            search = folds
    return {
        "generation": generation,
        "disclosure": "local-v1",
        "warning": " ".join(warnings) or None,
        "selected": selected,
        **search,
        "reports": sorted(rows, key=lambda r: (r["id"] != selected, -r["modified"])),
        "imageCount": len(ws.images),
    }


def crash_view(report):
    """Lay out a crash for reading. Every frame says whether the binary confirms it."""
    recorded = report["recorded"]
    loaded = report["image"] if report["build"] == "same" else None
    first, lead = crashes.leading_frame(recorded, loaded)
    backtrace = recorded["exception_backtrace"]
    thrown = crashes.throwing_frames(backtrace)
    names = crashes.Names(recorded["frames"])
    interrupted = crashes.interrupted_frame(recorded["frames"])
    facts = {}
    for row in report["confirmed"]:
        fact = {"address": row["address"], "role": row["role"]}
        facts.update({(w["backtrace"], w["frame"]): fact for w in row["frames"]})
    for row in report["unchecked"]:
        facts.update({(w["backtrace"], w["frame"]): {"reason": row["reason"]} for w in row["frames"]})

    def describe_frame(name, frame):
        return {
            "index": frame["index"],
            "image": frame["image"],
            "label": names(frame),
            "file": frame.get("file"),
            "system": frame["system"],
            "lead": lead is not None and (name, frame["index"]) == (first, lead["index"]),
            "threw": bool(thrown) and name == "exception" and frame["index"] == thrown[0]["index"],
            "interrupted": frame is interrupted,
            **facts[name, frame["index"]],
        }

    groups = [("thread", recorded["frames"])]
    if backtrace:
        groups.insert(0 if thrown else 1, ("exception", backtrace["frames"]))
    top = recorded["frames"][0] if recorded["frames"] else None
    main_image = next((i for i in recorded["images"] if i["main"]), None)
    release = " ".join(
        [recorded["app_version"] or ""]
        + ([f"({recorded['app_build']})"] if recorded["app_build"] else [])
    ).strip()
    system = " ".join(
        [recorded["os"] or ""] + ([f"({recorded['os_build']})"] if recorded["os_build"] else [])
    ).strip()
    return {
        "matched": loaded is not None,
        "ran": main_image and {k: main_image[k] for k in ("name", "arch", "uuid")},
        "process": recorded["process"],
        "release": release or None,
        "system": system or None,
        "exception": recorded["exception"]["type"],
        "signal": recorded["exception"]["signal"],
        "subtype": recorded["exception"]["subtype"],
        "thread": recorded["thread"]["index"],
        "queue": recorded["thread"]["queue"] or recorded["thread"]["name"],
        "stopped": top["symbol"] if top and crashes.stopped_on_purpose(top) else None,
        "messages": recorded["messages"],
        "backtraces": [
            {"name": name, "frames": [describe_frame(name, f) for f in frames]}
            for name, frames in groups
            if frames
        ],
        "registers": [
            {
                "name": r["name"],
                "value": r["value"],
                "note": r.get("symbol") or r.get("selector") or r.get("meaning"),
            }
            for r in recorded["registers"]
        ],
    }


def execute(req):
    op = req["operation"]
    folder = Path(req["workspace"])
    if op == "create":
        return snapshot(review.initialize(folder, [Path(p) for p in req["binaries"]]))
    if op == "crash":
        # Files or pasted text. Read every report before creating a workspace or saving the first.
        binary = Path(req["binary"])
        sources = [req["text"].encode()] if req.get("text") else map(crashes.read, req["paths"])
        reports = [crashes.explain(raw, binary) for raw in sources]
        if req.get("create") is True:
            return snapshot(review.initialize(folder, [binary], reports))
        ws = Workspace(folder)
        for item in reports:
            if item["image"]["sha256"] not in ws.images:
                raise ImageMismatch(
                    "Image mismatch. This program is not registered in the open investigation. "
                    "Save the report in a new investigation."
                )
        ws.share_many(reports)
        return snapshot(ws)
    ws = Workspace(folder)
    if op == "outcome":
        return ws.outcome(req["previous"])
    if op == "search":
        with ws.pin():
            if req.get("generation") is not None and checked_id(req["generation"]) != ws.generation:
                raise ValueError("Workspace changed. Reopen before searching.")
            return search_reports(ws, req["searchIDs"], req["text"])
    if op == "open":
        return snapshot(ws, refresh=True)
    if op == "import":
        ws.share_many(item for _, item in review.records(req["paths"], preserve=True))
        return snapshot(ws)
    if op == "preview":
        return ws.preview()
    if op == "export":
        ws.index(req.get("previous"))
        return {"status": "exported"}
    with ws.pin():
        return _report_operation(ws, op, req)


def _report_operation(ws, op, req):
    rid = checked_id(req["report"])
    record = ws.load(rid)
    report = primary_report(record)
    if op == "verify":
        checked = verify(record, Path(req["binary"]))
        return {**checked, "checks": asdict(verification(checked["status"], integrity=True))}
    if op == "select":
        ws.select(rid)
        return {"status": "selected", **({"message": ws.warning} if ws.warning else {})}
    if op == "note":
        save_note(ws, rid, req["note"], req["previous"])
        return {"status": "saved"}
    if op == "detail":
        proof = review.cited_steps(record)
        findings, limitations = review.summarize(report, proof)
        if report.get("kind") == "object":
            findings = findings[1:5]
            limitations = list(review.limits(report))
            if len(proof) > 6:
                limitations.append("Open Evidence to filter the complete inventory.")
        extra = {}
        if report.get("kind") == "crash":
            extra["crash"] = crash_view(report)
        try:
            note = read_note(ws.file(rid + ".md", "notes"))
            if ws.legacy:
                extra["noteWarning"] = "Read-only legacy investigation. Migrate a copy to edit."
        except (OSError, ValueError):
            note = ""
            extra["noteWarning"] = (
                f"Cannot read notes/{rid}.md. Editing is disabled. Preserve the original, "
                "then restore a readable UTF-8 file of at most 64 KiB and reopen the investigation."
            )
        return {
            "id": rid,
            "version": report["version"],
            "uuid": report["image"]["uuid"],
            "base": report["image"]["image_base"],
            "preferred": report["image"]["preferred_base"],
            "origin": report.get("analysis_state", "unknown"),
            "steps": proof,
            "coverage": review.explain_claims(report, findings),
            "checks": asdict(verification("unverified",integrity=True)),
            "findings": findings,
            "limitations": limitations,
            "note": note,
            **extra,
        }
    if op == "compare":
        other = checked_id(req["other"])
        if other == rid:
            raise ValueError("Select two different reports")
        delta = review.compare(record, ws.load(other))
        if req.get("save") is True:
            ws.save_comparison(rid, other, delta)
        # Keep exact semantics in the saved comparison. Give Swift display strings.
        return {**delta, **differences(delta), **({"warning": ws.warning} if ws.warning else {})}
    raise ValueError("Unknown investigation command")


def dispatch(envelope, diagnostics=None):
    """The old, unwrapped shape is reserved for existing local callers."""
    if not isinstance(envelope, dict):
        raise ValueError("Invalid request")
    if "operation" in envelope and not {"version", "id", "request", "deadline_ms"} & envelope.keys():
        return execute(envelope)
    if type(envelope.get("version")) is not int or envelope["version"] != 1:
        return {"error": "Unsupported bridge version. Reinstall the matching app and helper.",
                "code": "unsupported_protocol", "versions": [1]}
    if set(envelope) != {"version", "id", "deadline_ms", "request"}:
        raise ValueError("Invalid envelope")
    deadline = envelope["deadline_ms"]
    item = envelope["request"]
    if type(deadline) is not int or not isinstance(item, dict) or not isinstance(envelope["id"], str):
        raise ValueError("Invalid envelope")
    remaining = (deadline - time.time_ns() // 1_000_000) / 1000
    if remaining <= 0:
        raise DeadlineExceeded("Request expired")
    budget = RequestBudget(remaining, envelope["id"])
    reply = {"version":1, "id":budget.identifier}
    event = "failure"
    with review.engine_scope(budget):
        try:
            if item.get("operation") == "hello":
                result = {"versions":[1], "requestBytes":1<<20, "responseBytes":RESPONSE_LIMIT}
            else:
                result = execute(item)
            checkpoint()
            op = item.get("operation")
            if op == "hello":
                event = "restart"
            elif op in ("open","import","compare","verify","export"):
                event = op
            else:
                event = "bridge"
            if isinstance(result,dict) and isinstance(result.get("reports"),list):
                budget.counts["reports"] = len(result["reports"])
            return {**reply, "result": result, "committed":budget.committed}
        except (ValueError, OSError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError) as exc:
            if isinstance(exc, DeadlineExceeded):
                event = "timeout"
            if budget.committed:
                return {**reply,"error":"Committed. Reopen the investigation to refresh.",
                        "code":"committed_refresh","committed":budget.committed}
            if isinstance(exc,DomainError):
                return {**reply,"error":exc.recovery,"code":exc.code}
            if item.get("operation") == "export":
                return {**reply, "error":"Check permissions and review the current export again.",
                        "code":"workspace.export_changed"}
            if item.get("operation") == "crash":
                return {**reply,"error":"Select the complete Apple crash report and a matching binary.",
                        "code":"crash.invalid_input"}
            return {**reply,"error":"Check the workspace, SHA-256 report ID and input permissions. Preserve any draft before reloading.",
                    "code":"invalid_request"}
        finally:
            if diagnostics:
                diagnostics.append(event,budget)


def main():
    try:
        raw = sys.stdin.buffer.read((1 << 20) + 1)
        if len(raw) > 1 << 20:
            raise ValueError("Request exceeds 1 MiB")
        log = None
        if len(sys.argv)==3 and sys.argv[1]=="--diagnostics":
            log = LocalLog(Path(sys.argv[2]))
        output = json.dumps(dispatch(parse_payload(raw), log), allow_nan=False)
        if len(output) > RESPONSE_LIMIT:
            raise ValueError("This view exceeds the display budget")
    except (
        ValueError,
        OSError,
        KeyError,
        AttributeError,
        TypeError,
        IndexError,
        RecursionError,
        OverflowError,
    ) as error:
        output = json.dumps({"error": "Check request size, format and deadline.", "code":getattr(error, "code", "invalid_request")})
    print(output)


if __name__ == "__main__":
    main()

"""Private, one-request JSON interface for the native macOS app.

Run in isolated mode. The only import directory added here is the signed app's
own engine directory (or this source checkout), never a workspace.
"""

import json
import re
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import hopper_mcp as mcp
import hopper_object as objects
import hopper_review as review
from _workspace import Workspace, checked_id, image_identity, primary_report
from hopper_explain_call import atomic_output, write_json

NOTE_LIMIT = 64 << 10
RESPONSE_LIMIT = 32 << 20


def read_note(path):
    if not path.exists():
        return ""
    with path.open("rb") as f:
        data = f.read(NOTE_LIMIT + 1)
    if len(data) > NOTE_LIMIT:
        raise ValueError("This note exceeds 64 KiB. Edit it outside the app.")
    return data.decode("utf-8")


def save_note(ws, rid, text, previous):
    import fcntl
    import os

    if not isinstance(text, str) or len(text.encode()) > NOTE_LIMIT:
        raise ValueError("Notes are limited to 64 KiB per report")
    # Serialize read/compare/replace across open windows without a sidecar file.
    fd = os.open(ws.root / "notes", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        path = ws.file(rid + ".md", "notes")
        if read_note(path) != previous:
            raise ValueError("This note changed on disk. Copy your draft before reloading.")
        with atomic_output(path) as output:
            output.write(text)
    finally:
        os.close(fd)


def snapshot(ws):
    rows = []
    selected = ws.selected()
    for rid, record in ws.records():
        report = primary_report(record)
        if not re.fullmatch(r"0x[0-9a-f]{1,16}", review.site(report)):
            raise ValueError("Invalid report address")
        info = review.describe_record(rid, report)
        proof = mcp.steps(record)
        # Keep the list light. Load full findings and bytes only on selection.
        terms = [*info["observations"], *info["unresolved"], *info["references"]]
        terms.extend(s["instruction"] for s in proof)
        rows.append(
            {
                "id": rid,
                "title": info["title"][:300],
                "site": info["site"],
                "kind": info["kind"],
                "arch": info["arch"],
                "image": info["sha256"],
                "keywords": " ".join(dict.fromkeys(terms))[:32768],
                "count": len(proof),
                "modified": ws.file(rid + ".json", "reports").stat().st_mtime_ns,
                "hasNote": ws.file(rid + ".md", "notes").exists(),
            }
        )
    if selected and not any(r["id"] == selected for r in rows):
        raise ValueError("The shared selection refers to a missing report")
    return {
        "selected": selected,
        "reports": sorted(rows, key=lambda r: (r["id"] != selected, -r["modified"])),
        "imageCount": len(ws.images),
    }


def verify(record, binary):
    report = primary_report(record)
    arch = report["image"]["architecture"]
    try:
        if report.get("kind") == "object":
            objects.verify(binary, report)
            return {"status": "verified", "message": "Object slice and inventory reproduced."}
        with review.AnalysisContext(binary, arch) as ctx:
            if image_identity(ctx.image) != image_identity(report["image"]):
                return {
                    "status": "stale",
                    "message": "Different build or slice. Saved evidence is unchanged.",
                }
            try:
                review.verify_one(ctx, record, report)
            except ValueError as exc:
                return {"status": "changed", "message": str(exc)}
    except (ValueError, OSError) as exc:
        return {"status": "stale", "message": str(exc)}
    return {"status": "verified", "message": "Slice identity, bytes and findings reproduced."}


def execute(req):
    op = req["operation"]
    folder = Path(req["workspace"])
    if op == "create":
        return snapshot(mcp.initialize(folder, [Path(p) for p in req["binaries"]]))
    ws = Workspace(folder)
    if op == "open":
        return snapshot(ws)
    if op == "import":
        records = [item for _, item in review.records(req["paths"], preserve=True)]
        for record in records:
            ws.check(record)
        for record in records:
            ws.share(record)
        return snapshot(ws)
    if op == "export":
        ws.index()
        return {"status": "exported"}
    rid = checked_id(req["report"])
    record = ws.load(rid)
    report = primary_report(record)
    if op == "verify":
        return verify(record, Path(req["binary"]))
    if op == "select":
        write_json(ws.file("selection.json"), {"report_id": rid})
        return {"status": "selected"}
    if op == "note":
        save_note(ws, rid, req["note"], req["previous"])
        return {"status": "saved"}
    if op == "detail":
        proof = mcp.steps(record)
        findings, limitations = mcp.summarize(report, proof)
        if report.get("kind") == "object":
            findings = findings[1:5]
            limitations = list(review.limits(report))
            if len(proof) > 6:
                limitations.append("Open Evidence to filter the complete inventory.")
        return {
            "id": rid,
            "version": report["version"],
            "uuid": report["image"]["uuid"],
            "base": report["image"]["image_base"],
            "preferred": report["image"]["preferred_base"],
            "origin": report.get("analysis_state", "unknown"),
            "steps": proof,
            "findings": findings,
            "limitations": limitations,
            "note": read_note(ws.file(rid + ".md", "notes")),
        }
    if op == "compare":
        other = checked_id(req["other"])
        if other == rid:
            raise ValueError("Select two different reports")
        delta = review.compare(report, primary_report(ws.load(other)))
        if req.get("save") is True:
            write_json(ws.file(rid + "-" + other + ".json", "comparisons"), delta)
        # Keep exact semantics in the saved comparison. Give Swift display strings.
        return {
            **delta,
            **{
                k: [json.dumps(row, ensure_ascii=False, sort_keys=True) for row in delta[k]]
                for k in ("added", "removed")
            },
        }
    raise ValueError("Unknown investigation command")


def main():
    try:
        raw = sys.stdin.buffer.read((1 << 20) + 1)
        if len(raw) > 1 << 20:
            raise ValueError("Request exceeds 1 MiB")
        output = json.dumps(execute(json.loads(raw)), allow_nan=False)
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
        output = json.dumps({"error": str(error)[:500] or "Invalid workspace data"})
    print(output)


if __name__ == "__main__":
    main()

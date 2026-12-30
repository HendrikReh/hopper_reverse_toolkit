"""Presentation shared by local and filtered report readers. No transport or filesystem."""

from collections.abc import Iterable, Iterator
from dataclasses import asdict
from typing import Any

from .claims import coverage, origin, unknown
from .providers import Operation, for_report

Report = dict[str, Any]


def ordered_steps(report: Report, evidence: Iterable[tuple[str, str, str]]) -> list[Report]:
    rows = list(evidence)
    site = str(report.get("call_site") or report.get("site") or "")
    focus = [
        site,
        *(s["address"] for s in report.get("effects", [])),
        *(s["address"] for s in report.get("across_calls", [])),
    ]
    priority = {a: i for i, a in reversed(list(enumerate(focus)))}
    rows.sort(key=lambda row: priority.get(row[0], len(focus)))
    # Without a site, a crash report has no bytes to cite.
    if site and not any(addr == site for addr, _, _ in rows):
        rows.insert(0, (site, report["bytes"], report.get("mnemonic") or "Selected instruction"))
    return [
        {"ref": i, "address": a, "bytes": "0x" + b, "instruction": op}
        for i, (a, b, op) in enumerate(rows, 1)
    ]


def explain_claims(report: Report, findings: list[Report]) -> str:
    for finding in findings:
        finding["origin"] = origin(finding["status"]).value
        if finding["status"] == "unknown":
            finding["unknown"] = asdict(
                unknown(
                    "missing_input" if not finding["refs"] else "unresolved",
                    (finding["text"],),
                    tuple(finding["refs"]),
                    str(report.get("call_site") or report.get("site") or "") or None,
                )
            )
    return coverage(report).value


def observations(
    report: Report, facts: Iterable[tuple[str, Report]]
) -> Iterator[tuple[str, Report]]:
    dispatch = report.get("dispatch")
    if dispatch:
        yield "Runtime target unknown", {**dispatch, "status": "unknown"}
        for choice in dispatch["candidates"]:
            yield (
                choice.get("type", "Implementation")
                + " → "
                + str(choice.get("implementation", "?")),
                {"status": "candidate", **choice},
            )
    yield from facts
    for reg, row in sorted(report.get("flow", {}).get("inputs", {}).items()):
        yield f"{reg} = {row.get('value', row.get('reason', '?'))}", row


def summarize(
    report: Report,
    proof: list[Report],
    facts: Iterable[tuple[str, Report]],
    warnings: Iterable[str],
) -> tuple[list[Report], list[str]]:
    for_report(report, Operation.SUMMARIZE)
    if report.get("kind") == "object":
        # Paired relocations can describe the same file offset. Cite the
        # precise record rather than looking it up by address alone.
        findings: list[Report] = [{"text": report["summary"], "status": "confirmed", "refs": []}]
        findings.extend(
            {"text": row["instruction"][:320], "status": "confirmed", "refs": [row["ref"]]}
            for row in proof[:19]
        )
        limits = list(warnings)
        if len(proof) > 19:
            limits.append("Summary truncated. Page through the remaining evidence.")
        return findings, limits
    if report.get("kind") == "crash":
        # Facts recorded by macOS have no bytes in the binary, so they cite no step.
        cited = {(s["address"], s["instruction"]): s["ref"] for s in proof}
        findings = [
            {
                "text": row["text"][:640],
                "status": row["status"],
                "refs": [cited[e["address"], e["instruction"]] for e in row["evidence"]],
            }
            for row in report["findings"][:20]
        ]
        limits = list(warnings)
        if len(report["findings"]) > 20:
            limits.append("Summary truncated. Request full detail.")
        return findings, limits
    site = str(report.get("call_site") or report.get("site") or "")
    by_address: dict[str, int] = {}
    for s in proof:
        by_address.setdefault(s["address"], s["ref"])
    findings = []
    limitations: list[str] = list(warnings)
    limitations.extend(report.get("dispatch", {}).get("limitations", []))
    for label, row in observations(report, facts):
        if len(findings) == 20:
            limitations.append("Summary truncated. Request full detail.")
            break
        status = row.get("status", "candidate")
        if status not in ("confirmed", "candidate", "inferred", "unknown"):
            status = "unknown"
        refs = list(
            dict.fromkeys(
                by_address[e["address"]]
                for e in row.get("evidence", [])
                if e.get("address") in by_address
            )
        )
        limitations.extend(row.get("assumptions", []))
        findings.append(
            {
                "text": str(label)[:320],
                "status": status,
                "refs": list(dict.fromkeys([by_address[site], *sorted(refs)[:3], *refs[-3:]]))[:7],
                **{k: row[k] for k in ("outputs", "outcome", "guards", "assumptions") if k in row},
            }
        )
    if not findings:
        findings = [
            {
                "text": report.get("expression")
                or report.get("mnemonic")
                or "Unresolved selection",
                "status": "unknown",
                "refs": [by_address[site]],
            }
        ]
    return findings, list(dict.fromkeys(limitations))[:20]

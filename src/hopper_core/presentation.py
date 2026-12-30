"""Dependency-free finding and coverage rules shared with the standalone menu."""

from collections.abc import Iterable, Iterator
from enum import Enum
from typing import Any


class Origin(str, Enum):
    CONFIRMED = "observed"
    RECORDED = "recorded"
    INFERRED = "derived"
    CANDIDATE = "hypothesis"
    UNKNOWN = "unknown"


class Coverage(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    TRUNCATED = "truncated"
    UNAVAILABLE = "unavailable"


def origin(status: str) -> Origin:
    return Origin.__members__.get(status.upper(), Origin.UNKNOWN)


def coverage(report: dict[str, Any]) -> Coverage:
    flow: dict[str, Any] = report.get("result_flow", {})
    facts = (
        report.get("paths")
        or report.get("findings")
        or flow.get("alternatives")
        or flow.get("callee_results")
    )
    limits = [
        *report.get("warnings", []),
        *flow.get("limitations", []),
        *report.get("unresolved", []),
    ]
    if report.get("truncations") or flow.get("truncations") or flow.get("replay_limit"):
        return Coverage.TRUNCATED
    if (
        report.get("analysis_state") == "incomplete"
        or limits
        or report.get("unchecked")
        or report.get("status") == "unknown"
    ):
        return Coverage.PARTIAL if facts or report.get("evidence") else Coverage.UNAVAILABLE
    if facts and any(row.get("status") == "unknown" for row in facts):
        return Coverage.PARTIAL
    # Completeness requires a declared scope. Historical success alone is insufficient.
    if report.get("scope") and report.get("complete") is True and facts:
        return Coverage.COMPLETE
    return (
        Coverage.PARTIAL
        if facts or report.get("evidence") or report.get("site") or report.get("call_site")
        else Coverage.UNAVAILABLE
    )


def unknown_fields(
    reason: str, affected: tuple[str, ...], refs: tuple[int, ...], last_fact: str | None
) -> dict[str, Any]:
    guidance = {
        "opaque_call": "Obtain a matching callee summary or supported runtime observation.",
        "budget": "Narrow the selected scope or increase the named limit.",
        "missing_input": "Supply the original slice and selected caller.",
    }
    return {
        "reason": reason,
        "last_fact": last_fact,
        "affected": affected,
        "supporting_refs": refs,
        "next_evidence": guidance.get(reason, "Inspect the cited steps and unresolved paths."),
    }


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
            finding["unknown"] = unknown_fields(
                "missing_input" if not finding["refs"] else "unresolved",
                (finding["text"],),
                tuple(finding["refs"]),
                str(report.get("call_site") or report.get("site") or "") or None,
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


def summary_rows(
    report: Report,
    proof: list[Report],
    facts: Iterable[tuple[str, Report]],
    warnings: Iterable[str],
) -> tuple[list[Report], list[str]]:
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
    # Within one report the proof traversal deduplicates this exact wire tuple.
    # An address (even with bytes) can describe several different operations.
    cited = {
        (s["address"], s["bytes"].removeprefix("0x"), s["instruction"]): s["ref"] for s in proof
    }

    def references(row: Report) -> list[int]:
        refs: list[int] = []
        for item in row.get("evidence", []):
            key = (
                item.get("address"),
                str(item.get("bytes", "")).removeprefix("0x"),
                item.get("instruction"),
            )
            ref = cited.get(key)
            if ref is not None:
                refs.append(ref)
        return list(dict.fromkeys(refs))

    if report.get("kind") == "crash":
        findings = [
            {"text": row["text"][:640], "status": row["status"], "refs": references(row)}
            for row in report["findings"][:20]
        ]
        limits = list(warnings)
        if len(report["findings"]) > 20:
            limits.append("Summary truncated. Request full detail.")
        return findings, limits
    site = str(report.get("call_site") or report.get("site") or "")
    focused = [s["ref"] for s in proof if s["address"] == site]
    # A site alone is supporting context only when it resolves uniquely.
    focus_refs = focused if len(focused) == 1 else []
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
        refs = references(row)
        limitations.extend(row.get("assumptions", []))
        findings.append(
            {
                "text": str(label)[:320],
                "status": status,
                "refs": list(dict.fromkeys([*focus_refs, *sorted(refs)[:3], *refs[-3:]]))[:7],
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
                "refs": focus_refs,
            }
        ]
    return findings, list(dict.fromkeys(limitations))[:20]

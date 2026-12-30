"""Comparison metadata never attributes a result change to one of several moving inputs."""

from typing import Any

from .claims import coverage
from .reports import report_digest


def dimensions(report: dict[str, Any]) -> dict[str, Any]:
    flow: dict[str, Any] = report.get("result_flow", {})
    rows = [
        report,
        *report.get("paths", []),
        *flow.get("alternatives", []),
        *flow.get("callee_results", []),
    ]
    assumptions = sorted({report_digest(a) for row in rows for a in row.get("assumptions", [])})
    image = report["image"]
    return {
        "image": image.get("sha256"),
        "site": report.get("call_site") or report.get("site"),
        "architecture": image.get("architecture"),
        "schema": report.get("schema_version"),
        "toolkit": report.get("version"),
        "analysis": report.get("analysis_version"),
        "provider": report.get("provider"),
        "options": report.get("options"),
        "budgets": report.get("budgets"),
        "caller": report.get("selected_caller"),
        "assumptions": assumptions,
        "completeness": coverage(report).value,
        "source": report.get("source"),
    }


def comparability(before: dict[str, Any], after: dict[str, Any], ambiguous: bool) -> dict[str, Any]:
    first, second = dimensions(before), dimensions(after)
    differences = sorted(name for name, value in first.items() if value != second[name])
    unknown = sorted(
        name
        for name in ("analysis", "budgets", "options", "provider")
        if first[name] is None or second[name] is None
    )
    contract_changes = set(differences) - {
        "site",
        "image",
        "architecture",
        "source",
        "completeness",
        "assumptions",
    }
    if "analysis" not in unknown:
        contract_changes.discard("toolkit")
    if ambiguous or contract_changes:
        attribution = "indeterminate"
    elif unknown:
        attribution = "legacy_unknown"
    else:
        attribution = "same_contract"
    return {
        "differences": differences,
        "unknown": unknown,
        "attribution": attribution,
        "review_required": bool(
            ambiguous
            or contract_changes
            or {"source", "assumptions", "completeness"} & set(differences)
        ),
    }

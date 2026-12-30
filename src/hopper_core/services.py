"""Validate provider capability before presenting persisted reports."""

from collections.abc import Iterable

from .presentation import Report, explain_claims, observations, ordered_steps, summary_rows
from .providers import Operation, for_report


def summarize(
    report: Report,
    proof: list[Report],
    facts: Iterable[tuple[str, Report]],
    warnings: Iterable[str],
) -> tuple[list[Report], list[str]]:
    for_report(report, Operation.SUMMARIZE)
    return summary_rows(report, proof, facts, warnings)


__all__ = ["explain_claims", "observations", "ordered_steps", "summarize"]

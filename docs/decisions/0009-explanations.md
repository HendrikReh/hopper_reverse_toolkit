# ADR 0009 · Make each claim inspectable and comparable

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

A confirmed instruction can support a partial analysis. A crash report records one event. An engine change can expose new results from unchanged code.

## Decision

Keep a bounded graph of claims, evidence and assumptions. Show source class, coverage and reproduction separately. Preserve indeterminate comparisons when relevant inputs differ.

- **Q55** — Report evidence classification, completeness and verification independently.
- **Q56** — Represent evidence and claims as a bounded graph with resolvable dependencies.
- **Q57** — Make assumptions identifiable, queryable and separate from analyst acceptance.
- **Q58** — Distinguish static possibilities, external observations and human interpretations.
- **Q61** — Separate observed differences from causal attribution and indicate comparability.
- **Q62** — Explain unknowns with a reason, last fact, affected conclusions and useful next evidence.

## Alternatives considered

A single confidence score hides the distinction between incomplete exploration and uncertain evidence. Plain limitation strings make it difficult to identify affected conclusions.

## Consequences and review

Maintain compatibility vocabulary in presentations. Analyst acceptance remains separate. Revisit numerical confidence only with independent calibration and a defined interpretation for users.

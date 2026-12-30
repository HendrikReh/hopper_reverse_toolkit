# ADR 0008 · Keep decisions, candidates and results correlated

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

The two StateUniversal selects consume the same flags. Independently joining their registers invents pairs. Distinct receiver types can also execute a shared body with different field values.

## Decision

Carry joint outputs, guarded definitions and full applicable dispatch context together. Summaries record their preconditions, memory effects and unresolved paths. Specialize only when those preconditions hold.

- **Q46** — Keep known candidates alongside unresolved possibilities. Exhaustiveness requires explicit coverage.
- **Q48** — Preserve joint outputs, receiver context and conditions through every transformation.
- **Q49** — Identify predicates by producer, consumed definitions, context and lifetime.
- **Q53** — Reuse bounded function summaries only under compatible context and dependencies.
- **Q54** — Carry mechanism-specific dispatch identities through selection, comparison and proposals.

## Alternatives considered

Register names, code addresses and textual predicates are insufficient identities. Unbounded path enumeration cannot guarantee termination. Loss of correlation must be visible.

## Consequences and review

Selection filters presentation and proposals while saved investigations retain alternatives. Revisit summary precision if fixtures show context distinctions being lost or computed needlessly.

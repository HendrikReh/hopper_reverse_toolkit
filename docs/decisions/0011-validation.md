# ADR 0011 · Use independent oracles for correctness

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

The v2.5.1 suite passed while citation and transaction defects remained reproducible. Different clients sharing one implementation can agree on the same error.

## Decision

Combine historical fixtures, property tests, failure injection, compiler variations and independent reasoning about emitted code. Give false exhaustiveness release-blocking priority. Measure canonical branches and mutation sensitivity.

- **Q37** — Layer unit, property, cross-interface, compatibility and recovery tests over existing unittest cases.
- **Q38** — Measure canonical branch coverage progressively and selectively mutate critical decisions.
- **Q60** — Validate claims against independently justified, source-controlled fixtures and compiler variations.
- **Q63** — Block incorrect or falsely exhaustive claims even if reported coverage initially falls.

## Alternatives considered

Counts of tests or decoded instructions say little about unsupported claims. A runtime observation alone cannot enumerate all possible outcomes. Snapshotting the current engine alone preserves historical errors.

## Consequences and review

Keep known defects as named regressions. Document unavailable compiler combinations. Revisit coverage thresholds against measured baselines without relaxing evidence and privacy invariants.

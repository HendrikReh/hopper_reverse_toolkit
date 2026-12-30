# ADR 0007 · Bound the ARM64 semantic model

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

Repeated bit-field interpretation makes it difficult to tell which facts survive an unsupported instruction. A write through an unknown alias may invalidate a recovered field.

## Decision

Model only supported operations, retaining original bytes, register definitions and effects. Use explicit abstract joins and region-aware memory facts. Unknown effects weaken dependent facts. ARM64e extensions remain isolated.

- **Q13** — Isolate architectural decoding and calling conventions while retaining ARM64 and ARM64e scope.
- **Q47** — Use bounded abstract values with defined joins, width, provenance and uncertainty.
- **Q50** — Translate supported instructions into a small semantic operation model with original bytes attached.
- **Q51** — Model register, flag, memory and control effects and invalidate affected facts conservatively.
- **Q52** — Reason about memory overlap by region, range and lifetime with explicit alias uncertainty.

## Alternatives considered

A general-purpose lifter would extend scope beyond the present targets. Keeping optimistic facts across unknown writes increases apparent coverage at the cost of reliability.

## Consequences and review

An honest unknown may replace a previously printed constant. Preserve independent facts and provide the reason. Revisit broader IR or alias analysis when new fixtures demonstrate a concrete precision need.

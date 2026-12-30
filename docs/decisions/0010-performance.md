# ADR 0010 · Measure scaling before adding infrastructure

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

Importing 64 representative reports performed 4,160 loads. Full-string serialization also allocates a second representation of large exports. Neither observation establishes that a language change is needed.

## Decision

Remove repeated work, bound caches and measure cold and warm runs. Keep authoritative checks independent of reuse. Evaluate SQLite, a private worker and selective acceleration separately.

- **Q15** — Calibrate latency, throughput, memory and scaling budgets on a documented reference machine.
- **Q25** — Bound caches, key them by relevant inputs and revalidate the source independently.
- **Q43** — Maintain a reproducible, authorized performance corpus with scaling and memory measurements.

## Alternatives considered

A permanent cache complicates invalidation. An absolute time gate on heterogeneous runners can fail due to environment variation. Scaling checks isolate many algorithmic regressions.

## Consequences and review

Keep provisional latency targets advisory until calibrated. Each conditional study can close with a measured deferral. Revisit thresholds when corpus size, runtime or reference hardware changes.

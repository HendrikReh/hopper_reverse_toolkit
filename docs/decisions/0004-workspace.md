# ADR 0004 · Publish one committed JSON generation

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

At 255 saved reports, a two-report import exposed the first item to MCP before reporting a capacity error. Per-file replacement also causes repeated full scans.

## Decision

Use immutable objects, generation membership, a single local writer and an atomic manifest change. Bind selection and derived views to the same generation. Keep mutable notes private with conflict detection. Isolate corrupt items without deleting originals.

- **Q4** — Reject a failed batch without changing published reports, selection, proof or review state.
- **Q11** — Keep authoritative JSON. Consider a rebuildable SQLite index only after measurement.
- **Q20** — Publish immutable objects through a single atomic generation change.
- **Q21** — Serialize local writers with bounded waits and pin each reader to one committed snapshot.
- **Q22** — Isolate damaged data, offer degraded reads and preserve originals through explicit recovery.

## Alternatives considered

Sequential file replacement cannot commit a set. SQLite as sole storage would change portability and embedded-host requirements. A rebuildable index can be evaluated independently.

## Consequences and review

New-format readers must agree on one snapshot. Back up before explicit conversion. Retain objects while readers can reference them. Revisit storage after measuring full-workspace search or if distributed writers become a requirement.

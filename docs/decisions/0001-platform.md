# ADR 0001 · One Python core with explicit provider capabilities

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

The native bridge imports hopper_mcp for initialization and presentation. A new report kind touches review, verification and several clients. This makes changes to one transport affect other clients.

## Decision

Give application services ownership of operations and register capabilities explicitly. Keep the nine built-in kinds statically linked. Swift owns the native interaction. Adapters translate requests and responses. A package dependency check prevents reverse imports.

- **Q1** — Treat Hopper, the CLI, MCP and the native app as clients of one evidence platform.
- **Q6** — Prioritize correctness, consolidation and compatibility in v2.6. Allow earlier compatible maintenance fixes.
- **Q7** — Extract a Python package with application services and one-way adapter dependencies.
- **Q12** — Register built-in providers statically with explicit operations and conformance tests.
- **Q16** — Keep Python canonical, Swift native and optional acceleration contingent on measured CPU costs.
- **Q33** — Check import direction, cycles and generated-code independence automatically.

## Alternatives considered

Continuing to reuse entry points is cheap initially but ties every client to transport changes. A full rewrite would discard tested behavior. Dynamic plugins increase the number of sources of executable code.

## Consequences and review

Extract pure operations first. Leave shims at old import and CLI locations. Revisit dynamic extension only when an independently distributed provider has a defined authorization and packaging model.

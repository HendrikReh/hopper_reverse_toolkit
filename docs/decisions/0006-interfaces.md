# ADR 0006 · Bound operations and preserve adapter compatibility

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

The app currently starts an isolated helper per request. MCP dispatch holds a lock while running work. A disconnected waiter can leave background work consuming resources.

## Decision

Use a shared operation lifecycle, limits, typed failures and cancellation checkpoints. Version the private bridge. Retain isolated requests and expose the same operations through hrt and historical launchers.

- **Q24** — Centralize analysis and workspace limits. Report exhaustion as structured incomplete work.
- **Q26** — Keep isolated per-request subprocesses until a benchmark justifies a private worker.
- **Q27** — Bound queues and deadlines, support cancellation and preserve committed outcomes.
- **Q35** — Introduce the hrt CLI with stable machine output alongside historical launchers.
- **Q36** — Translate domain exceptions into stable, safe and actionable error codes.

## Alternatives considered

Embedding Python increases native packaging work. An immediately persistent worker introduces lifetime and cross-workspace state risks. Matching exception text couples callers to wording.

## Consequences and review

Return safe stable codes, preserve historical behavior and resolve publication status after a disconnect. Reconsider a persistent private worker only if measured latency remains above calibrated targets.

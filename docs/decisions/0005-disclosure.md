# ADR 0005 · Authorize reports before projecting data

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

A saved-only client can read all saved reports. Selection changes, search results and derived summaries can reveal more than the analyst intended. Free text can contain sensitive values.

## Decision

Pin new configurations to explicitly shared IDs. Apply scope checks before querying or summarizing and field policy before delivery. Keep diagnostic persistence off by default. Treat assistant output as a suggestion requiring review.

- **Q5** — Treat binaries, report files, workspaces, crash text and assistant inputs as untrusted.
- **Q17** — Document trust boundaries and test resource, privacy and integrity guarantees.
- **Q18** — Pin newly configured MCP access to explicit report IDs and preserve broader opt-in profiles.
- **Q19** — Centralize disclosure rules and preview externally shareable projections before export.
- **Q42** — Collect local allowlisted diagnostics with opt-in persistence, explicit sharing and no telemetry.

## Alternatives considered

A moving selection silently expands permission. Stripping only named JSON fields after rendering leaves copies in titles, findings and search terms. Universal free-text sanitization cannot guarantee anonymity.

## Consequences and review

Preserve explicit broader modes. Give the analyst a preview, label omissions and keep notes private. Revisit profiles if the product adds multiple principals or an authenticated exchange service.

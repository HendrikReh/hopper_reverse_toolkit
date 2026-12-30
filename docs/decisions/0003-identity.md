# ADR 0003 · Version report contracts and make citations stable

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

Sorting the keys of the bundled call at 0x1000014c0 moved 29 of 32 references without changing its digest or reproduction status. A digest covers content while traversal order can vary.

## Decision

Separate report identity, evidence identity and display order. Define version-specific canonical encodings, deterministic ties and explicit compatibility readers. Treat reproduction, provenance and author authentication as independent facts.

- **Q2** — Require reproducible semantic findings, citation identity and display order for the same report and contract.
- **Q8** — Validate JSON at the boundary and use typed, preferably immutable, domain objects internally.
- **Q9** — Version toolkit, report schema, analysis semantics and workspace format independently.
- **Q10** — Give evidence durable IDs and assign deterministic human step numbers separately.
- **Q23** — Distinguish structure, content integrity, binary match, reproducibility, provenance and authenticity.
- **Q28** — Preserve v2.x entry points, historical readers and original artifacts through explicit migrations.
- **Q59** — Guarantee canonical semantic results under the same analysis contract across process and cache state.

## Alternatives considered

Hashing raw JSON would change identities on harmless formatting. Reassigning old step numbers without context would turn uncertain references into incorrect ones. A single toolkit version cannot describe four independent compatibility axes.

## Consequences and review

Keep legacy bytes and identifiers. Match historical references using retained order or corroborating coordinates and bytes, and disclose unresolved ambiguity. Revisit authenticated exchange when key ownership and a recipient use case are specified.

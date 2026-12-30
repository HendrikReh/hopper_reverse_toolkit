# ADR 0012 · Qualify incremental releases and version their guidance

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

A single rewrite would mix storage changes, analysis semantics and packaging. Current walkthroughs contain public anchors worth preserving. Different distribution channels need a common revision.

## Decision

Ship compatible repairs independently. Extract contracts before parallel engine and persistence work. Keep architecture decisions with source and live status in Beads. Bind release evidence, documentation and packages to one revision.

- **Q29** — Make correctness, privacy, compatibility and evidence regression checks block release.
- **Q39** — Separate PR checks, Apple integration and explicitly authorized release publication.
- **Q40** — Version tutorials, how-to guides, explanation and reference with tested examples and stable URLs.
- **Q41** — Keep related rationale in concise ADRs and use Beads for work status.
- **Q44** — Tie checksums, artifacts, SBOM, supported versions and signing evidence to one revision.
- **Q45** — Deliver independently reversible phases with compatibility gates at each transition.

## Alternatives considered

A large cutover makes a regression difficult to localize. Publishing from an ordinary PR would combine untrusted builds and release credentials. A task checklist in Markdown would diverge from Beads.

## Consequences and review

Prove rollback at each phase. Maintain redirects and executable examples. Keep release approval separate from qualification. Supersede an ADR by linking a successor when a documented assumption changes.

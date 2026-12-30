# ADR 0002 · Build independent scripts from canonical modules

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

The ten scripts run in a reduced embedded Python environment. The current generator cuts source between markers and function names. Some output files are also input files.

## Decision

Make generation a one-way build step. Test generated programs in isolation, including the absence of __file__. Lock development tools separately from runtime. Use the same just recipes for developer and CI checks.

- **Q3** — Ship ten independent scripts that need no sibling files, package installation or extra runtime libraries.
- **Q14** — Generate complete standalone scripts deterministically from modules with a single owner.
- **Q30** — Separate src/hopper_core, adapters, generated distribution, schemas, fixtures and tests.
- **Q31** — Lock uv development groups and keep MCP and development tools optional for runtime.
- **Q32** — Use just recipes for local and CI checks with worktree-scoped build outputs.
- **Q34** — Apply Ruff and strict Pyright to new core modules and ratchet the legacy baseline.

## Alternatives considered

A shared runtime package in the Scripts folder would require a coordinated installation. Keeping editable embedded copies prolongs ambiguous ownership and makes harmless function renames risky.

## Consequences and review

Keep checked-in generated files during migration and preserve installer names. Exclude duplicates from canonical coverage. Revisit the packaging strategy if every supported host gains reliable package loading.

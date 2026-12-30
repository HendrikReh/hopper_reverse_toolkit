# Validation, performance and release qualification

[Specification](specification.md) · [Decision register](decisions.md) · [Migration roadmap](roadmap.md)

Release evidence must identify the source revision, supported environments, failures and skipped combinations. Baseline results do not qualify a changed implementation. Incorrect conclusions, unsupported completeness, broken references, unauthorized disclosure, compatibility regressions and partial publication block release.

## Development and test layers

Retain `python3 -m unittest` and the [current development instructions](../../README.md#development) during migration. The target environment uses `pyproject.toml`, committed `uv.lock`, optional MCP and separate development and documentation groups. Provide `uv sync --all-groups`, pytest with existing unittest discovery, Hypothesis, Ruff formatting and linting, and strict Pyright on newly extracted modules. Ratchet a documented legacy baseline. Keep formatting-only changes separate from behavior.

Use thin `just` recipes for setup, check, format, lint, typecheck, unit, integration, native, MCP, compatibility, benchmark, coverage, generate, check-generated, documentation build and serve, app build, script packaging and release checks. Document the underlying invocations. Isolate worktree-local build products and caches in local variants. Never require the development environment to run a menu script.

| Layer | Acceptance examples |
|---|---|
| Unit and property | Coordinate round trips, legacy and current codecs, evidence permutation, joins, guarded tuples, candidate matching, equivalent comparison and duplicate imports. Exercise each quota at and above the boundary. |
| Independent oracle | Use repository-owned or authorized C, C++, Swift, Objective-C and assembly fixtures. Record source expectations separately from emitted instruction evidence. Compare available arm64 and arm64e builds unoptimized, optimized and size optimized. Document compiler transformations and skipped targets. |
| Negative control | Deliberately introduce a mixed return tuple, lost unknown remainder, wrong receiver or private-field disclosure in controlled tests. The relevant tests must fail. A matching observed execution alone cannot prove exhaustiveness. |
| Determinism | Repeat in independent processes with different hash seeds, key insertion orders, cold and warm caches and sequential versus concurrent scheduling. Compare semantic output while excluding operational metadata. |
| Interface contract | Exercise all providers through supported clients. Compare allowed projections, citations, errors and scope. Load historical scripts, reports and workspaces, including a dispatch destination, crash without a site and object slice offsets. |
| Packaging | Regenerate twice in clean checkouts. Compare bytes, run ten isolated scripts under simulated Hopper without sibling imports, verify menu names and backups, and record a live Hopper smoke check or an explicit outstanding limitation. |
| Recovery | Interrupt at publication boundaries, interleave two writers and pinned readers, test stale selection, malformed notes, unavailable tools and helper cancellation. Compare pre-failure and post-recovery snapshots. |
| Privacy | Seed synthetic markers in restricted and derived fields. Exercise every profile, HTML preview, logs, errors and cache reuse across different permissions. |

Proposed branch targets apply to canonical code. Aim for 100% of evidence identity and canonicalization branches, critical transaction decisions and privacy policy branches, at least 95% of validation, 90% of new core and services and 80% of adapters. Establish measured baselines before enforcement. Exclude generated copies and check them behaviorally. Selectively mutate evidence, filtering, comparison and publication decisions. Test every critical invariant regardless of aggregate coverage.

## Limits and performance

Preserve these initial ceilings unless a separately reviewed change documents the reason and compatibility effects.

| Scope | Baseline |
|---|---|
| Workspace | 32 registered slices, 256 reports, 8 MiB per report and 64 MiB total report content, 64 KiB per note |
| MCP | 512 KiB response, 16 cached live reports, evidence pages of 1–64 items |
| Graph | 8,192 grouped sites, 128 detailed stub or register explanations, 64 candidates per list. Additional discovery has separate function, byte and site budgets. |
| Result flow | 16 alternatives. Retain the unresolved remainder when truncated. |

Reject oversize input and publication before effects. For bounded analysis report a stable reason, named limit, maximum and incomplete scope. Do not lose the source of an already observed instruction when further analysis stops.

| Operation | Provisional target on the reference machine |
|---|---|
| Open 256 reports | Under 2 seconds |
| Import 64 representative reports | Under 2 seconds, approximately linear work |
| Search an open workspace | Under 100 ms including complete matches |
| Switch saved reports | Under 250 ms |
| Read an existing MCP report | Under 250 ms |
| Export | Avoid a second full serialized copy and preserve atomic replacement |
| Native interaction | No blocking analysis on the main thread |

The review measured 72, 272, 1,056 and 4,160 report loads for 8, 16, 32 and 64 imports. The 64-item synthetic run took 3.05 seconds. These are diagnostic observations. Use algorithmic regression checks in routine CI and record repeated timing distributions before setting absolute gates.

Measure small synthetic programs, PreviewUniversal, DispatchUniversal, StateUniversal, generated large graphs and symbol tables, supported object inventories, synthetic crashes, historical fixtures and workspaces of 16, 64, 128 and 256 reports. Record hardware, OS, compiler and Python versions, toolkit revision, fixture digest, input size, repetitions and cache state. Report median and tail wall latency, CPU, peak resident memory, relevant allocations, bytes and operation counts, digest passes and scaling. Keep private investigations out of fixtures.

Use operation-local decoded state, bounded session reuse and disposable versioned indexes. Key by applicable slice, mapping, provider and analysis version, caller, register, options, budgets and relevant document state. Bind projections to generation and permissions. Cache hits cannot authorize access or establish freshness. Measure evictions and invalidate after relevant changes. Defer persistent live-result caching, SQLite, private workers and native acceleration until a measured gap justifies each cost.

## Documentation and release evidence

PR checks cover formatting, types, architecture, portable tests, generation drift, references and documentation. Run Apple-specific builds and native, MCP and compiler checks on compatible runners. Preserve PR isolation from signing credentials. Release qualification additionally includes historical compatibility, disclosures, recovery, performance, artifact contents, provenance, checksums and signing and notarization verification where required.

Build versioned tutorials, how-to guides, explanations, reference and development guides. Preserve walkthroughs, assets, previous paths and anchors or provide redirects. Evaluate Zensical against navigation, search, Mermaid, light and dark themes and strict link checks. Generate CLI and schema references, exercise examples and document provider extension, security, diagnostics, recovery and release procedures. ADRs explain why. Beads records remaining work.

Produce an inventory covering source archive, standalone scripts, application, examples, release notes, checksums, release manifest and SBOM. Record commit, toolkit and generator versions, supported Hopper, Python and macOS versions, schemas, analysis and workspace formats, dependency inventory, artifact digests and signing status. Check deterministic script output and record native toolchain and signing variability. Reject mixed revisions and altered artifacts. A local dry run cannot represent unsigned artifacts as release-signed. Publication and external submission require explicit release authorization.

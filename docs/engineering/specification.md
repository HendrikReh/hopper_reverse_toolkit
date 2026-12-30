# Hopper engineering specification

**Accepted design for the v2.6 consolidation cycle** · Review baseline [v2.5.1](../../CHANGELOG.md) at `07b1664`

Hopper must let an analyst trace a conclusion to the exact evidence and assumptions that support it. If a path is opaque, the result must say what remains unknown. If an import fails before publication, another process must still see the previous investigation. These guarantees take priority over reporting more results.

This is the target contract. The [current user guides](../../README.md#documentation) describe shipped behavior. The [decision register](decisions.md) maps Q1–Q63 to twelve ADRs and local Beads IDs. The [migration roadmap](roadmap.md) defines delivery and rollback. Numerical targets below are provisional where marked. Proposed file names, commands and field encodings may evolve within these contracts.

| Engineering contract | What a reviewer should verify |
|---|---|
| [Analysis and evidence](analysis.md) | Identifiers, interpretation, correlation, uncertainty, verification and comparison |
| [Workspace and disclosure](workspace.md) | Atomic publication, concurrent readers, recovery, trust boundaries, disclosure and MCP scope |
| [Qualification](qualification.md) | Tooling, tests, independent oracles, benchmarks, documentation and release provenance |

## Scope and baseline

The review exercised 753 Python tests including MCP transport, native checks and a temporary application build. The review used simulated Hopper documents. A live menu check remains a separate release activity. The review found no missing local file targets among 308 Markdown link occurrences. These observations concern the baseline only.

| Risk in v2.5.1 | Evidence and required regression |
|---|---|
| Unstable references | [Evidence traversal](../../_workspace.py#L47) and [numbering](../../hopper_mcp.py#L64) changed 29 of 32 references on the bundled call after key sorting. Require deterministic references and explicit historical ambiguity. |
| Partial publication and repeated work | [Batch import](../../investigations.py#L319) calls [share](../../_workspace.py#L173) per item. At 255 records a two-item import published one report before failing. Count loads, test capacity rejection and interrupt publication. |
| Candidate conflation | [Matching](../../_result_flow.py#L485) uses more identity fields than [selection](../../hopper_explain_call.py#L4675). Test distinct receivers with a shared body and caller through saved proposals. |
| Source misattribution | [Graph enrichment](../../_semantic_graph.py#L365) overwrites discovered call origin before applying its budget. Check both graph views across the 8,192-site boundary. |
| Inaccessible investigation | [Note decoding](../../investigations.py#L25) can abort [snapshot adoption](../../macOS/Model.swift#L397). Open with an unreadable note and keep the original safe. |
| Incomplete search | [Snapshot keywords](../../investigations.py#L186) stop at 32,768 characters. Match a final symbol and its offset in a large inventory. |
| Privacy overstatement | [Retained process text](../../hopper_crash.py#L368) needs field-specific disclosure rules and honest [privacy guidance](../hopper_crash.md#what-is-left-out). |
| Export allocations | [JSON output](../../hopper_export_callgraph.py#L175) builds a whole string. Compare streamed output byte for byte and inject a serialization failure. |

The combined publication row covers both the integrity failure and quadratic import cost. The [roadmap](roadmap.md) separates immediate repairs from longer-term format changes.

## Ownership and dependencies

```mermaid
flowchart TD
    H[Generated Hopper adapter] --> S[Application services]
    CLI[CLI adapter] --> S
    MCP[MCP adapter] --> S
    UI[Swift app] --> B[Private bridge]
    B --> S
    S --> P[Disclosure policy]
    S --> W[Workspace service]
    S --> R[Static provider registry]
    R --> A[Analysis providers]
    A --> I[Binary and architecture primitives]
    A --> D[Domain and evidence contracts]
    W --> D
    P --> D
    S --> V[Renderers]
    V --> D
```

| Target owner | Responsibility and boundary |
|---|---|
| `src/hopper_core/binary`, `architectures/arm64` | Read identified Mach-O slices and expose instruction semantics, register effects and calling conventions. Keep ARM64e-specific behavior local. |
| `analysis` | Own control and data flow, expressions, Swift and Objective-C metadata, dispatch and bounded summaries. No UI, transport or workspace dependencies. |
| `reports`, `evidence` | Validate wire formats and own domain types, historical readers, identity, proof and comparison semantics. No storage dependency. |
| `workspace`, `policies` | Publish generations, enforce local coordination and evaluate disclosure. Persistence depends on contracts and accepts validated records without importing concrete providers. |
| `services`, `rendering` | Coordinate scope, validation, analysis, comparison, publication and projections. Format only permitted values. |
| `adapters/{hopper,cli,mcp,macos}`, `macOS/` | Translate external calls, host interaction and presentation. Share service operations. No imports between adapters. |
| `tools/`, `scripts/`, `schemas/` | Build complete standalone artifacts, retain compatibility launchers and publish machine-readable contracts. Generated outputs have no hand-maintained sections. |

Python owns the reference implementation and Swift owns native interaction. Keep core, CLI, application bridge and standalone runtime standard-library only. The optional MCP SDK belongs at the transport edge. Extract real modules as responsibilities move. Enforce direction and cycle checks on canonical code.

The registry lists call, function, branch, decision, memory, value, authentication, object and crash providers. Each declares its accepted inputs, schema readers and supported operations among analyze, validate, summarize, enumerate evidence, compare and verify. An object inventory uses slice offsets. A crash report may have no mapped site. Unsupported operations return a typed outcome. Tests enumerate every built-in kind and ensure no plugin discovery runs from input directories.

## Interface contracts

The proposed `hrt` command groups `inspect`, `explain`, `workspace`, `report`, `graph`, `mcp`, `install` and `doctor`. Expose help, versions, consistent architecture and address arguments, stable exit codes and documented structured output. An example for the future interface is `hrt explain decision examples/StateUniversal 0x1000014cc --arch arm64e --format json`. Preserve v2.x script entry points, menu names and behavior. Maintain MCP tool names and compatible request and response shapes within a major version.

Domain errors carry a stable code, safe message, recoverability and allowlisted details. Categories cover input, analysis, evidence, workspace and policy. For example, a rejected import may return `workspace.capacity_exceeded` with current count 255, requested count 2 and maximum 256. Never branch on translated error text. An unsupported instruction within a valid analysis normally yields an explained unknown. An invalid request fails. CLI diagnostics go to stderr, MCP stdout carries only protocol traffic and Swift presents safe recovery actions.

### Execution and cancellation

1. Validate request version, operation, scope, sizes and deadline before queueing. Bound queue depth and isolate work by investigation. Give each operation a request ID.
2. Keep isolated per-request Python helpers for Swift. Run off the main actor, drain pipes safely, limit message sizes and bound waits. Negotiate protocol versions before enabling new operations. The existing bridge limits encoded requests to 1 MiB and responses to 32 MiB. A pasted crash can therefore hit its transport limit before the 8 MiB file limit.
3. Propagate deadlines and cancellation through MCP and the native bridge into loops and subprocesses. Cancel queued work without starting it. Stop active work at checkpoints, free resources and allow subsequent requests to proceed. Report progress by operation where possible.
4. Once publication begins, resolve the commit outcome before reporting success or failure. A disconnected caller can reconcile the operation with the committed generation. A timeout with partial analysis must record the cause.
5. Benchmark a private worker only if measured latency warrants it. Require restart, workspace isolation, bounded state, private stdio and no network listener. Keep optional acceleration and additional architectures outside the release criteria.

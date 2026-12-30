# Decision register for the Hopper engineering specification

All 63 decisions are accepted. Each row gives the governing [architecture decision record](#architecture-decision-records) and the Beads issues that implement or test it. [The specification](specification.md) defines the contracts. [The roadmap](roadmap.md) defines phase exits and rollback. Implementation status lives in Beads.

Issue IDs below omit the common `hopper_reverse_toolkit-` prefix. For example, run `bd show hopper_reverse_toolkit-9tc.1`. To find all work for one decision, run `bd list --all --label hrt-engineering --label q10 --limit 0`. The letter C marks a conditional study outside release qualification.

## Architecture decision records

- [ADR 0001 · One Python core with explicit provider capabilities](../decisions/0001-platform.md)
- [ADR 0002 · Build independent scripts from canonical modules](../decisions/0002-distribution.md)
- [ADR 0003 · Version report contracts and make citations stable](../decisions/0003-identity.md)
- [ADR 0004 · Publish one committed JSON generation](../decisions/0004-workspace.md)
- [ADR 0005 · Authorize reports before projecting data](../decisions/0005-disclosure.md)
- [ADR 0006 · Bound operations and preserve adapter compatibility](../decisions/0006-interfaces.md)
- [ADR 0007 · Bound the ARM64 semantic model](../decisions/0007-semantics.md)
- [ADR 0008 · Keep decisions, candidates and results correlated](../decisions/0008-outcomes.md)
- [ADR 0009 · Make each claim inspectable and comparable](../decisions/0009-explanations.md)
- [ADR 0010 · Measure scaling before adding infrastructure](../decisions/0010-performance.md)
- [ADR 0011 · Use independent oracles for correctness](../decisions/0011-validation.md)
- [ADR 0012 · Qualify incremental releases and version their guidance](../decisions/0012-delivery.md)

## Round 1 · Direction

| Decision | Accepted requirement | ADR | Phase and Beads ID |
|---|---|---|---|
| Q1 | Treat Hopper, the CLI, MCP and the native app as clients of one evidence platform. | [0001](../decisions/0001-platform.md) | 0 · `9tc.3`, 3 · `15k.1` |
| Q2 | Require reproducible semantic findings, citation identity and display order for the same report and contract. | [0003](../decisions/0003-identity.md) | 1 · `avr.1`, 2 · `89j.2` |
| Q3 | Ship ten independent scripts that need no sibling files, package installation or extra runtime libraries. | [0002](../decisions/0002-distribution.md) | 3 · `15k.6` |
| Q4 | Reject a failed batch without changing published reports, selection, proof or review state. | [0004](../decisions/0004-workspace.md) | 1 · `avr.3`, 4 · `sta.1` |
| Q5 | Treat binaries, report files, workspaces, crash text and assistant inputs as untrusted. | [0005](../decisions/0005-disclosure.md) | 1 · `avr.7`, 2 · `89j.5` |
| Q6 | Prioritize correctness, consolidation and compatibility in v2.6. Allow earlier compatible maintenance fixes. | [0001](../decisions/0001-platform.md) | 0 · `9tc.1`, 6 · `ix8.4`, 6 · `ix8.5` |

## Round 2 · Architecture

| Decision | Accepted requirement | ADR | Phase and Beads ID |
|---|---|---|---|
| Q7 | Extract a Python package with application services and one-way adapter dependencies. | [0001](../decisions/0001-platform.md) | 0 · `9tc.3`, 3 · `15k.1` |
| Q8 | Validate JSON at the boundary and use typed, preferably immutable, domain objects internally. | [0003](../decisions/0003-identity.md) | 2 · `89j.1` |
| Q9 | Version toolkit, report schema, analysis semantics and workspace format independently. | [0003](../decisions/0003-identity.md) | 2 · `89j.1`, 4 · `sta.2` |
| Q10 | Give evidence durable IDs and assign deterministic human step numbers separately. | [0003](../decisions/0003-identity.md) | 1 · `avr.1`, 2 · `89j.2` |
| Q11 | Keep authoritative JSON. Consider a rebuildable SQLite index only after measurement. | [0004](../decisions/0004-workspace.md) | 4 · `sta.1`, 4 · `sta.3`, C · `8jo.1` |
| Q12 | Register built-in providers statically with explicit operations and conformance tests. | [0001](../decisions/0001-platform.md) | 3 · `15k.1` |
| Q13 | Isolate architectural decoding and calling conventions while retaining ARM64 and ARM64e scope. | [0007](../decisions/0007-semantics.md) | 3 · `15k.2`, C · `8jo.3` |
| Q14 | Generate complete standalone scripts deterministically from modules with a single owner. | [0002](../decisions/0002-distribution.md) | 3 · `15k.6` |
| Q15 | Calibrate latency, throughput, memory and scaling budgets on a documented reference machine. | [0010](../decisions/0010-performance.md) | 0 · `9tc.4`, 1 · `avr.3`, 1 · `avr.6`, 1 · `avr.8`, 4 · `sta.3`, 6 · `ix8.2`, C · `8jo.1`, C · `8jo.2` |
| Q16 | Keep Python canonical, Swift native and optional acceleration contingent on measured CPU costs. | [0001](../decisions/0001-platform.md) | 0 · `9tc.2`, 3 · `15k.6`, 5 · `co1.3`, C · `8jo.3` |

## Round 3 · Security and reliability

| Decision | Accepted requirement | ADR | Phase and Beads ID |
|---|---|---|---|
| Q17 | Document trust boundaries and test resource, privacy and integrity guarantees. | [0005](../decisions/0005-disclosure.md) | 1 · `avr.7`, 2 · `89j.5`, 5 · `co1.2` |
| Q18 | Pin newly configured MCP access to explicit report IDs and preserve broader opt-in profiles. | [0005](../decisions/0005-disclosure.md) | 2 · `89j.5`, 5 · `co1.2` |
| Q19 | Centralize disclosure rules and preview externally shareable projections before export. | [0005](../decisions/0005-disclosure.md) | 1 · `avr.7`, 2 · `89j.5`, 5 · `co1.2`, 5 · `co1.4`, 5 · `co1.5` |
| Q20 | Publish immutable objects through a single atomic generation change. | [0004](../decisions/0004-workspace.md) | 1 · `avr.3`, 4 · `sta.1` |
| Q21 | Serialize local writers with bounded waits and pin each reader to one committed snapshot. | [0004](../decisions/0004-workspace.md) | 4 · `sta.1` |
| Q22 | Isolate damaged data, offer degraded reads and preserve originals through explicit recovery. | [0004](../decisions/0004-workspace.md) | 1 · `avr.5`, 1 · `avr.6`, 4 · `sta.2`, 4 · `sta.3` |
| Q23 | Distinguish structure, content integrity, binary match, reproducibility, provenance and authenticity. | [0003](../decisions/0003-identity.md) | 2 · `89j.3`, 2 · `89j.7`, 5 · `co1.4` |
| Q24 | Centralize analysis and workspace limits. Report exhaustion as structured incomplete work. | [0006](../decisions/0006-interfaces.md) | 1 · `avr.4`, 2 · `89j.4` |
| Q25 | Bound caches, key them by relevant inputs and revalidate the source independently. | [0010](../decisions/0010-performance.md) | 6 · `ix8.2`, C · `8jo.3` |
| Q26 | Keep isolated per-request subprocesses until a benchmark justifies a private worker. | [0006](../decisions/0006-interfaces.md) | 5 · `co1.3`, C · `8jo.2` |
| Q27 | Bound queues and deadlines, support cancellation and preserve committed outcomes. | [0006](../decisions/0006-interfaces.md) | 5 · `co1.2`, 5 · `co1.3`, C · `8jo.2` |
| Q28 | Preserve v2.x entry points, historical readers and original artifacts through explicit migrations. | [0003](../decisions/0003-identity.md) | 0 · `9tc.1`, 2 · `89j.1`, 2 · `89j.7`, 4 · `sta.2`, 5 · `co1.1` |
| Q29 | Make correctness, privacy, compatibility and evidence regression checks block release. | [0012](../decisions/0012-delivery.md) | 0 · `9tc.5`, 6 · `ix8.4`, 6 · `ix8.5` |

## Round 4 · Engineering and migration

| Decision | Accepted requirement | ADR | Phase and Beads ID |
|---|---|---|---|
| Q30 | Separate src/hopper_core, adapters, generated distribution, schemas, fixtures and tests. | [0002](../decisions/0002-distribution.md) | 0 · `9tc.3`, 3 · `15k.6` |
| Q31 | Lock uv development groups and keep MCP and development tools optional for runtime. | [0002](../decisions/0002-distribution.md) | 0 · `9tc.2` |
| Q32 | Use just recipes for local and CI checks with worktree-scoped build outputs. | [0002](../decisions/0002-distribution.md) | 0 · `9tc.2` |
| Q33 | Check import direction, cycles and generated-code independence automatically. | [0001](../decisions/0001-platform.md) | 0 · `9tc.3`, 3 · `15k.1` |
| Q34 | Apply Ruff and strict Pyright to new core modules and ratchet the legacy baseline. | [0002](../decisions/0002-distribution.md) | 0 · `9tc.2`, 2 · `89j.1` |
| Q35 | Introduce the hrt CLI with stable machine output alongside historical launchers. | [0006](../decisions/0006-interfaces.md) | 5 · `co1.1`, 6 · `ix8.3` |
| Q36 | Translate domain exceptions into stable, safe and actionable error codes. | [0006](../decisions/0006-interfaces.md) | 2 · `89j.4`, 5 · `co1.1`, 5 · `co1.3`, 5 · `co1.5` |
| Q37 | Layer unit, property, cross-interface, compatibility and recovery tests over existing unittest cases. | [0011](../decisions/0011-validation.md) | 0 · `9tc.1`, 0 · `9tc.5`, 6 · `ix8.1` |
| Q38 | Measure canonical branch coverage progressively and selectively mutate critical decisions. | [0011](../decisions/0011-validation.md) | 0 · `9tc.5`, 6 · `ix8.4` |
| Q39 | Separate PR checks, Apple integration and explicitly authorized release publication. | [0012](../decisions/0012-delivery.md) | 0 · `9tc.5`, 6 · `ix8.4` |
| Q40 | Version tutorials, how-to guides, explanation and reference with tested examples and stable URLs. | [0012](../decisions/0012-delivery.md) | 6 · `ix8.3` |
| Q41 | Keep related rationale in concise ADRs and use Beads for work status. | [0012](../decisions/0012-delivery.md) | 0 · `9tc.3`, 6 · `ix8.3` |
| Q42 | Collect local allowlisted diagnostics with opt-in persistence, explicit sharing and no telemetry. | [0005](../decisions/0005-disclosure.md) | 2 · `89j.5`, 5 · `co1.5` |
| Q43 | Maintain a reproducible, authorized performance corpus with scaling and memory measurements. | [0010](../decisions/0010-performance.md) | 0 · `9tc.4`, 1 · `avr.8`, 6 · `ix8.2`, 6 · `ix8.4`, C · `8jo.1` |
| Q44 | Tie checksums, artifacts, SBOM, supported versions and signing evidence to one revision. | [0012](../decisions/0012-delivery.md) | 6 · `ix8.5` |
| Q45 | Deliver independently reversible phases with compatibility gates at each transition. | [0012](../decisions/0012-delivery.md) | 0 · `9tc.1`, 6 · `ix8.3`, 6 · `ix8.5` |

## Round 5 · Analysis correctness

| Decision | Accepted requirement | ADR | Phase and Beads ID |
|---|---|---|---|
| Q46 | Keep known candidates alongside unresolved possibilities. Exhaustiveness requires explicit coverage. | [0008](../decisions/0008-outcomes.md) | 2 · `89j.3`, 3 · `15k.3`, 6 · `ix8.1` |
| Q47 | Use bounded abstract values with defined joins, width, provenance and uncertainty. | [0007](../decisions/0007-semantics.md) | 3 · `15k.3` |
| Q48 | Preserve joint outputs, receiver context and conditions through every transformation. | [0008](../decisions/0008-outcomes.md) | 1 · `avr.2`, 3 · `15k.3` |
| Q49 | Identify predicates by producer, consumed definitions, context and lifetime. | [0008](../decisions/0008-outcomes.md) | 2 · `89j.6`, 3 · `15k.3` |
| Q50 | Translate supported instructions into a small semantic operation model with original bytes attached. | [0007](../decisions/0007-semantics.md) | 3 · `15k.2` |
| Q51 | Model register, flag, memory and control effects and invalidate affected facts conservatively. | [0007](../decisions/0007-semantics.md) | 2 · `89j.4`, 3 · `15k.2`, 3 · `15k.4` |
| Q52 | Reason about memory overlap by region, range and lifetime with explicit alias uncertainty. | [0007](../decisions/0007-semantics.md) | 3 · `15k.4` |
| Q53 | Reuse bounded function summaries only under compatible context and dependencies. | [0008](../decisions/0008-outcomes.md) | 3 · `15k.5`, 6 · `ix8.2` |
| Q54 | Carry mechanism-specific dispatch identities through selection, comparison and proposals. | [0008](../decisions/0008-outcomes.md) | 1 · `avr.2`, 2 · `89j.6`, 3 · `15k.5` |
| Q55 | Report evidence classification, completeness and verification independently. | [0009](../decisions/0009-explanations.md) | 2 · `89j.3`, 5 · `co1.4` |
| Q56 | Represent evidence and claims as a bounded graph with resolvable dependencies. | [0009](../decisions/0009-explanations.md) | 2 · `89j.2`, 5 · `co1.4` |
| Q57 | Make assumptions identifiable, queryable and separate from analyst acceptance. | [0009](../decisions/0009-explanations.md) | 2 · `89j.2`, 3 · `15k.5`, 5 · `co1.4` |
| Q58 | Distinguish static possibilities, external observations and human interpretations. | [0009](../decisions/0009-explanations.md) | 1 · `avr.4`, 2 · `89j.3`, 6 · `ix8.1` |
| Q59 | Guarantee canonical semantic results under the same analysis contract across process and cache state. | [0003](../decisions/0003-identity.md) | 1 · `avr.1`, 2 · `89j.2`, 6 · `ix8.1` |
| Q60 | Validate claims against independently justified, source-controlled fixtures and compiler variations. | [0011](../decisions/0011-validation.md) | 6 · `ix8.1` |
| Q61 | Separate observed differences from causal attribution and indicate comparability. | [0009](../decisions/0009-explanations.md) | 2 · `89j.7`, 5 · `co1.4` |
| Q62 | Explain unknowns with a reason, last fact, affected conclusions and useful next evidence. | [0009](../decisions/0009-explanations.md) | 2 · `89j.3`, 5 · `co1.4` |
| Q63 | Block incorrect or falsely exhaustive claims even if reported coverage initially falls. | [0011](../decisions/0011-validation.md) | 2 · `89j.3`, 3 · `15k.3`, 6 · `ix8.1`, 6 · `ix8.4` |

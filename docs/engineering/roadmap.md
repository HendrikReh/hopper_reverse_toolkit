# Migration roadmap for Hopper v2.6

[Engineering specification](specification.md) · [Decision register](decisions.md) · [Release qualification](qualification.md)

Keep v2.5.1 usable while ownership moves. Compatible repairs can ship in v2.5.x. The v2.6 release requires the shared contracts, supported analysis semantics, atomic publication, privacy boundaries and cross-client checks. It does not require an engine rewrite, a new target architecture or optional infrastructure.

The diagram describes delivery order. Individual issues can start when their specific dependencies are satisfied. In particular, fixture capture and tooling can start together. Repair work can proceed from the fixture baseline while the rest of the tooling lands.

```mermaid
flowchart LR
    A[0 · Baseline] --> B[1 · Repairs]
    B --> C[2 · Contracts]
    C --> D[3 · Engine]
    C --> E[4 · Workspace]
    D --> F[5 · Clients]
    E --> F
    F --> G[6 · Qualification]
    G -. measurements .-> H[Conditional studies]
```

Keep each change independently reviewable. Ship a regression or compatibility fixture with the change, regenerate affected scripts, verify the clients that consume the changed artifact and update the corresponding public guide. Preserve known-good packages and original investigations. When rolling back, maintain the newer data separately if a previous reader cannot represent it.

## Phase exits and rollback

### Phase 0 · Baseline and tooling

Beads epic `hopper_reverse_toolkit-9tc`

Capture the supported release matrix, reference outputs and known failures before moving ownership. The two starting tasks are `hopper_reverse_toolkit-9tc.1` and `hopper_reverse_toolkit-9tc.2`.

**Phase exit** — A clean checkout can reproduce the archived baseline and distinguish known defects from regressions.

**Rollback** — Keep the documented v2.5.1 build commands working if new tooling has to be withdrawn.

### Phase 1 · Correctness repairs

Beads epic `hopper_reverse_toolkit-avr`

Target the [review findings](specification.md#scope-and-baseline). Preflight final capacity and stop repeated indexing now. Power-loss recovery depends on phase 4. Preserve old citations and disclose ambiguous cases.

**Phase exit** — Citations are checked, candidate and source attribution agree with evidence, failed capacity checks change nothing, and healthy records remain usable.

**Rollback** — Revert only the affected repair and its generated artifacts. Never reassign a historical number to resolve an ambiguity.

### Phase 2 · Domain contracts

Beads epic `hopper_reverse_toolkit-89j`

Move codecs, candidate and predicate identity, evidence ordering, statuses, error codes, budgets and disclosure policy behind typed interfaces. Keep historical readers side by side.

**Phase exit** — Historical fixtures remain readable and adapters consume validated contracts with documented unknowns.

**Rollback** — Use the compatibility reader on preserved originals. Disable creation of any unsupported new representation before reverting a writer.

### Phase 3 · Analysis engine and distribution

Beads epic `hopper_reverse_toolkit-15k`

Move supported operations and bounded flow into the package. Replace adapter-to-adapter calls with services, then switch to complete generated artifacts. Run both paths on the same fixtures before each switch.

**Phase exit** — Core, CLI and isolated generated scripts agree on the reference corpus. Unsupported cases retain explicit uncertainty.

**Rollback** — Restore the previous complete script set and service entry points together. Keep the fixture that exposed the disagreement.

### Phase 4 · Workspace publication and recovery

Beads epic `hopper_reverse_toolkit-sta`

Proceed alongside phase 3 once the shared workspace contracts are available. Exercise generation pinning, verified copies, interruption recovery, disclosure-aware indexing and note conflicts before enabling writes.

**Phase exit** — Interrupted and concurrent writers preserve a complete snapshot. Backup, migration and recovery are exercised.

**Rollback** — Reopen the verified legacy copy. Preserve the converted folder and later work. Never let a legacy directory scanner write into a generation workspace.

### Phase 5 · Interfaces and disclosure

Beads epic `hopper_reverse_toolkit-co1`

Integrate the two branches. Preserve launchers and existing MCP modes, add pinned setup, version the subprocess protocol and expose consistent explanations and diagnostic privacy controls.

**Phase exit** — A client can observe only its authorized data. Legacy commands and tool names remain usable.

**Rollback** — Restore compatible app and engine versions together. Keep a restricted client disconnected if a rollback would broaden its permissions.

### Phase 6 · Performance and release qualification

Beads epic `hopper_reverse_toolkit-ix8`

Run the independent corpus and calibrate performance checks. Verify that every supported deliverable resolves to the same revision. Record outstanding environmental limitations separately from passing results.

**Phase exit** — Measured results, compatibility evidence, validated docs and an auditable artifact inventory support a release decision.

**Rollback** — Stop promotion, retain the previous verified release and reproduce any failure against both revisions. Publishing remains a separate action.

## Conditional studies

Epic `hopper_reverse_toolkit-8jo` depends on measurements through its children. Each study may conclude with documented deferral. No study blocks `hopper_reverse_toolkit-ix8.5`, the release inventory issue.

| Study | Trigger | Evidence needed before adoption |
|---|---|---|
| `hopper_reverse_toolkit-8jo.1` · SQLite | Complete search still misses calibrated targets after repeated scans are removed | Rebuild and corruption behavior, host portability, latency and space versus the JSON baseline |
| `hopper_reverse_toolkit-8jo.2` · private worker | Process startup dominates repeated interactions | Measured latency gain, isolated sessions, cancellation, bounded memory and clean restart |
| `hopper_reverse_toolkit-8jo.3` · native acceleration | A measured CPU bottleneck remains after algorithmic fixes | Narrow workload, Python parity, fallback, packaging and maintenance cost |

Broader architectures, a universal IR, unrestricted plugins, distributed collaboration, mandatory report signing, runtime instrumentation and whole-program alias analysis stay outside this cycle. Future proposals need separate evidence and decisions.

## Using the local backlog

Beads owns priorities, dependencies, assignees and completion state. The register uses stable decision labels `q1` through `q63`. These commands inspect the implementation graph.

```sh
bd ready --label hrt-engineering --type task
bd ready --label hrt-engineering --type bug
bd list --label hrt-engineering --label phase-4 --limit 0
bd list --label hrt-engineering --label q10 --limit 0
bd dep tree hopper_reverse_toolkit-ix8.5
bd dep cycles
```

An epic groups issues. Use the child dependencies for scheduling. Each issue records its acceptance criteria and applicable decision IDs. When a contract changes, link a superseding ADR and update the decision register and affected issues together.

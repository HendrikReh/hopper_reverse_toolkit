# ADR 0004 · Publish one committed JSON generation

Accepted for the [Hopper engineering specification](../engineering/specification.md) · [Decision register](../engineering/decisions.md) · [Migration](../engineering/roadmap.md)

## Context

At 255 saved reports, a two-report import exposed the first item to MCP before reporting a capacity error. Per-file replacement also causes repeated full scans.

## Decision

Use immutable objects, generation membership, a single local writer and an atomic manifest change. Bind selection and derived views to the same generation. Keep mutable notes private with conflict detection. Isolate corrupt items without deleting originals.

- **Q4** — Reject a failed batch without changing published reports, selection, proof or review state.
- **Q11** — Keep authoritative JSON. Consider a rebuildable SQLite index only after measurement.
- **Q20** — Publish immutable objects through a single atomic generation change.
- **Q21** — Serialize local writers with bounded waits and pin each reader to one committed snapshot.
- **Q22** — Isolate damaged data, offer degraded reads and preserve originals through explicit recovery.

## Alternatives considered

Sequential file replacement cannot commit a set. SQLite as sole storage would change portability and embedded-host requirements. A rebuildable index can be evaluated independently.

## Consequences and review

New-format readers must agree on one snapshot. Back up before explicit conversion. Retain objects while readers can reference them. Revisit storage after measuring full-workspace search or if distributed writers become a requirement.

## Complete sidebar search

Keep a bounded, disposable search view in the local native snapshot. Defer SQLite. The helper already has each report and its evidence open while validating a generation. It can supply up to 6 MiB of additional case-folded search text in the existing 32 MiB response. Exact architecture terms remain separate. Only truncated rows need extra text. Notes stay outside the index. The app drops the view with the snapshot and cancels outstanding searches when it adopts a new generation.

The helper fills the text budget first. When space remains, it includes a sparse table of the Unicode scalars that its Python runtime changes during case folding and whitespace splitting. Swift uses this table once per query of up to 256 scalars, then matches literal UTF-8 without normalization. This preserves expansions such as ß to ss and keeps the query consistent with the interpreter that indexed the text. No private notes or user queries enter the table.

Older snapshots and full supplements can lack the table. They keep local ASCII matching. The helper handles Unicode queries without a table and rows missing search text, validates membership, and refuses a request for a different generation. A missing supplement therefore costs another read. There is no index file to trust, migrate or repair. A failed helper request leaves the partial-results warning visible. MCP continues to derive results from its own disclosure policy.

### Measurements

Run `just search-study-local` with Xcode on Apple Silicon. It times both ASCII and Unicode (long s) queries through native search and grouping. Both must return the exact object IDs with no helper requests. The [development samples](../engineering/search-study.jsonl) used an M4 Pro, macOS 27.3, Python 3.13.5 and SQLite 3.47.1. The input combines 224 small StateUniversal decision reports with up to 32 synthetic 1,500-symbol inventories. The last symbol is absent from every preview. Each path must return exactly the expected IDs. The table shows median milliseconds across five warm runs after an initial run. Treat this single-host sample as diagnostic.

| Truncated reports | Native search and grouping | JSON helper scan | SQLite query alone |
|---:|---:|---:|---:|
| 0 | 5.38 | No call | No rows |
| 1 | 6.19 | 10.49 | 0.13 |
| 16 | 5.82 | 597.28 | 2.12 |
| 32 | 10.63 | 1322.22 | 29.58 |

The native measurement starts with a decoded snapshot and includes grouping matches. It excludes drawing. The helper column excludes process launch and debounce. The in-memory SQLite prototype uses a generation predicate and literal substring search. It excludes grouping and the cost of obtaining validated rows. At 256 reports the extra JSON took 6,187,680 bytes, and the complete snapshot took 7,951,403 bytes. The SQLite copy added 5,840,896 bytes of pages and took 13 ms to populate. It offers no demonstrated need for an additional runtime dependency or an on-disk recovery protocol.

Rebuilding the mixed snapshot from JSON took 2.03 seconds before UI decoding. The 100 ms open-workspace search goal was met for the measured native cases. Opening the mixed workload remains near the two-second target and oversized sets still incur the verified scan. Revisit this decision if those paths dominate representative investigations or if repeated profiling demonstrates a storage bottleneck.

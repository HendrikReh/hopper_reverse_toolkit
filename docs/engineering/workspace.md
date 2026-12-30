# Workspace, security and disclosure contract

[Specification](specification.md) · [Decision register](decisions.md) · [Migration](roadmap.md)

An analyst may inspect a binary locally, import a report from elsewhere and share selected findings with a client. Each action grants a different capability. A report becoming the visible selection must never silently expand a pinned client's authority.

## Trust boundaries

Trust installed application code and verified distribution artifacts within their roles. Treat binaries, Hopper document data, symbols, filenames, reports, manifests, crash data, prompts and assistant responses as untrusted. Keep analyst notes private. A trusted helper validates inputs before use. Local clients can send permitted responses to external providers under their own configuration.

| Boundary | Invariant |
|---|---|
| Binary and document | Read data without executing the subject. Validate slice, mapping, ranges and limits. Recheck document identity and expected state before changes. |
| File and workspace | Constrain operations to the chosen local root and expected regular objects. Validate IDs, directory identity, links, sizes, schema and digest. Keep staging files private. Never load code or a new binary path from report data. |
| Native and CLI | Use trusted helper paths, isolated Python, bounded messages and explicit command arguments. Keep user text in data channels. |
| HTML | Escape data as text. Keep the offline page self-contained with restrictive content policy, no user-supplied scripts or remote dependencies. Preview the actual permitted projection. |
| MCP and assistant | Local read-only stdio. Validate request shape, launch-time authority and per-request scope. No file browser, annotation writes, note access or arbitrary code. An assistant proposal requires separate human review and current-value checks in Hopper. |

The initial model covers cooperating local processes and untrusted data. Filesystem coordination does not authenticate authors or protect against an actor with full control of the local account. Distributed writers, network filesystem guarantees, remote execution and mandatory report signatures are outside this release.

## Publication protocol

Keep JSON authoritative. A versioned manifest points at exactly one immutable generation. The generation records registered images, membership, proof references, saved comparisons and selection. Reports are immutable objects addressed by content. Private notes use a separately coordinated revision or compare-and-replace operation. Batch imports never rewrite them. HTML and optional indexes are derived views identified by generation and disclosure context.

1. Parse, validate and deduplicate candidate records within input limits. Do expensive analysis before acquiring the writer lock. Check every nested destination and its identity.
2. Acquire one bounded local writer lock. Reopen the current manifest, verify the workspace identity and reconcile competing updates. Calculate capacity against unique final records and actual serialized bytes. Reject before publication on conflicts, invalid inputs or exhausted quotas.
3. Stage private immutable objects and proof, prepare the next generation and validate every referenced object, selection and disclosure decision. Flush required objects and directories before the manifest may reference them. Keep current data accessible.
4. Atomically replace the manifest on the same filesystem and complete durability steps. This is the single publication point. Failure before replacement leaves the old generation authoritative. After replacement reconcile against the committed generation, even if cleanup, presentation refresh or caller notification fails. Report an uncertain outcome explicitly if recovery cannot establish it.
5. Pin a generation for the entirety of each read. Lookup, search, enumeration, comparison, selection and MCP must use its membership. Directory scans or knowledge of a digest cannot authorize an unpublished report. Retain objects while any reader may need them. Release the writer lock and clean up only confirmed unreferenced staging data.
6. Rebuild derived views once per batch. A stale HTML file must be identifiable as an earlier export. Never label it current. A failed refresh after commit returns a committed result with a refresh warning. Provide an explicit rebuild operation.

A standalone host that cannot implement the same lock and publication contract must decline the write with recovery guidance. Do not mix legacy scanning writers with generation-aware writers. Use an explicitly upgraded copy with a format marker that older tools reject safely.

### Recovery and migration

| Condition | Required behavior |
|---|---|
| Capacity or validation rejection | Preserve report membership, proof, selection, comparison and published index. Adding duplicates near capacity is idempotent. |
| Writer interruption | Recover the last committed generation. Never promote staging based on timestamps. Distinguish an already committed operation on retry. |
| Missing or corrupt record | Preserve bytes, identify affected references and quarantine logically. Allow degraded browsing of validated records. Exclude invalid data from disclosure. |
| Invalid selection | Warn and allow browsing. Never automatically grant access to another report. |
| Invalid note | Allow report access, show a read-only warning and preserve the original draft and on-disk bytes. Detect conflicting edits before replacement. |
| Missing or corrupt derived index | Rebuild from validated committed records. Retain a complete search fallback when the display preview is truncated. |
| Corrupt manifest or unsupported format | Avoid guessing membership. Offer a verified recovery source, compatible read-only mode where possible, or an actionable incompatibility error. |
| Changed binary | Mark evidence stale without replacing it. Reanalysis creates a distinct result when content changes. |

The proposed `hrt workspace doctor`, `verify`, `repair --dry-run` and `rebuild-index` operations distinguish inspection from repair. Plan conversion first, confirm the verified backup, explicitly opt in and migrate to a separate destination. Check membership, identities, notes, selection, comparisons and historical references. On failure reopen the original. Preserve any post-migration work separately before reverting. Never overwrite either history silently.

## Authorization and disclosure

Apply scope before discovery, lookup, indexing, cached results and derived fields. Bind launch authority to the selected workspace and explicit IDs or binaries. Recheck membership and permission for each request. Unknown fields default to withheld in external projections.

| MCP profile | Permitted report scope | Search and compare | New analysis | Binary reproduction |
|---|---|---|---|---|
| Selection, new default | Explicit pinned ID or set and its supporting proof | No | No | No |
| Workspace, existing saved-only | All committed reports in scope | Yes | No | No |
| Analysis | Committed reports and live results for explicitly registered and supplied images | Within scope | Within scope | Within scope |
| Verification | Explicit authorized reports and corresponding supplied images | No | No | Only those reports |

An existing `--saved-only` command retains its documented workspace semantics. The app must explain scope and generate a pinned configuration by default for new connections. Expanding pinned IDs requires a deliberate authorization action. Moving the cursor or rewriting selection cannot grant that authority.

| Data | Local view | HTML default | MCP default |
|---|---|---|---|
| Permitted instructions, bytes, findings and symbols | Visible | Include | Include |
| Extracted string contents | Visible | Explicit opt-in | Explicit opt-in |
| Absolute paths | Minimize and restrict | Withhold | Withhold |
| Crash exception messages | Review locally | Require review | Explicit opt-in |
| Raw crash register values | Local | Explicit opt-in | Explicit opt-in |
| Private analyst notes | Local only | Withhold | Withhold |
| Raw crash file | Transient input | Withhold | Withhold |

Minimize source data before persistence. Avoid promising that arbitrary free text is anonymous. A user sharing an entire folder includes private notes. Apply policy to titles, findings, search terms, evidence, comparisons, prompt text, full detail and error messages as well as raw fields. Construct derived text from allowed inputs. Show omissions and retain the original report reference. A filtered projection cannot be treated as the original immutable record for verification.

Local diagnostics may carry operation ID, event kind, duration, counts, generation, cache statistics, limits, restarts and cancellation state. Exclude names, paths, binary content, instruction strings, register values, messages, notes and raw requests or responses. Persistent logging is opt-in. Diagnostic sharing requires review and explicit export. No background telemetry.

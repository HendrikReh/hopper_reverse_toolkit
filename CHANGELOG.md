# Changelog

## v2.6.0 (unreleased)

- Use [`hrt`](docs/hrt.md) to inspect an address, verify a report or diagnose a workspace. The ten Hopper menu scripts still run independently.
- Version 1 workspaces open read-only. [Preview migration and verify a backup](docs/hopper_investigations.md#migrate-or-recover-a-workspace) before creating a separate version 2 workspace. Migration preserves saved report IDs. A fresh analysis includes the new producer version and gets a new ID even when the findings match.
- [Pin MCP access to a reviewed report](docs/hopper_mcp.md#choose-the-sharing-boundary) with `--report`. Extracted strings, crash messages and raw register values require explicit grants when starting the server.
- Search checks verified workspace records beyond the displayed preview. Large workspaces can still take time to search. Use workspace verification to investigate missing or damaged records.

## v2.5.1

[Released 2026-12-29](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/tag/v2.5.1)

- Keep the report in place in Hopper Investigations while another one loads. It used to slide under the sidebar and the toolbar for a moment, also when saving a note, verifying, comparing, sharing or exporting.

## v2.5.0

[Released 2026-12-28](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/tag/v2.5.0)

- [Get help where you need it](docs/hopper_investigations.md#get-help-while-you-read) in Hopper Investigations. Hover over a question mark for a short answer or click it for every term. **Help → Hopper Investigations Guide** (⌘?) collects all topics, and buttons, tabs and column headings have tooltips.
- See possible results as branches of one instruction. Paths have letters, so **path A** cannot be mistaken for **step #1**. The same letters mark the steps in **Evidence** and the inspector.
- Click a condition to inspect the instruction that produces it. A summary above the findings counts results, unresolved values and limits and takes you to them.
- Recognize decisions, calls, memory accesses and other reports by their icon in the sidebar, the header and **Compare**.
- Start from a new welcome screen that explains the three steps and suggests the example on a first visit.
- [Explain a crash report](docs/hopper_investigations.md#explain-a-crash-report) in Hopper Investigations. Choose an `.ips` file or paste the text, select the program and see which of its frames to look at first. The backtrace shows which frames the binary confirms and links them to their instructions. Version 2.4.0 cannot open an investigation that contains a crash report.
- [Explain an Apple crash report](docs/hopper_crash.md) from the command line. Match its frames to the same build, cite the instructions behind the crash and keep what macOS recorded apart from what the binary confirms.

## v2.4.0

[Released 2026-12-23](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/tag/v2.4.0)

- **About Hopper Investigations** shows the version, git commit, macOS and Python details and the copyright notice. **Copy Details** puts them on the clipboard for a bug report.

## v2.3.0

[Released 2026-12-22](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/tag/v2.3.0)

- [Hopper Investigations](docs/hopper_investigations.md) shows each possible result once, with its condition, values and evidence in one row. Select a step to inspect it without leaving the findings.
- Tell reports apart in the sidebar by address, instruction and possible values, grouped by slice. Move through them with the arrow keys and keep the current tab open.
- Read comparison differences as text under the report they belong to. Saved comparisons keep their exact format.
- See in the report header whether evidence was verified. Reach the main actions from the new **Report** menu and [keyboard shortcuts](docs/hopper_investigations.md#keyboard-shortcuts).
- Save an unsaved note when you leave its report, and insert the selected citation into a note.
- Find the copyright notice under **Hopper Investigations → About Hopper Investigations**.

## v2.2.0

[Released 2026-12-18](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/tag/v2.2.0)

- [Hopper Investigations](docs/hopper_investigations.md) brings workspace search, evidence citations, slice comparisons, separate notes, verification and HTML export to a native Mac app. Switch between light and dark with one toolbar button.
- **Ask About This…** opens the selected local report in the app when available. Choose a saved report for a new assistant conversation and prepare saved-only Codex or Claude Code setup commands.
- [Import Mach-O objects](docs/hopper_investigations.md#import-object-files) to inspect symbols, sections and relocations in arm64 and arm64e slices. Review the saved inventory with MCP or verify it against the original object.

## v2.1.0

These changes shipped in v2.2.0.

- [Ask About This…](docs/hopper_mcp.md) shares an explicit selection with a local workspace. The optional stdio companion offers twelve read-only tools, saved evidence, verification and an offline index.
- Compare guard dependencies and normalized calculations across slices. Ambiguous source assignments require review.
- Inspect signing and authentication operands in Hopper Toolkit. Runtime success remains unknown.
- Distinguish metadata-backed field layouts from inferred tags and closure captures. Reopen earlier investigations with their original evidence.

## v2.0.0

- [Hopper Toolkit](docs/hopper_toolkit.md) selects the appropriate explainer at the cursor. Build a verified collection with the same automatic routing from the command line.

## v1.16.0

- Create an [offline HTML review](docs/hopper_review.md#read-a-collection-offline) with a text filter, unresolved results, expandable evidence and a print layout.

## v1.15.0

- [Verify saved evidence](docs/hopper_review.md#verify-the-original-evidence) against the original Mach-O, including the architecture, digest, instruction and recalculated observations.

## v1.14.0

- [Compare reports](docs/hopper_review.md#compare-slices-or-builds) from different builds or slices and separate changed results from changed addresses.

## v1.13.0

- [Search saved investigations](docs/hopper_review.md#search-a-collection) by site, instruction reference, slice, tool, text or unresolved dependencies.

## v1.12.0

- [Compare decisions](docs/state-universal.md#compare-decisions) across two tested bits. Preserve intermediate returns and related register values even when the caller continues.
- Inspect [integer memory operations](docs/hopper_explain_memory.md), candidate Swift fields and anonymous offsets. Follow consumers across direct calls and inspect why a trace stopped.
- [Export evidence graphs](docs/hopper_review.md) from saved investigations. Reopen earlier call records with the same identity and proof checks.

## v1.11.0

- [Explain Result…](docs/hopper_explain_call.md#explain-a-result) connects call, function and dispatch reports to conditional calculations. Inspect field records, candidate returns, wrapper arithmetic and supporting instructions.
- Compare results that depend on the same tested bit. Follow a returned register or a [selected value](docs/hopper_explain_value.md#follow-uses) to its uses and return to the original instruction.
- Save and reopen investigations against the original slice. Generate a separate conditional comment proposal for review. The schema remains at version 1 and the Scripts menu still has eight entries.
- Try the new [StateUniversal walkthrough](docs/state-universal.md), [compare dispatch results](docs/dispatch-universal.md#compare-related-results) or [revisit PreviewUniversal](docs/preview-universal.md#explain-the-result). The guides add 17 screenshots captured in Hopper 6.7.0.

## v1.10.0

- [Follow Dispatch…](docs/hopper_explain_call.md#follow-a-dispatch) in Explain This Call connects Objective-C messages and indirect arm64 and arm64e calls to candidate implementations. Inspect the evidence, explain a destination, return to the original instruction, copy a summary or save an investigation as JSON or Markdown.
- Trace supported Swift protocol witnesses, class methods and closures, C callbacks and simple C++ virtual calls. Reports distinguish the static evidence from the unknown runtime target. Explain This Function also describes arithmetic in small leaf functions.
- Choose a direct caller by number or address in all four explainers. Track more memory operations, forwarding calls and pointer signing evidence.
- [Enrich exports](docs/enrich_hopper_exports.md) with additional indirect sites found in matching basic blocks. Filter logical Mermaid and GraphML views by dispatch kind, confidence and source. Physical call counts stay intact.
- Follow the new [DispatchUniversal](docs/dispatch-universal.md) and [PreviewUniversal](docs/preview-universal.md#visit-a-candidate-method) steps with ten live Hopper captures. [Additional compiler fixtures](examples/dispatch/variants/README.md) exercise ambiguous and unsupported cases on both architectures.

## v1.9.0

- [Explain This Function](docs/hopper_explain_function.md) summarizes calls, inputs, branches, imports, possible returns and Swift descriptors. Supported single-message wrappers can generate a separate, reviewable proposal.
- [Explain This Branch](docs/hopper_explain_branch.md) follows condition evidence, including supported comparisons, bit tests and conditional selects. Both new scripts offer navigation and a return action.
- Reuse the caller index, decoded functions and import information in one analysis context. Choose a caller in Hopper and save Markdown or JSON from all four explainers.
- Preserve physical sites and draw logical Mermaid and GraphML views with typed, conditional and unresolved edges. Use `--binary` to attach matching Mach-O evidence to [enriched exports](docs/enrich_hopper_exports.md).
- Added [DispatchUniversal](docs/dispatch-universal.md), source and rebuild instructions, and updated [PreviewUniversal](docs/preview-universal.md) with live Hopper captures. Existing installations can use `python3 tools/install_hopper.py --upgrade` to back up differing files and install all eight scripts.

## v1.8.0

- [Explain This Value](docs/hopper_explain_value.md) follows register values through bounded paths and one direct caller boundary. It can also scan immediate instructions for printable ASCII.
- [Explain This Call](docs/hopper_explain_call.md) adds argument evidence, possible Objective-C allocation paths, target registers for indirect calls and immediate additions or subtractions on return. The new `flow` field is additive. Proposals still contain only the original static call facts.
- Both commands offer navigation to the supporting instructions. Short dialogs keep the main results visible and Hopper’s log retains the full report. Use `python3 tools/install_hopper.py --check` to inspect installed copies and `--upgrade` to back up and update them.
- Added a compiled [callback example](tests/fixtures/Callback.c) and tests for both slices of PreviewUniversal, conflicting paths, signed pointer origins and standalone menu operation.

## v1.7.0

- Added the [PreviewUniversal walkthrough](docs/preview-universal.md), Scripts menu setup and a [universal Swift example](examples/README.md) with a checksum and rebuild instructions.
- Added Explain This Call for arm64 and arm64e in Hopper and on the command line. Reports separate direct targets, imported symbols, selectors, matching methods and unresolved destinations.
- Added versioned image identity to standalone exports. Universal slices are matched against the open document. Enrichment checks image identity and translates addresses across rebases.
- Preserved strings, references, symbols, dependencies and import information through enrichment. Added native Swift demangling and grouped multiple Hopper references at a single instruction.
- Added annotation previews and conflict checks. **Migration** — Mach-O annotations now require a fresh versioned payload with image identity, byte checks, offsets and previous values. Other formats retain the legacy path.
- Added a compiled Swift regression case and portable tests of selection, identity, enrichment and write-back.

## v1.6.1

### Hopper exports

- Basic block ranges now include the final instruction when Hopper reports its start as the block end. When procedure bounds are missing, Rust function sizes include those instructions and exclude gaps between blocks.
- The Rust exporter and enrichment tool strip the extra Mach-O linker underscore before passing Rust symbols to `rustfilt`. They preserve the original symbol in `name_mangled` and use it as the display name if demangling fails.

### Architecture diagrams

- Mermaid and PlantUML now connect the runtime to each subsystem containing representative functions. Dotted arrows show membership. Solid arrows between subsystems show call counts.

### Project assets

- Added the transparent Hopper Current logo, a GitHub social preview image, and SVG and ICO favicons under `docs/assets/`.

## v1.6.0

### Hopper exports and annotations

- Hopper scripts still run as standalone files. You can now import their collection and annotation functions in Python without opening a Hopper document.
- Rust exports retain procedures when Hopper provides address ranges only for basic blocks. The exporter sums block lengths to calculate function size.
- Annotation import checks all records and mapped addresses before writing. Comments and inline comments now go to the correct Hopper segment. If Hopper rejects an operation after validation, earlier edits may remain.

### Analysis and diagrams

- Enrichment matches procedures by entry point and preserves address zero. Caller and callee previews stay capped at 25 entries while diagrams use the full call list when available.
- Rust demangling sends unique symbols to `rustfilt` in batches over standard input. Ordinary `String` symbols no longer match the `ring` crypto crate.
- Mermaid and PlantUML now share subsystem rankings and call counts. GraphML output skips duplicate nodes and edges.

### Output safety

- The toolkit escapes symbol text in diagrams, GraphML and Markdown summaries.
- Each output replaces its destination only after a successful write. If the destination is a symlink, the toolkit replaces the link and leaves its target unchanged.

## v1.5.2
- Fixed deadlock in batch export: replaced `waitForBackgroundProcessToEnd()` with a non-blocking warning log to avoid deadlocking against the main-thread GIL.
- Removed `proc.decompile()` from batch metadata export to prevent the same main-thread deadlock; use the MCP server's `decompile_procedure()` for individual procedures instead.

## v1.5.1
- Rewrite Hopper scripts for native script engine execution.

## v1.5.0
- Reworked Hopper exporters to use documented segment, procedure, and call-reference APIs.
- Wait for Hopper background analysis before exporting to avoid partial metadata.
- Expanded metadata exports with sections, strings, locals, signatures, and basic-block details.
- Expanded call exports with call-site and call-type metadata.
- Added `hopper_apply_annotations.py` to write labels, comments, tags, colors, and bookmarks back into Hopper.
- Rewrote `prompt_pack/` templates into structured analyst prompts and added annotation-payload generation guidance.

## v1.4.0
- Added `generate_c4_architecture.py` for automatic C4-style architecture diagrams from binaries.
- Added Mermaid and PlantUML C4 outputs.
- Added prompt pack entry for C4 reconstruction.
- Updated README and bundle versioning.

## v1.3.0
- Added `json_to_mermaid_architecture.py` for higher-level Mermaid architecture synthesis.

## v1.2.0
- Added `generate_mermaid.py` and `prompt_pack/`.

## v1.1.0
- Added `export_graphml.py` and `enrich_hopper_exports.py`.

## v1.0.0
- Initial toolkit bundle.

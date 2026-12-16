# Changelog

## v1.5.3

- Hopper checks the entire annotation file and verifies that addresses map to the open document before applying edits. Comments now go to the correct segment. If Hopper rejects an edit after validation, earlier edits may remain.
- The exporters keep distinct call sites and retain Rust procedures that only have basic block ranges. Rust demangling now batches unique symbols through `rustfilt`.
- Enrichment matches procedures by entry point and preserves address zero. Diagrams use the full call list when available, even when the caller and callee previews stop at 25 entries.
- Mermaid and PlantUML share call counts and subsystem rankings. GraphML skips duplicate nodes and edges. Diagrams, GraphML and Markdown summaries escape special characters in symbol names.
- Output files replace their destinations only after a successful write. Writing to a symlink replaces the link and leaves its target intact.
- Added the grasshopper banner and logo to the README and expanded the test suite for standalone Hopper scripts and command-line tools.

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

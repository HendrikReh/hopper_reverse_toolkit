# hopper_export_metadata.py

**Version**: 1.16.0
**Hopper menu** · **Scripts → Export Metadata**

## Purpose

Exports comprehensive structural metadata from the active Hopper document into a single JSON file. This is typically the first script you run and produces the primary structural export used by downstream tools.

## Output

`<binary>.hopper_export.json` (written next to the analyzed binary)

## What it exports

| Section | Contents |
|---|---|
| `schema_version`, `analysis_state`, `image` | Schema 1, analysis status and [Mach-O identity](hopper_explain_call.md#scope-and-evidence). An unavailable identity produces null and a warning. |
| `document` | Document name, database path, executable path, entry point, 64-bit flag |
| `segments` | Segment name, start address, length, file offset, procedure/string counts, and nested sections (name, start, length, flags) |
| `symbols` | Named addresses and Hopper demangled labels |
| `libraries`, `imports` | Linked paths, framework names, system path classification and imports grouped by their source library. These require `xcrun dyld_info`. |
| `procedures` | Name, entry point, start/end addresses, signature, heap size, local variables (name + displacement), tags, and basic blocks (start, end, successors, tags) |
| `entry_points` | Document entry point address |

String records include the referring instruction addresses and containing procedure entry points when Hopper supplies them. A procedure's `annotation_context` records the entry offset, bytes and current label and comments for [reviewed proposals](hopper_apply_annotations.md).

## Behavior

- Logs a warning and continues if background analysis is active. For complete results, rerun after analysis finishes.
- Skips batch decompilation because it can deadlock Hopper’s scripting engine.
- Each basic block spans `start` up to but excluding `end`. The exporter includes the final instruction even when Hopper reports its start as the block end. A procedure's own `end` can be `null` when Hopper omits procedure bounds.
- Collects warnings for segment or procedure parsing failures without aborting.

## Usage

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu), then choose **Scripts → Export Metadata** in the active document. The [PreviewUniversal walkthrough](preview-universal.md#export-from-hopper) shows how to check the output on both architectures.

For programmatic use, pass an existing Hopper document to the export function.

```python
from hopper_export_metadata import export_hopper_metadata

output_path, result = export_hopper_metadata(document)
```

## Output schema (abbreviated)

```json
{
  "tool": "hopper_export_metadata.py",
  "version": "1.11.0",
  "schema_version": 1,
  "analysis_state": "ready",
  "image": { ... },
  "document": {
    "name": "...",
    "database_path": "...",
    "file_path": "...",
    "entry_point": "0x...",
    "is_64_bit": true
  },
  "segments": [ ... ],
  "symbols": [ ... ],
  "procedures": [ ... ],
  "entry_points": [ "0x..." ],
  "warnings": [ "..." ]
}
```

## Dependencies

- Hopper’s built-in `Document` API. This script can run on its own.

# hopper_export_callgraph.py

**Version**: 1.14.0
**Hopper menu** · **Scripts → Export Call Graph**

## Purpose

Exports a procedure-level call graph from the active Hopper document, capturing caller/callee relationships with call-site addresses and call-type metadata.

## Output

`<binary>.callgraph.json` (written next to the analyzed binary)

## What it exports

| Section | Contents |
|---|---|
| `schema_version`, `analysis_state`, `image` | Schema 1, analysis status and [Mach-O identity](hopper_explain_call.md#scope-and-evidence). An unavailable identity produces null and a warning. |
| `nodes` | One entry per procedure: id, name, start/end addresses, entry point, signature, basic block count, tags |
| `edges` | One entry per unique call: source, target, call-site address, call type (numeric + name) |

Call types: `none` (0), `unknown` (1), `direct` (2), `objc` (3).

A target can be null when a call site has no known destination. This raw graph preserves separate references to stubs and possible Objective-C implementations. Enrichment groups them by instruction.

## Behavior

- Logs a warning and continues if background analysis is active. For complete results, rerun after analysis finishes.
- Deduplicates edges by (source, target, call_site, call_type).
- Iterates all segments and their procedures to build the graph.

## Usage

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu), then choose **Scripts → Export Call Graph** in the active document. The [PreviewUniversal walkthrough](preview-universal.md#export-from-hopper) shows how to check the output on both architectures.

For programmatic use, pass an existing Hopper document to the export function.

```python
from hopper_export_callgraph import export_callgraph

output_path = export_callgraph(document)
```

## Output schema (abbreviated)

```json
{
  "tool": "hopper_export_callgraph.py",
  "version": "1.11.0",
  "schema_version": 1,
  "analysis_state": "ready",
  "image": { ... },
  "nodes": [
    {
      "id": "0x...",
      "name": "...",
      "start": "0x...",
      "end": "0x...",
      "entry_point": "0x...",
      "signature": "...",
      "basic_block_count": 12,
      "tags": []
    }
  ],
  "edges": [
    {
      "source": "0x...",
      "target": "0x...",
      "call_site": "0x...",
      "call_type": 2,
      "call_type_name": "direct"
    }
  ]
}
```

## Dependencies

- Hopper’s built-in `Document` API. This script can run on its own.

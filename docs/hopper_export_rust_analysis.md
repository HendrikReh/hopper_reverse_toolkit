# hopper_export_rust_analysis.py

**Version**: 1.12.0
**Hopper menu** · **Scripts → Export Rust Analysis**

## Purpose

Exports Rust-oriented function metadata from the active Hopper document. Demangles Rust symbols, infers crate origins, and captures call relationships. Use this when analyzing Rust binaries where crate attribution and demangled names matter.

## Output

`<binary>.analysis.json` (written next to the analyzed binary)

## What it exports

| Section | Contents |
|---|---|
| `schema_version`, `analysis_state`, `image` | Schema 1, analysis status and [Mach-O identity](hopper_explain_call.md#scope-and-evidence). An unavailable identity produces null and a warning. |
| `functions` | Address, mangled name, demangled name, inferred crate, size, entry point, signature, basic block count, local variable count, tags |
| `calls` | Source, target, call-site address, call type (numeric + name) |

### Crate inference

The script recognizes these crate tokens: `tokio`, `axum`, `hyper`, `serde`, `tracing`, `rustls`, `ring`, `sqlx`, `reqwest`, `tower`, and `std`. Unrecognized symbols are labeled `unknown`.

## Behavior

- Logs a warning and continues if background analysis is active. For complete results, rerun after analysis finishes.
- Sends unique single-line symbols to `rustfilt` on standard input in batches of up to 4,096. A missing tool, failure or timeout leaves unprocessed names unchanged.
- Removes the extra Mach-O linker underscore from Rust v0 and legacy symbols before demangling. The original symbol stays in `name_mangled` and is also used when `rustfilt` cannot decode it.
- When procedure bounds are unavailable, sums basic block lengths including each final instruction and excluding gaps between blocks.
- Deduplicates call edges by (source, target, call_site, call_type).

## Usage

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu), then choose **Scripts → Export Rust Analysis** in the active document. The [PreviewUniversal walkthrough](preview-universal.md#export-from-hopper) shows how to check the output on both architectures.

For programmatic use, pass an existing Hopper document to the export function.

```python
from hopper_export_rust_analysis import export_analysis

output_path = export_analysis(document)
```

## Output schema (abbreviated)

```json
{
  "tool": "hopper_export_rust_analysis.py",
  "version": "1.11.0",
  "schema_version": 1,
  "analysis_state": "ready",
  "image": { ... },
  "functions": [
    {
      "address": "0x...",
      "name_mangled": "_ZN...",
      "name_demangled": "crate::module::function",
      "crate": "tokio",
      "size": 256,
      "entry_point": "0x...",
      "signature": "...",
      "basic_block_count": 8,
      "local_variable_count": 3,
      "tags": []
    }
  ],
  "calls": [ ... ]
}
```

## Dependencies

- Hopper’s built-in `Document` API. This script can run on its own.
- `rustfilt` (optional, recommended)

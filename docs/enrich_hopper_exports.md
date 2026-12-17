# enrich_hopper_exports.py

**Version**: 1.9.0
**Runs in**: Command line (outside Hopper)

## Purpose

Merges the metadata export (`*.hopper_export.json`) and callgraph export (`*.callgraph.json`) into a single enriched JSON file. Computes subsystem labels, in/out degrees, caller/callee previews, and an interestingness score for each function. Also produces a human-readable Markdown summary.

## Output

- `enriched_analysis.json` (default) -- enriched function records and call edges
- `architecture_summary.md` (default) -- subsystem distribution and top-ranked functions

## What it produces

| Field | Description |
|---|---|
| `address` | Function address |
| `name_mangled` | Original symbol name |
| `name_demangled` | Demangled name from Hopper, `xcrun swift-demangle` or `rustfilt` |
| `subsystem` | Heuristic subsystem label based on known crate/library tokens |
| `in_degree` / `out_degree` | Incoming and outgoing call counts, including distinct call sites |
| `callers` / `callees` | Up to 25 neighbor addresses |
| `interesting_score` | Weighted score combining degree, subsystem, and name tokens |

Records join on the procedure entry point, with the start address as a fallback. Additional fields from the source exports (entry_point, signature, basic_blocks, tags, etc.) are preserved when available.

### Join and evidence rules

The output retains the image, original document, segments with strings, symbols, dependencies, imports and warnings. Each function can include `string_references`, `offset` and `annotation_context`. An incomplete input marks the result incomplete.

The merger rejects differing identified slices or a mix of identified and unidentified images. It translates matching graph addresses to the metadata document's base. Two unidentified inputs still join by address with a warning for older workflows.

Multiple references from one caller and call site become one call. The unique direct destination supplies the edge. Additional references, including Objective-C candidate methods, stay in `references`. Unresolved destinations remain null and count as outgoing calls without creating guessed incoming edges. Records without a call-site address remain separate.

### Physical and logical calls

The physical `calls` array retains Hopper's grouped targets, references and call-site addresses. Only these calls contribute to function degrees and rankings. Each call also has a `kind`, a `confidence` and an `evidence` object. Direct Hopper references are `reported`. Section ranges can identify a linker stub. A matching instruction can confirm a direct destination. A disagreement keeps the exported address, sets confidence to `unknown` and adds a warning.

The separate `logical_calls` array follows a recognized immediate forwarding branch or uses an import binding such as `import:libA/_foo`. Its evidence records the intermediate address in `via`. An Objective-C selector match or an aligned register value in `__text` yields a `candidate` edge. Dispatch can still reach another destination, so the array also retains an unresolved edge with a null target. Candidate method entries remain in the evidence when a recognized adapter leads to a different body.

Use `--binary` to check instructions, distinguish tail transfers from other branches and ask [Explain This Call](hopper_explain_call.md) about stubs and register calls. Both exports need a matching Mach-O identity. The selected slice must match the UUID, SHA-256, CPU, subtype, architecture and preferred base. The analyzer reads unslid addresses and reports results at the metadata document's base.

Analysis checks the first 8,192 grouped calls, explains up to 128 stub or register calls and uses up to 64 matching methods per explanation. Warnings indicate when a limit is reached. Remaining calls keep the exported evidence. The tool considers sites in the graph and does not scan for omitted calls.

### Interestingness scoring

- In-degree contributes up to 24 points (capped at 20 callers, x1.2)
- Out-degree contributes up to 20 points (capped at 20 callees, x1.0)
- `application-or-unknown` subsystem: +4 points
- Security-relevant subsystems (tls, crypto, database, http-routing, middleware): +3 points
- Name tokens (auth, token, login, verify, router, handler, service, query, request, response): +1.5 each

### Subsystem classification

The classifier checks Swift and Objective-C runtime prefixes and modules such as Foundation, SwiftUI, AppKit and UIKit. Rust tokens include `tokio` (async-runtime), `axum` (http-routing), `hyper` (http-core), `serde` (serialization), `tracing` (observability), `rustls` (tls), `ring` (crypto), `sqlx` (database), `reqwest` (http-client), `tower` (middleware), `std::` (std). Unmatched names map to `application-or-unknown`.

Verified stub branches remain in the physical view. Their logical effects appear at the originating call or tail site.

## Usage

```bash
python enrich_hopper_exports.py <metadata.json> <callgraph.json> \
    --out-json enriched_analysis.json \
    --out-md architecture_summary.md
```

To compare the two views for a matching export, run

```bash
python enrich_hopper_exports.py app.hopper_export.json app.callgraph.json --binary ./app
python generate_mermaid.py enriched_analysis.json --view physical --callflow physical.mmd
python generate_mermaid.py enriched_analysis.json --view logical --callflow logical.mmd
python export_graphml.py enriched_analysis.json logical.graphml --view logical
```

### Arguments

| Argument | Required | Default | Description |
|---|---|---|---|
| `metadata_json` | yes | -- | Path to `*.hopper_export.json` |
| `callgraph_json` | yes | -- | Path to `*.callgraph.json` |
| `--binary` | no | omitted | Original arm64 or arm64e Mach-O, including a universal binary |
| `--out-json` | no | `enriched_analysis.json` | Output enriched JSON path |
| `--out-md` | no | `architecture_summary.md` | Output Markdown summary path |

## Dependencies

- The bundled Python modules in the repository root
- `rustfilt` (optional, for Rust symbol demangling)

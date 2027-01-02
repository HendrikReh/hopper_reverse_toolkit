# Shared helpers

## Command-line modules

| Module | Responsibility |
|---|---|
| `_hopper_utils.py` | Read and validate JSON, write text, classify subsystems and prepare labels and links for diagrams |
| `_semantic_graph.py` | Group Hopper references by call site, verify the matching slice and build the physical and logical graph views |
| `_swift_metadata.py` | Read bounded Swift type, field, protocol and conformance records |
| `_dispatch.py` | Trace dispatch, verify table slots and collect evidence for possible implementations |
| `_expressions.py` | Evaluate bounded integer calculations through direct calls |
| `_swift_layout.py` | Match Swift field records and offset vectors to initialization stores |
| `_result_flow.py` | Explain conditional returns and compare calls that test the same bit |
| `_investigation.py` | Validate saved reports and rebuild the evidence from the selected slice |
| `_architecture.py` | Rank subsystems, select representative functions and count cross-subsystem calls for Mermaid and PlantUML |
| `hopper_export_callgraph.py` | Provide `atomic_output` and `write_json` for all output formats |
| `hopper_export_rust_analysis.py` | Provide `demangle_symbols` and `guess_crate` for enrichment and Rust analysis |

The generators prefer the full `calls` array, even when it is empty. If it is absent, they use the available `callees` previews. Labels are rendered on a single line with full-width forms of syntax characters. The original symbols remain in the JSON.

## Standalone Hopper scripts

Hopper provides `Document` at runtime. The eleven scripts can run without sibling files or a module search path. The exporters share procedure traversal, optional property access, nonblocking background checks and output handling. The call graph and Rust exporters also share call collection.

Edit the canonical Mach-O reader and Apple tool adapters in `_apple.py`. The five dedicated explainers, Hopper Toolkit, Audit Privacy Imports and the exporters share JSON output code. Edit the shared ARM64 reader and trace engine in `hopper_explain_call.py`. Edit the shared Swift and dispatch readers in `_swift_metadata.py` and `_dispatch.py`. The sync tool embeds these sections in Explain This Call, copies the call engine into Explain This Branch and the branch engine into Explain This Function and Explain This Memory. Edit the bounded replay in `_scenarios.py`. The generator composes the dedicated analyses into `hopper_toolkit.py` and syncs the Apple reader and JSON helpers into `hopper_audit_privacy_imports.py`. Edit the selection logic below its generated section. It also copies just the analysis sections needed by **Explain Destination…** back into the standalone call script. Each file retains its own menu entry point. Edit shared exporter helpers and call collection in `hopper_export_callgraph.py`. Edit the block bounds shared by the metadata and Rust exporters in `hopper_export_metadata.py`. Run `python3 tools/sync_hopper.py` from the repository root, then `python3 -m unittest` to verify the copies. The annotation parsers live in `hopper_apply_annotations.py`.

## Subsystem tokens

| Token | Subsystem label |
|---|---|
| `tokio` | async-runtime |
| `axum` | http-routing |
| `hyper` | http-core |
| `serde` | serialization |
| `tracing` | observability |
| `rustls` | tls |
| `ring` | crypto |
| `sqlx` | database |
| `reqwest` | http-client |
| `tower` | middleware |
| `std::` | std |

Apple modules and Swift and Objective-C runtime prefixes are checked before the Rust tokens. Unmatched names return `application-or-unknown`.

## Call type codes

| Code | Name |
|---|---|
| 0 | none |
| 1 | unknown |
| 2 | direct |
| 3 | objc |

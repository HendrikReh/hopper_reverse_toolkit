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

Hopper provides `Document` at runtime. The ten scripts can run without sibling files or a module search path. The exporters share procedure traversal, optional property access, nonblocking background checks and output handling. The call graph and Rust exporters also share call collection.

The [generator](../tools/sync_hopper.py) assembles complete modules in a fixed order. The [contributor guide](../CONTRIBUTING.md#source-ownership) maps source files to each analysis. Edit menu launchers in `adapters/hopper/entries/`, exporter traversal in `adapters/hopper/export_helpers.py`, call collection in `adapters/hopper/call_collection.py` and block bounds in `adapters/hopper/block_bounds.py`. JSON output lives in `adapters/hopper/json_output.py`.

Run `just generate` followed by `just check-local`. The distribution test builds from a directory containing only canonical sources, compares every byte with the checked-in output, and loads each menu in an isolated standard-library interpreter with a simulated Hopper document API.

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

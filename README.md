<a name="top"></a>

# ![Hopper Reverse Toolkit](docs/assets/hopper-banner.png)

[![GitHub release](https://img.shields.io/github/v/release/HendrikReh/hopper_reverse_toolkit)](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/latest)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![Hopper](https://img.shields.io/badge/Hopper-v6-orange)](https://www.hopperapp.com/)

**Version**: 2.2.0
**Last updated**: 2026-12-18
**Maintained by**: <hendrik.reh@blacksmith-consulting.ai>

This toolkit turns [Hopper](https://www.hopperapp.com/) analysis into reusable artifacts for architecture recovery, security triage, prompt-driven reverse engineering, and annotation write-back.

**[Hopper Investigations for macOS](docs/hopper_investigations.md)** opens a shared Hopper selection in a native Swift app. Search evidence, compare slices, keep private notes, inspect [Mach-O object files](docs/hopper_investigations.md#import-object-files) and resume work with MCP.

**[Ask about a Hopper selection with MCP](docs/hopper_mcp.md)**. Share a report from **More… → Ask About This…**, then follow its evidence in Codex or Claude Code. The local companion is optional. Only the companion needs the MCP Python SDK.

**[Start with Hopper Toolkit 2.2](docs/hopper_toolkit.md)** for automatic instruction selection, register and function views, and verified batches. Use the scripts from this checkout for the new features. The GitHub release badge points to the latest published package.

**[Explain This Decision](docs/state-universal.md#compare-decisions)** follows related outputs through integer registers and memory. [Review a saved investigation](docs/hopper_review.md) offline.

[Explain Result…](docs/hopper_explain_call.md#explain-a-result) shows how a possible implementation and its caller produce a value. Compare related calls, follow uses and reopen an investigation. [Try the illustrated StateUniversal walkthrough](docs/state-universal.md).

**[Walk through PreviewUniversal](docs/preview-universal.md)** · [Install the Scripts menu](docs/preview-universal.md#install-the-scripts-menu) · [Get the sample and source](examples/README.md)

Follow one call from a stripped Apple silicon binary to two possible methods. Check the program's output, generate the diagrams and add reviewed annotations to your Hopper database.

## Table of contents

- [About Hopper](#about-hopper)
- [Included files and versions](#included-files-and-versions)
- [Quick start](#quick-start)
- [Hopper and toolkit walkthrough](docs/preview-universal.md)
- [Artifact guide](#artifact-guide)
- [Recommended workflow](#recommended-workflow)
- [Prompt pack](#prompt-pack)
- [Applying annotations inside Hopper](#applying-annotations-inside-hopper)
- [Documentation](#documentation)
- [Development](#development)
- [Notes](#notes)
- [License](#license)

## About Hopper

[Hopper](https://www.hopperapp.com/) is a native macOS disassembler and reverse engineering tool for analyzing executable code. It supports Mach-O, ARM, and Windows binaries and provides:

- Assembly disassembly and decompilation to C-like pseudo-code
- Interactive control flow graphs with PDF export
- Objective-C selector extraction and Swift name demangling
- LLDB and GDB debugger integration
- Python scripting API for automation
- An extensible SDK for custom loaders and CPU backends
- AI-assisted analysis via an MCP server

Hopper requires macOS 12.4 or later. This toolkit targets the Hopper v6 Python scripting API.

For Hopper scripting details beyond the toolkit workflow, see [`docs/hopper_6_2_1_python_api.md`](docs/hopper_6_2_1_python_api.md).

## Included files and versions

| File | Version | Purpose |
|---|---:|---|
| `macOS/` and `tools/build_app.py` | 2.2.0 | Build the native Hopper Investigations app and run its Swift checks |
| `investigations.py` | 2.2.0 | Connect the app to the local workspace and review tools |
| `hopper_object.py` | 2.2.0 | Read sections, symbols and relocations in Apple Silicon object slices |
| `hopper_toolkit.py` | 2.2.0 | Choose an explainer for the selected instruction |
| `hopper_explain_memory.py` | 2.2.0 | Inspect integer loads, stores and candidate field layouts |
| `hopper_mcp.py` | 2.2.0 | Manage local workspaces and serve twelve read-only MCP tools |
| `hopper_review.py` | 2.2.0 | Review saved evidence offline |
| `hopper_explain_function.py` | 2.2.0 | Explain a function, its calls and possible return values |
| `hopper_explain_branch.py` | 2.2.0 | Explain a branch or conditional selection |
| `hopper_explain_value.py` | 2.2.0 | Trace a register before or after an instruction and recover possible text |
| `hopper_explain_call.py` | 2.2.0 | Explain a selected arm64 or arm64e call in Hopper or on the command line |
| `hopper_export_metadata.py` | 2.2.0 | Export segments, sections, strings, procedures, locals, tags, and CFG metadata from Hopper |
| `hopper_export_callgraph.py` | 2.2.0 | Export a procedure call graph with call-site and call-type metadata |
| `hopper_export_rust_analysis.py` | 2.2.0 | Export Rust-oriented function data with demangling, signatures, and call metadata |
| `hopper_apply_annotations.py` | 2.2.0 | Apply labels, comments, tags, colors, and bookmarks back into the current Hopper document |
| `enrich_hopper_exports.py` | 2.2.0 | Merge Hopper exports into enriched JSON while preserving richer call metadata |
| `docs/hopper_6_2_1_python_api.md` | n/a | Practical plus reference guide for Hopper 6.2.1 Python scripting |
| `export_graphml.py` | 2.2.0 | Convert `*.callgraph.json` into GraphML |
| `generate_mermaid.py` | 2.2.0 | Generate subsystem, hotspot, and callflow Mermaid diagrams |
| `json_to_mermaid_architecture.py` | 2.2.0 | Synthesize a higher-level Mermaid architecture diagram |
| `generate_c4_architecture.py` | 2.2.0 | Generate C4-style Mermaid and PlantUML diagrams from enriched JSON |
| `prompt_pack/` | 2.2.0 | Reusable prompts for architecture reconstruction, security triage, flow mapping, and annotation generation |
| `CHANGELOG.md` | n/a | Bundle history |
| `README.md` | n/a | This document |

## Quick start

[Install the ten standalone scripts](docs/preview-universal.md#install-the-scripts-menu) in `~/Library/Application Support/Hopper/Scripts/`. Choose **Scripts → Reload Script Folder Content** in Hopper. Keep the command-line tools and their Python modules together in the checkout.

```sh
python3 tools/install_hopper.py
```

For an existing installation, use `python3 tools/install_hopper.py --check` to find differences. Use `--upgrade` to back up and replace differing copies. Reload the folder in Hopper after installation.

### Review an investigation on macOS

On an Apple Silicon Mac with macOS 14 or later, recent Command Line Tools and Python 3.10+, build and open the optional app.

```sh
python3 tools/build_app.py
open "build/Hopper Investigations.app"
```

Choose **Create StateUniversal Example…** to explore six reports without installing scripts or MCP. The [illustrated app guide](docs/hopper_investigations.md) covers the Hopper handoff and the light and dark appearance switch.

### Explain a result

Open [StateUniversal](examples/state/README.md) as **AArch64e**. At `0x1000011f8` choose **Scripts → Explain This Call → Explain Result…**. Check how the stored fields produce 15 or 57. Choose **Compare Paths…** to see which courier and closure results go with each price. [Follow the screenshots](docs/state-universal.md#compare-the-paths).

```sh
python3 hopper_explain_call.py examples/StateUniversal 0x1000011f8 --arch arm64e --compare-paths
```

### Explain a function or branch

Open `examples/PreviewUniversal` in Hopper as **AArch64e**. Wait for background analysis. At `0x100001090` choose **Scripts → Explain This Function**. Follow the possible results `193` and `1537`. At `0x100000eb8` choose **Scripts → Explain This Branch** to compare the paths leading to the two renderers. [See the Hopper screenshots](docs/preview-universal.md#explain-this-function).

```sh
python3 hopper_explain_function.py examples/PreviewUniversal 0x100001090 --arch arm64e --out-md function.md
python3 hopper_explain_branch.py examples/PreviewUniversal 0x100000eb8 --arch arm64e --out-json branch.json
```

### Follow an indirect call

Open [DispatchUniversal](examples/dispatch/README.md) as **AArch64e** and select `0x100001504`. Choose **Scripts → Explain This Call → Follow Dispatch… → 1 → Explain Destination…**. Compare the implementation with the witness table slot for `Thumbnail`. Choose **Return to origin** to inspect `Poster`. The sample also includes a Swift class override, a closure, a C callback and a C++ virtual call.

```sh
python3 hopper_explain_call.py examples/DispatchUniversal 0x100001504 --arch arm64e --out-json call.json
```

### Explain a single call

1. Open [`examples/PreviewUniversal`](examples/PreviewUniversal) in Hopper and choose **arm64e**. Wait for background analysis to finish.
2. Choose **Navigate → Go To Address or Symbol…** and enter `0x100001090`. On **arm64**, enter `0x100000fb8`.
3. Click the `bl` instruction and choose **Scripts → Explain This Call**. Expect `renderPage:` and two candidate methods. Use **More… → Go to method…** to visit one, or save a report and a separate comment proposal. No console or export is required.

For offline analysis, run this from the repository root with Python 3.10+ and Apple Command Line Tools.

```sh
python3 hopper_explain_call.py examples/PreviewUniversal 0x100001090 --arch arm64e
```

See the [walkthrough](docs/preview-universal.md#explain-this-call) for the expected output and the [command-line reference](docs/hopper_explain_call.md#run-without-hopper) for JSON and annotation options.

### Trace an argument

Stay on the same `bl` and choose **Scripts → Explain This Value**. Enter `x2`. The page number is `3` for the direct caller in this build. Choose **Go to evidence…** to visit the instruction that supplied it. Run the menu command again and enter `strings` to find the potential `--poster` argument.

```sh
python3 hopper_explain_value.py examples/PreviewUniversal 0x100001090 x2 --arch arm64e
python3 hopper_explain_value.py examples/PreviewUniversal --strings --arch arm64e
```

### Analyze a whole image

#### 1. Export inside Hopper

Use these commands on a writable copy of the input. [Separate the two sample slices](docs/preview-universal.md#open-the-sample) to keep the outputs distinct.

| Menu command | Output beside the executable |
|---|---|
| **Scripts → Export Metadata** | `<binary>.hopper_export.json` |
| **Scripts → Export Call Graph** | `<binary>.callgraph.json` |
| **Scripts → Export Rust Analysis** (optional) | `<binary>.analysis.json` |

Let Hopper finish background analysis before exporting. If analysis is still running, the scripts log a warning and continue. Run the export again after analysis finishes to capture missing results.

#### 2. Enrich and render outside Hopper
```bash
python3 enrich_hopper_exports.py /path/to/binary.hopper_export.json /path/to/binary.callgraph.json --out-json enriched_analysis.json --out-md architecture_summary.md
python3 generate_mermaid.py enriched_analysis.json --subsystems subsystems.mmd --hotspots hotspots.mmd --callflow callflow.mmd
python3 json_to_mermaid_architecture.py enriched_analysis.json --out architecture_synthesized.mmd
python3 generate_c4_architecture.py enriched_analysis.json --mermaid-out c4_architecture.mmd --plantuml-out c4_architecture.puml
python3 export_graphml.py /path/to/binary.callgraph.json /path/to/binary.graphml
```

For a [logical graph](docs/enrich_hopper_exports.md#physical-and-logical-calls), supply `--binary /path/to/binary` during enrichment, then use `--view logical` with `generate_mermaid.py` or `export_graphml.py` and the enriched JSON. Choose `--view physical` to inspect the underlying transfers. The default commands retain the compact diagrams.

#### 3. Analyze with the prompt pack
Use the templates in `prompt_pack/` with the generated JSON, summary, Mermaid, GraphML, and optional Rust analysis artifacts.

#### 4. Write annotations back into Hopper
Choose **Scripts → Apply Annotations** in Hopper and open the proposal JSON. Review the changes in the log before confirming. For a Mach-O document, start with a fresh proposal or versioned procedure context. Older address-only files must be regenerated.

## Artifact guide

| Artifact | Produced by | Contents | Typical downstream use |
|---|---|---|---|
| `*.hopper_export.json` | `hopper_export_metadata.py` | Document info, segments, sections, strings, symbols, procedures, locals, tags, and CFG basics | Primary structural export for enrichment and prompt-driven analysis |
| `*.callgraph.json` | `hopper_export_callgraph.py` | Procedures plus procedure-to-procedure edges with call-site and call-type metadata | GraphML export, enrichment, flow mapping, hotspot triage |
| `*.analysis.json` | `hopper_export_rust_analysis.py` | Rust-oriented function metadata, demangled names, signatures, tag counts, and call metadata | Rust-heavy binaries, crate inference, framework-vs-app separation |
| `enriched_analysis.json` | `enrich_hopper_exports.py` | Merged function records with subsystem labels, degrees, caller/callee previews, and preserved call metadata | Mermaid generation, prompt pack, architecture synthesis |
| `architecture_summary.md` | `enrich_hopper_exports.py` | Human-readable subsystem distribution and ranked functions | Analyst brief, prompt context, quick triage |
| `*.mmd` / `*.puml` | Mermaid/C4 generators | Visual architecture and call-flow diagrams | Review, docs, prompt context |
| `*.graphml` | `export_graphml.py` | Call graph in GraphML | External graph tooling |

## Recommended workflow

### Inside Hopper
- Start with `hopper_export_metadata.py` and `hopper_export_callgraph.py`.
- Use `hopper_export_rust_analysis.py` when symbol quality or crate inference matters.
- Choose **Scripts → Apply Annotations** to preview a proposal. Review the log before you apply changes to the open document.

### Outside Hopper
- Treat `enriched_analysis.json` as the main handoff artifact.
- Generate Mermaid or C4 views from the enriched JSON.
- Use GraphML for external graph tools.

## Prompt pack

`prompt_pack/` is designed for copy-paste use with an LLM and the Hopper artifacts produced by this bundle.

Recommended prompt selection:
- `01_architecture_reconstruction.md`: first-pass system architecture and trust boundaries
- `02_security_hotspots.md`: likely auth, crypto, parser, storage, and network hotspots
- `03_request_flow_mapping.md`: ingress-to-effect or request-to-response flow reconstruction
- `04_app_vs_framework.md`: isolate likely application-owned logic from framework noise
- `05_c4_reconstruction.md`: narrative C4-style architecture write-up
- `06_annotation_candidates.md`: conservative JSON annotation generation for `hopper_apply_annotations.py`

## Applying annotations inside Hopper

The [annotation guide](docs/hopper_apply_annotations.md) covers labels, comments, inline comments, tags, colors and bookmarks. Versioned Mach-O proposals include the source image, relative offsets, expected bytes and previous values. The importer refuses a different slice, supports rebased documents and skips edits already present. The original executable stays unchanged.

## Documentation

Start with the [Hopper and toolkit walkthrough](docs/preview-universal.md) for both slices of [PreviewUniversal](examples/README.md). Continue with [DispatchUniversal](docs/dispatch-universal.md) for six dispatch mechanisms and [StateUniversal](docs/state-universal.md) for stored state and related results.

### Script references

| Document | Covers |
|---|---|
| [`hopper_explain_function.md`](docs/hopper_explain_function.md) | Function summaries, Swift metadata, conditional returns and proposals |
| [`hopper_explain_branch.md`](docs/hopper_explain_branch.md) | Branch decisions, condition flags and evidence |
| [`dispatch-universal.md`](docs/dispatch-universal.md) | Caller selection and native dispatch practice |
| [`hopper_explain_value.md`](docs/hopper_explain_value.md) | Register tracing, caller selection, constructed strings and analysis limits |
| [`hopper_explain_call.md`](docs/hopper_explain_call.md) | Selected call, CLI, evidence and compiled Swift example |
| [`hopper_export_metadata.md`](docs/hopper_export_metadata.md) | Structural metadata export -- segments, procedures, locals, basic blocks |
| [`hopper_export_callgraph.md`](docs/hopper_export_callgraph.md) | Call graph export with call-site and call-type metadata |
| [`hopper_export_rust_analysis.md`](docs/hopper_export_rust_analysis.md) | Rust-specific export with demangling and crate inference |
| [`hopper_apply_annotations.md`](docs/hopper_apply_annotations.md) | Annotation write-back -- labels, comments, tags, colors, bookmarks |
| [`enrich_hopper_exports.md`](docs/enrich_hopper_exports.md) | Merge and enrichment with interestingness scoring and subsystem classification |
| [`export_graphml.md`](docs/export_graphml.md) | Callgraph JSON to GraphML conversion |
| [`generate_mermaid.md`](docs/generate_mermaid.md) | Subsystem, hotspot, and callflow Mermaid diagrams |
| [`json_to_mermaid_architecture.md`](docs/json_to_mermaid_architecture.md) | High-level synthesized architecture Mermaid diagram |
| [`generate_c4_architecture.md`](docs/generate_c4_architecture.md) | C4-style Mermaid and PlantUML diagrams |
| [`_hopper_utils.md`](docs/_hopper_utils.md) | Shared utilities and standalone exporter maintenance |

### Hopper scripting reference

| Document | Covers |
|---|---|
| [`hopper_6_2_1_python_api.md`](docs/hopper_6_2_1_python_api.md) | Practical and reference guide for the Hopper 6.2.1 Python scripting API |

## Development

Run `python3 -m unittest` from the repository root. To include the MCP transport tests, use a virtual environment with `python3 -m pip install -r requirements-mcp.txt`. The portable suite uses simulated Hopper documents. On macOS, the compiled Swift, C and C++ tests require recent Apple Command Line Tools. Run `python3 -m unittest tests.test_hopper_tools tests.test_apple tests.test_value_flow tests.test_install` for the portable suite.

Each Hopper script works as a standalone file. Edit the image reader and Apple tool adapters in `_apple.py`. Edit the shared ARM64 analysis in `hopper_explain_call.py`. Edit branch analysis and shared report controls in `hopper_explain_branch.py`, function summaries in `hopper_explain_function.py`, Swift descriptors in `_swift_metadata.py` and indirect call analysis in `_dispatch.py`. Edit the canonical result readers in `_expressions.py`, `_swift_layout.py` and `_result_flow.py`. The investigation format and checks live in `_investigation.py`. Edit shared exporter helpers and call collection in `hopper_export_callgraph.py` and block bounds in `hopper_export_metadata.py`. Run `python3 tools/sync_hopper.py` to update the standalone copies. The tests check that these sections match. Keep the command-line tools together with the Python modules in the repository root.

## Notes

- Hopper's Python API differs across versions; this bundle targets the documented public segment, procedure, basic-block, and call-reference APIs.
- `rustfilt` is optional but recommended for Rust binaries.
- Diagrams use the complete call list when available. They fall back to callee previews for older files. Treat subsystem labels as estimates.
- The toolkit writes each output to a private temporary file, then replaces the destination. If the destination is a symlink, the linked file remains unchanged.
- The richer exports preserve call-site metadata, local variables, strings, tags, and basic-block relationships for downstream automation.

## License

You may use, modify and share this toolkit for noncommercial purposes under the [Hopper Reverse Toolkit Noncommercial License](LICENSE). Paid consulting and use in commercial products or services require separate permission. Hopper itself has its own license.

<p align="center">
  <a href="#top">
    <img src="docs/assets/hopper-logo.svg" width="96" alt=""><br>
    Back to top
  </a>
</p>

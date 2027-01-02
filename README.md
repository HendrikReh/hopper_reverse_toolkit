<a name="top"></a>

# ![Hopper Reverse Toolkit](docs/assets/hopper-banner.png)

[![GitHub release](https://img.shields.io/github/v/release/HendrikReh/hopper_reverse_toolkit)](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/latest)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![Hopper](https://img.shields.io/badge/Hopper-v6-orange)](https://www.hopperapp.com/)

**Hopper Reverse Toolkit** helps you answer questions about Apple Silicon binaries. Select a call, branch or memory access in [Hopper](https://www.hopperapp.com/), then follow the instructions behind each possible result. The native **Hopper Investigations** app keeps those reports, evidence and notes together across sessions.

[**Download v2.5.2**](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/tag/v2.5.2) · [**Quick start**](#quick-start) · [**Illustrated guides**](https://hendrikreh.github.io/hopper_reverse_toolkit/) · [**Ask About This with MCP**](docs/hopper_mcp.md)

<a href="docs/hopper_investigations.md">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/investigations/dark.png">
    <img src="docs/assets/investigations/light.png" alt="Hopper Investigations branches from one comparison in StateUniversal to paths A and B, each with its return pair, condition and evidence steps." width="100%">
  </picture>
</a>

**Can this function return 2 and 9 together?** In [StateUniversal](docs/state-universal.md#compare-decisions), the comparison at `0x1000014cc` sets the flags read by both conditional selects. The saved paths support **(2, 3)** and **(7, 9)**. Neither path produces **(2, 9)**. Click a numbered step to inspect its bytes and copy a citation. Click a question mark to see what a term means.

## Quick start

| Choose a download | What you get |
|---|---|
| [Mac app for Apple Silicon](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/download/v2.5.2/Hopper-Investigations-2.5.2-arm64.zip) | Native workspace and six bundled StateUniversal reports. Requires macOS 14+ and Python 3.10+. |
| [Full toolkit and examples](https://github.com/HendrikReh/hopper_reverse_toolkit/archive/refs/tags/v2.5.2.zip) | Installer with backups, command-line tools, sample binaries, Swift app source and optional MCP server. |
| [Hopper 6 menu scripts](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/download/v2.5.2/Hopper-Toolkit-2.5.2-Scripts.zip) | Eleven standalone Python files named for their [Scripts menu commands](#install-the-hopper-scripts). |
| [Relocation.o](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/download/v2.5.2/Relocation.o) | A small universal Mach-O object for comparing arm64 and arm64e relocations. |

[SHA-256 checksums](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/download/v2.5.2/SHA256SUMS.txt) cover the Mac app ZIP, menu scripts ZIP and object file.

### Review an investigation on macOS

1. Unzip **Hopper Investigations.app**, move it to `/Applications` and launch it once. The app looks for Python 3.10+ from Homebrew or python.org. The Mac app is signed with Developer ID and notarized by Apple. You can also [build it locally](docs/hopper_investigations.md#build-and-launch) with Apple Command Line Tools.
2. Choose **Create StateUniversal Example…** and save a new folder. This example works without Hopper or an MCP client.
3. Select the arm64e decision at `0x1000014cc`. In **Evidence**, inspect steps **#1–#3**. In **Compare**, choose the arm64 decision at `0x10000138c`. Both reports show the same candidate pairs at different addresses.
4. Use **Verify Binary…** with the original `examples/StateUniversal` to check the slice identity, bytes and findings. Keep analyst observations in **Notes**. **Export HTML** creates a self-contained review without those notes.

New to these reports? Hover over a question mark in the app for a short answer, click it for every term, or press ⌘? for the [built-in guide](docs/hopper_investigations.md#get-help-while-you-read).

[Explore the app walkthrough](docs/hopper_investigations.md) for search, citations, stale reports and the light and dark appearance switch.

### Install the Hopper scripts

**Scripts ZIP, first installation.** Unzip the archive and copy the eleven Python files inside `Scripts/` to `~/Library/Application Support/Hopper/Scripts/`. Create the folder if needed.

**Full toolkit, first installation or upgrade.** Extract the archive and run these commands from its folder. Before replacing any changed scripts, the installer saves copies in a backup folder under `~/Library/Application Support/Hopper/`.

```sh
python3 tools/install_hopper.py --upgrade
python3 tools/install_hopper.py --check
```

Choose **Scripts → Reload Script Folder Content** in Hopper. The [Scripts menu guide](docs/preview-universal.md#install-the-scripts-menu) shows where the files go. The eleven scripts work independently of the app and MCP.

### Ask About This

In Hopper Investigations, choose **File → New Investigation…** and register the original Mach-O. Open the same file and slice in Hopper. When background analysis finishes, select an instruction and choose **Scripts → Hopper Toolkit → More… → Ask About This…**. Select the workspace’s `manifest.json`. Hopper saves the report and opens it in the app.

To resume in a new conversation, [connect Codex or Claude Code](docs/hopper_mcp.md) and ask it to use `hrt_get_context` and `hrt_inspect` to explain the shared selection with evidence addresses. The optional local MCP server offers twelve read-only tools. **Saved-only mode makes every saved report in that workspace available to the client.** Analyst notes stay separate. Use a dedicated folder for each investigation.

### Inspect a Mach-O object

Choose **File → Import Object Files…** and open [Relocation.o](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/download/v2.5.2/Relocation.o). Search for `_add` under **Evidence**. The `BRANCH26` relocation names an undefined symbol whose final address depends on linking. Citations use offsets within the selected slice. [Inspect the symbol table and relocations](docs/hopper_investigations.md#import-object-files) or [read the C source](examples/Relocation.c).

### Explain a crash report

Choose **File → Explain Crash Report…**, select an `.ips` file or paste the report text, then select the program that crashed. The app shows which of its frames to look at first, with the instruction and bytes behind it, and keeps what macOS recorded apart from what the binary confirms. [Read a crash report in the app](docs/hopper_investigations.md#explain-a-crash-report) or [use the command line](docs/hopper_crash.md). Version 2.4.0 and older cannot open an investigation that contains a crash report.

### Audit privacy and credential imports

Run `hopper_audit_privacy_imports.py` on any Apple Silicon Mach-O executable, `.dylib`, or `.node` N-API addon (or choose **Scripts → Audit Privacy Imports** inside Hopper 6) for a read-only audit of linked privacy frameworks, code signing entitlements, categorized Keychain/fingerprinting/HID/screen-capture/anti-analysis/crypto imports, and direct ARM64 caller addresses. Add `--explain-callers` to attach bounded call-input and guarding-branch evidence.

```sh
python3 hopper_audit_privacy_imports.py /path/to/binary --arch arm64 --out-json privacy_audit.json --out-md privacy_audit.md
```

See [Audit Privacy Imports](docs/hopper_audit_privacy_imports.md) for all categories, CLI flags, and Hopper 6 usage.

## Table of contents

- [Quick start](#quick-start) · [Install scripts](#install-the-hopper-scripts) · [Ask About This](#ask-about-this)
- [Analysis examples](#analysis-examples) · [Analyze a whole image](#analyze-a-whole-image)
- [Artifact guide](#artifact-guide) · [Recommended workflow](#recommended-workflow) · [Prompt pack](#prompt-pack)
- [Applying annotations inside Hopper](#applying-annotations-inside-hopper)
- [About Hopper](#about-hopper) · [Included files and versions](#included-files-and-versions)
- [Documentation](#documentation) · [Development](#development) · [Notes](#notes) · [License](#license)

## Analysis examples

Open a sample as **AArch64e** and wait for Hopper to finish background analysis. [Hopper Toolkit](docs/hopper_toolkit.md) selects an explanation for the instruction under the cursor. Use the dedicated commands below to explore a specific question.

| Sample | Where to start | What to check |
|---|---|---|
| [PreviewUniversal](docs/preview-universal.md) | `0x100001090` | Follow `renderPage:` to two candidate methods and trace the page number. |
| [DispatchUniversal](docs/dispatch-universal.md) | `0x100001504` | Compare the Swift protocol implementations and their witness table entries. |
| [StateUniversal](docs/state-universal.md) | `0x100001314` | Inspect the inherited fee and surcharge fields with [Explain This Memory](docs/hopper_explain_memory.md). |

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
| Investigation folder | Hopper Toolkit and Hopper Investigations | Registered slices, shared selection, reports, evidence, comparisons and separate analyst notes | Resume locally or with MCP |
| `index.html` | Hopper Investigations or the workspace tools | Portable review of saved findings and evidence, excluding analyst notes | Offline review |
| `*.hopper_export.json` | `hopper_export_metadata.py` | Document info, segments, sections, strings, symbols, procedures, locals, tags, and CFG basics | Primary structural export for enrichment and prompt-driven analysis |
| `*.callgraph.json` | `hopper_export_callgraph.py` | Procedures plus procedure-to-procedure edges with call-site and call-type metadata | GraphML export, enrichment, flow mapping, hotspot triage |
| `*.analysis.json` | `hopper_export_rust_analysis.py` | Rust-oriented function metadata, demangled names, signatures, tag counts, and call metadata | Rust-heavy binaries, crate inference, framework-vs-app separation |
| `enriched_analysis.json` | `enrich_hopper_exports.py` | Merged function records with subsystem labels, degrees, caller/callee previews, and preserved call metadata | Mermaid generation, prompt pack, architecture synthesis |
| `architecture_summary.md` | `enrich_hopper_exports.py` | Human-readable subsystem distribution and ranked functions | Analyst brief, prompt context, quick triage |
| `*.mmd` / `*.puml` | Mermaid/C4 generators | Visual architecture and call-flow diagrams | Review, docs, prompt context |
| `*.graphml` | `export_graphml.py` | Call graph in GraphML | External graph tooling |

## Recommended workflow

### Inside Hopper
- For one instruction, start with **Scripts → Hopper Toolkit**. Use **Evidence…** to follow a finding or **Save Report…** to preserve it.
- For privacy, credential, capture, or anti-analysis triage on a Mach-O executable, `.dylib`, or `.node` addon, run **Scripts → Audit Privacy Imports** (or `hopper_audit_privacy_imports.py` from Terminal) to locate sensitive imports and jump directly to their ARM64 callers.
- For a whole image, start with `hopper_export_metadata.py` and `hopper_export_callgraph.py`.
- Use `hopper_export_rust_analysis.py` when symbol quality or crate inference matters.
- Choose **Scripts → Apply Annotations** to preview a proposal. Review the log before you apply changes to the open document.

### Outside Hopper
- Search and compare saved reports with [Hopper Investigations](docs/hopper_investigations.md) or [hopper_review.py](docs/hopper_review.md).
- For whole-image diagrams, combine metadata and the call graph into `enriched_analysis.json`.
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

## About Hopper

[Hopper](https://www.hopperapp.com/) provides the disassembler, decompiler, control flow graphs and scripting environment. The toolkit targets its [Hopper 6 Python API](docs/hopper_6_2_1_python_api.md). The companion app and optional read-only MCP server use the same local investigation folder.

## Included files and versions

| File | Version | Purpose |
|---|---:|---|
| `macOS/` and `tools/build_app.py` | 2.5.2 | Build the native Hopper Investigations app and run its Swift checks |
| `investigations.py` | 2.5.2 | Connect the app to the local workspace and review tools |
| `hopper_crash.py` | 2.5.2 | Match an Apple crash report to the same build and cite the instructions behind it |
| `hopper_object.py` | 2.5.2 | Read sections, symbols and relocations in Apple Silicon object slices |
| `hopper_toolkit.py` | 2.5.2 | Choose an explainer for the selected instruction |
| `hopper_explain_memory.py` | 2.5.2 | Inspect integer loads, stores and candidate field layouts |
| `hopper_mcp.py` | 2.5.2 | Manage local workspaces and serve twelve read-only MCP tools |
| `hopper_review.py` | 2.5.2 | Review saved evidence offline |
| `hopper_explain_function.py` | 2.5.2 | Explain a function, its calls and possible return values |
| `hopper_explain_branch.py` | 2.5.2 | Explain a branch or conditional selection |
| `hopper_explain_value.py` | 2.5.2 | Trace a register before or after an instruction and recover possible text |
| `hopper_explain_call.py` | 2.5.2 | Explain a selected arm64 or arm64e call in Hopper or on the command line |
| `hopper_audit_privacy_imports.py` | 2.5.2 | Audit Mach-O binaries, `.dylib`, and `.node` addons for privacy, credential, and anti-analysis imports |
| `hopper_export_metadata.py` | 2.5.2 | Export segments, sections, strings, procedures, locals, tags, and CFG metadata from Hopper |
| `hopper_export_callgraph.py` | 2.5.2 | Export a procedure call graph with call-site and call-type metadata |
| `hopper_export_rust_analysis.py` | 2.5.2 | Export Rust-oriented function data with demangling, signatures, and call metadata |
| `hopper_apply_annotations.py` | 2.5.2 | Apply labels, comments, tags, colors, and bookmarks back into the current Hopper document |
| `enrich_hopper_exports.py` | 2.5.2 | Merge Hopper exports into enriched JSON while preserving richer call metadata |
| `docs/hopper_6_2_1_python_api.md` | n/a | Practical plus reference guide for Hopper 6.2.1 Python scripting |
| `export_graphml.py` | 2.5.2 | Convert `*.callgraph.json` into GraphML |
| `generate_mermaid.py` | 2.5.2 | Generate subsystem, hotspot, and callflow Mermaid diagrams |
| `json_to_mermaid_architecture.py` | 2.5.2 | Synthesize a higher-level Mermaid architecture diagram |
| `generate_c4_architecture.py` | 2.5.2 | Generate C4-style Mermaid and PlantUML diagrams from enriched JSON |
| `prompt_pack/` | 2.5.2 | Reusable prompts for architecture reconstruction, security triage, flow mapping, and annotation generation |
| `CHANGELOG.md` | n/a | Bundle history |
| `README.md` | n/a | This document |

## Documentation

Start with the [Hopper and toolkit walkthrough](docs/preview-universal.md) for both slices of [PreviewUniversal](examples/README.md). Continue with [DispatchUniversal](docs/dispatch-universal.md) for six dispatch mechanisms and [StateUniversal](docs/state-universal.md) for stored state and related results.

### Script references

| Document | Covers |
|---|---|
| [Hopper Investigations](docs/hopper_investigations.md) | Mac app, persistent workspaces, object import, crash reports and evidence citations |
| [Explain an Apple crash report](docs/hopper_crash.md) | Command line, evidence rules, privacy and limits for `.ips` files |
| [Hopper Toolkit](docs/hopper_toolkit.md) | Automatic selection, investigation handoff and verified batches |
| [Ask About This with MCP](docs/hopper_mcp.md) | Local server, client setup, saved-only mode and twelve read-only tools |
| [Review saved investigations](docs/hopper_review.md) | Offline search, verification, comparisons and HTML export |
| [Explain This Memory](docs/hopper_explain_memory.md) | Integer loads, stores, field layouts and possible closure captures |
| [`hopper_explain_function.md`](docs/hopper_explain_function.md) | Function summaries, Swift metadata, conditional returns and proposals |
| [`hopper_explain_branch.md`](docs/hopper_explain_branch.md) | Branch decisions, condition flags and evidence |
| [`dispatch-universal.md`](docs/dispatch-universal.md) | Caller selection and native dispatch practice |
| [`hopper_explain_value.md`](docs/hopper_explain_value.md) | Register tracing, caller selection, constructed strings and analysis limits |
| [`hopper_explain_call.md`](docs/hopper_explain_call.md) | Selected call, CLI, evidence and compiled Swift example |
| [`hopper_audit_privacy_imports.md`](docs/hopper_audit_privacy_imports.md) | Privacy, credential, fingerprinting, capture, and anti-analysis import auditor (CLI & Hopper 6) |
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

Run `python3 tools/build_app.py --local` on an Apple Silicon Mac to build the app and run its native checks. Run `python3 -m unittest` from the repository root. To include the MCP transport tests, use a virtual environment with `python3 -m pip install -r requirements-mcp.txt`. The portable suite uses simulated Hopper documents. On macOS, the compiled Swift, C and C++ tests require recent Apple Command Line Tools. Run `python3 -m unittest tests.test_hopper_tools tests.test_apple tests.test_value_flow tests.test_install` for the portable suite.

Each Hopper script works as a standalone file. Edit the image reader and Apple tool adapters in `_apple.py`. Edit the shared ARM64 analysis in `hopper_explain_call.py`. Edit branch analysis and shared report controls in `hopper_explain_branch.py`, function summaries in `hopper_explain_function.py`, Swift descriptors in `_swift_metadata.py` and indirect call analysis in `_dispatch.py`. Edit the canonical result readers in `_expressions.py`, `_swift_layout.py` and `_result_flow.py`. The investigation format and checks live in `_investigation.py`. Edit the privacy/credential import auditor in `hopper_audit_privacy_imports.py`. Edit shared exporter helpers and call collection in `hopper_export_callgraph.py` and block bounds in `hopper_export_metadata.py`. Run `python3 tools/sync_hopper.py` to update the standalone copies. The tests check that these sections match. Keep the command-line tools together with the Python modules in the repository root.

## Notes

Maintained by <hendrik.reh@blacksmith-consulting.ai>.

- Hopper’s Python API differs across versions. This bundle targets the documented public segment, procedure, basic-block, and call-reference APIs.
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

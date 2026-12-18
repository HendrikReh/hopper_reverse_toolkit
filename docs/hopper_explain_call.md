# Explain This Call

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu) · [Explain This Call with PreviewUniversal](preview-universal.md#explain-this-call)

Select a call instruction in a local arm64 or arm64e Mach-O document. Run **Scripts → Explain This Call**. The script works on its own. It reads the current selection and original file and requires no metadata export, network service or model.

**Choose caller…** scopes the trace to a direct `bl` into the current function. The call dialog offers this choice when there is no unique direct caller. Enter a caller number from the prompt, or type the call site in Hopper’s address space, such as `0x100000f14`. You can switch callers using the original numbers. If no callers are listed, enter an address. [Explain This Function](hopper_explain_function.md), [Explain This Value](hopper_explain_value.md) and [Explain This Branch](hopper_explain_branch.md) accept the same inputs.

## Explain a result

Choose **Explain Result…** on the call dialog. You can also open it from [Explain This Function](hopper_explain_function.md) or after selecting an implementation in **Follow Dispatch…**. Selecting a candidate narrows the calculation on screen. The full call report retains the other alternatives. On crowded dialogs open **More…** for additional actions.

- **Show Evidence…** takes a number from the log. Follow an instruction or field record and choose **Return to origin** to restore your selection.
- **Compare Paths…** checks sibling calls in the same caller for a matching tested bit. Read each group as possible results under one condition. Calls without that shared evidence stay separate. [Compare three wrappers in DispatchUniversal](dispatch-universal.md#compare-related-results).
- **Follow Uses…** starts immediately after the call. Choose a numbered instruction, or **More…** for a longer list. This works even if the return value is unknown. To start at another instruction, use [Explain This Value](hopper_explain_value.md#follow-uses).
- **Save Investigation…** saves the full report, optional implementation and optional destination. JSON can be reopened. Markdown includes the numbered evidence for reading.
- **Save Proposal…** creates a separate JSON file with a conditional comment, the previous comment and expected instruction bytes. Review it in [Apply Annotations](hopper_apply_annotations.md). The explainer makes no edits.

### Read the calculation

The schema stays at version 1. Each call adds a `result_flow` object. An empty `alternatives` list means there was insufficient proof. Read `limitations` for the reason. A candidate is a conditional calculation. It cannot confirm dynamic dispatch.

| Field | Meaning |
|---|---|
| `alternatives[].method_result` | Integer returned by the candidate body |
| `alternatives[].value` | Result returned by the enclosing wrapper after its own arithmetic |
| `outer_result` | Optional additional caller result on a supported forwarding path |
| `condition`, `caller` | Tested bit, its producing address and value when available, and the incoming call site |
| `calculation`, `fields`, `evidence` | Arithmetic, supported field offsets and stores, and the instructions or records behind the result |
| `uses` | Ordered consumers of the returned register, independent of the alternatives |

The evaluator follows up to three nested direct calls, at most 64 instructions per supported body and 192 across the chain. It tracks 32-bit and 64-bit integer operations with wraparound and uses the instruction’s condition flags for comparisons. It stops at unsupported control flow, mutation across nested calls or an unverified load. Field names require compatible Swift metadata, an offset and a matching initialization store. Inline protocol values also require a compatible value witness table. The reader checks local storage size, stride and flags or a known imported integer witness. The supported layouts include fixed Swift `Int` fields and local superclass fields. Generic, resilient, boxed or escaping state can remain unknown. [Try StateUniversal](state-universal.md).

### Reopen an investigation

Choose **Scripts → Explain This Call → Open Investigation…**. At a busy call use **More… → Open Investigation…**. You can start on an ordinary instruction in the same document. Select a saved investigation JSON or an ordinary call report. The script checks the slice identity, original bytes and recomputed evidence. It accounts for a different load address or an extracted copy of the same slice. It refreshes names and comments from the current document. Compatible v1.10 reports can acquire new result evidence. If the check fails, choose the original slice or repeat the analysis.

From the toolkit root, use `--save-investigation` for a reopenable JSON file. `--compare-paths` adds a `comparison` list to the ordinary JSON report. Reopening takes the call and caller from the file. The result proposal and the selector or import proposal produced with `--annotations` are separate outputs.

```sh
python3 hopper_explain_call.py examples/DispatchUniversal 0x100001504 --arch arm64e \
  --compare-paths --follow-uses --out-json report.json --save-investigation dispatch.json
python3 hopper_explain_call.py examples/DispatchUniversal --arch arm64e \
  --open-investigation dispatch.json --out-md dispatch.md --result-proposal results.json
```

## Follow a dispatch

If the report contains `dispatch`, choose **Follow Dispatch…**. The numbered buttons open the first three candidates. For longer lists, use **More…** and enter a number from the Hopper log. **Candidates** takes you back to the list.

- **Why Unknown?** shows what prevented the trace from identifying a runtime target. A matching type or witness table supports a candidate. It cannot tell you which implementation ran.
- **Go to destination…** moves to the implementation. A separate entry address can point to an adapter.
- **Explain Destination…** analyzes the implementation in the same document, moves there and shows its function summary. Choose **Return to origin** to restore the call site or **Stay here** to keep inspecting the implementation.
- **Copy Summary** copies the call, limitations and any selected candidate or destination summary to the macOS clipboard. If copying fails, select the summary in the log.
- **Save Investigation…** writes a JSON file with the original `call` report, selected `candidate` and `destination` function report. Missing selections are `null`. Use a `.md` filename for a Markdown summary with the trace, dispatch and destination evidence.

When no implementation is available, you can still inspect the limitations, copy the summary and save the investigation. The original call report retains `dispatch.runtime_target` as `null` even after you examine a candidate.

### Read the dispatch report

Start with the [Swift protocol example](dispatch-universal.md#inspect-native-swift-dispatch). The existing call fields retain their meaning. The optional `dispatch` object records what the reader can infer at that call site. A report saved from **Explain This Function** embeds the same information under `calls[].dispatch`.

| Field in `dispatch` | What it tells you |
|---|---|
| `kind` | The inferred mechanism. A plain `indirect` means there is no single supported classification. [See the possible kinds](enrich_hopper_exports.md#reading-a-dispatch-site). |
| `runtime_target`, `limitations` | The runtime target remains `null`. Check the reasons for missing candidates, partial coverage and assumptions. |
| `target_register`, `authentication` | For register calls, the branch register and, when applicable, the authentication instruction, key and modifier. The script never computes or verifies a signature. |
| `protocol`, `requirement_index`, `slot_offset` | Shared table evidence when the candidates agree. The requirement index is zero-based. The offset is measured in bytes. |
| `evidence`, `candidates[].evidence` | The call instruction and the instructions or metadata records supporting each candidate. |
| `candidates[].implementation`, `entry`, `type` | The possible body, a separate adapter entry when present, and the type when recoverable. Different roles can share a body. |
| `candidates[].witness_table`, `slot_address` | A validated witness table and the address of the pointer slot, when available. Names may be missing in stripped binaries. |
| `candidates[].context`, `capture_values`, `possible_results` | For a supported closure, the context source and possible captured integers and wrapper results. The wrapper can change the closure’s return value. |

The reader follows local code, recognized forwarding branches and supported data references within one slice. A selected `--caller` can extend the dispatch trace through one more incoming call if the chosen wrapper did not supply a target. A table or conforming type elsewhere in the image is insufficient. Unsupported generic, conditional or resilient Swift layouts, nested escaping closures and secondary C++ tables can leave the list empty. Inspect **Why Unknown?** before inferring a destination.

## Inspect a selector call

A report for the [Swift fixture](https://github.com/{{ site.repository }}/blob/{{ site.release }}/tests/fixtures/Preview.swift) shows a direct call to a linker stub, an import of `_objc_msgSend`, the selector `renderPage:` and two matching methods. A selector match is a candidate. The report leaves the actual receiver unknown. A second address beside a method indicates a recognized tail branch. The caller name can remain anonymous in a stripped build.

- **Go to evidence** takes the number of an instruction from the log and moves to it in Hopper.
- **Go to method** takes the number of a candidate and navigates to its method entry.
- **Save report** writes JSON with addresses, raw bytes, caller and block context, references, import binding, selector evidence and candidates where available. Use a `.md` filename for Markdown or `--out-md` in Terminal. Hopper also logs the full explanation.
- **Save comment proposal** writes a separate review file for [the annotation importer](hopper_apply_annotations.md). The example proposes `Sends renderPage:`. The explanation script never edits the document.

## Read the call evidence

Hopper shows a short summary. Open the log for the full list of numbered methods and instructions. The `flow` section in the JSON report describes the selected instruction and the direct callers used for the trace. Existing report and proposal fields keep their v1.7 meaning.

| Field in `flow` | How to read it |
|---|---|
| `inputs` | Register values just before the instruction. Check each value’s `status`, `evidence` and any `alternatives`. |
| `callers` | Direct calls to the current function included in the trace. Use `--caller 0x100000f14` for the sample arm64e caller. |
| `receiver_origins` | Possible class allocations that reach `x0`, with the branch and supporting instructions where known. |
| `target_register` | Register used by an indirect call. A known `unsigned_origin` identifies the address before signing. |
| `return_use` | Immediate add or subtract on `x0` just after the selected call, when present. |

In PreviewUniversal the helper copies `x1` to `x2` before the call. Both contain `3` at the `bl`. The Objective-C stub then replaces `x1` with the selector. The receiver trace follows recognized class address calculations, allocation and initialization. The taken branch at `0x100000eb8` leads to ThumbnailRenderer and the fallthrough leads to PosterRenderer. The comparison helper received bytes resembling `--poster`. Verify its behavior before naming the condition.

An initializer may substitute a different object. The runtime receiver stays unknown and no possible class is inserted into the proposed comment. An indirect target stays unresolved even when the report recovers an address before pointer signing. See [Explain This Value](hopper_explain_value.md#interpret-the-evidence) for the status definitions and limits.

## Run from the Hopper Python console

Select the call instruction first. The `>>>` prompt accepts Python. Typing `run hopper_explain_call.py` there causes a `SyntaxError`. To use the installed script from that prompt, enter these lines.

```python
import runpy
from pathlib import Path

script = Path.home() / "Library/Application Support/Hopper/Scripts/Explain This Call.py"
_ = runpy.run_path(str(script), init_globals={"Document": Document})
```

Passing Hopper’s `Document` to the script makes it use the active document and cursor. The menu and console run the same workflow.

## Run without Hopper

Supply the original unslid virtual address, including the image base. Select a slice for a universal binary. Omit `--arch` for a thin binary.

```sh
python3 hopper_explain_call.py examples/PreviewUniversal 0x100001090 --arch arm64e \
  --out-json report.json --annotations proposed.json
```

Use `0x100000fb8 --arch arm64` for the other slice of [the included binary](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/README.md). Rebuilt copies can have different addresses. The CLI prints the explanation and writes only the outputs you request. An offline proposal expects an empty inline comment. Generate a proposal inside Hopper to review an existing comment. Neither mode executes the input binary.

## Reproduce the Swift case

Run these commands from the repository root with recent Apple Command Line Tools. The test compiles both targets, strips local symbols and combines them into a universal binary. It finds the call site from a separate symbol key before testing both the thin and universal files.

```sh
python3 -m unittest -v tests.test_compiled_swift
```

To keep a sample for manual inspection, build in a new temporary directory. Look up the selector stub in the unstripped copy. In the disassembly, the first column of the matching `bl` line gives the call address.

```sh
sample=$(mktemp -d)
xcrun swiftc -O -g -target arm64-apple-macosx15.0 -module-name Preview \
  tests/fixtures/Preview.swift -o "$sample/Preview"
xcrun strip -S -x -o "$sample/Stripped" "$sample/Preview"
xcrun nm -n "$sample/Preview" | grep -F '_objc_msgSend$renderPage:'
xcrun otool -tvV "$sample/Stripped"
```

Open `Stripped` in Hopper and select that call. Expect both ThumbnailRenderer and PosterRenderer. Repeat using `arm64e-apple-macosx15.0`. Verify that the first proposal is refused in the second document. Applying the same proposal twice in its original document should leave the second preview empty.

## Scope and evidence

- The reader supports little-endian 64-bit Mach-O images and 32-bit or 64-bit universal tables. It matches the mapped `__TEXT` header and load commands to one slice, requires a build UUID and hashes just that slice. A missing original file, ambiguous match or changed call instruction prevents a verified report. Multiple mapped images are outside this workflow.
- Static decoding covers aligned `bl` calls in `__TEXT,__text` and recognizes register calls including authenticated forms. Register calls keep their runtime target unresolved even when the script identifies candidates. It recognizes common `__stubs`, `__auth_stubs` and `__objc_stubs` sequences. It follows the selector load and import slot through the selected slice's fixups. It does not reconstruct arbitrary register values, runtime method replacements or cross-image receivers.
- Apple’s `xcrun dyld_info` supplies fixups and Objective-C methods. `xcrun swift-demangle` supplies readable names. Tool failures or unrecognized stubs leave partial evidence or original names. Unresolved calls, analysis in progress and incomplete stub reports do not generate proposals.
- `image.image_base` is the current document's mapped header. `preferred_base` is its original virtual address. `offset` is the call address minus the mapped header address. `file_offset` is measured from the beginning of the whole file, including the universal slice offset. Other addresses in a report use the document's coordinate system.
- The example is static. Output from a particular run or a debugger session would be separate evidence.

## Intermediate returns

**Explain Result…** preserves supported callee outputs under `result_flow.callee_results` when the wrapper result is unknown. A stored 45 at the call to invoice is distinct from a return of 45 by the caller. **Why Unknown?** identifies the stop for unresolved results. [Inspect related outputs](state-universal.md#compare-decisions).

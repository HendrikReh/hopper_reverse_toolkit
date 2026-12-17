# Explain This Function

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu) · [Try PreviewUniversal](preview-universal.md#explain-this-function) · [Compare callers](dispatch-universal.md)

Select any instruction inside an arm64 or arm64e function after Hopper finishes analysis. Choose **Scripts → Explain This Function**. The report starts at the function entry even when the cursor is on a call or its next instruction. It uses the original Mach-O file and Hopper’s mapped bytes. The sample never needs to run.

## Explain a result

Choose **Explain Result…** to inspect the call under the cursor. In a function with one call, any instruction selects it. If there are several calls and you start elsewhere, enter the number from the Hopper log. **Choose caller…** also scopes the calculation. Check the [result controls and evidence](hopper_explain_call.md#explain-a-result) or follow [the nested calculation in StateUniversal](state-universal.md#start-with-a-known-input).

## Read the report

At `0x100001090` in the arm64e PreviewUniversal image, the helper starts at `0x100001080`. It copies the incoming page from `x1` to `x2`, sends `renderPage:` and adds one to the result. The two candidate methods yield different possible values, 193 and 1537. Each calculation assumes the matching method actually executes. The receiver remains unknown.

| Field | What to check |
|---|---|
| `site`, `entry`, `entry_bytes` | Selection, containing function and its first instruction |
| `callers`, `selected_caller`, `inputs` | Direct call sites and the scope of each input in x0–x7. A value present at entry need not be used. |
| `calls`, `tails`, `branches` | [Call reports](hopper_explain_call.md), possible tail transfers and [branch conditions](hopper_explain_branch.md). The optional `argument_sources` map records tracked register copies. |
| `calls[].dispatch` | Possible implementations, table slots, authentication evidence and limitations for a [dispatch site](hopper_explain_call.md#read-the-dispatch-report) |
| `leaf` | A 64-bit arithmetic expression and its supporting instructions for a small, supported function with no calls |
| `returns`, `possibilities` | Values at supported returns and separate conditional calculations from supported direct calls, Objective-C adapters and indirect implementations. Each call retains its own `result_flow` |
| `references`, `imports` | Immediate constants, possible strings, address calculations, library bindings and Swift or Objective-C runtime calls |
| `swift` | Slice-wide type, field, protocol, conformance and possible witness table records. Inclusion alone supplies no association with this function. |
| `evidence`, `coverage`, `warnings` | Supporting bytes and reasons for a partial result. Bounded coverage can include unknown values. |

Choose **Go to evidence…** and enter a number from the Hopper log to visit a caller, call site, implementation or instruction. **Stay here** leaves the cursor there. **Return to origin** takes you back to the exact selection. **Choose caller…** accepts a caller number from the list or the mapped address of a direct `bl` to this function.

To inspect a candidate from the call site, choose **Explain This Call → Follow Dispatch… → Explain Destination…**. In [DispatchUniversal](dispatch-universal.md#inspect-native-swift-dispatch) the expression `load64(x20) × x0` describes the operations in the body. The caller supplies the meaning of the value at `x20`.

**Save report…** writes JSON by default. Give the file a `.md` extension for a readable summary and numbered evidence. **Save proposal…** is available for a bounded, single-message helper with no other calls or decisions. It suggests a selector comment and a label for an unnamed or automatically named function. A reviewed name is preserved. Use [Apply Annotations](hopper_apply_annotations.md) to review the old and new values before making any change. An offline proposal assumes blank fields, so generate a fresh proposal inside Hopper when a field already has a value.

## Run in Terminal

Use Python 3.10+ and Apple Command Line Tools from the toolkit root. Supply the original virtual address. A universal binary needs `--arch`.

```sh
python3 hopper_explain_function.py examples/PreviewUniversal 0x100001090 --arch arm64e \
  --out-json function.json --out-md function.md --annotations proposed.json
python3 hopper_explain_function.py examples/PreviewUniversal 0x100000fb8 --arch arm64
python3 hopper_explain_function.py examples/DispatchUniversal 0x10000161c --arch arm64e \
  --caller 0x10000165c
```

## Boundaries and performance

The reader requires a matching slice and uses `LC_FUNCTION_STARTS` to locate the selection. It indexes direct calls in up to 64 MiB of code and 262,144 sites. Above those limits, choose a caller explicitly. The report lists at most 128 callers and automatically traces up to eight, with the [register tracer’s path limits](hopper_explain_value.md#what-the-reader-can-follow). Each function is limited to 16 KiB, 64 decision or transfer sites and 64 reference records. Loops, missing boundaries, indirect transfers and unsupported instructions can leave partial evidence.

A batch can open `AnalysisContext(path, arch)` from `hopper_explain_function` as a context manager and call `function_report(ctx, address)` repeatedly. The context owns the file, parsed starts, direct caller index, decoded functions and import data. Each trace starts fresh. Close the context when changing builds or documents. The standalone menu scripts keep no persistent analysis cache.

Conditional calculations follow at most 16 matching methods, require the recognized argument adapter and a straight-line method body and wrapper, and use register-width arithmetic. A simple direct leaf can also contribute a return value. A different implementation, dynamic replacement, indirect caller or unmodeled memory effect may change the result. Read the instruction trail before using a summary.

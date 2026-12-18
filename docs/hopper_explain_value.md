# Explain This Value

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu) · [Explain This Call](hopper_explain_call.md)

**Choose caller…** lets you scope a trace to a direct `bl` into the selected function. Enter the caller number or the call site in Hopper’s address space. The call dialog offers this action when there is no unique direct caller. **Save report…** accepts a `.md` filename for Markdown. Use `--out-md` in Terminal. [Explain This Function](hopper_explain_function.md) connects inputs to possible results. [Explain This Branch](hopper_explain_branch.md) follows a conditional decision.

Open an arm64 or arm64e Mach-O in Hopper, wait for background analysis and select an instruction in `__TEXT,__text`. Choose **Scripts → Explain This Value**. The script reads the original executable and checks the selected instruction and traced functions against the mapped document. It never runs the executable or writes annotations.

| Enter | What you get |
|---|---|
| `x2` or `x2 before` | The incoming 64-bit register value |
| `w2` | The low 32 bits of that value |
| `x2 after` | The result including the selected instruction |
| `strings` | Possible text assembled from consecutive immediate instructions in this slice |

Choose **Go to evidence…** and enter a number from the log to jump to that instruction. For a string, the number takes you to the start of its construction. **Save report…** writes JSON. **Close** leaves the cursor in place.

## Follow uses

Enter a register and choose **Follow Uses…**. With an incoming value the search includes the selected instruction. With `x0 after` it starts at the next instruction. Choose a numbered use, then **Return to origin**. If the list is long, choose **More…** and enter a number from the log.

The trace follows copies, arithmetic, stores, comparisons, selections and possible argument or return uses for up to 64 instructions in this function. It stops at a control transfer, an unsupported instruction or the end of the tracked values. A store is evidence of a write. It does not establish a later reload through an alias. JSON includes `uses`. Add `--follow-uses` for the list in text or Markdown.

Try [the two selections in StateUniversal](state-universal.md#follow-the-comparison).

```sh
python3 hopper_explain_value.py examples/StateUniversal 0x1000014c0 x0 --arch arm64e --after --follow-uses
```

## Reproduce the page argument

Open `examples/PreviewUniversal` as AArch64e. Select the `bl` at `0x100001090` and enter `x2`. The three instructions in the report connect the caller's literal to the page argument.

| Address | Instruction | Meaning |
|---|---|---|
| `0x100000f10` | `movz w1, #3` | Set the second incoming register to 3 |
| `0x100000f14` | `bl 0x100001080` | Enter the helper with that value |
| `0x10000108c` | `mov x2, x1` | Copy the page into the first explicit message argument |

Move the cursor to `0x10000108c` and enter `x2 after` to reach the same result. [Explain This Call](hopper_explain_call.md#read-the-call-evidence) adds the Objective-C class and selector analysis.

## Run in Terminal

Run from the checkout with Python 3.10 or later. Addresses are unslid virtual addresses. Select one architecture for a universal file.

```sh
python3 hopper_explain_value.py examples/PreviewUniversal 0x100001090 x2 --arch arm64e
python3 hopper_explain_value.py examples/PreviewUniversal 0x10000108c x2 --after --arch arm64e --caller 0x100000f14 --out-json page.json
python3 hopper_explain_value.py examples/PreviewUniversal 0x100000fb8 x2 --arch arm64
python3 hopper_explain_value.py examples/PreviewUniversal --strings --arch arm64e --out-json strings.json
```

`--caller` selects the address of a direct `bl` to the containing function. The script checks the destination. Use this when different callers pass different values. In JSON, inspect `result.status`, `result.evidence`, `result.alternatives` and the caller address associated with each alternative. For the string scan, inspect `strings`.

## Interpret the evidence

| Status | Meaning |
|---|---|
| `confirmed` | An explicit value or instruction in the supported trace, scoped to the listed callers |
| `inferred` | A calculation, path decision or agreement across separate definitions |
| `candidate` | A possible interpretation such as printable text, an allocation origin or an address before pointer signing |
| `conflicting` | Supported paths supply different values |
| `unknown` | At least one relevant path is unresolved. Read the reason and any available alternatives. |

A runtime observation would require separate evidence. An address before signing cannot establish a runtime branch destination. Static caller discovery covers direct calls in the selected image. Other images and indirect callers can supply different arguments.

## What the reader can follow

The reader uses `LC_FUNCTION_STARTS` and static branch destinations. It tracks integer registers `x0` through `x30` and their `w` aliases, immediate construction, register moves, address calculations, immediate arithmetic and shifts, stack stores and reloads, and selected comparisons, branches and conditional selects. Supported memory operations include signed offsets, pre-indexed and post-indexed accesses and register pairs. Check the evidence for the base register and the order of updates. A call clears volatile values and tracked stack slots. An unsupported instruction discards tracked definitions. The reader does not emulate arbitrary memory or compute pointer authentication codes.

Tracing follows at most one incoming call boundary, eight automatically discovered call sites and 16 paths. Each function is limited to 16 KiB, each path segment to 256 instructions and the backward search to 4,096 steps. Missing boundaries, incoming loops and exceeded path budgets produce an explanation of the limit. The direct-call index covers up to 64 MiB of code and 262,144 direct calls. For larger inputs or more than eight incoming calls, choose a caller explicitly.

The optional `strings` scan handles up to 4 MiB of code and 1,024 results. It looks for consecutive `movz` or `movn` followed by `movk` writes to one register inside a function. It reports four to eight printable ASCII bytes in little-endian order. Numbers can also look like text. Check the use of the register before interpreting a candidate as a string.

## Follow across calls

Choose **Follow Uses… → Follow Across Calls…**. The extended trace checks direct calls, bounded forwarding and tail calls, immediate caller uses, and matching stack spills and reloads. A bare return or an overwrite before a read does not count as an argument use. [Check the DispatchUniversal example](dispatch-universal.md#check-the-next-call).

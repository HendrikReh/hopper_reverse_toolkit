# DispatchUniversal walkthrough

Why does a function with one direct call produce two different results? Open [DispatchUniversal](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/DispatchUniversal) in Hopper 6, select **AArch64e** and wait for background analysis. The screenshots use the bundled stripped sample. The result dialogs show v1.11.0 in Hopper 6.7.0. Earlier screenshots use Hopper 6.6.3. You can complete the exercise without running it.

[Install the eleven scripts](preview-universal.md#install-the-scripts-menu) · [Source, build and address card](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/dispatch/README.md)

[Download {{ site.release }} scripts and samples (ZIP)](https://github.com/{{ site.repository }}/archive/refs/tags/{{ site.release }}.zip){: .walkthrough-download }

[Check whether the next call uses a return value](#check-the-next-call)

## Compare callers

1. Choose **Navigate → Go To Address or Symbol…** and enter `0x10000161c`.
2. Run **Scripts → Explain This Function**. The function begins at `0x100001610`. Two callers pass different values for `x0`. Keep both alternatives.

[![Hopper lists two direct callers with conflicting x0 values of 3 and 7](assets/dispatch-universal/dispatch-callers.png){: width="544" height="144" loading="lazy" }](assets/dispatch-universal/dispatch-callers.png)

3. Choose **Choose caller…** and enter `0x10000165c`. In v1.10 you can also enter the number beside that address in the caller list. This is the address of the call instruction in the caller. The selected path passes `7`. The leaf shifts the argument left by three and the wrapper adds one, giving `7 × 8 + 1 = 57`.

[![Hopper scopes the analysis to the second caller and infers 57 at the return](assets/dispatch-universal/dispatch-selected.png){: width="544" height="128" loading="lazy" }](assets/dispatch-universal/dispatch-selected.png)

4. Repeat with `0x10000163c`. Expect `3 × 8 + 1 = 25`. Select **Go to evidence…**, follow the shift and return to the original instruction. The results describe this wrapper before its callers perform additional arithmetic.
5. On **AArch64**, select `0x1000014dc` and use `0x1000014f8` or `0x100001514` for the two callers.

## Inspect native Swift dispatch

Go to `0x100001504` on arm64e. Select the `blraa` instruction and choose **Scripts → Explain This Call**. The target comes from a register. The call passes `3` in `x0` and the next instruction adds one to the result. The important clue is the load at offset `+0x8` from the witness table, the table of implementations a type supplies for a protocol.

[![Explain This Call identifies requirement zero of DispatchDemo.Rendering and two possible implementations](assets/dispatch-universal/protocol-call.png){: width="564" height="176" loading="lazy" }](assets/dispatch-universal/protocol-call.png)

Choose **Follow Dispatch…**. The reader pairs each incoming table with the type metadata on that path and checks its conformance to `DispatchDemo.Rendering`. **Why Unknown?** explains why the runtime choice stays open. Use **Back** to return to the list.

[![Hopper offers Thumbnail and Poster as numbered choices](assets/dispatch-universal/protocol-list.png){: width="512" height="96" loading="lazy" }](assets/dispatch-universal/protocol-list.png)

Choose **1** for `Thumbnail`. Its table starts at `0x100004038`. The first pointer identifies the conformance. The next slot at `0x100004040` refers to `0x100001328`. The `auth-rebase` line records a fixup in the image. Pointer authentication is not evaluated offline.

[![The candidate detail shows the conformance, requirement, slot and authenticated rebase](assets/dispatch-universal/protocol-detail.png){: width="956" height="192" loading="lazy" }](assets/dispatch-universal/protocol-detail.png)

Choose **Explain Destination…**. Hopper moves to the function, which loads a 64-bit value through `x20` and multiplies it by `x0`. Compare that expression with `Thumbnail.render` in [Render.swift](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/dispatch/Render.swift). The source gives the method and field names. The stripped call identifies requirement zero.

[![Hopper shows the 64-bit multiply at the destination and offers Return to origin](assets/dispatch-universal/protocol-destination.png){: width="773" height="128" loading="lazy" }](assets/dispatch-universal/protocol-destination.png)

**Copy Summary** copies the current findings. Choose **Save Investigation…** and enter `thumbnail.json` for the call, selected candidate and function report or `thumbnail.md` for a readable explanation. Choose **Return to origin** to restore `0x100001504`. Run **Explain This Call → Follow Dispatch… → 2** and compare the `Poster` slot at `0x100004050` with the first one. It leads to `0x10000133c`. Neither selection changes the runtime target in the saved report.

## Compare related results

At `0x100001504` choose **Scripts → Explain This Call → Explain Result…**. Look for the stored fields in the two calculations. The thumbnail scales 3 by 64. The poster adds a margin of 12 to 3 × 512. The wrapper adds one to each. This margin explains why the poster gives **1549** here and **1537** in [PreviewUniversal](preview-universal.md#explain-the-result).

[![Hopper identifies Thumbnail.scale and Poster.margin in the two results](assets/dispatch-universal/dispatch-results.png){: width="926" height="144" loading="lazy" }](assets/dispatch-universal/dispatch-results.png)

Choose **Compare Paths…**. The class method and closure depend on bit 0 of the same call result at `0x100000f8c`. Read one group at a time. The three wrappers can give `193, 9, 5` or `1549, 16, 11`. Choosing the first protocol result and the second class result would require the same bit to be both zero and one.

[![Two consistent groups of protocol, class and closure results in Hopper](assets/dispatch-universal/dispatch-paths.png){: width="500" height="192" loading="lazy" }](assets/dispatch-universal/dispatch-paths.png)

Choose **Back** twice and **Open Investigation…**. Select the `thumbnail.json` you saved earlier. The selected candidate narrows the calculation. The full report preserves both possible implementations. **Go to destination…** lets you revisit the verified body.

## Compare four other kinds of indirect calls

Repeat **Explain This Call → Follow Dispatch…** at each address. These captures use arm64e. For the other slice use the arm64 column below.

### Swift class override

At `0x100001590`, both candidates use the method slot at offset `+0x60`. Check how `BorderRenderer` overrides `Renderer.draw`. Inspect the two implementations separately.

[![Hopper lists two implementations of the Swift class method](assets/dispatch-universal/class-call.png){: width="564" height="160" loading="lazy" }](assets/dispatch-universal/class-call.png)

### Swift closure

At `0x1000015e4`, the closure reuses the body at `0x100001310`. The context changes its meaning. The caller supplies a captured `1` or `7`. Adding the argument `3` gives `4` or `10`. The wrapper adds one more, so its possible results are `5` and `11`.

[![The closure report shows captured values and possible wrapper results](assets/dispatch-universal/closure-call.png){: width="564" height="144" loading="lazy" }](assets/dispatch-universal/closure-call.png)

### C callback

At `0x100001848`, follow the function pointer to `0x100001888`. Compare its arithmetic with `double_page` in [Callback.c](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/dispatch/Callback.c). One candidate still leaves the runtime target unknown.

[![Hopper traces the C callback through an authenticated register call](assets/dispatch-universal/callback-call.png){: width="564" height="112" loading="lazy" }](assets/dispatch-universal/callback-call.png)

Choose **Explain Result…**. The callback doubles 3 to give 6. The wrapper returns 7. A further addition at the next level gives 9. Check each return before assigning a value to a function.

[![The callback wrapper returns 7 and its outer caller returns 9](assets/dispatch-universal/callback-result.png){: width="926" height="128" loading="lazy" }](assets/dispatch-universal/callback-result.png)

### C++ virtual method

At `0x1000018b4`, inspect the first virtual method slot. The runtime type information (RTTI) identifies `Paper`. Check the method in [Virtual.cpp](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/dispatch/Virtual.cpp).

[![Hopper identifies Paper and the candidate in the first virtual method slot](assets/dispatch-universal/virtual-call.png){: width="564" height="128" loading="lazy" }](assets/dispatch-universal/virtual-call.png)

Choose **Explain Result…**. This implementation multiplies 3 by 4. The wrapper returns 13 and the outer caller returns 15. Compare the argument and adjustment with the C example above. Continue with [StateUniversal](state-universal.md) for inherited fields and closure captures.

[![The virtual method leads to a wrapper result of 13 and an outer result of 15](assets/dispatch-universal/virtual-result.png){: width="926" height="128" loading="lazy" }](assets/dispatch-universal/virtual-result.png)

### Check both slices

Each cell gives the call address followed by the candidate implementation addresses in the bundled stripped image. A different build can move them.

| Dispatch | arm64e | arm64 |
|---|---|---|
| Protocol | `0x100001504` → `0x100001328`, `0x10000133c` | `0x100001408` → `0x100001260`, `0x100001274` |
| Class | `0x100001590` → `0x100001310`, `0x100001358` | `0x100001460` → `0x100001248`, `0x100001290` |
| Closure | `0x1000015e4` → `0x100001310` | `0x1000014a8` → `0x100001248` |
| C callback | `0x100001848` → `0x100001888` | `0x1000016e8` → `0x10000171c` |
| C++ virtual | `0x1000018b4` → `0x100001910` | `0x100001734` → `0x100001778` |

Try the Objective-C call at `0x1000015b4` on arm64e, then inspect `0x10000168c`. A loop stops the backward trace at the latter site. Check the warning before interpreting partial evidence. The [extra source fixtures](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/dispatch/variants/README.md) include unsupported layouts and a third conforming type that never reaches the selected call.

## Repeat from Terminal

```sh
python3 hopper_explain_function.py examples/DispatchUniversal 0x10000161c --arch arm64e
python3 hopper_explain_function.py examples/DispatchUniversal 0x10000161c --arch arm64e --caller 0x10000165c
python3 hopper_explain_function.py examples/DispatchUniversal 0x100001504 --arch arm64e --out-json dispatch.json
python3 -c 'import json; print(json.load(open("dispatch.json"))["swift"]["conformances"])'
```

To isolate the dispatch report, run the call script from the repository root.

```sh
python3 hopper_explain_call.py examples/DispatchUniversal 0x100001504 --arch arm64e --out-json call.json
python3 -c 'import json; print(json.load(open("call.json"))["dispatch"])'
```

## Show only the witness candidates

Use **Scripts → Export Metadata** and **Scripts → Export Call Graph** for the same arm64e document. In Terminal, substitute the paths to those two exports. The `--source` value is the start of the calling function. Adjust it if you rebased the document.

```sh
python3 enrich_hopper_exports.py DispatchUniversal.hopper_export.json DispatchUniversal.callgraph.json \\
  --binary examples/DispatchUniversal --out-json enriched.json
python3 export_graphml.py enriched.json witnesses.graphml \\
  --dispatch-kind swift_protocol --source 0x1000014c0 --confidence candidate
```

Expect two candidate edges. Omit `--confidence candidate` to see the unresolved alternative as well. In our Hopper 6.6.3 exports each slice contained 81 grouped sites. Matching the basic blocks to the binary recovered five extra register calls in `discovered_calls`. The [logical graph](enrich_hopper_exports.md#reading-a-dispatch-site) has 83 edges after following stubs and expanding alternatives. The original 81 sites still determine function degrees.

Return to [PreviewUniversal](preview-universal.md#explain-this-function) to compare a selector-based call with two possible method bodies.

## Check the next call

In the arm64e slice select `0x100001174`. Choose **Explain This Call → Explain Result… → Follow Uses…**. The first store consumes x0. The next call might also consume it.

[![Local uses include a possible argument](assets/dispatch-universal/dispatch-uses.png){: width="644" height="96" loading="lazy" }](assets/dispatch-universal/dispatch-uses.png)

Choose **Follow Across Calls…**. The next function sets w0 to 7 before reading it, so only the store remains. Choose **1** to visit the store and **Return to origin** to go back.

[![Only the store survives the callee check](assets/dispatch-universal/dispatch-across.png){: width="500" height="80" loading="lazy" }](assets/dispatch-universal/dispatch-across.png)

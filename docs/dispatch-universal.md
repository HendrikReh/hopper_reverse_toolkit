# DispatchUniversal walkthrough

Why does a function with one direct call produce two different results? Open [DispatchUniversal](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/DispatchUniversal) in Hopper 6, select **AArch64e** and wait for background analysis. These screenshots use the bundled stripped sample in Hopper 6.6.3. You can complete the exercise without running it.

[Install the eight scripts](preview-universal.md#install-the-scripts-menu) · [Source, build and address card](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/dispatch/README.md)

[Download {{ site.release }} scripts and samples (ZIP)](https://github.com/{{ site.repository }}/archive/refs/tags/{{ site.release }}.zip){: .walkthrough-download }

## Compare callers

1. Choose **Navigate → Go To Address or Symbol…** and enter `0x10000161c`.
2. Run **Scripts → Explain This Function**. The function begins at `0x100001610`. Two callers pass different values for `x0`. Keep both alternatives.

[![Hopper lists two direct callers with conflicting x0 values of 3 and 7](assets/dispatch-universal/dispatch-callers.png){: width="544" height="144" loading="lazy" }](assets/dispatch-universal/dispatch-callers.png)

3. Choose **Choose caller…** and enter `0x10000165c`. This is the address of the call instruction in the caller. The selected path passes `7`. The leaf shifts the argument left by three and the wrapper adds one, giving `7 × 8 + 1 = 57`.

[![Hopper scopes the analysis to the second caller and infers 57 at the return](assets/dispatch-universal/dispatch-selected.png){: width="544" height="128" loading="lazy" }](assets/dispatch-universal/dispatch-selected.png)

4. Repeat with `0x10000163c`. Expect `3 × 8 + 1 = 25`. Select **Go to evidence…**, follow the shift and return to the original instruction. The results describe this wrapper before its callers perform additional arithmetic.
5. On **AArch64**, select `0x1000014dc` and use `0x1000014f8` or `0x100001514` for the two callers.

## Inspect native Swift dispatch

At `0x100001504` on arm64e or `0x100001408` on arm64, choose **Explain This Call**. Inspect the indirect target register. Then run **Explain This Function** and save a JSON report. Find `swift.protocols` and `swift.conformances`. The image contains seven nominal types and a native protocol named `DispatchDemo.Rendering`. Both `Thumbnail` and `Poster` conform. The witness table addresses are candidates. The metadata describes the image and does not prove which implementation ran at the selected instruction.

Try the Swift class, Objective-C, closure, C callback and C++ virtual call on the [address card](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/dispatch/README.md). At `0x10000168c` on arm64e, a loop stops the backward trace. Check the warning before interpreting any partial result.

## Repeat from Terminal

```sh
python3 hopper_explain_function.py examples/DispatchUniversal 0x10000161c --arch arm64e
python3 hopper_explain_function.py examples/DispatchUniversal 0x10000161c --arch arm64e --caller 0x10000165c
python3 hopper_explain_function.py examples/DispatchUniversal 0x100001504 --arch arm64e --out-json dispatch.json
python3 -c 'import json; print(json.load(open("dispatch.json"))["swift"]["conformances"])'
```

Return to [PreviewUniversal](preview-universal.md#explain-this-function) to compare a selector-based call with two possible method bodies.

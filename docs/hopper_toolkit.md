---
title: Hopper Toolkit
---

[Download {{ site.release }} scripts and samples (ZIP)](https://github.com/{{ site.repository }}/archive/refs/tags/{{ site.release }}.zip){: .walkthrough-download }

Start with the selected instruction and switch views without leaving it. **Hopper Toolkit** is one of the eleven menu entries. The ten dedicated scripts still work independently.

## Install and try it

Use Python 3.10 or later for Terminal commands. From the checkout, run the installer. To update an earlier installation, use `--check` to see which files differ and `--upgrade` to back up and replace those copies.

```sh
python3 tools/install_hopper.py
python3 tools/install_hopper.py --check
```

Choose **Scripts → Reload Script Folder Content**. Open `examples/StateUniversal` as AArch64e and wait for background analysis. Choose **Navigate → Go To Address or Symbol…** and enter `0x1000014cc`. Select **Scripts → Hopper Toolkit**.

[![The toolkit recognizes a comparison and shows both possible return pairs](assets/state-universal/toolkit-entry.png){: width="860" height="176" loading="lazy" }](assets/state-universal/toolkit-entry.png)

The signed comparison controls two conditional selections. The first path returns 2 and 3. The second returns 7 and 9. **Explain Decision…** opens the input and effect lists. **Evidence…** lets you select a numbered instruction in the log. **Save Report…** writes JSON for [offline review](hopper_review.md).

Choose **Change View… → Register…** to inspect a register before the instruction. Choose **Function** to inspect the enclosing function or **Automatic** to restore the initial view.

[![The same selection can show a function or an incoming register](assets/state-universal/toolkit-change.png){: width="500" height="64" loading="lazy" }](assets/state-universal/toolkit-change.png)

## Automatic selection

| Selected instruction | Initial view | Try on arm64e |
|---|---|---|
| Direct or supported indirect call | Call, result and dispatch when available | StateUniversal `0x100000f58` |
| Comparison, conditional branch or selection | Decision, inputs and effects | StateUniversal `0x1000014cc` |
| Supported integer load or store | [Memory, fields and offsets](hopper_explain_memory.md) | StateUniversal `0x100001314` |
| Other code or flags without a supported consumer | Function summary | StateUniversal `0x10000117c` |

**More… → [Ask About This…](hopper_mcp.md)** shares only the selected report with a local workspace. If [Hopper Investigations](hopper_investigations.md) is available, the app opens that report. Launch the app once to register it with macOS. Use **Change View… → Authentication** on a signed call, or go to `0x1000013e8` to open the signing view automatically.

**More…** offers caller selection, an explanation of unresolved inputs and the option to reopen a saved **call** investigation. The original slice and supporting evidence must match. These views inspect the original file and leave annotations untouched.

## Collect and verify several sites

Analyze one site with the standalone script. Use the review tool in the checkout to collect up to 128 distinct addresses from one slice. Choose an output directory that does not exist. The batch command stages the JSON files, rechecks them against the image, builds the HTML and then publishes the directory.

```sh
python3 hopper_toolkit.py examples/StateUniversal 0x1000014cc --arch arm64e
python3 hopper_review.py batch examples/StateUniversal 0x1000014cc 0x100001314 0x100000f58 --arch arm64e --out quote-review
python3 hopper_review.py search quote-review --address 0x1000014d0
python3 hopper_review.py verify examples/StateUniversal quote-review
```

Open `quote-review/index.html` in your browser. Filter for `surcharge`, expand the evidence and compare the load with the initialization site in Hopper. Reproducibility does not establish a runtime target. Check the warnings for calls, unknown aliases and unsupported inputs.

## Three sample exercises

Use the arm64e slices. These screenshots show the dedicated views in v1.12. The two screenshots above show Hopper Toolkit v2.0.

### PreviewUniversal

At `0x100000eb8`, inspect the tested bit. Both destinations are visible. The runtime input can remain unknown.

[![Bit test and destinations in PreviewUniversal](assets/preview-universal/preview-decision.png){: width="926" height="112" loading="lazy" }](assets/preview-universal/preview-decision.png)

### DispatchUniversal

At `0x100001174`, open **Explain Result… → Follow Uses…**. The store consumes the return. The following call is a possible use.

[![Local scan before checking the next function](assets/dispatch-universal/dispatch-uses.png){: width="644" height="96" loading="lazy" }](assets/dispatch-universal/dispatch-uses.png)

Choose **Follow Across Calls…**. The next function overwrites the argument before reading it.

[![Checking the callee leaves one store](assets/dispatch-universal/dispatch-across.png){: width="500" height="80" loading="lazy" }](assets/dispatch-universal/dispatch-across.png)

### StateUniversal

Choose **Explain Decision…** at `0x1000014cc` to see the two correlated registers.

[![Both registers use the same condition](assets/state-universal/state-decision.png){: width="926" height="160" loading="lazy" }](assets/state-universal/state-decision.png)

Move to `0x100001464`. Two independent inputs produce four totals. Consult the sample source to associate the flag names with the bit producers.

[![Four alternatives for two independent flags](assets/state-universal/state-discount.png){: width="926" height="176" loading="lazy" }](assets/state-universal/state-discount.png)

At `0x100001314`, choose **Explore Memory…**. The load at offset 16 uses the inherited fee. Offset 24 carries the surcharge. Compare the anonymous C offsets at `0x1000016d4`.

[![Fee and surcharge in the selected object](assets/state-universal/state-layout.png){: width="746" height="128" loading="lazy" }](assets/state-universal/state-layout.png)

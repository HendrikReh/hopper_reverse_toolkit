---
title: PreviewUniversal walkthrough
description: Follow a Swift call through Hopper on arm64 and arm64e, compare two possible renderers and apply reviewed annotations with the Hopper Reverse Toolkit.
---
{% assign source = 'https://github.com/' | append: site.repository | append: '/blob/' | append: site.release %}
How can the same call site reach two different page renderers? Use Hopper to follow the call, then use Hopper Reverse Toolkit {{ site.release }} to record the evidence, draw a graph and put a reviewed explanation back in the disassembly.

[Download {{ site.release }} scripts and sample (ZIP)](https://github.com/{{ site.repository }}/archive/refs/tags/{{ site.release }}.zip){: .walkthrough-download }

Extract the archive and open its folder in Terminal. It contains the matching toolkit, the Swift source and the exact binary used for the addresses below.

**Already installed?** Open [`examples/PreviewUniversal`]({{ source }}/examples/PreviewUniversal) in Hopper, select **AArch64e** in the FAT archive picker, click **Next** and confirm the Mach-O settings. Wait for **Background analysis ended** in the log, then choose **Navigate → Go To Address or Symbol…**. Enter `0x100001090`. Click the `bl` line and choose **Scripts → Explain This Call**. Look for `Sends renderPage:` and two matching methods. On **arm64**, use `0x100000fb8`. [Read the result](#explain-this-call) or start the full walkthrough below.

| Part | What you will do |
|---|---|
| [Install](#install-the-scripts-menu) · [Open the sample](#open-the-sample) | Set up the menu and make separate workspaces for both slices |
| [Explain This Function](#explain-this-function) · [Explain This Branch](#explain-this-branch) | Trace each possible return and follow the decision that selects a renderer |
| [Explore Hopper](#explore-hopper) · [Explain This Call](#explain-this-call) | Read assembly, follow references, compare the two dispatch stubs and save evidence |
| [Explain the result](#explain-the-result) | Compare wrapper results, follow a use and reopen an investigation |
| [Follow the decision](#follow-the-decision) · [Explain This Value](#trace-a-register-in-v18) · [Check the result](#check-the-result) | Recover a hidden argument, use the graph and decompiler, then compare predictions with the program |
| [Export](#export-from-hopper) · [Analyze in Terminal](#analyze-in-terminal) · [Read the diagrams](#read-the-diagrams) | Turn Hopper data into JSON, Markdown, Mermaid, PlantUML and GraphML |
| [Use the prompt pack](#use-the-prompt-pack) · [Apply annotations](#apply-annotations) | Review conclusions and add all six kinds of annotation |
| [Hopper workbench](#hopper-workbench) · [Troubleshooting](#troubleshooting) | Try editing, types, debugging, native exports and integrations, or recover from a failed step |

The result dialogs show **Hopper Disassembler 6.7.0 on macOS** and toolkit v1.11.0. Earlier screenshots use Hopper 6.6.3 with the bundled PreviewUniversal sample. The Follow Dispatch dialogs show v1.10.0. Earlier captures show v1.7.0 through v1.9.0. Other builds can label controls differently. The sample is a small Swift program with two stripped Mach-O images. Each CPU-specific image is called a *slice*. The screenshots use both the checked-in universal file and copies of its individual slices. You can complete the static analysis without running the executable. [Source, checksum and rebuild instructions]({{ source }}/examples/README.md) are included. Save the source for the end if you want to solve the puzzle first.

[Start with the unified Hopper Toolkit menu](hopper_toolkit.md) · [Inspect a runtime choice](#inspect-a-runtime-choice)

## Install the Scripts menu

In Terminal, open the repository root and run the installer. To check for missing or changed scripts without writing, add `--check`. On an existing installation, review any differences and run `python3 tools/install_hopper.py --upgrade` to back up and replace the old copies. The installer prints the backup folder beside Scripts.

```sh
python3 tools/install_hopper.py
```

**After copying**, choose **Scripts → Reload Script Folder Content** in Hopper. Reopen **Scripts** and verify all eleven entries.

| Menu item | Source file |
|---|---|
| Hopper Toolkit | `hopper_toolkit.py` |
| Explain This Memory | `hopper_explain_memory.py` |
| Explain This Function | `hopper_explain_function.py` |
| Explain This Branch | `hopper_explain_branch.py` |
| Explain This Call | `hopper_explain_call.py` |
| Explain This Value | `hopper_explain_value.py` |
| Audit Privacy Imports | `hopper_audit_privacy_imports.py` |
| Apply Annotations | `hopper_apply_annotations.py` |
| Export Metadata | `hopper_export_metadata.py` |
| Export Call Graph | `hopper_export_callgraph.py` |
| Export Rust Analysis | `hopper_export_rust_analysis.py` |

The earlier menu screenshot below predates Explain This Memory, Hopper Toolkit and Audit Privacy Imports. Look for all three additional entries after installing {{ site.release }}.

[![Hopper Scripts menu with Reload Script Folder Content, Apply Annotations, four explainers and all three exporters](assets/preview-universal/scripts-menu.png){: width="282" height="405" loading="lazy" }](assets/preview-universal/scripts-menu.png)

**Finder installation.** Choose **Go → Go to Folder…**, enter `~/Library/Application Support/Hopper/Scripts/` and copy the eleven files above. Rename each to its menu name with the `.py` extension. Check that Finder hasn't added a `.txt` extension. Reload the folder in Hopper.

Keep the remaining Python files together in the checkout for Terminal use. Each menu script runs on its own. Git pulls leave installed copies unchanged. To uninstall, move the eleven installed files out of the folder and reload.

**Seeing `>>>` or a SyntaxError?** That prompt takes Python expressions. `run hopper_explain_call.py` is invalid Python. Return to the disassembly and click **Scripts → Explain This Call**. If the item says `hopper_explain_call`, rename the installed file to `Explain This Call.py` and reload. The [Python console alternative](hopper_explain_call.md#run-from-the-hopper-python-console) is optional.

## Open the sample

### Choose an architecture

Open [`PreviewUniversal`]({{ source }}/examples/PreviewUniversal) with **File → Open…**. In the **FAT archive** picker, choose **AArch64e** for the main example or **AArch64** for the comparison. Click **Next**. The toolkit calls these slices `arm64e` and `arm64`.

[![Hopper FAT archive chooser with AArch64e selected below AArch64](assets/preview-universal/choose-architecture.png){: width="600" height="432" loading="lazy" }](assets/preview-universal/choose-architecture.png)

Keep **Start automatic analysis**, **Parse Objective-C sections** and **Parse Swift sections** enabled in the Mach-O loader. Click **OK**. Both slices use the **Mach-O AArch64** loader.

[![Mach-O AArch64 loader with automatic analysis, Objective-C, Swift, exceptions and lazy binding resolution checked](assets/preview-universal/mach-o-options.png){: width="600" height="327" loading="lazy" }](assets/preview-universal/mach-o-options.png)

For a quick first report, [jump to the call](#select-the-call) in this document. For the full walkthrough, use the separate copies below so you can keep both sets of exports. Opening a thin copy skips the FAT archive picker.

### Prepare separate copies

For the full walkthrough, use Terminal in the repository root. Use the same tab throughout so `$lab` keeps its value. Use Python 3.10 or later for the command-line tools. Apple Command Line Tools supply `lipo`, `dyld_info` for import bindings and Objective-C methods, and `swift-demangle` for readable Swift names. If the Apple tools are missing, install them with `xcode-select --install`.

```sh
python3 --version
xcrun --find dyld_info
xcrun --find swift-demangle
xcrun lipo -info examples/PreviewUniversal
xcrun dwarfdump --uuid examples/PreviewUniversal
lab=$(mktemp -d "$HOME/PreviewLab.XXXXXX")
for arch in arm64e arm64; do
  mkdir "$lab/$arch"
  xcrun lipo examples/PreviewUniversal -thin "$arch" -output "$lab/$arch/Preview"
  printf '%s\n' "$lab/$arch/Preview"
done
```

A universal file is convenient for trying a single call. The exporters write beside the **executable** and reuse the same names on each run. These two thin copies keep the outputs separate and the checkout clean.

1. Choose **File → Open…**, press **⇧⌘G**, paste the printed path ending in `/arm64e/Preview` and open it as Mach-O AArch64. Use the path Terminal printed, including the expanded lab directory. Keep the default load address.
2. If the log is hidden, choose **Window → Toggle Log Panel**. Hopper creates procedures, disassembles code and analyzes data flow. Wait for **Background analysis ended**. Save the analysis with **File → Save As…** as `arm64e/Preview.hop` if your license allows it. The [demo has time, saving, export and debugger limits](https://www.hopperapp.com/download).
3. Repeat with `/arm64/Preview` in its own folder. Start each exercise in the **arm64e** document unless indicated. Keep both original files in place. Leave names, annotations and bytes unchanged until you have exported the initial state.

[![Hopper log showing passes 7 to 11, Last pass done and Background analysis ended in 7ms](assets/preview-universal/analysis-complete.png){: width="422" height="161" loading="lazy" }](assets/preview-universal/analysis-complete.png)

### Address card

All addresses below use the original base `0x100000000` and the checked-in build. Recompiling the Swift can move the code. The same address in two slices can hold unrelated instructions.

| Landmark | arm64e | arm64 |
|---|---|---|
| UUID | `A5E34C52-8526-3395-B614-EBA7F6ED9C58` | `C5AE8510-2744-3C18-8DBA-47589E94DF71` |
| Entry `_main` | `0x100000e78` | `0x100000dd8` |
| Call from main to helper | `0x100000f14` | `0x100000e70` |
| Helper entry | `0x100001080` | `0x100000fac` |
| **Call to explain** | **`0x100001090`** | **`0x100000fb8`** |
| Bytes in file order | `cc 00 00 94` | `ba 00 00 94` |
| Offset in thin file | `0x1090` | `0xfb8` |
| Offset in universal file | `0x15090` | `0x4fb8` |
| Direct target in `__objc_stubs` | `0x1000013c0` | `0x1000012a0` |
| Selector string | `0x1000014d1` | `0x1000013b1` |
| Thumbnail method → Swift body | `0x1000010c8` → `0x100001198` | `0x100000fec` → `0x1000010b0` |
| Poster method → Swift body | `0x1000010d4` → `0x100001230` | `0x100000ff8` → `0x100001144` |

## Explore Hopper

Use these exercises to get oriented. [Hopper's illustrated tutorial](https://www.hopperapp.com/tutorial.html) shows the panels, navigation and display modes.

### Find the entry point

Choose **Window → Toggle Symbols Panel** if the sidebar is hidden. In the **@** tab, filter for `main`. Double-click `_main` and switch to assembly in the toolbar. Compare the address with the card. Use **Navigate → Show Segment List…** and **Show Section List…**. `__TEXT,__text` holds the program code, `__TEXT,__objc_stubs` holds dispatch helpers and `__DATA,__objc_selrefs` holds pointers to selector names. The import slot lives in `__DATA_CONST`. Use **Previous Section** and **Next Section** to explore the layout.

[![Hopper symbol search for main with _main at 0x100000e78 selected at the start of the __text section](assets/preview-universal/main-symbol.png){: width="893" height="277" loading="lazy" }](assets/preview-universal/main-symbol.png)

### Follow a string

Switch to the quotation-mark tab in the sidebar. Filter for `renderPage` and double-click `renderPage:`. The colon is part of the Objective-C name. The other two matches are strings printed by the Swift implementations.

[![Three renderPage matches in Strings with renderPage: highlighted in __objc_methname at 0x1000014d1](assets/preview-universal/selector-string.png){: width="868" height="329" loading="lazy" }](assets/preview-universal/selector-string.png)

Use **Navigate → References To Highlighted Word…** or the inspector to follow the incoming reference via `0x100008148`. On arm64e, the stub loads that selector at `0x1000013c4`. Use **References From Highlighted Word…**, **Previous XREF** and **Next XREF** to trace the opposite direction and cycle through uses. If Hopper hasn't created a reference, jump to the listed address directly.

### Follow the caller

With **Navigate → Go To Address or Symbol…**, enter `0x100000f14`. Follow the `bl` operand by double-clicking its address. Use **Go To Top of Procedure** and **Show Places Calling This Procedure…** at the destination. Return with **Go Back**. Use **Find → Find…** to search the listing and the sidebar filter to search named locations. The **Navigate → Command Palette** can locate commands by name.

Look one row above the selected `bl`. The caller loads page 3 into `w1` before calling `sub_100001080`.

[![mov w1, #0x3 followed by the selected bl to sub_100001080 at 0x100000f14](assets/preview-universal/call-from-main.png){: width="459" height="68" loading="lazy" }](assets/preview-universal/call-from-main.png)

### Select the call

Choose **Navigate → Go To Address or Symbol…** again. Select **Address**, enter `0x100001090` for arm64e or `0x100000fb8` for arm64, then click **Go**.

[![Hopper Goto dialog with Address selected and 0x100001090 entered](assets/preview-universal/go-to-call.png){: width="480" height="100" loading="lazy" }](assets/preview-universal/go-to-call.png)

Use **Edit → Copy Current Address**. Choose **Window → Show Hexadecimal Editor**, select the four instruction bytes and try **Edit → Copy Hex String of Selected Bytes**. On arm64e expect `cc000094`. In the thin arm64e file, **Navigate → Go To File Offset…** with `0x1090` leads to those bytes. The selection begins at the first byte on row `1090`.

[![Hopper Hex view with CC 00 00 94 selected on row 1090 of the arm64e slice](assets/preview-universal/instruction-bytes.png){: width="478" height="170" loading="lazy" }](assets/preview-universal/instruction-bytes.png)

Return to assembly. Select the `bl` between `mov x2, x1` and `add x0, x0, #0x1`. Hopper labels the destination `auth_sel_renderPage:` on arm64e. Click the image to see the full window.

[![The selected bl at 0x100001090 in sub_100001080, with the argument move above it and addition below](assets/preview-universal/selected-call.png){: width="929" height="235" loading="lazy" }](assets/preview-universal/assembly-window.png)

The **virtual address** is what the CPU sees at this mapping. The **image offset** is the address minus the mapped header. The **file offset** counts from the beginning of the file. Here the code sits in a segment with file offset zero. In the universal file the arm64e slice starts at `0x14000`, so its call occupies `0x14000 + 0x1090 = 0x15090`. Other segments can have different mappings.

## Explain This Function

Keep the arm64e call at `0x100001090` selected and choose **Scripts → Explain This Function**. The report starts at `0x100001080`. The caller passes `3` in `x1` and the helper moves it into `x2` before sending `renderPage:`. The two method bodies shift by six and nine bits. The helper adds one. These calculations are conditional on the method chosen at runtime.

[![Hopper shows the arm64e function with both possible calculations, 193 and 1537](assets/preview-universal/function-arm64e.png){: width="678" height="176" loading="lazy" }](assets/preview-universal/function-arm64e.png)

Choose **Save report…**. Save `function.md` for a readable trace or `function.json` for structured evidence. Reopen the command and use **Go to evidence…** with the number beside a candidate body in the log. Follow its shift and return. **Save proposal…** prepares a separate label and comment to review. Leave the database unchanged for the later annotation exercise.

Switch to the arm64 copy and run the same command at `0x100000fb8`. The entry and caller have moved, while the two calculations agree.

[![Hopper shows the arm64 function starting at 0x100000fac with both return candidates](assets/preview-universal/function-arm64.png){: width="678" height="176" loading="lazy" }](assets/preview-universal/function-arm64.png)

Return to arm64e at `0x100001090`. See the [function reference](hopper_explain_function.md) for trace limits and [DispatchUniversal](dispatch-universal.md) for an example with conflicting callers.

## Explain This Call

[Select the call](#select-the-call) · [Save the evidence](#keep-the-evidence) · [Visit a method](#visit-a-candidate-method) · [Compare slices](#compare-the-two-slices) · [Apply the comment](#review-the-call-comment)

Run **Scripts → Explain This Call** on the highlighted `bl`. No export or AI service is required. Check the architecture and address on the first line. The report identifies the selector and leaves the runtime receiver unknown.

[![Explain This Call on arm64e with the direct target, authenticated import, renderPage: selector, two receiver candidates, the page argument and the return instruction](assets/preview-universal/arm64e-report.png){: width="953" height="208" loading="lazy" }](assets/preview-universal/arm64e-report.png)

<details markdown="1">
<summary>Read the arm64e summary as text</summary>

```text
arm64e  0x100001090  bl → 0x1000013c0
__objc_stubs  braa x16, x17 via 0x100004068
_objc_msgSend (auth-bind)  ·  x1 ← renderPage:
Sends renderPage: via 0x100008148. Receiver unknown.
x2  3 [confirmed]  (direct callers)
After return  0x100001094  add x0, x0, #1
Go to method… and Go to evidence… use the numbers in the log.
  x0  possible receiver origins
    Preview.ThumbnailRenderer [candidate] via tbz w20, #0 at 0x100000eb8 (taken) · possible helper input '--poster'
    Preview.PosterRenderer [candidate] via tbz w20, #0 at 0x100000eb8 (fallthrough) · possible helper input '--poster'
```

</details>

Look for `x2  3`, the branch at `0x100000eb8` and the addition at `0x100001094`. Choose **Go to evidence…** and enter the number beside `0x100000f10` in the log. This takes you to the instruction that supplies the page number. Use **Navigate → Go Back** to return to the call.

To check the direct target, close the report and jump to `0x1000013c0`. The final `braa x16, x17` is the branch shown in the report. Use **Navigate → Go Back** to return to the original `bl` before running the script again.

[![Stub auth_sel_renderPage: loading x1 and branching through braa x16, x17 at 0x1000013d4](assets/preview-universal/selector-stub.png){: width="485" height="126" loading="lazy" }](assets/preview-universal/selector-stub.png)

The `bl` has one fixed destination. That stub loads a selector into `x1` and transfers control to the Objective-C runtime. The receiver in `x0` determines which implementation runs. The dashed edges below mark possibilities. Each method entry adapts the arguments and branches to its Swift implementation.

![The call passes from main through the preview helper and renderPage: stub to objc_msgSend, then to either ThumbnailRenderer or PosterRenderer.](assets/preview-dispatch.svg){: width="580" height="386" }

<details markdown="1">
<summary>View the Mermaid source</summary>

```mermaid
flowchart LR
  M["_main"] --> H["preview helper"]
  H --> S["renderPage: stub"]
  S --> D["_objc_msgSend"]
  D -.-> T["Thumbnail method"]
  D -.-> P["Poster method"]
  T --> A["Swift body ×64"]
  P --> B["Swift body ×512"]
```

</details>

### Keep the evidence

In v1.11, choose **More…** for **Save report…**, **Save comment proposal…** and **Go to method…** at this call. Reopen the command at the same instruction after saving a report. **Close** leaves the full report in Hopper's log. For each save, check **Where** and select the correct slice folder. Hopper may initially show its parent directory.

**Save report…** writes `call.json`. Find `hopper.caller`, `hopper.block`, `hopper.call_references`, `stub`, `import`, `selector` and `candidates`. The `receiver` field is `null`. Check `flow.inputs.x2`, `flow.receiver_origins` and `flow.return_use` against the summary.

[![Hopper Save JSON dialog with call.json as the filename and arm64e as the destination](assets/preview-universal/save-report.png){: width="370" height="204" loading="lazy" }](assets/preview-universal/save-report.png)

**Save comment proposal…** writes a separate `proposal.json`. Open it in a text editor. It proposes `Sends renderPage:` and leaves the document untouched. Keep this file for [Apply Annotations](#apply-annotations).

[![Hopper Save JSON dialog with proposal.json in the same arm64e folder](assets/preview-universal/save-proposal.png){: width="370" height="204" loading="lazy" }](assets/preview-universal/save-proposal.png)

### Visit a candidate method

At `0x100001090` choose **Scripts → Explain This Call** again. The call reaches the Objective-C stub. The two possible origins for `x0` explain why a selector alone leaves the receiver unknown.

[![Hopper shows two possible receiver origins and the Follow Dispatch button](assets/preview-universal/preview-dispatch.png){: width="1142" height="208" loading="lazy" }](assets/preview-universal/preview-dispatch.png)

Choose **Follow Dispatch…**. The two numbered choices show the implementation addresses. Use **Why Unknown?** to see what the trace leaves open.

[![Hopper lists the ThumbnailRenderer and PosterRenderer implementations](assets/preview-universal/preview-choices.png){: width="512" height="96" loading="lazy" }](assets/preview-universal/preview-choices.png)

Choose **2** for PosterRenderer. The entry at `0x1000010d4` adapts the arguments and transfers to `0x100001230`. Choose **Explain Destination…** to examine that body. Use **Save Investigation…** to preserve the call, selection and destination together, then **Return to origin** to restore `0x100001090`. You can [try the same workflow with a Swift protocol](dispatch-universal.md#inspect-native-swift-dispatch).

To inspect the adapter itself, run **Explain This Call** at the original call again. Choose **More… → Go to method…** and enter the number beside PosterRenderer in the full method list in Hopper’s log, here `2`. Click **OK**.

[![Hopper asks for the method number from the report with 2 entered](assets/preview-universal/method-number.png){: width="480" height="157" loading="lazy" }](assets/preview-universal/method-number.png)

Hopper selects the method entry at `0x1000010d4`. Look one instruction down. Double-click `sub_100001230` on the `b` line to reach the Swift implementation. Return to the original call and try method 1. Its branch leads to `0x100001198`.

[![ThumbnailRenderer and PosterRenderer entries each move x2 to x0, then branch to different Swift bodies](assets/preview-universal/method-entries.png){: width="514" height="290" loading="lazy" }](assets/preview-universal/method-entries.png)

### Explain the result

Go to `0x100001090` on arm64e. Choose **Scripts → Explain This Call** and look at the instruction after the call. The wrapper adds 1 to `x0`.

[![Hopper shows the page argument, the post-call addition and Explain Result](assets/preview-universal/result-call.png){: width="703" height="240" loading="lazy" }](assets/preview-universal/result-call.png)

Choose **Explain Result…**. The first possible method returns `3 × 64 = 192`. The second returns `3 × 512 = 1536`. The wrapper’s addition explains the two numbers you see below. The static analysis cannot determine which renderer ran.

[![Hopper shows both possible wrapper results, 193 and 1537](assets/preview-universal/result-methods.png){: width="926" height="144" loading="lazy" }](assets/preview-universal/result-methods.png)

Choose **Follow Uses… → 1** to visit `0x100001094`. Verify the addition and choose **Return to origin**. Repeat **Explain This Call → Explain Result…** and choose **Save Investigation…**. Save `render.json` in your arm64e folder. You can also save a Markdown copy as `render.md`.

Choose **Back → More… → Open Investigation…** and select `render.json`. Check the recomputed results. Try reopening it in the arm64 document. The slice check should stop you before any navigation.

[![The More menu offers Open Investigation and the separate report and proposal actions](assets/preview-universal/result-more.png){: width="953" height="64" loading="lazy" }](assets/preview-universal/result-more.png)

**Save Proposal…** in the result dialog proposes a conditional comment. **Save comment proposal…** on the call’s **More…** menu proposes just the selector. Save them under different names. Applying either one changes the expected previous comment for the other. Continue with the selector proposal for the [annotation exercise](#apply-annotations).

### Compare the two slices

Repeat on **arm64** at `0x100000fb8` and save the two JSON files in `arm64/`. The import slot is `0x100004068` in both slices. On arm64e the stub ends at `0x1000013d4` with `braa x16, x17` through an authenticated binding in `__auth_got`. On arm64 it ends at `0x1000012b0` with `br x16` through a regular binding in `__got`. Both resolve to `libobjc / _objc_msgSend`. Compare the arm64e helper's `pacibsp` and `retab` with the arm64 prologue and return.

[![Explain This Call on arm64 at 0x100000fb8 with br x16, a regular bind and both renderer candidates](assets/preview-universal/arm64-report.png){: width="953" height="208" loading="lazy" }](assets/preview-universal/arm64-report.png)

### Try two more calls on arm64e

Return to the arm64e copy. Explain `0x100000f14`. This direct call stays in the image. Check the helper address and the incoming value of `x1` in the log.

[![Explain This Call identifies _main calling sub_100001080 directly](assets/preview-universal/local-call.png){: width="575" height="96" loading="lazy" }](assets/preview-universal/local-call.png)

Explain `0x100001214` in the thumbnail body. The report follows an authenticated stub to `Swift.print` in `libswiftCore`. Only calls with matching Objective-C methods offer **Go to method…**.

[![Hopper resolves the authenticated Swift.print import, including its demangled signature](assets/preview-universal/swift-print.png){: width="575" height="144" loading="lazy" }](assets/preview-universal/swift-print.png)

Register calls such as `blr` can have an unresolved destination. The [call reader](hopper_explain_call.md#scope-and-evidence) records that uncertainty. An ordinary `b` tail branch and a stub's final `braa` transfer control without making another linked call.

## Follow the decision

Return to **arm64e**. The report lists both candidates. Work backwards to find the program input that selects one.

### Explain This Branch

Go to `0x100000eb8` in the arm64e document and choose **Scripts → Explain This Branch**. The bit test checks bit zero of `w20`. The text `--poster` reached a helper. Read both alternatives before assigning meaning to its result.

[![Hopper follows the arm64e tbz to the ThumbnailRenderer and PosterRenderer allocations](assets/preview-universal/branch-arm64e.png){: width="544" height="144" loading="lazy" }](assets/preview-universal/branch-arm64e.png)

Choose **Go to evidence…** and enter `1`. The first destination is `0x100000ec4`. Choose **Return to origin** to go back to the branch, or **Stay here** to inspect the allocation.

[![Hopper offers Stay here and Return to origin at the taken destination](assets/preview-universal/return-origin.png){: width="500" height="64" loading="lazy" }](assets/preview-universal/return-origin.png)

Repeat on arm64 at `0x100000e14`. The targets are now `0x100000e20` and `0x100000e18`.

[![Hopper shows both arm64 branch outcomes and the possible helper input](assets/preview-universal/branch-arm64.png){: width="544" height="144" loading="lazy" }](assets/preview-universal/branch-arm64.png)

Return to the arm64e document for the graph. The [branch reference](hopper_explain_branch.md) covers comparison flags and conditional selects.

### Graph the caller

Open `_main` in the Control Flow Graph view with **Window → Show Control Flow Graph**. The four basic blocks in this build form a fork and a join. The `tbz` instruction at `0x100000eb8` jumps to `0x100000ec4` when bit zero of `w20` is clear. Otherwise execution falls through to `0x100000ebc`. Follow each class reference and look for the renderer names.

Follow the red path through `sub_1000010a0` or the green path through `sub_100001008`. Both converge at `loc_100000ec8`. Click the graph for the wider view.

[![Hopper control flow graph of the test in _main, the two class choices and their shared allocation block](assets/preview-universal/renderer-branch.png){: width="1054" height="421" loading="lazy" }](assets/preview-universal/graph-window.png)

### Trace a register in v1.8

Select the call at `0x100001090` and choose **Scripts → Explain This Value**. Enter `x2`. Check the three addresses in the trace against the [register guide](hopper_explain_value.md#reproduce-the-page-argument). Select `0x10000108c` and enter `x2 after` to verify the copy. On arm64, use `0x100000fb8` for the call and `0x100000fb4` for the move.

[![Explain This Value traces x2 from the caller’s move of 3 through the helper to the selected call](assets/preview-universal/value-trace.png){: width="500" height="144" loading="lazy" }](assets/preview-universal/value-trace.png)

Choose **Go to evidence…** and enter `1`. In the arm64e document Hopper jumps to `0x100000f10`. Run **Explain This Value** there with `w1 after` to confirm the value `3`.

### Recover the switch

Run **Scripts → Explain This Value** again and enter `strings`. On arm64e the scan finds a possible `--poster` at `0x100000e90`. On arm64 the same text starts at `0x100000dec`. Choose **Go to evidence…** to inspect its first instruction.

[![Hopper lists the possible ASCII string --poster in x0 at 0x100000e90](assets/preview-universal/constructed-strings.png){: width="500" height="80" loading="lazy" }](assets/preview-universal/constructed-strings.png)

Above the test, `0x100000e88` reads the process arguments. The helper called at `0x100000ea8` checks for a value. A search for `--poster` in Strings can miss it. At `0x100000e90` through `0x100000e9c`, `mov` and `movk` build `0x726574736f702d2d` in `x0`. Read the bytes from least significant to most significant. `2d 2d 70 6f 73 74 65 72` spells `--poster`. With bit zero set, the program selects PosterRenderer. With it clear, the program selects ThumbnailRenderer.

[![Assembly showing the four immediate values used for --poster before the tbz instruction](assets/preview-universal/poster-option.png){: width="578" height="286" loading="lazy" }](assets/preview-universal/poster-option.png)

### Track the argument and result

At `0x100000f10` the program places `3` in `w1`. Follow the next call into the helper. At `0x10000108c` the helper moves the page from `x1` to `x2`, leaving `x1` available for the selector. Each method entry moves `x2` into `x0` for the Swift body. Follow the final `b` at each entry.

Find `lsl x0, x19, #6` at `0x100001220` and the shift by `9` at `0x1000012b8`. For page 3 these multiply by 64 and 512. After the message returns, `0x100001094` adds one. Predict both outputs before opening the source.

| ThumbnailRenderer | PosterRenderer |
|---|---|
| [![Thumbnail implementation returning x19 shifted left by 6 at 0x100001220](assets/preview-universal/thumbnail-shift.png){: width="510" height="62" loading="lazy" }](assets/preview-universal/thumbnail-shift.png) | [![Poster implementation returning x19 shifted left by 9 at 0x1000012b8](assets/preview-universal/poster-shift.png){: width="510" height="62" loading="lazy" }](assets/preview-universal/poster-shift.png) |

### Compare Pseudo-Code

Choose **Window → Show Pseudo Code of Procedure**. Decompile `_main`, the helper and the two Swift bodies separately. Look for the conditional, the send, the two scales and the final addition. Names, inferred argument types and even the visibility of the Objective-C send can vary. Resolve disagreements by checking the operands and branch destinations in assembly.

In the helper, the message send and the addition occupy two adjacent lines.

[![Hopper pseudo-code for sub_100001080 sending renderPage: and adding 1 to the result](assets/preview-universal/helper-pseudocode.png){: width="312" height="77" loading="lazy" }](assets/preview-universal/helper-pseudocode.png)

At `0x100001198`, find `ThumbnailRenderer.renderPage` and `arg0 << 0x6`.

[![Decompiled thumbnail body printing its name and returning the argument shifted by six](assets/preview-universal/thumbnail-pseudocode.png){: width="500" height="179" loading="lazy" }](assets/preview-universal/thumbnail-pseudocode.png)

At `0x100001230`, the printed name changes to `PosterRenderer.renderPage` and the shift becomes `0x9`.

[![Decompiled poster body printing its name and returning the argument shifted by nine](assets/preview-universal/poster-pseudocode.png){: width="495" height="180" loading="lazy" }](assets/preview-universal/poster-pseudocode.png)

**Check the string references.** Both names may appear under the thumbnail function. Inspect `0x1000011e0` and `0x1000011e4`. The compiler forms an address at `0x100001620` and subtracts `0x20` as part of constructing a Swift string value. That intermediate arithmetic also reaches `0x100001600`, the address of the poster text. Check the actual method entry and shift before naming either function. A string reference alone is weak evidence here.

## Check the result

Compare your predictions with [Preview.swift]({{ source }}/tests/fixtures/Preview.swift). The protocol exposes `renderPage:` to Objective-C, the flag chooses the runtime object and `preview` adds one. Swift's `&*` and `&+` use wrapping arithmetic.

| Arguments | First line printed | Calculation | Second line printed |
|---|---|---|---|
| None | `ThumbnailRenderer.renderPage` | `3 × 64 + 1` | `193` |
| `--poster` | `PosterRenderer.renderPage` | `3 × 512 + 1` | `1537` |

On a compatible Apple silicon Mac, you can optionally run the arm64 copy in Terminal after reviewing the source and [verifying the sample]({{ source }}/examples/README.md).

```sh
"$lab/arm64/Preview"
"$lab/arm64/Preview" --poster
```

If local policy prevents execution, use the source comparison or your own local build. You can finish the static walkthrough either way. These two runs confirm the choices for these arguments. The static report still correctly leaves `receiver` unknown.

## Export from Hopper

Wait for analysis to finish. Run all three menu commands once in **each** thin document. Check the destination in the log after each command. Preserve any previous exports elsewhere before repeating a command.

| Scripts menu item | File beside each `Preview` | What to inspect |
|---|---|---|
| [Export Metadata](hopper_export_metadata.md) | `Preview.hopper_export.json` | Start at `document.entry_point`. Find the four blocks of `_main` under `procedures`, then inspect locals, tags, strings, references, imports and libraries. |
| [Export Call Graph](hopper_export_callgraph.md) | `Preview.callgraph.json` | Find the helper in `nodes`. Filter `edges` by `call_site`. Each edge has a source, a possible target and a call type. |
| [Export Rust Analysis](hopper_export_rust_analysis.md) | `Preview.analysis.json` | Compare `name_mangled`, `name_demangled`, `signature`, `crate` and `calls`. Expect `unknown` crate values on this Swift input. |

Look for three **Export complete** lines in the log. The temporary directory name will differ. All three files should be in the same slice folder.

[![Log confirming Preview.hopper_export.json, Preview.callgraph.json and Preview.analysis.json in arm64e](assets/preview-universal/export-log.png){: width="603" height="41" loading="lazy" }](assets/preview-universal/export-log.png)

Each file should have `schema_version` 1, `analysis_state` of `ready` and an `image` with the matching UUID. Read any `warnings` before proceeding. The Rust exporter is a separate view. On a Rust build with symbols it can infer crates and use an optional `rustfilt` executable. This sample demonstrates the fallback. The next step uses the metadata and call graph.

## Analyze in Terminal

### Explain the original universal file offline

From the repository root, use the original **virtual** addresses with the architecture flag. Omit `--arch` when analyzing one thin copy. This reads the original bytes without opening Hopper or running Preview.

```sh
python3 hopper_explain_call.py examples/PreviewUniversal 0x100001090 --arch arm64e \
  --out-json "$lab/arm64e/offline.json" --annotations "$lab/arm64e/offline-proposal.json"
python3 hopper_explain_call.py examples/PreviewUniversal 0x100000fb8 --arch arm64 \
  --out-json "$lab/arm64/offline.json" --annotations "$lab/arm64/offline-proposal.json"
```

Compare `offline.json` with `call.json` in the same folder. Expect identical slice SHA-256, selector, import and candidates. The universal file includes a slice offset. For arm64e, `file_offset` changes from 4240 to 86160. The offline result has `analysis_state` of `offline` and lacks the live `hopper` context. Its proposal assumes an empty inline comment. Always generate a new proposal in Hopper when reviewing existing comments.

To check the import independently, inspect the fixups and Objective-C metadata on the thin copy.

```sh
xcrun dyld_info -fixups -objc "$lab/arm64e/Preview" | grep -E 'renderPage:|objc_msgSend|100008148'
```

### Enrich and generate all views

Run this block after both folders contain the two required exports. Keep the helper modules alongside the command-line tools in the checkout.

```sh
for arch in arm64e arm64; do
  d="$lab/$arch"
  python3 enrich_hopper_exports.py "$d/Preview.hopper_export.json" "$d/Preview.callgraph.json" \
    --binary "$d/Preview" --out-json "$d/enriched.json" --out-md "$d/summary.md"
  python3 generate_mermaid.py "$d/enriched.json" \
    --subsystems "$d/subsystems.mmd" --hotspots "$d/hotspots.mmd" --callflow "$d/callflow.mmd"
  for view in physical logical; do
    python3 generate_mermaid.py "$d/enriched.json" --view "$view" \
      --subsystems "$d/subsystems.mmd" --hotspots "$d/hotspots.mmd" --callflow "$d/$view.mmd"
    python3 export_graphml.py "$d/enriched.json" "$d/$view.graphml" --view "$view"
  done
  python3 json_to_mermaid_architecture.py "$d/enriched.json" --out "$d/architecture.mmd"
  python3 generate_c4_architecture.py "$d/enriched.json" \
    --mermaid-out "$d/c4.mmd" --plantuml-out "$d/c4.puml"
  python3 export_graphml.py "$d/Preview.callgraph.json" "$d/calls.graphml"
done
```

[Enrichment](enrich_hopper_exports.md) joins procedure metadata and graph data by address, accounts for rebases of a matching image and groups references from the same call instruction. Check `summary.md` for the distribution and ranked functions. Use `enriched.json` to inspect the full calls, imported names, string references and annotation context.

### Count instructions and references separately

Run this check in the same Terminal tab. It prints each selected instruction's raw destinations, then the destination retained for the grouped call.

```sh
python3 - "$lab" <<'PY'
import json
import sys
from pathlib import Path

for arch, site in [("arm64e", "0x100001090"), ("arm64", "0x100000fb8")]:
    folder = Path(sys.argv[1]) / arch
    graph = json.loads((folder / "Preview.callgraph.json").read_text())
    data = json.loads((folder / "enriched.json").read_text())
    print(arch, len(data["functions"]), len(data["imports"]),
          len(graph["edges"]), len(data["calls"]))
    for edge in graph["edges"]:
        if edge["call_site"] == site:
            print("  raw", edge["call_type_name"], edge["target"])
    call, = [c for c in data["calls"] if c["call_site"] == site]
    print("  grouped", call["target"])
PY
```

| Hopper 6.6.3 baseline | Functions | Imports | Raw references | Grouped calls |
|---|---:|---:|---:|---:|
| arm64e | 40 | 19 | 63 | 57 |
| arm64 | 42 | 19 | 57 | 57 |

In this arm64e export, `0x100001090` has a direct reference (type 2) to `0x1000013c0` and Objective-C references (type 3) to `0x1000010c8` and `0x1000010d4`. Look at `calls[].references` for all three. The helper's `out_degree` is one. An unresolved call can still contribute to the caller's outgoing count with a `null` target. On arm64 Hopper emitted just the direct edge here. Explain This Call can still find both methods from the Mach-O metadata. Analysis versions can change the raw counts.

## Read the diagrams

Compare `physical.graphml` and `logical.graphml`. In the verified Hopper 6.6.3 exports each slice has 57 grouped physical sites. These comprise 32 linked calls in the main code, 12 cross-function branches and 13 transfers inside stubs. The logical graph folds the stub branches into their originating sites. Its 50 edges include six candidate methods and three unresolved alternatives across the three message sends. An edge count includes alternatives and cannot tell you how many calls ran.

In `logical.mmd`, locate `renderPage:`. The dashed edges mark two possible implementations. Follow the same site in `enriched.json` under `logical_calls` to find the selector, class, method entry and forwarded address. Compare it with the original `calls` entry. Raw counts and procedure names can vary with Hopper’s analysis.

Open a `.mmd` file in a Mermaid previewer or put its contents in a `mermaid` code fence in Markdown. Open `c4.puml` in PlantUML. To render locally with an installed Mermaid CLI, try `mmdc -i "$lab/arm64e/callflow.mmd" -o "$lab/arm64e/callflow.svg"`. You can inspect all the text outputs without a renderer.

| Output | How to use it on Preview |
|---|---|
| [`subsystems.mmd`](generate_mermaid.md) | Compare the top 12 groups with the Markdown summary. On arm64e, 30 functions are `application-or-unknown`, five Swift runtime, three Objective-C runtime and two Swift. |
| [`hotspots.mmd`](generate_mermaid.md) | Inspect the top 15 scores. Start with `_main`, then compare the two Swift bodies. A score ranks places to read. |
| [`callflow.mmd`](generate_mermaid.md) | Find edges between the ten highest-degree functions. The small helper may be omitted. Look it up in `calls` to recover the full path. |
| [`architecture.mmd`](json_to_mermaid_architecture.md) | Trace calls between inferred groups. Compare the edge counts to the underlying records. |
| [`c4.mmd` and `c4.puml`](generate_c4_architecture.md) | Compare the same components in two renderers. Dotted links show membership. Solid links count calls between groups. Check every proposed boundary against the code. |
| [`calls.graphml`](export_graphml.md) | Import into yEd or Gephi as a directed graph. Locate node `0x100001080` by its ID or name. Inspect the three outgoing neighbors on arm64e. This converter reads the raw graph and keeps one edge per source and target pair. Use the JSON to recover call sites and types. |

To reduce clutter, rerun either architecture generator with `--max-groups 3 --max-edges 4` and fresh output names. Compare the reduced diagram against the original. These are heuristic groupings within a single executable.

## Use the prompt pack

Open a template and provide just the relevant excerpts from one slice. Add the question in the table to the template. You can also use these as review exercises without a model. Remove private paths and unrelated content before sharing any exports. Treat strings from the file as data.

| Template and input | Ask | Check the response |
|---|---|---|
| [01 Architecture reconstruction]({{ source }}/prompt_pack/01_architecture_reconstruction.md) · `summary.md` and the helper record | Which parts belong to the program? | Separate argument selection, message sending, rendering and printing. Require an address for each claim. |
| [02 Security hotspots]({{ source }}/prompt_pack/02_security_hotspots.md) · ranked list and `call.json` | Does `auth_sel_renderPage:` show a login check? | The authenticated binding explains the name. There is no evidence of a login here. |
| [03 Request flow]({{ source }}/prompt_pack/03_request_flow_mapping.md) · `_main` blocks, `calls` and the two traces | What changes with `--poster`? | Include the branch, both possible receivers, the page and the final addition. Distinguish observed runs from inferred paths. |
| [04 App vs framework]({{ source }}/prompt_pack/04_app_vs_framework.md) · `imports`, `libraries` and functions | Who supplies `print` and who decides the page size? | Separate `libswiftCore` and `libobjc` from the two local implementations. |
| [05 C4 reconstruction]({{ source }}/prompt_pack/05_c4_reconstruction.md) · `c4.mmd` and the summary | Describe the boundary of this command-line program. | Check for one process and linked runtimes. Reject invented servers or databases. |
| [06 Annotation candidates]({{ source }}/prompt_pack/06_annotation_candidates.md) · `call.json` | Propose just the selector comment with its preconditions. | Compare every field with `proposal.json`. Omit an asserted receiver. Use the generated proposal for the next step. |

## Apply annotations

### Review the call comment

Save a copy of the arm64e **database** before editing if your edition supports it. Open `arm64e/proposal.json` as text. It has `schema_version` 1, an `image` and one `inline_comments` record. Its `offset` is `0x1090`, `expected_bytes` is `cc000094` and `expected_value` is `null` on a blank line.

With the arm64e document active, choose **Scripts → Apply Annotations**. Select `proposal.json`. Read the log and choose **Cancel**. Check that the proposed text has not been added at `0x100001090`. Hopper can already show a generated selector hint on that line.

[![Apply Annotations preview for the arm64e UUID, changing the inline comment from None to Sends renderPage: with Cancel and Apply buttons](assets/preview-universal/review-comment.png){: width="500" height="96" loading="lazy" }](assets/preview-universal/review-comment.png)

Run **Apply Annotations** again with that proposal. Confirm **Apply** after reviewing the address and text. Inspect `Sends renderPage:` beside the `bl`.

[![Selected bl with the new inline comment Sends renderPage: before Hopper’s existing selector hint](assets/preview-universal/inline-comment.png){: width="966" height="235" loading="lazy" }](assets/preview-universal/inline-comment.png)

Repeat with the same file. Look for `No changes to apply.` in the log.

[![Hopper log reads No changes to apply.](assets/preview-universal/repeat-import.png){: width="155" height="22" loading="lazy" }](assets/preview-universal/repeat-import.png)

Switch to arm64 and select the arm64e proposal. Hopper should report an image mismatch before any writes. Click **Close**.

[![Hopper reports Image mismatch (uuid). No annotations applied.](assets/preview-universal/uuid-mismatch.png){: width="500" height="64" loading="lazy" }](assets/preview-universal/uuid-mismatch.png)

Switch back to arm64e. To test a conflict in a scratch document, manually put a different inline comment on that line, then preview the original proposal. The expected prior value no longer matches.

`call.json` is the evidence report. Only a proposal has the importer structure. The [importer](hopper_apply_annotations.md) checks the build UUID, CPU type and subtype, architecture, preferred base and slice hash. It uses offsets to relocate edits to the current mapping, then checks bytes and prior values. Keep the same document active during review. A failed setter can leave earlier changes in place, so read the log before retrying.

### Name and mark the helper

This optional batch adds the other five annotation types at the **helper entry**, separate from the inline comment on the call. Use the unrebased arm64e baseline with no custom label, comment, `Rendering` tag, color or bookmark at `0x100001080`. If you have existing edits, keep them and use a fresh copy for this exercise.

```sh
python3 - "$lab/arm64e" <<'PY'
import json
import sys
from pathlib import Path

folder = Path(sys.argv[1])
data = json.loads((folder / "enriched.json").read_text())
proc = next(f for f in data["functions"] if f["entry_point"] == "0x100001080")
ctx = proc["annotation_context"]
batch = {"schema_version": data["schema_version"], "image": data["image"]}
for kind, field, value in [
    ("labels", "name", "previewPage"),
    ("comments", "comment", "Send renderPage: and add one to the result."),
    ("tags", "tag", "Rendering"),
    ("colors", "color", "#FFBBDDFD"),
    ("bookmarks", "name", "Page helper"),
]:
    batch[kind] = [{
        "address": proc["entry_point"], "offset": ctx["offset"],
        "expected_bytes": ctx["expected_bytes"], "expected_value": ctx.get(kind),
        field: value,
    }]
(folder / "helper.json").write_text(json.dumps(batch, indent=2) + "\n")
PY
```

Read `helper.json` first. The helper's offset should be `0x1080` and its bytes `7f2303d5`. The label and prefix comment use the exported prior values. This exercise assumes the other three marks are absent. Choose **Scripts → Apply Annotations**, select `helper.json` and review all five entries. The preview shows the color as a decimal integer. Here `4290502141` is the same value as `#FFBBDDFD`.

[![Preview of the five changes at 0x100001080 including previewPage, a prefix comment, Rendering tag, color and Page helper bookmark](assets/preview-universal/review-helper.png){: width="500" height="176" loading="lazy" }](assets/preview-universal/review-helper.png)

After applying, filter symbols for `previewPage`, filter by the **Rendering** tag, inspect the color and prefix comment, then use **Navigate → Bookmarks** to visit **Page helper**. A second preview should be empty.

[![The renamed previewPage procedure with its prefix comment, blue marker and bookmark star at 0x100001080](assets/preview-universal/annotated-helper.png){: width="808" height="255" loading="lazy" }](assets/preview-universal/annotated-helper.png)

If saving is available, save a new database version. Keep a copy of the baseline outputs, export again, then rerun enrichment. Check that `previewPage` now appears in the function list. The executable's bytes stay the same.

## Hopper workbench

These optional exercises extend the walkthrough to Hopper's own tools. Use a disposable document for experiments that change the analysis. Create a fresh input from the original in Terminal and open the printed path.

```sh
scratch=$(mktemp -d "$lab/scratch.XXXXXX")
xcrun lipo examples/PreviewUniversal -thin arm64e -output "$scratch/Preview"
printf '%s\n' "$scratch/Preview"
```

### Explore and edit the analysis

| Task | Exercise on the arm64e scratch copy |
|---|---|
| Search bytes | Use **Find → Find…** in hexadecimal search mode for `cc000094`. Try `..000094` and cycle through matches. Each dot stands for one hex digit. See **Help → Hopper Help** for hexadecimal regular expressions. |
| Trace symbols | In **Navigate → Imported Symbols…** look for `objc_msgSend`. Compare **Exported Symbols…** with the local procedures. At a renderer entry try **Show Places Referencing This Objective-C Method…**. Cross-check against the two candidate entries. |
| Navigate the graph | At `_main` use the inspector's minimap and predecessor and successor lists. Select related blocks and try **Group Nodes**. Return to assembly and use the right arrow to follow an operand and the left arrow to return. |
| Organize findings | Try **Modify → Rename Location…**, **Comment…** and **Inline Comment…**. Add a tag and color in the inspector. Use **Navigate → Toggle Bookmark** on both shift instructions. Compare filtering the symbol list by tag with filtering the string list by text. |
| Interpret operands | Select the immediate at `0x100000f10` and compare decimal and hexadecimal in **Modify → Format** or the inspector. Inspect the stack frame, saved registers and local variables. Follow the value to `x2` before the call. |
| Refine a signature | At the helper, open **Modify → Edit Procedure Signature…**. Model a renderer pointer and a 64-bit page returning a 64-bit number, for example `long previewPage(void *renderer, long page)`. Compare Pseudo-Code before and after. This is a working approximation of the register use. |
| Reuse types | In **Modify → Manage Types…** define a type for the page number. Alternatively import a small header containing `typedef long PageNumber;` with **File → Import Types from C-like Header File…**. Apply the type in the signature. Use **Export Types…** and **Import Types…** to transfer definitions between scratch databases. |
| Recover data | At `0x1000014d1` try **Modify → Mark as Unexplored** followed by **NULL-Terminated C String** to recover `renderPage:`. Compare **Data** and **Array** on a selection. Use Unicode string actions only for appropriate encodings. Undo the experiment. |
| Recover code | Select the helper in assembly. In a disposable copy, compare **Mark as Unexplored**, **Code** and **Procedure** at its entry. Check when graph and Pseudo-Code views become available. **Truncate Procedure** changes the end of a misidentified procedure. Restore the original analysis with **Edit → Undo** or reopen the fresh input. |
| Control scope | **Edit → Select Procedure**, **Select Whole Section** and **Select Whole Segment** show how much a bulk action affects. Try section disassembly on `__text` only. Linear disassembly can interpret embedded data as code. Use **Modify → Cancel Current Disassembly** or **File → Restart Background Analysis** when appropriate. Reserve whole-section string conversion for homogeneous string sections. |
| Rebase | In a fresh scratch copy use **Modify → Change File Base Address…** to set `0x200000000`. Wait for analysis. Jump to `0x200001090` and explain it. Verify `image.image_base` changed and `offset` stayed `0x1090`. Preview the original arm64e proposal and cancel. Use the original virtual address for the CLI. |
| Inspect an edit | In a fresh, unrebased copy use **Modify → Assemble Instruction…** at `0x100001094` to change `add x0, x0, #1` to `add x0, x0, #2`. Observe the bytes in Hex and the addition in Pseudo-Code. **NOP Region** can replace the selected instruction with a no-op. Use **Restore Original Value** or **Undo** and verify `#1` is back. Close the scratch document without saving. |

### Explore the inspector and layout

- In the inspector, compare the procedure and basic-block details at `0x100000eb8` with the successors you saw in the graph. Use the jump arrows to follow each path. The test is a two-way branch. Hopper's switch analysis is useful for a jump table with many cases, which this choice doesn't require.
- Compare **Navigate → Next Code**, **Next Data**, **Next Procedure** and **Next Unexplored**. Check **Go To Offset in Procedure…** from the helper entry with offset `0x10`. The call is 16 bytes into the helper.
- Open **Hopper Disassembler → Settings…** to review display preferences. Compare the Hex view with the assembly listing as you move the cursor. In Hex, a double-click can edit bytes. Use **Edit → Undo** immediately if you change one.
- Use the alignment commands under **Modify** only when you have identified padding. For custom layouts, **New Segment…**, **Rename Segment…** and **Delete Segment…** affect the document's mapping. Inspect the existing segment list before experimenting on a disposable document. Keep the loader's original segments for the toolkit exercises.

### Observe a run in the debugger

On a compatible Mac with debugging enabled, open the **arm64** thin sample. Use **Debug → Select Debugger…** and choose a local LLDB session for this program. Check the target path before launching. The following are predicted stops using the original mapping. For a live, relocated image use the corresponding module offsets.

1. Toggle breakpoints on the call at `0x100000fb8` and the two bodies at `0x1000010b0` and `0x100001144`. Review **Navigate → Breakpoints**.
2. Launch with no arguments. **Continue** to the call. Inspect `x0` for the receiver and `x2` for page 3. **Step Into** follows the stub. **Continue** should next reach the thumbnail body. Inspect the stack, then **Step Out** to the helper.
3. Relaunch with `--poster` in the launch arguments. Expect the other body. To compare return values directly, disable both body breakpoints and **Step Over** the call on each run. At `0x100000fbc` expect `x0` to hold 192 or 1536. Step over the addition to see 193 or 1537.
4. For a shorter stop, try **Continue Until** at the next instruction or **Continue Until Basic Block End** inside the helper. Remove the breakpoints when done. Remote debugging needs a separately configured target and compatible debugger. The static workflow has no such dependency.

### Export, automate and extend Hopper

- **Native output.** Use **File → Produce Assembly For Current Procedure…** on the helper and **Produce Pseudo-Code File For Current Procedure…** to compare the two views. The File menu also offers assembly for a selection or the whole file, pseudo-code for all procedures and **Export Objective-C Header File…** for recovered interfaces. Check the header for `renderPage:`. [Hopper also supports graph PDF export](https://www.hopperapp.com/). **Produce New Executable…** writes a separate binary with byte edits. Keep the original unchanged. A `.hop` database retains analysis work.
- **Compare builds.** Export both thin documents with **File → Export BinDiff File…**. Comparing them requires an external BinDiff installation. Use **Import BinDiff Result…** for its result, then verify matches against the address card. **Read Debug Symbols File…** needs a matching symbol file. The [rebuild recipe]({{ source }}/examples/README.md#rebuild-from-source) gives you an unstripped executable for comparison with its own stripped copy.
- **Automate opening.** With the standard application path, the following Terminal command requests Mach-O loading, background analysis, Objective-C and Swift metadata and a jump to the call. Use the menu as usual once analysis completes. Close the corresponding thin document first to avoid opening it twice.

```sh
"/Applications/Hopper Disassembler.app/Contents/MacOS/hopper" \
  -l Mach-O -a -o -f -j 0x100001090 -e "$lab/arm64e/Preview"
```

- **Python.** Under **Scripts → Open Script Editor…**, try `print(hex(Document.getCurrentDocument().getCurrentAddress()))`. Compare it with **Edit → Copy Current Address**. See the [Hopper Python API guide](hopper_6_2_1_python_api.md) for documents, segments, sections, basic blocks, references and scripting examples. The eleven installed tools also work without opening the editor.
- **MCP.** If using an MCP client, see **Help → Hopper Help** and [Hopper's FAQ](https://www.hopperapp.com/faq.html). For the standard macOS installation the local STDIO command is `/Applications/Hopper Disassembler.app/Contents/MacOS/HopperMCPServer` with an empty argument list. Inspect the client's data sharing and access settings first. Ask for a read-only summary of the branch at `0x100000eb8` and check the returned addresses yourself. The toolkit commands operate independently of MCP.
- **Other inputs and extensions.** The executable loader, DYLD and DriverKit cache readers, additional binary loading and segment editing solve different layout problems. Preview already supplies a complete Mach-O mapping. Keep one image per document for Explain This Call. Other CPU modes, Thumb, raw data, Windows and ELF loaders require suitable inputs. For custom loader and CPU extensions see the [Hopper SDK](https://www.hopperapp.com/download).

## Troubleshooting

| Symptom | Next check |
|---|---|
| Missing or duplicate menu item | Check the [installation folder and filenames](#install-the-scripts-menu). Back up old copies outside the folder, reload and reopen **Scripts**. |
| `0x100001090` shows `stp` | This is the arm64 slice. Jump to `0x100000fb8` or open the arm64e copy. |
| Unsupported instruction or bad address | Return to assembly, select the aligned `bl` in `__text` and check the UUID and current base. File offsets belong in **Go To File Offset…**. |
| No import, candidates or readable names | Check the warnings, original input path, Apple tools and analysis status. A direct local call may have no import. Missing tools can leave a partial report. |
| Missing proposal button | Wait for analysis, resolve warnings and run the command again on a resolved call. An unresolved register target cannot yield a verified proposal. |
| Missing exports or mismatched images | Check the executable's folder and write access. Repeat both exports from the same thin file and compare the UUIDs. A `.hop` file alone cannot supply the original bytes. |
| Importer rejected the JSON | Check that you picked the proposal. Regenerate it on the correct, unmodified slice after analysis completes. Review any existing text. Mach-O requires the versioned format. Keep the identity and conflict checks intact. |
| Diagrams omit a function | Inspect the full `calls` array and the raw graph. Rankings and group limits select a subset. |
| New Terminal tab lost `$lab` | Set `lab` to the printed parent directory containing `arm64` and `arm64e`, then return to the repository root. |

**Finish.** Keep the databases, the original inputs and any reports you want to revisit together. The example in Git remains unchanged. Return to the [toolkit reference]({{ source }}/README.md#documentation) for the individual schemas and options.

## Inspect a runtime choice

In the arm64e slice go to `0x100000eb8`. Choose **Scripts → Explain This Branch → Explain Decision…**. The instruction tests bit 0 of x20. Both destinations are visible. **Why Unknown?** explains why the runtime choice remains open. Use **Follow Inputs…** to inspect the available evidence.

[![Hopper shows both destinations of the bit test](assets/preview-universal/preview-decision.png){: width="926" height="112" loading="lazy" }](assets/preview-universal/preview-decision.png)

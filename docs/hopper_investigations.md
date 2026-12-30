# Hopper Investigations for macOS

Why can `StateUniversal` return `(2, 3)` or `(7, 9)` but never `(2, 9)` on the two recorded paths? Open the six bundled reports, follow the evidence and carry the same question into a new assistant conversation.

[![The StateUniversal decision in Hopper Investigations branches into paths A and B, each with its values, condition and evidence steps](assets/investigations/light.png)](assets/investigations/light.png)

## Install the Mac app

This guide covers 2.6.0 (unreleased). To try the version 2 workspace features, [build the app from this checkout](#build-and-launch).

[Download Hopper Investigations 2.5.1](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/download/v2.5.1/Hopper-Investigations-2.5.1-arm64.zip) for Apple Silicon, macOS 14 or later and Python 3.10+. The app is signed with Developer ID and notarized by Apple. [Check the SHA-256 checksum](https://github.com/HendrikReh/hopper_reverse_toolkit/releases/download/v2.5.1/SHA256SUMS.txt), unzip the archive and move **Hopper Investigations.app** to `/Applications`.

## Build and launch

Use an Apple Silicon Mac with macOS 14 or later, recent Apple Command Line Tools with Swift 5.9 or later and Python 3.10+. The app looks for Python under `/opt/homebrew/bin`, `/usr/local/bin` and the current python.org framework. From the repository root, run

```sh
python3 tools/build_app.py --local
open "build/local/Hopper Investigations.app"
```

The build generates the sample from [StateUniversal](../examples/StateUniversal), compiles a small object, runs the native checks and produces the app and an arm64 ZIP in `build/local/`. The `--local` build uses an ad hoc signature and skips submission to Apple. The app includes the toolkit scripts and uses a separate local Python process. You can review saved reports without Hopper or the MCP SDK.

Click the **moon** to switch to dark mode or the **sun** to switch to light mode. The same button appears on the welcome screen and in the workspace toolbar. The app remembers your choice on this Mac. Choose **View → Appearance → Follow System Appearance** to follow macOS again.

[![A call report in dark mode with possible results, inferred uses and unresolved registers](assets/investigations/dark.png)](assets/investigations/dark.png)

Choose **Hopper Investigations → About Hopper Investigations** to see the version, the git commit the app was built from, and the macOS and Python versions in use. A build from a checkout with uncommitted changes says so. **Copy Details** copies them with the full commit ID for a bug report.

### Release packaging

Run `python3 tools/build_app.py` without `--local` for the release ZIP in
`build/`. Run `python3 -B tools/test_macos_release.py` to test the release
checks without Apple credentials. Compute `SHA256SUMS.txt` only after a
successful build. Leave the menu scripts and sample object unchanged.

Set up the release Mac once with the
[shared setup command](https://github.com/HendrikReh/Folio/blob/main/docs/DeveloperGuide.md#configure-developer-id-once)
or set `MACOS_TEAM_ID` and install the matching Developer ID Application
identity and `HendrikReh-Notary` Keychain profile. An unconfigured Mac
can only use `--local`. The release command signs with
hardened runtime and a timestamp, submits to Apple, staples the accepted
ticket and checks the extracted app with Gatekeeper. A failure stops the
build before replacing the output. Use `--local` for development without
submitting to Apple.

## Start with the example

1. Choose **Create StateUniversal Example…**. On a first visit the welcome screen suggests it. Enter a new folder name in a writable location. The app copies the reports into that folder. Each copy is independent.

[![The welcome screen explains how to select, read and check, and suggests the StateUniversal example](assets/investigations/welcome.png)](assets/investigations/welcome.png)

2. Under **arm64e** in the sidebar, select `0x1000014cc`. Reports are grouped by slice in address order, and each row shows the selected instruction and its possible values. An icon tells decisions, calls and memory accesses apart. **Shared** marks the report that Hopper and connected assistants start from. Browsing another report leaves that selection intact.
3. Read **Possible results** row by row. The lines lead from the selected instruction to one row per path, with its values, condition and evidence. In this example the condition is signed greater than 31. Both conditional selects consume the same flags.

| Path | Subtotal from the call at `0x1000014c0` | Greater than 31 | x0 | x1 |
|:---:|---:|:---:|---:|---:|
| A | 27 | False | 2 | 3 |
| B | 43 | True | 7 | 9 |

The two rows are static candidates. Neither supports `(2, 9)`. Stored values can change through aliases and calls whose effects are unknown. See the [StateUniversal walkthrough](state-universal.md) for the corresponding source.

Under **When**, `0x100000c10 bit 0 = 1` means that bit 0 of the value produced at that address is 1. Click it to inspect the instruction. The buttons above the findings count the results, unresolved values and limits of a report and scroll to them.

4. Click **#2** in a row to inspect the first `csel` at `0x1000014d0` beside the findings. Click **#1** for the comparison and **#3** for the second select at `0x1000014dc`. Choose **Show in Evidence** to see the step in the full trace. There, filter by instruction, address or bytes, or select **Cited only** to keep the steps that support a finding. The letters beside a step name the paths that cite it.
5. Choose **Copy Citation** (⇧⌘C) to copy the full report ID, architecture, report site, step number, address, instruction and bytes. The local MCP server uses the same step numbers.
6. Select step **#4** at `0x1000014c0`. In the inspector, open the related call report to see the candidate subtotals 27 and 43. The sidebar also contains the caller at `0x100000f28` and the stores at `0x100000f30` and `0x100000f38`.

[![Evidence step two selected at 0x1000014d0 with its instruction bytes and Copy Citation control](assets/investigations/evidence.png)](assets/investigations/evidence.png)

Search the sidebar (⌘F) for `arm64e 14cc`, `x1 = 9`, a mnemonic or a report ID prefix. Search includes supporting addresses, so an address may match several reports. **Match in evidence** marks a report found only through its supporting steps. Use **File → Reload Shared Selection** (⌘R) to return to the shared report. On the next launch, use **Resume** or **Open Investigation…** and select the folder or its `manifest.json`.

### Get help while you read

- **Hover** over a question mark for a one-sentence answer. Buttons, tabs, column headings and conditions have tooltips too.
- **Click** the question mark to see the terms used in that part of the window, such as *candidate*, *opaque call* or *slice*.
- Choose **Help → Hopper Investigations Guide** (⌘?) or the question mark in the toolbar to read every topic in one window. Keep it open beside a report.

[![The help for Possible results explains paths, conditions, hints and evidence steps next to the table](assets/investigations/help.png)](assets/investigations/help.png)

[![The guide window lists thirteen topics from Getting started to Keyboard shortcuts](assets/investigations/guide.png)](assets/investigations/guide.png)

VoiceOver reads the same explanations. **Online Documentation** in the Help menu opens this guide in your browser.

### Keyboard shortcuts

| Shortcut | Action |
|---|---|
| ⌘1 to ⌘4 | Findings, Evidence, Compare and Notes |
| ↑ and ↓ | Move through the reports or evidence steps. The current tab stays open. |
| ⌘F and ⌥⌘F | Find a report or filter evidence |
| ⇧⌘C | Copy the citation for the selected step |
| ⇧⌘B | Verify the report against a binary |
| ⇧⌘A | Ask About This… |
| ⌃⌘S and ⌥⌘I | Show or hide the sidebar and the inspector |
| ⌘? | Open the guide |

## Bring in a selection from Hopper

1. Launch the app once so macOS can find it. Choose **File → New Investigation…**. Select the original Mach-O, or select several builds together, then choose a new workspace folder. This registers each supported slice by identity. The workspace stores no executable copy or executable path.
2. Install the [ten menu scripts](hopper_toolkit.md) from this checkout. For an existing installation, `--upgrade` backs up differing copies.

   ```sh
   python3 tools/install_hopper.py --upgrade
   python3 tools/install_hopper.py --check
   ```

3. In Hopper, choose **Scripts → Reload Script Folder Content**. Open the registered file and wait for analysis to finish. For the example choose the AArch64e slice of `examples/StateUniversal` and navigate to `0x1000014cc`.
4. Run **Scripts → Hopper Toolkit → More… → Ask About This…**. Select the workspace’s **manifest.json**. Hopper logs the report ID and asks macOS to open the investigation. The saved workspace also works without the app. Moving the cursor alone shares nothing.
5. A new selection opens automatically. If you have an unsaved note, a banner offers **Save and Switch**. If the handoff sheet is open, close it with **Done**.

Use **Import → Saved Reports…** for saved toolkit JSON from a registered build. The last imported report becomes the shared selection. If an image does not match, register the correct build in a new investigation.

## Compare and verify

Return to the arm64e decision and select **Compare**. Choose the arm64 decision at `0x10000138c`. The addresses differ and the reported observations match. When two reports disagree, each difference is listed under the report it belongs to. **Save Comparison** writes the comparison under `comparisons/`. Review ambiguous matches before interpreting a difference.

[![Comparison of the same reported outcomes at two different slice addresses](assets/investigations/compare.png)](assets/investigations/compare.png)

**Not verified · Verify…** in the report header means the app has checked the stored report against its ID and manifest, but not against the original binary. Click it or choose **Verify Binary…** (⇧⌘B) and select `examples/StateUniversal` to check slice identity, bytes and reproduced findings. A different build or missing slice is stale. An edited report fails its content check. Verification never replaces the stored evidence. Recheck after reopening or switching reports.

## Keep notes and export a review

Use **Notes** and **Save Note** (⌘S) for a separate Markdown note of up to 64 KiB per report. **Insert Citation** adds the selected evidence step. Older reports could number steps differently after JSON reformatting. Check the original address, bytes and instruction in Evidence. If they do not identify a unique step, keep the old citation marked ambiguous. The app offers to save an unsaved note before you leave its report. If another editor changed it on disk, copy the draft before reloading. The app refuses to overwrite a conflicting note. If a note is unreadable, oversized or invalid UTF-8, the report opens with editing disabled. Preserve the original and restore a readable note before reopening.

Sidebar search checks the preview and any additional evidence held in the local snapshot. When a report exceeds the in-memory search budget or a query requires Unicode case folding, the helper reads the remaining evidence. If the workspace changed during that search, reopen it to refresh the results. Wait for the search indicator to disappear. File offsets, instruction text, bytes and reference numbers are searchable. Notes stay outside the search.

```text
investigation/
├── manifest.json
├── generations/
├── reports/
├── evidence/
├── comparisons/
├── notes/
└── index.html
```

A `hopper-workspace-2` manifest names the committed generation. That generation lists registered images, report IDs, proof digests, comparisons and the shared selection. One local writer publishes the whole change by replacing the manifest. Each read stays on one generation. Leave earlier objects in place for active readers. Opening an investigation requires no fresh binary analysis.

**Export HTML** shows an offline preview with scripts disabled. Inspect the findings, citations and withheld categories. Choose **Export and Show in Finder** to rebuild `index.html`. If the page changed while you reviewed it, open a fresh preview and check it again. Open this one file offline, search the saved reports and expand their evidence. Review the content before sharing it. Notes stay outside the HTML and the toolkit’s MCP responses. Sending the entire workspace includes your notes.

The page displays its generation and disclosure policy. Compare the generation with `manifest.json` before sharing an older export. Opening the investigation rebuilds missing or changed HTML from verified reports. If a refresh fails after a save, reopen the folder or run `python3 hopper_mcp.py workspace rebuild-index Case`.

## Cancel or resume an operation

Use **Cancel** on the progress indicator to stop an active request. The app allows 45 seconds for a normal request, including time spent waiting. Each helper starts in isolation. The app checks protocol compatibility before issuing commands. If a response is lost, the app checks the operation ID against the last 32 generation receipts. Reopen the investigation to inspect the latest selection and reports whenever the result is uncertain. Notes are saved separately. Preserve the draft and check the note on disk before retrying.

**Hopper Investigations → Record Local Diagnostics** enables local timings and counts. This setting starts off. Turning it off leaves earlier logs in place. Follow the [diagnostic review guide](hrt.md#review-local-diagnostics) before exporting anything.

## Migrate or recover a workspace

Close older writers first. Use a local disk and run these commands from the toolkit checkout. Substitute your folder names for `OldCase`, `CaseBackup` and `Case`. Keep the backup private. It includes notes and every original file, including historical evidence and damaged data.

```sh
python3 hopper_mcp.py workspace doctor OldCase
python3 hopper_mcp.py workspace migrate OldCase --dry-run
python3 hopper_mcp.py workspace migrate OldCase --apply --backup CaseBackup --destination Case
python3 hopper_mcp.py workspace verify Case
```

Version 1 workspaces open read-only. Review the dry run for invalid selections, unreadable notes, comparison failures and proof differences. Conversion verifies the backup before writing a separate version 2 folder. The copy keeps report IDs and regenerates current proof from the saved reports. Consult the original proof in `CaseBackup/original/evidence/` for historical numbering. Repeating the conversion with the same source and destination leaves subsequent work alone.

For a damaged version 2 workspace, substitute `repair` for `migrate` and choose fresh backup and destination names. A failed record or proof check removes that item from browsing and search. Repair copies verified members and preserves damaged originals in the backup. An invalid selection stays unset. If the manifest cannot establish membership, restore a known backup. Never infer membership from filenames.

```sh
python3 hopper_mcp.py workspace restore CaseBackup --destination RestoredCase
```

Restore checks the saved tree digest and verifies the new copy. Keep the converted folder and any later work separately. After interruption, reopen the original and retry. A digest detects accidental changes. Keep an independently trusted backup to guard against replacement of both data and receipt.

## Resume in Codex or Claude Code

Choose **Ask About This…** in the app to set the current report as the workspace selection. This changes local state only.

[![Ask About This sheet with the report ID, continuation prompt and optional client setup](assets/investigations/ask.png)](assets/investigations/ask.png)

- **Already connected** — Check that the selected report ID is in the connection’s scope. **Copy Prompt** names the current report. Copying a prompt never grants access to a new ID.
- **First connection** — Keep the app in a stable location. Expand **Not connected yet?**, choose Codex or Claude Code and review the commands. **Copy Setup Commands** puts them on the clipboard. Running them in Terminal creates a separate Python environment, installs the optional SDK and registers `hopper-rt`. For Claude Code run them in the project where you want the registration. See the [MCP guide](hopper_mcp.md) for connection checks, removal and explicit binary access.

> Use hrt_get_context, then hrt_inspect with evidence detail. Can x0 equal 2 when x1 equals 9? Preserve the joint outcomes and cite the report ID, step numbers and addresses. Use hrt_get_evidence to check each citation.

New setup commands use `--report` to pin this report. Reconfigure the connection to authorize another report. An existing `--saved-only` connection retains access to **all saved reports in this workspace**. Keep separate cases in separate folders. The app never starts a chat or sends a prompt. Your client controls what it sends to an assistant. Live analysis and verification require an explicitly configured `--binary`.

## Explain a crash report

Find where a program was when it crashed and which of its instructions led there. You need the crash report and the same build of the program. The app reads both and never runs the program.

1. Choose **Explain a Crash Report…** on the welcome screen, **File → Explain Crash Report…** or **Import → Crash Report…** in the toolbar.
2. Select the `.ips` file. **Choose File…** starts in `~/Library/Logs/DiagnosticReports`, where macOS keeps them. You can also copy the complete report from the crash dialog or Console and click **Paste**.
3. Select the app or the Mach-O file that crashed.
4. Save the result in the open investigation if it contains this program, or in a new one.

[![A crash report leads with the function to look at first, its call instruction, the exception message and a note that the crash address only shows where the process was stopped](assets/investigations/crash.png)](assets/investigations/crash.png)

**Where to look first** names the frame of your program that is closest to the crash, with its instruction and bytes. After an uncaught exception, that is the call that led to the throw. The crash address then only shows where macOS ended the process, and the app says so. This is a place to start. A backtrace does not prove the cause.

[![The exception backtrace marks the frame that threw, the frame to look at first and the frames confirmed in the binary, and folds five system frames into one row](assets/investigations/backtrace.png)](assets/investigations/backtrace.png)

The icon beside each frame says how much is known about it.

| Icon | Meaning |
|---|---|
| Green check mark | The instruction is in this binary. Click the row to inspect it. |
| Dashed circle | macOS recorded the frame. It is in another file, so there are no bytes to cite. Hover to see why. |
| Orange question mark | The instruction before the return address is not a call. The frame may be wrong. |

Switch between **Exception** and **Crashed thread** when the report has both. Long runs of system frames and the middle of very long backtraces fold into one row. Click it to open them. **Recorded by macOS** lists what the binary cannot confirm, such as exception codes and messages. Open **Registers of the crashed thread** for the recorded values.

**Different build** means that the build ID in the crash report does not match the program you selected. The recorded facts stay readable, without addresses. Choose **Use Another Build…** and select the program that crashed.

**Verify Binary…** checks the cited instructions again. It cannot check what macOS recorded.

> [!IMPORTANT]
> A crash report can retain names, paths, messages, thread and queue labels, symbols and register data. Path shortening is best effort. Review the saved JSON and HTML before sharing. A client using `--saved-only` can read every saved report in the workspace. The default projection withholds raw register values and crash messages.

See [Explain an Apple crash report](hopper_crash.md) for the command line, the rules behind each frame and the limits.

## Import object files

Choose **File → Import Object Files…**, select one or more Apple Silicon Mach-O `.o` files and choose a new investigation folder. Each supported slice gets its own report. The toolbar also offers **Import → Object Files in New Investigation…**. To try it from the checkout, build [Relocation.c](../examples/Relocation.c) without linking.

```sh
mkdir -p build
xcrun clang -arch arm64 -O1 -c examples/Relocation.c -o build/Relocation.o
```

[![Object inventory with an unresolved BRANCH26 relocation for the external symbol _add](assets/investigations/object.png)](assets/investigations/object.png)

Select **Evidence** and search for `_add`. In this build, the relocation at `__TEXT,__text+0x8` associates the branch with the undefined symbol `_add`. The branch’s immediate alone cannot establish its final destination. **File +0x190** in the screenshot is a byte offset within this object slice. Compiler flags can change both offsets. Symbol citations identify symbol-table records, and section citations identify section headers.

You can also create the same workspace and verify its saved inventory from Terminal. Choose a fresh folder each time.

```sh
python3 hopper_mcp.py init build/RelocationReview --binary build/Relocation.o
python3 hopper_review.py verify build/Relocation.o build/RelocationReview/reports
```

The importer supports thin and universal arm64 and arm64e Mach-O objects up to 64 MiB per slice, 4,096 symbols, 4,096 relocations and a 2 MiB inventory per slice. The reader records section metadata, symbol locations and relocation references. It does not link, run or decompile the object. Use a linked binary for the address-based Hopper explainers. Archives, LLVM bitcode and ELF objects are outside this importer’s scope.

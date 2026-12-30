# Explain an Apple crash report

A crash report names the build that crashed and the offset of every frame. With the same binary, those offsets become static addresses you can open in Hopper. `hopper_crash.py` reads the report, finds the matching slice and cites the instructions behind the crash.

Use Python 3.10 or later in the checkout. The command needs neither Hopper nor the MCP SDK, and it never runs the program.

```sh
python3 hopper_crash.py Shop.ips Shop.app/Contents/MacOS/Shop
python3 hopper_crash.py Shop.ips Shop.app/Contents/MacOS/Shop --out-json crash.json
```

macOS keeps crash reports in `~/Library/Logs/DiagnosticReports`. Select the Mach-O file inside the app, not the app folder. You can also copy the full text from the crash dialog or Console and pass it on standard input. Copy all of it, because the **Full Report** section holds the data.

```sh
pbpaste | python3 hopper_crash.py - Shop.app/Contents/MacOS/Shop
```

Prefer a window? [Hopper Investigations](hopper_investigations.md#explain-a-crash-report) shows the same explanation with a backtrace you can click. It also accepts the app folder.

## Read an explanation

This program asked an array for a sixth element. AppKit caught the exception and then stopped the process, so the crashing instruction itself says nothing about the array.

```
Explain This Crash  EXC_BREAKPOINT · thrown via -[Order addLine:] + 32
recorded   Exception thrown from the function before +[NSConstantArray new] in CoreFoundation (exception frame 2).
recorded   It was reached from -[Order addLine:] + 32 in Shop (exception frame 3).
confirmed  0x100000b84 bl 0x100000e80 is the call before the return address (exception frame 3). The function starts at 0x100000b68.
inferred   The process was stopped on purpose in +[NSApplication _crashOnException:]. The exception was thrown earlier. This instruction does not show the cause.
unknown    The crash report does not include the name or reason of the exception.
```

Every line starts with the kind of evidence behind it.

| Status | Where it comes from |
|---|---|
| `recorded` | macOS wrote it in the crash report. The binary cannot confirm it. |
| `confirmed` | The instruction and its bytes are in the selected binary. |
| `inferred` | It follows from recorded facts, confirmed instructions or both. |
| `candidate` | It is one possible reading. |
| `unknown` | The report does not say. |

Frames in system libraries are recorded but cannot be checked. Their code is in the dyld shared cache, so there are no bytes to cite. The saved report lists them under `unchecked`.

An explanation shows where the process was. It does not prove the cause.

## How frames are matched

Only the build UUID and architecture select a slice. File names never do. The static address is the preferred base of the slice plus the offset of the frame.

- **Different build**. If no UUID matches, the explanation says so and maps no addresses. The recorded facts stay readable.
- **Top frame**. The first frame of the crashed thread holds the exact instruction. So does the frame that a signal handler interrupted, and the explanation starts there when the handler only stops the process.
- **Other frames**. They hold return addresses. The explanation cites the call before the address.
- **Name + 0**. A call that never returns can be the last instruction of a function. Its return address is then the start of the next function, and macOS can record that function’s name. The explanation says *the function before* it, or uses the name from the crashed thread when that has the same frame.
- **Missing symbols**. The frame is shown as image and offset. The function start still comes from the binary.
- **Changed code**. macOS records the bytes at the crashing instruction. A difference from the binary is reported.

For a bad memory access, the explanation adds the recorded base register to the offset in the instruction. It reports a match only when the result is the recorded address.

## Save, verify and share

A saved explanation works like any other report in a [workspace](hopper_mcp.md). Register the same binary first.

```sh
python3 hopper_mcp.py init Review --binary Shop.app/Contents/MacOS/Shop
python3 hopper_mcp.py add Review crash.json
python3 hopper_review.py verify Shop.app/Contents/MacOS/Shop crash.json
```

Verification rebuilds every address, instruction and finding from the saved facts and the binary. It cannot check the facts that macOS recorded. A report for a different build gives the status `different build`, not `verified`. The SHA-256 digest under `source` identifies the original crash report.

To continue in the same binary, open a cited address in Hopper or pass it to `hopper_toolkit.py`.

## What is left out

The importer omits the following structured fields from new reports.

- The crash reporter key, incident ID, boot session UUID, user ID and process IDs
- Dates and times
- The Mac model and other hardware details
- The parent and responsible processes

Process, image and source file names, build UUIDs, versions, the source digest, messages, thread and queue names, symbols, selectors, register values and descriptions can remain. The importer shortens recognizable paths in text. Identifying names, path fragments, unrecognized paths and app data may survive. Existing reports are unchanged.

Review the saved JSON and HTML before sharing. A workspace-scoped assistant can read the permitted view of every saved report. The default view omits raw register values and crash messages. Check the [connection scope and launch options](hopper_mcp.md#choose-the-sharing-boundary). Use a separate workspace for sensitive reports.

## Limits

The reader accepts crash reports of bug type 309 up to 8 MiB, 1,024 threads, 1,024 frames per backtrace and 8,192 images. It explains the crashed thread and one exception backtrace. Registers are read from arm64 processes only. The tool does not collect or group crashes, and it does not symbolicate system libraries.

# Hopper command line

Run `./hrt` from the checkout with Python 3.10 or later. Use `python3 hrt` if the checkout lacks executable permissions. Run `./hrt --version` or add `--help` to a command group. Existing v2.x scripts and Hopper menu commands keep their own options.

```sh
./hrt inspect examples/StateUniversal 0x1000014cc --arch arm64e
./hrt explain decision examples/StateUniversal 0x1000014cc --arch arm64e --format json --out-json decision.json
./hrt report show decision.json
./hrt graph decision.json --format graphml
./hrt workspace init Case --binary examples/StateUniversal
./hrt workspace add Case decision.json
./hrt doctor Case
./hrt install --check
```

Use a decimal or hexadecimal virtual address for a linked image. Choose `arm64` or `arm64e` with `--arch`. Use `--caller` to supply a direct caller and `explain value --register x0` for register tracing. Add `--after` for the value following the selected instruction. Use the existing object and crash importers for other inputs.

`inspect` and `explain` default to text. With `--format json` they emit the local report ID, coverage, findings, limitations and steps. `--out-json` saves the original schema-one report. Local output can include sensitive details. `report` offers `show`, `compare`, `verify` and `search`. `graph` emits Mermaid or GraphML on stdout. Workspace, doctor, report and install commands emit JSON. Use [workspace recovery](hopper_investigations.md#migrate-or-recover-a-workspace) for migration and repair.

A successful command exits 0. Failed checks and negative verification results exit 1. Invalid inputs exit 2 with an error code and recovery guidance on stderr. `hrt mcp` delegates to the [existing MCP adapter](hopper_mcp.md) and retains its flags and output. For example, use `./hrt mcp probe Case --report "$REPORT_ID"` with the reviewed ID from the add operation. Serving reserves stdout for protocol messages.

## Read an archived decision

Run this example on any supported host. The two candidate pairs share a condition. Coverage stays partial.

```sh
./hrt report show tests/fixtures/compatibility/decision.json
```

## Review local diagnostics

Logging is off by default. To record operation counts and durations for one invocation, put `--diagnostics DIR` before its command group. For MCP, pass the option to `mcp serve`. The native app uses the directory shown here when recording is enabled.

```sh
LOG="$HOME/Library/Application Support/Hopper Investigations/Diagnostics"
./hrt --diagnostics "$LOG" workspace verify Case
./hrt doctor Case --review-diagnostics "$LOG"
```

Check the event list locally. Only events, operation IDs, durations and numeric counters are eligible. Inputs, reports, symbols, messages, notes and exception text stay out of the log. The file `events.jsonl` stops accepting events at 1 MiB. Move it aside privately to start another log. Failure to record diagnostics does not undo a successful save.

To export only the reviewed event list, set `DIGEST` to the digest from the review and choose a new output file. A changed log requires a new review. This command makes a local copy. Nothing is transmitted.

```sh
./hrt doctor Case --review-diagnostics "$LOG" --approve "$DIGEST" --export reviewed-events.json
```

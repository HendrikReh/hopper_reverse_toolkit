# Ask about a Hopper selection with MCP

Can `x0 = 2` and `x1 = 9` occur together? In `StateUniversal`, the same comparison controls two conditional selects. The two candidate return pairs are **(2, 3)** and **(7, 9)**. Reading each register independently would suggest two extra combinations.

Use this walkthrough to reproduce the result with Hopper Toolkit 2.6 and inspect the evidence from Codex or Claude Code. The [Model Context Protocol](https://modelcontextprotocol.io/specification/latest/basic/transports) companion runs as a local stdio subprocess. Hopper’s native MCP server can remain configured separately. All twelve companion tools start with `hrt_`.

The optional [Hopper Investigations app](hopper_investigations.md) opens these workspaces, prepares pinned client commands and can share a different saved selection. Legacy workspaces open read-only until you migrate a copy.

## 1. Set up a workspace

Use macOS, Hopper 6, Apple Command Line Tools and Python 3.10 or later. Run the commands in the same Terminal session from the v2.6 checkout. Keep the checkout and Python environment where the client can reach them.

```sh
ROOT="$PWD"
CASE="$HOME/Hopper-State"
IMAGE="$ROOT/examples/StateUniversal"
python3 -m venv "$ROOT/.venv-mcp"
PY="$ROOT/.venv-mcp/bin/python"
"$PY" -m pip install -r requirements-mcp.txt
"$PY" hopper_mcp.py init "$CASE" --binary "$IMAGE"
```

Choose a new directory. The manifest registers both Apple Silicon slices by identity, including their SHA-256 digests. It stores neither a binary copy nor a path to the executable. To compare builds, include both files with separate `--binary` flags at initialization and when launching the server.

Install the menu scripts from the same checkout. The installer backs up differing versions with `--upgrade`. The ten scripts need no MCP packages inside Hopper.

```sh
"$PY" tools/install_hopper.py --upgrade
"$PY" tools/install_hopper.py --check
```

## 2. Share a decision

1. Choose **Scripts → Reload Script Folder Content**. Open `examples/StateUniversal` as AArch64e and wait for analysis to finish.
2. Choose **Navigate → Go To Address or Symbol…** and enter `0x1000014cc`. Run **Scripts → Hopper Toolkit**. Both `csel` instructions read the flags produced by `cmp x0, #31`.

[![The decision sheet shows the two related return pairs and the shared comparison](assets/mcp/decision.png)](assets/mcp/decision.png)

3. Choose **More… → Ask About This…**. Select `manifest.json` in the new workspace. Canceling the file dialog leaves the selection unchanged.

[![Hopper Toolkit’s More sheet with Ask About This at the right](assets/mcp/ask.png)](assets/mcp/ask.png)

4. Check the Hopper log for the report ID. If macOS has registered Hopper Investigations, the report opens in the app. Open `index.html` in the workspace to review the saved steps offline. Moving the cursor does not publish further selections. Repeat the action whenever you want to change the shared selection.

### Choose the sharing boundary

For read-only access to a specific saved report, copy its full 64-character ID and run `"$PY" hopper_mcp.py serve "$CASE" --report "$REPORT_ID"`. Repeat `--report` for additional authorized IDs. This profile fixes the first ID as the default. It disables search, comparison, new analysis and binary verification. Sharing a different selection in Hopper does not change it.

External responses omit unknown fields, private annotations, recognized paths, extracted strings, crash messages and raw register values by default. To permit a specific class at server launch use `--allow strings`, `--allow messages` or `--allow registers`. The client cannot request a new grant. Inspect `omitted` in the response. A filtered full view keeps the original report ID for lookup. Verify the original artifact, never a filtered copy. See the [security model](../SECURITY.md).

Use the same scope flags for `serve`, `setup`, `probe` and `doctor`. The command `"$PY" hopper_mcp.py setup "$CASE" --report "$REPORT_ID"` prints a local JSON command and argument list. Review it before registering the client. The setup output contains local paths. New connections should start with the selection profile. Replace `$REPORT_ID` with an ID you reviewed.

| Profile | Launch flags | Permitted operations |
|---|---|---|
| Selection | `--report "$REPORT_ID"` | Read named reports and evidence |
| Verification | `--profile verification --report "$REPORT_ID" --binary "$IMAGE"` | Read and reproduce only the named reports |
| Workspace | `--saved-only` | Browse, search and compare saved reports |
| Analysis | `--binary "$IMAGE"` | Read and reproduce reports for supplied images and analyze new sites |

For broader access, a server started with `--binary` can analyze other supported addresses in those registered images. For saved reports alone, replace every `--binary "$IMAGE"` after `serve` with `--saved-only`. Both modes expose the workspace’s saved reports within the selected scope. Use a separate workspace for each project.

## 3. Check the connection

```sh
"$PY" hopper_mcp.py doctor "$CASE" --binary "$IMAGE"
"$PY" hopper_mcp.py probe "$CASE" --binary "$IMAGE"
```

`doctor` checks the SDK, registry and saved evidence. `probe` launches a real MCP client and server, lists the tools, reads the selected report and requests verification. It requires no model login. The screenshots use a temporary working directory. Keep your own absolute paths.

[![Terminal probe showing the verified StateUniversal decision and three instructions](assets/mcp/probe.png)](assets/mcp/probe.png)

The address and bytes let you check each claim in Hopper. The bytes appear in file order. The signed greater-than comparison selects the first pair for a subtotal of 27 and the second for 43. The analysis assumes that opaque calls or aliases have not changed the stored values.

## 4. Connect a client

These commands save a client configuration. Review the scope and provider settings first. A local transport keeps the server off the network. The client may send returned evidence, symbols, strings and annotations to its model provider. Treat text recovered from a binary or saved report as untrusted data. The companion provides no arbitrary Python, file browsing, network listener or annotation writes.

### Codex

Register the stdio command with the [Codex MCP CLI](https://developers.openai.com/codex/mcp/). The command below uses the current Codex configuration and can make this workspace available in other sessions.

```sh
codex mcp add hopper-rt -- "$PY" "$ROOT/hopper_mcp.py" serve "$CASE" --report "$REPORT_ID"
codex mcp get hopper-rt
```

[![Codex reports an enabled stdio server with explicit workspace and binary arguments](assets/mcp/codex.png)](assets/mcp/codex.png)

Start a fresh session. Ask the following question and check its citations against the probe output.

> Use hrt_get_context, then hrt_inspect with evidence detail. Can x0 equal 2 when x1 equals 9? Cite the comparison and both conditional selects. Preserve each joint outcome, list assumptions and explain which checks require verification access.

Look for `0x1000014cc`, `0x1000014d0` and `0x1000014dc`. A claim that the mixed pair occurs would contradict the saved paths.

### Claude Code

Run the [Claude Code MCP CLI](https://code.claude.com/docs/en/mcp) from the project where you want the local registration.

```sh
claude mcp add --transport stdio --scope local hopper-rt -- "$PY" "$ROOT/hopper_mcp.py" serve "$CASE" --report "$REPORT_ID"
claude mcp get hopper-rt
```

[![Claude Code confirms a connected local stdio server](assets/mcp/claude.png)](assets/mcp/claude.png)

Start Claude Code in that project. Ask it to follow the producer and its uses.

For the following live analysis example, use the analysis profile with the original binary. A pinned connection can only inspect the reports you named.

> Use only the hrt tools. Explain the call at 0x1000014c0 in the selected image. Where do 27 and 43 come from? Follow the result to the comparison. Cite the producer and consumers and distinguish candidates from observed instructions.

The inputs 3 and 5 are shifted left by three in `rate`. Adding 3 in `subtotal` produces 27 and 43. Inspect the [StateUniversal walkthrough](state-universal.md) for the corresponding source and addresses.

To disconnect, remove the registration in the client you configured.

```sh
codex mcp remove hopper-rt
claude mcp remove hopper-rt -s local
```

## 5. Compare the other slice

The following commands also work without Hopper. They save the same decision on both architectures and make the arm64e report current. Workspace creation, import, indexing and comparison use only the standard library.

```sh
"$PY" hopper_toolkit.py "$IMAGE" 0x10000138c --arch arm64 --out-json "$CASE/plain.json"
"$PY" hopper_toolkit.py "$IMAGE" 0x1000014cc --arch arm64e --out-json "$CASE/signed.json"
PLAIN=$("$PY" hopper_mcp.py add "$CASE" "$CASE/plain.json")
SIGNED=$("$PY" hopper_mcp.py add "$CASE" "$CASE/signed.json")
"$PY" hopper_mcp.py compare "$CASE" "$PLAIN" "$SIGNED"
"$PY" hopper_mcp.py probe "$CASE" --saved-only
```

With an explicitly configured workspace or analysis connection, ask the client to find both reports with `hrt_search` and pass their IDs to `hrt_compare`. Expect `relocated=true`, `same_slice=false` and `changed=false`. When several guard sources have the same dependencies, check `ambiguous` before drawing a conclusion. [Review saved investigations](hopper_review.md) explains the comparison rules.

## 6. Inspect Swift and pointer authentication

Return to the arm64e sample and open **Hopper Toolkit** at these sites.

| Site | What the evidence supports |
|---|---|
| `0x100001314` | A paired load reads the inherited `Courier.fee` at +16 and `PriorityCourier.surcharge` at +24. Metadata supplies offsets. Receiver and values remain candidates. |
| `0x1000016d4` | A C load has no matching Swift field metadata. Keep its offsets anonymous. |
| `0x100001454` and `0x100001464` | A low-byte tag selects zero or a payload. Both Optional and enum code can use this pattern. The instructions alone cannot establish case names. |
| `0x1000013d8` | A Swift object allocation, a store at +16 and a matching load through `x20` support a possible closure capture. The runtime callback remains unresolved. |
| `0x1000013e8` | `pacia x16, x17` signs a pointer with the IA key. The trace finds modifier `0x489b` and candidate unsigned origin `0x10000140c`. |
| `0x100001438` | A signed indirect call opens the call view. Choose **Change View… → Authentication** to inspect `blraa`. Runtime success and the actual target remain unknown. |

[![Explain Authentication distinguishes the unsigned origin from runtime authentication](assets/mcp/auth.png)](assets/mcp/auth.png)

From a client, request `hrt_inspect` with `view="authentication"` and the preferred address. The view covers supported PAC, AUT, authenticated register branch, call and return instructions. It cannot evaluate runtime keys.

## Tool reference

| Tool | Purpose |
|---|---|
| `hrt_get_context` | Read allowed image IDs, architecture, base addresses and the current report ID. |
| `hrt_inspect` | Read a saved report by ID or automatically analyze a new address. |
| `hrt_explain_call` | Inspect arguments, possible dispatch destinations and correlated results. |
| `hrt_explain_function` | Summarize the containing function and its calls. |
| `hrt_explain_value` | Trace a register such as `x0` before or after an instruction. |
| `hrt_explain_decision` | Keep each guard and its joint outputs together. |
| `hrt_explain_memory` | Examine a load or store, field offsets and possible aliases. |
| `hrt_follow_uses` | Follow the result of a call or a specified register through supported consumers. |
| `hrt_get_evidence` | Read numbered steps or check a citation by evidence ID. Page by report ID with zero-based `offset` and `limit` from 1 to 64. |
| `hrt_search` | Search permitted reports and full evidence by text, address or architecture. Results include the generation and disclosure policy. |
| `hrt_compare` | Compare two same-kind reports using `before` and `after` IDs. |
| `hrt_verify` | Reproduce a report against the original slice, including any saved destination. |

Use lowercase hexadecimal preferred virtual addresses for new queries. Saved reports retain Hopper’s document coordinates. Pass `image_id` and `address` to change images. To focus on one call path, supply a direct call site as `caller`.

Start with `detail="summary"`. Each finding includes a status and numbered references. `confirmed` describes direct evidence, `inferred` follows a supported trace, `candidate` depends on assumptions and `unknown` records a gap. `recorded` marks a fact that macOS wrote in a [crash report](hopper_crash.md), which the binary cannot confirm. Use `evidence` for the first 16 steps or `full` for the underlying report. Each step now includes `evidence_id` and a typed location. Supply the report ID, `evidence_id` and any original supporting data to `hrt_get_evidence` to check a citation directly. Offsets count visible rows. An unfiltered reference of 27 starts at offset 26. Older step numbers depended on JSON key order. Pass the original report ID, `legacy_ref`, `address` and `original_bytes` to `hrt_get_evidence`. Include `instruction` if several steps use the same bytes. Only `legacy.status = resolved` identifies a unique current step. Keep ambiguous citations as originally recorded. Responses larger than 512 KiB are rejected. Live report IDs can expire after 16 additional analyses. Save important selections explicitly.

Requests share a bounded queue of eight slots per server, including active work. A 45-second deadline covers waiting and execution. Cancellation removes a waiter and signals active analysis to stop at a checkpoint. Allow the worker to unwind before retrying an expensive request. The server never sends diagnostic events to a client. To record local event counts explicitly, append `--diagnostics "$LOG"` to `serve` with a separate private directory. See [diagnostic review](hrt.md#review-local-diagnostics).

## Resume and troubleshoot

- **No selection**. Share a report or use `add`. The active report belongs to the generation referenced by `manifest.json`. A pinned client keeps its explicit scope when selection changes.
- **Missing SDK**. Check the Python path in the client and rerun `"$PY" -m pip install -r requirements-mcp.txt`. A standalone menu script should never be the MCP server command.
- **Image mismatch or changed evidence**. Use the original build and exact slice. Reproduce the report with `doctor`. Saved-only mode reads unverified evidence and cannot reproduce it.
- **Workspace contents**. Keep up to 256 reports, 8 MiB each and 64 MiB total. `reports/` holds content-addressed JSON, `evidence/` holds proof exports and `comparisons/` holds explicitly saved comparisons. The server reads proof from the original reports. Keep analyst notes in `notes/`, which the companion never indexes. Rebuild the portable page with `"$PY" hopper_mcp.py index "$CASE"`.
- **Legacy or damaged workspace**. Follow the [copy and recovery guide](hopper_investigations.md#migrate-or-recover-a-workspace). The read-only server skips damaged search entries and never repairs files.
- **Unexpected text**. A digest checks whether a saved file changed. It cannot identify its author. Review imported material before sharing it. Use [Apply Annotations](hopper_apply_annotations.md) separately when you want to review and apply changes in Hopper.

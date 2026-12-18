# Explain This Branch

[Install the Scripts menu](preview-universal.md#install-the-scripts-menu) · [Follow the renderer decision](preview-universal.md#explain-this-branch)

Select the decision instruction in Hopper, then choose **Scripts → Explain This Branch**. Use **Go to evidence…** to jump to a destination or the instruction that supplied a tested register. The numbered list is in the log. Choose **Return to origin** to compare paths from the same instruction.

| Selection | Interpretation |
|---|---|
| `cbz`, `cbnz` | Compare the selected register with zero at the encoded width |
| `tbz`, `tbnz` | Test one bit, including bit numbers above 31 on an X register |
| `b.cond` | Check the condition against supported flag definitions such as `cmp` and `tst` |
| `csel` | Select between two register inputs. This instruction has no branch destination. |

Select the branch that consumes the comparison. The report includes the contributing comparison when the trace can follow it. `taken` is true or false only when all traced paths support that outcome. For a conditional select it indicates the condition value. A null result preserves disagreement or missing evidence. Check `status`, `outcomes`, `input` or `selection`, `warnings` and `evidence` in JSON.

On PreviewUniversal, `w20` comes from a helper result. The trace recovers the possible helper input `--poster` and follows up to 16 instructions along each arm looking for a supported allocation. This leaves the result of the helper unknown. A candidate allocation need not be the runtime receiver.

## Run in Terminal

```sh
python3 hopper_explain_branch.py examples/PreviewUniversal 0x100000eb8 --arch arm64e \
  --out-json branch.json --out-md branch.md
python3 hopper_explain_branch.py examples/PreviewUniversal 0x100000e14 --arch arm64
```

Use **Choose caller…** with a number or address in Hopper or `--caller` in Terminal to scope the trace to a direct call site. **Save report…** writes Markdown for a `.md` name or JSON otherwise. Branch reports are read-only and make no annotation proposals. The [register tracer limits](hopper_explain_value.md#what-the-reader-can-follow) apply.

## Explain Decision

Select a comparison, conditional branch or conditional selection and use **Explain Decision…**. Inspect the tested inputs, effects, and related outcomes. Use **Save Investigation…** for JSON. The CLI equivalent is `python3 hopper_explain_branch.py examples/StateUniversal 0x1000014cc --arch arm64e --decision --out-json decision.json`. [Try the illustrated example](state-universal.md#compare-decisions).

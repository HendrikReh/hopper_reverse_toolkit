# StateUniversal walkthrough

How can three calls in different Swift functions share one decision? Follow a shipping quote through [StateUniversal](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/StateUniversal) in Hopper. The price, courier charge and closure result all depend on the same input. A coupon changes a separate calculation.

[Install the eleven scripts](preview-universal.md#install-the-scripts-menu) · [Source, checksums and both address columns](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/state/README.md)

Open the stripped executable as **AArch64e** and wait for analysis to finish. The first ten screenshots use Hopper 6.7.0 and toolkit v1.11.0. Use **Navigate → Go To Address or Symbol…** for each address below. All investigation steps work without executing the sample.

[Download {{ site.release }} scripts and samples (ZIP)](https://github.com/{{ site.repository }}/archive/refs/tags/{{ site.release }}.zip){: .walkthrough-download }

[Compare decisions and inspect memory](#compare-decisions) · [Create an offline review](hopper_review.md)

## Start with a known input

1. Go to `0x1000014a4`. Choose **Scripts → Explain This Call**. The first argument is `5`. The instruction after the call adds two to the result in `x0`.

[![Hopper shows the input 5 and the addition after the call](assets/state-universal/invoice-call.png){: width="1142" height="240" loading="lazy" }](assets/state-universal/invoice-call.png)

2. Choose **Explain Result…**. The nested function shifts 5 left by three to give 40. The next function adds 3 and returns 43. The function containing the selected call adds 2 and returns **45**.

[![The invoice result dialog shows all three arithmetic steps](assets/state-universal/invoice-result.png){: width="926" height="96" loading="lazy" }](assets/state-universal/invoice-result.png)

3. Choose **Show Evidence…**. Find the number for `0x100001470` in the log and enter it. Check the shift, then choose **Return to origin**. Repeat at `0x100001484` to see the inner call. Its enclosing function has more than one caller. Choose **Choose caller…** and enter `0x1000014a4` to reproduce the input 5.

## Trace two stored fields

At `0x1000011f8` choose **Scripts → Explain This Call**. The authenticated register call goes through a Swift protocol witness table. Hopper lists two possible implementations of `Pricing.total`.

[![The call dialog lists Standard and Express for requirement zero of Pricing](assets/state-universal/pricing-call.png){: width="944" height="160" loading="lazy" }](assets/state-universal/pricing-call.png)

Choose **Explain Result…**. The first implementation multiplies 3 units by the stored price 4 and adds the fee 2. The second adds 2 extra units to 5 and multiplies by the price 8. The wrapper adds 1 in both cases.

[![Two pricing formulas use the names price, fee and extraUnits and lead to 15 and 57](assets/state-universal/pricing-result.png){: width="926" height="144" loading="lazy" }](assets/state-universal/pricing-result.png)

Use **Show Evidence…** to check the stored field names, offset records, stores and loads in the log. Both types have two integer fields. Offset 8 means `fee` on one path and `extraUnits` on the other. The type record and the matching witness table distinguish them.

## Compare the paths

Choose **Compare Paths…** on the result sheet. Look for bit 0 of the return value produced at `0x100000c10`. The program tests this same bit when choosing the quote and courier. These are the supported combinations for the three wrappers.

| Bit | Pricing at `0x1000011f8` | Courier at `0x100001364` | Capture at `0x100001398` |
|---|---|---|---|
| 0 | 15 | 6 | 12 |
| 1 | 57 | 19 | 22 |

[![Compare Paths groups the three calls under two settings of the same bit](assets/state-universal/rush-paths.png){: width="500" height="192" loading="lazy" }](assets/state-universal/rush-paths.png)

For example, pricing 15 and courier 19 require opposite values of the same bit. Combining those independent lists would invent a path. Check [main.swift](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/state/main.swift) to associate the bit with `--rush`. The separate `--coupon` choice never appears in this comparison.

## Check the override and capture

At `0x100001364` run **Explain This Call → Explain Result…**. The override loads `Courier.fee` from `x20 + 16` and `PriorityCourier.surcharge` from `x20 + 24`. With 5 units, 9 in fees, a surcharge of 4 and the wrapper’s 1, the result is 19.

[![Hopper distinguishes the inherited fee and the surcharge in the subclass](assets/state-universal/courier-result.png){: width="926" height="144" loading="lazy" }](assets/state-universal/courier-result.png)

Repeat at `0x100001398`. The same closure body sees a captured price of 4 or 8. The capture name in the dialog describes the storage. The source supplies the meaning of that integer.

[![One closure body produces 12 or 22 depending on the capture](assets/state-universal/capture-result.png){: width="926" height="144" loading="lazy" }](assets/state-universal/capture-result.png)

At `0x100001438`, try the escaping closure. The context arrived through another function. **Explain Result…** leaves the result unknown and offers no proposal. The C callback at `0x1000016f4` is another example where the trace stops. You can still follow how the caller uses the return register.

[![An escaping closure has no verified candidate body](assets/state-universal/escaping-result.png){: width="773" height="96" loading="lazy" }](assets/state-universal/escaping-result.png)

## Follow the comparison

At `0x1000014c0` open **Explain This Call → Explain Result… → Follow Uses…**. The input of this call remains unresolved. The result feeds a comparison at `0x1000014cc`. Two conditional selections consume those flags.

[![The forward uses include a comparison, two conditional selections and a return](assets/state-universal/band-choices.png){: width="500" height="128" loading="lazy" }](assets/state-universal/band-choices.png)

Choose **2** to visit the zone selection at `0x1000014d0`. Use **Return to origin** and repeat with **3** to find the lane at `0x1000014dc`. Run **Scripts → Explain This Branch** at either selection to check the signed comparison against 31. Both outputs depend on the same comparison.

[![Hopper confirms the move to the zone selection and offers Return to origin](assets/state-universal/band-return.png){: width="500" height="64" loading="lazy" }](assets/state-universal/band-return.png)

## Save and reproduce the investigation

Return to `0x1000011f8` and choose **Explain Result… → Save Investigation…**. Save `pricing.json`, then repeat with `pricing.md` for a readable copy. Reopen the JSON using **Scripts → Explain This Call → Open Investigation…**. If the current instruction is a different call, check **More…** for that action. The script rechecks the slice and recomputes the evidence before offering navigation. Markdown is for reading.

Run these commands from the toolkit root to repeat the analysis on the universal file. The report includes both result alternatives. The comparison groups the three related calls.

```sh
python3 hopper_explain_call.py examples/StateUniversal 0x1000011f8 --arch arm64e \
  --compare-paths --out-json comparison.json --save-investigation quote.json
python3 hopper_explain_call.py examples/StateUniversal --arch arm64e \
  --open-investigation quote.json --out-md quote.md
python3 hopper_explain_value.py examples/StateUniversal 0x1000014c0 x0 \
  --after --follow-uses --arch arm64e
```

For the arm64 slice, start at `0x100001120` for pricing and `0x100001380` for the comparison. The [address card and output table](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/state/README.md) cover both slices and all four flag combinations. The [call reference](hopper_explain_call.md#explain-a-result) explains which calculations can be recovered.

## Compare decisions

On arm64e, go to `0x1000014cc`. Choose **Scripts → Explain This Branch → Explain Decision…**. The comparison with 31 supplies the flags for both selections. Follow Inputs shows the subtotal calculation. Follow Effects lists the two consumers. The only observed pairs are (2, 3) and (7, 9).

[![One comparison selects both return registers](assets/state-universal/state-decision.png){: width="926" height="160" loading="lazy" }](assets/state-universal/state-decision.png)

Repeat at `0x100001464` and choose **Compare Paths…**. The tag and the quote are independent. Compare the four totals with the [source and output table](https://github.com/{{ site.repository }}/blob/{{ site.release }}/examples/state/README.md#check-the-arithmetic). The two call addresses identify bit producers. The flag names come from the sample source. **Save Investigation…** writes JSON for [offline review](hopper_review.md).

[![Two independent bits yield four discounted totals](assets/state-universal/state-discount.png){: width="926" height="176" loading="lazy" }](assets/state-universal/state-discount.png)

At `0x100001314`, choose **Scripts → Explain This Memory**. Select **Show Layout…** to see how a paired load reads fee and surcharge. Use **Go to Store…** to check initialization. Compare this with the C load at `0x1000016d4`. Its offsets and candidate values are visible without a Swift type.

[![Verified field displacements and candidate values in PriorityCourier](assets/state-universal/state-layout.png){: width="746" height="128" loading="lazy" }](assets/state-universal/state-layout.png)

For a stored closure capture, select `0x1000013d8` on arm64e or `0x1000012b8` on arm64. **Hopper Toolkit** shows a store of x19 at offset 16 with candidate values 2 and 9. These come from the selected fee. The later indirect call can still have an unknown target.

These three views were captured in Hopper with the v1.12 scripts. The candidates assume no intervening mutation through aliases or opaque calls. The evaluator bounds replay to two independent flag producers, three nested direct calls and 768 steps per attempt. It stops on loops and unsupported transitions.

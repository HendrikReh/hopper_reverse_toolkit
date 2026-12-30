# Historical report corpus

These files preserve the original UTF-8 output and object-key order. Run `python3 -B -m unittest -v tests.phase0.test_baseline` from the checkout. The tests read the archive and create disposable workspaces. Replaying a linked image requires Apple Command Line Tools. The saved-only checks run without them.

| File | Input and operation |
|---|---|
| decision-2.2.0 | Tag v2.2.0 at 1c15603, StateUniversal arm64e decision 0x1000014cc |
| decision and plain | v2.5.1 at 07b1664, same decision and arm64 counterpart 0x10000138c |
| call and swift | StateUniversal arm64e at 0x1000014c0 and 0x100001314 |
| dispatch | Arm64e call 0x1000011f8 with the first candidate and its destination |
| object | Synthetic tests.test_objects.sample and hopper_object.inventory for arm64 |
| crash | tests.test_crash.bad_access encoded with data, paired with program(WORDS, (LOAD, MAIN)) |

Capture linked reports with the named tag's hopper_toolkit.AnalysisContext and inspect_site (automatic selection). For dispatch, wrap the call, first candidate and function_report at its implementation in make_investigation. Write with write_json. The other captures use 07b1664. The manifest pins the raw file SHA-256, canonical report ID, step count and first four available historical citations. The full proof remains in each report. Add fixtures under fresh names and independently review findings before extending the manifest. Never refresh expectations as part of tests.

The compatibility target here is schema 1 from the two listed versions and the saved workspace built from those reports. This corpus makes no blanket guarantee for intervening releases. Separate expected failures in tests.phase0.test_review_regressions isolate review findings avr.1–3. Remove each marker when its fix lands and add the issue's full regression cases.

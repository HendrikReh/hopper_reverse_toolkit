# Phase 0 baseline

[Qualification targets](qualification.md) · [Contributor commands](../../CONTRIBUTING.md) · [Fixture provenance](../../tests/fixtures/compatibility/README.md)

## Compatibility

The engine at `07b1664` (v2.5.1) was unchanged by specification commit `d185919`. Before extraction, 68 portable tests and 160 MCP tests passed on the Apple Silicon review host. These suites overlap the previously recorded 753-test full unittest run. The native checks exercised the 33-step decision, both slices, a private note and a synthetic crash. The local package was ad hoc signed. This is separate from release qualification and from using the real Hopper UI.

Eight archived reports preserve both v2.2.0 and v2.5.1 data. The compatibility tests verify exact original bytes, digest, first available references, step counts, selected findings, cross-slice comparison and available binary reproduction. The baseline intentionally records three expected failures for legacy key-order citations, same-body candidate filtering and partial capacity rejection. The Phase 1 follow-up below records their regression coverage.

## Performance method

Run `just benchmark-smoke` to validate the harness. Run the full corpus on an idle Mac for comparable timings. The last case may take several minutes. Redirect stdout to a new file outside the source tree.

```sh
just benchmark --repeats 4 > /tmp/hrt-benchmark.jsonl
```

The first JSON line describes the environment and source revision. Each subsequent line holds a case name, input length and digest, first invocation, repeated samples, median and nearest-rank p95 for the repeated samples. Cases requiring Apple tools emit an explicit skip on other hosts. Only repository examples and synthetic data are used. Compare identical fixture digests, operating systems, toolchains and repeat counts.

- Each import uses a fresh empty workspace. The first call is cold for that case in the running process. Later calls reuse the interpreter and may benefit from system caches. The harness does not flush filesystem caches or include process startup. Opens reuse the last imported workspace.
- Timed work excludes fixture construction. Wall time includes waits. CPU time and filesystem block counters cover the current process. The RSS high-water mark is cumulative for that process. Zero block counts can reflect cached I/O. Report loads and report digest calls count the corresponding workspace operations, not all reads or binary hashing.
- The corpus includes three linked images, a 25,000-edge graph export, a synthetic 1,500-symbol Mach-O inventory, a synthetic crash and saved report collections. The graph metric measures serialization and replacement. The image cases use fresh analysis contexts.

## Reading the measurements

For n distinct new reports, the original importer loads prior reports for capacity checks, reads each intermediate collection to render HTML, then loads the final snapshot. Its observed work follows n × (n + 1). In particular, 64 imports made 4,160 loads. This characterizes a defect. The counts must be allowed to improve.

The [qualification targets](qualification.md#limits-and-performance) are provisional. CI verifies the corpus shape, evidence identities and correctness. It does not enforce wall-clock thresholds. Absolute performance gates require repeat measurements on a controlled host.
## Phase 0 test and coverage results

On the review Mac, Python 3.10.20 and 3.13.5 each passed 84 portable cases with the same three expected failures. Python 3.13.5 passed 766 cases in the full coverage run and three additional benchmark and property cases in an appended run. The seven independent packaging tests and the local native checks also passed. These are local results. Hosted CI must be observed separately.

The coverage configuration measured 1,269 of 2,318 branches (54.75%) and 57.57% combined statement and branch coverage. The extracted identity contract exercised both branches. The denominator excludes tools, tests and ten mixed standalone files. Some canonical sections are currently exercised only through embedded copies, so these numbers measure direct source execution and cannot establish total semantic coverage. Use the same scope for comparisons until further extraction.

In disposable copies, inserting an adapter import in the core failed the dependency check, changing the generated identifier error text failed synchronization and appending a newline to a frozen report failed the byte check. These controls establish that the gates reject representative faults.
## Initial performance run

[Raw samples](baseline-v2.5.1.jsonl) cover 14 cases with three invocations each on Darwin 27.3.0 arm64, Python 3.13.5 and Apple Clang 21. The recorded revision is the specification commit. The benchmark ran from the Phase 0 working tree against v2.5.1 behavior. Other validation jobs shared the machine. The two repeated samples are too few to estimate tail latency reliably. Use these timings to reproduce the experiment, not as release thresholds.

| Case | First ms | Repeated median ms | Report loads per run | Report digests per run |
|---|---:|---:|---:|---:|
| graph-25000 | 8.88 | 7.68 | 0 | 0 |
| object-1500 | 2.19 | 3.26 | 0 | 0 |
| crash | 0.82 | 0.65 | 0 | 0 |
| PreviewUniversal | 101.35 | 45.96 | 0 | 0 |
| DispatchUniversal | 50.95 | 42.77 | 0 | 0 |
| StateUniversal | 46.58 | 6.71 | 0 | 0 |
| import-16 | 402.83 | 424.09 | 272 | 288 |
| open-16 | 14.51 | 37.13 | 16 | 16 |
| import-64 | 5725.37 | 7584.92 | 4160 | 4224 |
| open-64 | 293.77 | 239.93 | 64 | 64 |
| import-128 | 22097.87 | 52424.06 | 16512 | 16640 |
| open-128 | 621.88 | 563.53 | 128 | 128 |
| import-256 | 285777.57 | 102979.61 | 65792 | 66048 |
| open-256 | 415.42 | 381.07 | 256 | 256 |

All three invocations at each size had identical import operation counts. Quadrupling from 64 to 256 reports multiplied loads by 15.8. The first repair should preflight capacity and rebuild once per batch. Re-run the same corpus afterwards to measure the change.

## Phase 1 follow-up

The three reproductions now pass as ordinary tests. The citation tests replay the entire archived proof order and repeat rendering with reversed and sorted object keys. Candidate filtering tests exercise different receivers with the same body, including a legacy selection that cannot distinguish two slots. The import rejection test compares every workspace file before and after the failed request and reopens the MCP selection.

[Phase 1 samples](phase-1-measurements.jsonl) use the same fixture digests, machine, Python and three-run command as the initial measurement. The recorded revision is the Phase 0 parent of the local changes. Other jobs shared the machine. The operation counts were identical across all three runs at each size.

| Imported reports | Original loads | Phase 1 loads | Phase 1 digests | Phase 1 repeated median ms |
|---:|---:|---:|---:|---:|
| 16 | 272 | 16 | 32 | 134.53 |
| 64 | 4,160 | 64 | 128 | 785.79 |
| 128 | 16,512 | 128 | 256 | 1,998.33 |
| 256 | 65,792 | 256 | 512 | 4,773.41 |

Each new report is hashed during planning and checked again when the native snapshot opens. Index generation uses the planned records once. A capacity rejection precedes publication. Individual replacements remain atomic, and a process or disk failure can still interrupt the batch.

For the 25,000-edge case, a separate comparison started Python `tracemalloc` after constructing the fixture and measured one complete atomic export per implementation. The original serializer peaked at 4,290,403 bytes and the 512-row encoder at 139,702 bytes. Output matched byte for byte. With tracing off, the median of five warm exports rose from 8.35 to 11.53 ms. The shared-host corpus run was noisier at 29.67 ms for the new encoder. These timings describe the tested workload. Peak allocation depends on the size of individual rows.

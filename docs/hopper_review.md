---
title: Review saved investigations
---

[Download {{ site.release }} scripts and samples (ZIP)](https://github.com/{{ site.repository }}/archive/refs/tags/{{ site.release }}.zip){: .walkthrough-download }

Use Python 3.10 or later in the checkout. The graph command reads one saved JSON explanation or call investigation. It needs neither Hopper nor the original executable.

```sh
python3 hopper_explain_branch.py examples/StateUniversal 0x1000014cc --arch arm64e --decision --out-json decision.json
python3 hopper_review.py graph decision.json decision.mmd
python3 hopper_review.py graph decision.json decision.graphml
```

Each candidate has its own node. Read evidence addresses, confidence and unresolved dependencies before drawing conclusions. A graph describes the saved record. It cannot establish that the saved record is accurate.

To start from several addresses, [create a verified batch](hopper_toolkit.md#collect-and-verify-several-sites). Use the resulting directory with each command below.

[Hopper Investigations](hopper_investigations.md) lets you search, verify and compare these reports in a Mac window. It also supports [relocatable object files](hopper_investigations.md#import-object-files).

## Search a collection

Pass individual files or a folder of explanation JSON files. A folder search includes its immediate JSON files. It stops on invalid reports and identifies the file. The limits are 256 files, 8 MiB each and 64 MiB total.

```sh
python3 hopper_review.py search decision.json --address 0x1000014d0
python3 hopper_review.py search decision.json --query 'x1 = 9' --kind decision --arch arm64e --json
```

Address matching includes evidence steps and call sites in the coordinates recorded by Hopper. Use `--unresolved` for saved limitations and warnings. JSON results include the slice digest for grouping records from the same binary.

## Compare slices or builds

Choose equivalent sites manually. The sample address card links the same comparison across the two architectures.

```sh
python3 hopper_explain_branch.py examples/StateUniversal 0x10000138c --arch arm64 --decision --out-json plain.json
python3 hopper_review.py compare decision.json plain.json --fail-on-change
```

The comparison reports movement and slice identity separately from changes in result tuples, method and wrapper values, fields, predicates and uncertainty. It matches guard producers by instruction and use patterns, then uses affected outputs to distinguish similar producers. Temporary register names and equivalent shifts and multiplications are normalized. The `ambiguous` array lists sources that could not be paired across images. Ambiguity sets `changed` so automated checks stop for review. Look at `call_instructions` for differences such as `blr` versus `blraa`. Matching observations do not prove that the instructions have identical behavior. The optional switch exits with status 1 when observations differ.

## Verify the original evidence

```sh
python3 hopper_review.py verify examples/StateUniversal decision.json plain.json
```

This command reads the Mach-O and recomputes each supported report with the saved architecture. Use a matching original or the identical extracted slice. Incomplete analysis, mismatched image identity, edited bytes or a changed proof stop the check with a nonzero exit. Rerunning can require Apple command line tools. Verification establishes reproducibility of the saved analysis. It cannot confirm which path a running program selected.

## Read a collection offline

```sh
python3 hopper_review.py html decision.json plain.json --out review.html
```

Open the file locally. Search for a register, result or instruction, expand **Evidence** to see the bytes, and turn on **Unresolved only** to review remaining questions. The page embeds the supplied findings, filenames and instruction evidence. Keep it with the original reports and review its contents before sharing. All filtering happens in the browser.

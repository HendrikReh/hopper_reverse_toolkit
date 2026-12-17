# Review saved investigations

Use Python 3.10 or later in the checkout. The graph command reads one saved JSON explanation or call investigation. It needs neither Hopper nor the original executable.

```sh
python3 hopper_explain_branch.py examples/StateUniversal 0x1000014cc --arch arm64e --decision --out-json decision.json
python3 hopper_review.py graph decision.json decision.mmd
python3 hopper_review.py graph decision.json decision.graphml
```

Each candidate has its own node. Read evidence addresses, confidence and unresolved dependencies before drawing conclusions. A graph describes the saved record. It cannot establish that the saved record is accurate.

## Search a collection

Pass individual files or a folder of explanation JSON files. A folder search includes its immediate JSON files. It stops on invalid reports and identifies the file. The limits are 256 files, 8 MiB each and 64 MiB total.

```sh
python3 hopper_review.py search decision.json --address 0x1000014d0
python3 hopper_review.py search decision.json --query 'x1 = 9' --kind decision --arch arm64e --json
```

Address matching includes evidence steps and call sites in the coordinates recorded by Hopper. Use `--unresolved` for saved limitations and warnings. JSON results include the slice digest for grouping records from the same binary.

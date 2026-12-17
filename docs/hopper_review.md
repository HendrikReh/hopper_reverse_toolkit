# Review saved investigations

Use Python 3.10 or later in the checkout. The graph command reads one saved JSON explanation or call investigation. It needs neither Hopper nor the original executable.

```sh
python3 hopper_explain_branch.py examples/StateUniversal 0x1000014cc --arch arm64e --decision --out-json decision.json
python3 hopper_review.py graph decision.json decision.mmd
python3 hopper_review.py graph decision.json decision.graphml
```

Each candidate has its own node. Read evidence addresses, confidence and unresolved dependencies before drawing conclusions. A graph describes the saved record. It cannot establish that the saved record is accurate.

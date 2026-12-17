# generate_mermaid.py

**Version**: 1.16.0
**Runs in**: Command line (outside Hopper)

## Purpose

Generates three Mermaid diagrams from the enriched Hopper analysis JSON: a subsystem distribution chart, a hotspot diagram of the most interesting functions, and a callflow diagram of the highest-degree functions.

## Output

Three `.mmd` files (defaults shown):

| File | Diagram type | Description |
|---|---|---|
| `subsystems.mmd` | `flowchart TD` | Top 12 subsystems by function count, branching from a central "Binary" node |
| `hotspots.mmd` | `flowchart TD` | Top 15 functions ranked by interestingness score |
| `callflow.mmd` | `flowchart LR` | Top 10 functions by total degree with inter-edges among them |

Call relationships come from the full `calls` array when present. Files without that array use the available `callees` previews.

Select `--view physical` to inspect grouped calls or `--view logical` to follow bindings, forwarding edges and possible dispatch targets. See the [enrichment rules](enrich_hopper_exports.md#physical-and-logical-calls) for the evidence available with and without a binary.

The logical view prioritizes [dispatch sites](enrich_hopper_exports.md#reading-a-dispatch-site) before ranking callers by degree. Labels show the role at each site and available type, protocol, requirement, slot and adapter details. A shared implementation can receive several labeled edges. Both views label edges with the kind, confidence, available call-site address and evidence. Dashed arrows mark candidates. Each unresolved destination gets a separate placeholder. The diagram includes destinations outside the top ten for the selected callers and shows up to 100 edges. A Mermaid comment flags truncation. Use [GraphML](export_graphml.md) for all sites. The subsystem and hotspot diagrams always use the physical counts.

## Usage

```bash
python generate_mermaid.py <enriched_analysis.json> \
    --subsystems subsystems.mmd \
    --hotspots hotspots.mmd \
    --callflow callflow.mmd \
    --view logical
```

### Arguments

| Argument | Required | Default | Description |
|---|---|---|---|
| `enriched_json` | yes | -- | Path to `enriched_analysis.json` |
| `--subsystems` | no | `subsystems.mmd` | Subsystem diagram output path |
| `--hotspots` | no | `hotspots.mmd` | Hotspot diagram output path |
| `--callflow` | no | `callflow.mmd` | Callflow diagram output path |
| `--view` | no | compact diagram | `physical` or `logical` for labeled call sites |
| `--dispatch-kind` | no | all | A [dispatch kind](enrich_hopper_exports.md#reading-a-dispatch-site) or `forward` |
| `--confidence` | no | all | `candidate`, `unknown`, `reported` or `confirmed` |
| `--source` | no | all | Exact originating function address from the export |

The filters apply together before caller ranking and affect only the callflow diagram. They select the logical view unless you explicitly choose `--view physical`. To inspect one caller, use its `source` address from the enriched JSON. For example, if the caller starts at `0x100001200`, this command keeps both Swift protocol candidates and unresolved alternatives.

```bash
python generate_mermaid.py enriched_analysis.json --source 0x100001200 --dispatch-kind swift_protocol
```

Add `--confidence unknown` to see only the unresolved alternatives.

## Dependencies

- The bundled Python modules in the repository root

# generate_mermaid.py

**Version**: 1.9.0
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

The logical view prioritizes callers with Objective-C and indirect candidates before ranking by degree. Both views label edges with the kind, confidence, available call-site address and evidence. Dashed arrows mark candidates. Each unresolved destination gets a separate placeholder. The diagram includes destinations outside the top ten for the selected callers and shows up to 100 edges. A Mermaid comment flags truncation. Use [GraphML](export_graphml.md) for all sites. The subsystem and hotspot diagrams always use the physical counts.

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

## Dependencies

- The bundled Python modules in the repository root

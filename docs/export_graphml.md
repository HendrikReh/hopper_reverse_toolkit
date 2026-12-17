# export_graphml.py

**Version**: 1.9.0
**Runs in**: Command line (outside Hopper)

## Purpose

Converts a Hopper callgraph export or [enriched JSON](enrich_hopper_exports.md) into GraphML format for use with external graph analysis tools such as Gephi, yEd, or Cytoscape.

## Output

A `.graphml` file containing the call graph as a directed graph with named nodes.

## Behavior

- Nodes include a `name` data attribute from the callgraph export.
- The default deduplicates edges by (source, target) pair.
- `--view physical` groups references by instruction and preserves the exported destination. `--view logical` includes dispatch candidates and follows recognized forwarding edges. Raw exports support Hopper references only. Use enriched JSON produced with `--binary` for instruction and binding evidence.
- Both explicit views keep distinct sites, represent a null target with a separate `unresolved:<index>` node and include edge data for `kind`, `confidence`, `call_site` when available and JSON-encoded `evidence`. Filter on `confidence=candidate` to highlight possible targets.
- Nodes referenced in edges but missing from the node list are auto-created without a name attribute.
- IDs are quoted as XML attributes. Names are XML-escaped and invalid XML characters in names become `�`. Invalid identifier characters cause an error before the output file is replaced.
- Repeated node IDs retain the first node, and the command-line exporter writes the graph incrementally.

## Usage

```bash
python export_graphml.py <callgraph.json> <output.graphml>
```

### Arguments

| Argument | Required | Description |
|---|---|---|
| `input_json` | yes | Path to raw callgraph or enriched JSON |
| `output_graphml` | yes | Destination GraphML file path |
| `--view` | no | `physical` or `logical` for labeled call sites |

### Example

```bash
python export_graphml.py myapp.callgraph.json myapp.graphml
python export_graphml.py enriched_analysis.json logical.graphml --view logical
```

## Output format

```xml
<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphdrawing.org/xmlns">
  <key id="name" for="node" attr.name="name" attr.type="string"/>
  <graph id="G" edgedefault="directed">
    <node id="0x1000"><data key="name">main</data></node>
    <edge source="0x1000" target="0x2000"/>
  </graph>
</graphml>
```

## Dependencies

- The bundled Python modules in the repository root

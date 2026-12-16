"""Keep standalone Hopper exports usable without sibling imports or __file__."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def updated_scripts():
    graph = (ROOT / "hopper_export_callgraph.py").read_text(encoding="utf-8")
    metadata = (ROOT / "hopper_export_metadata.py").read_text(encoding="utf-8")
    for filename, sections in (
        ("hopper_export_metadata.py", {"exporter helpers": graph}),
        (
            "hopper_export_rust_analysis.py",
            {
                "exporter helpers": graph,
                "call collection": graph,
                "block bounds": metadata,
            },
        ),
    ):
        path = ROOT / filename
        text = path.read_text(encoding="utf-8")
        updated = text
        for section, source in sections.items():
            start = f"# Shared {section} ("
            end = f"# End shared {section}."
            shared = source[source.index(start) : source.index(end)]
            updated = updated[: updated.index(start)] + shared + updated[updated.index(end) :]
        if updated != text:
            yield path, updated


if __name__ == "__main__":
    for path, content in updated_scripts():
        path.write_text(content, encoding="utf-8")

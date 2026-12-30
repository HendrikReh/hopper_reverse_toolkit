"""Check imports statically so the test itself never loads Hopper or MCP."""

import ast
import graphlib
import sys
import unittest
from importlib.util import resolve_name
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Existing root modules still import executable adapters. Delete entries as owners move.
LEGACY = {
    "_dispatch": "hopper_explain_call",
    "_expressions": "hopper_explain_call",
    "_hopper_utils": "hopper_export_callgraph hopper_export_rust_analysis",
    "_investigation": "hopper_explain_call",
    "_result_flow": "hopper_explain_call",
    "_scenarios": "hopper_explain_call",
    "_semantic_graph": "hopper_explain_call",
    "_swift_layout": "hopper_explain_call",
    "_workspace": "hopper_explain_call",
    "enrich_hopper_exports": "hopper_explain_call hopper_export_callgraph hopper_export_rust_analysis",
    "hopper_crash": "hopper_explain_call",
    "hopper_object": "hopper_explain_call",
    "hopper_review": "hopper_crash hopper_explain_call hopper_explain_memory hopper_explain_value hopper_object hopper_toolkit",
    "hopper_mcp": "hopper_crash hopper_object hopper_review hopper_toolkit",
    "investigations": "hopper_crash hopper_explain_call hopper_mcp hopper_object hopper_review",
}


def imports(source, package):
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            parent = resolve_name("." * node.level + (node.module or ""), package)
            yield parent
            for alias in node.names:
                yield f"{parent}.{alias.name}"


def check_dependencies(sources, allowed):
    edges = {}
    exceptions = set()
    for path, source in sources.items():
        name = path.removesuffix(".py").replace("/", ".").removesuffix(".__init__")
        package = name if path.endswith("/__init__.py") else name.rpartition(".")[0]
        edges[name] = set()
        for target in imports(source, package):
            root = target.split(".")[0]
            if name.split(".")[0] == "hopper_core":
                if root != "hopper_core" and root not in sys.stdlib_module_names:
                    raise ValueError(f"{name} imports forbidden {root}")
                if name.startswith(
                    ("hopper_core.reports", "hopper_core.evidence")
                ) and target.startswith("hopper_core.workspace"):
                    raise ValueError(f"{name} depends on persistence")
            elif (
                name.startswith("adapters.")
                and root == "adapters"
                and "." in target
                and target.split(".")[1] != name.split(".")[1]
            ):
                raise ValueError(f"cross-adapter import from {name} to {target}")
            if (
                root.startswith(("hopper_", "generate_", "export_", "enrich_"))
                and root != "hopper_core"
                or root == "investigations"
            ):
                exceptions.add((name, root))
            edges[name].add(target)

    if exceptions != allowed:
        raise ValueError(f"Unexpected or stale legacy imports: {sorted(exceptions ^ allowed)}")
    local = {name: targets & edges.keys() for name, targets in edges.items()}
    graphlib.TopologicalSorter(local).prepare()


class Architecture(unittest.TestCase):
    def test_dependency_direction_and_cycles(self):
        sources = {p.name: p.read_text() for p in ROOT.glob("*.py")}
        for source_root, directory in [(ROOT / "src", "hopper_core"), (ROOT, "adapters")]:
            for path in (source_root / directory).rglob("*.py"):
                sources[path.relative_to(source_root).as_posix()] = path.read_text()
        allowed = {(name, target) for name, targets in LEGACY.items() for target in targets.split()}
        check_dependencies(sources, allowed)

    def test_reject_forbidden_import(self):
        for source in (
            "import hopper_toolkit",
            "from mcp import Client",
            "from adapters import cli",
        ):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "forbidden"):
                check_dependencies({"hopper_core/a.py": source}, set())

    def test_reject_cycle_in_relative_imports(self):
        with self.assertRaises(graphlib.CycleError):
            check_dependencies(
                {"hopper_core/a.py": "from . import b", "hopper_core/b.py": "from .a import data"},
                set(),
            )

    def test_legacy_allowlist_cannot_go_stale(self):
        with self.assertRaisesRegex(ValueError, "stale"):
            check_dependencies({"a.py": ""}, {("a", "hopper_review")})

    def test_reject_cross_adapter_dependency(self):
        with self.assertRaisesRegex(ValueError, "cross-adapter"):
            check_dependencies({"adapters/cli/main.py": "from adapters import mcp"}, set())

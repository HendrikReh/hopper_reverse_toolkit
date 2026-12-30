"""Build from source alone and exercise menu entry points without sibling imports."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import export_graphml
import generate_c4_architecture
import generate_mermaid
import json_to_mermaid_architecture
from _apple import VERSION
from tools.install_hopper import SCRIPTS
from tools.sync_hopper import PROGRAMS, ROOT, build


class Distribution(unittest.TestCase):
    def test_producer_versions(self):
        if sys.version_info >= (3, 11):
            import tomllib

            project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
            packages = tomllib.loads((ROOT / "uv.lock").read_text())["package"]
            locked = [p["version"] for p in packages if p["name"] == project["name"]]
            self.assertEqual(project["version"], VERSION)
            self.assertEqual(locked, [VERSION])

        for module in (
            export_graphml,
            generate_c4_architecture,
            generate_mermaid,
            json_to_mermaid_architecture,
        ):
            with self.subTest(producer=module.__name__):
                self.assertEqual(module.VERSION, VERSION)

    def test_clean_builds_and_menu_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sources = set().union(*PROGRAMS.values())
            sources.update("adapters/hopper/entries/" + key for key in PROGRAMS)
            for name in sources:
                path = root / (name + ".py")
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / path.relative_to(root), path)
            programs = build(root)
            self.assertEqual(set(programs), set(SCRIPTS))
            self.assertEqual(programs, build(ROOT))
            with tempfile.TemporaryDirectory() as second:
                clean = Path(second) / "sources"
                shutil.copytree(root, clean)
                self.assertEqual(programs, build(clean))
            for filename, content in programs.items():
                with self.subTest(script=filename):
                    self.assertEqual((ROOT / filename).read_bytes(), content.encode())
                    self.assertFalse((root / filename).exists())
                    # No path, package, MCP SDK, or application checkout on sys.path.
                    result = subprocess.run(
                        [sys.executable, "-I", "-B", "-S", "-c", MENU, VERSION],
                        cwd=root,
                        input=content,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)


MENU = """
import sys
class Document:
    calls=0
    @staticmethod
    def getCurrentDocument():
        Document.calls+=1
        return None
    @staticmethod
    def message(*args):
        return 0
scope=dict(Document=Document,__name__="menu")
try:
    exec(compile(sys.stdin.read(),"<menu>","exec"),scope)
except RuntimeError as err:
    if str(err)!="No active Hopper document.":
        raise
assert Document.calls and scope['HAS_HOPPER']
assert scope['VERSION'] == sys.argv[1]
assert '__file__' not in scope
"""

"""Install, verify or update the standalone Hopper menu scripts."""

import argparse
import os
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = {
    "hopper_toolkit.py": "Hopper Toolkit.py",
    "hopper_explain_memory.py": "Explain This Memory.py",
    "hopper_explain_function.py": "Explain This Function.py",
    "hopper_explain_branch.py": "Explain This Branch.py",
    "hopper_explain_call.py": "Explain This Call.py",
    "hopper_explain_value.py": "Explain This Value.py",
    "hopper_audit_privacy_imports.py": "Audit Privacy Imports.py",
    "hopper_apply_annotations.py": "Apply Annotations.py",
    "hopper_export_callgraph.py": "Export Call Graph.py",
    "hopper_export_metadata.py": "Export Metadata.py",
    "hopper_export_rust_analysis.py": "Export Rust Analysis.py",
}


def install(directory, *, check=False, upgrade=False):
    if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
        raise ValueError(f"Expected a Scripts directory at {directory}")
    changes = {}
    replacements = []
    for source, name in SCRIPTS.items():
        dest = directory / name
        if dest.is_symlink() or (dest.exists() and not dest.is_file()):
            raise ValueError(f"Refusing a link or non-file at {dest}")
        data = (ROOT / source).read_bytes()
        if dest.exists():
            if dest.read_bytes() == data:
                continue
            replacements.append(dest)
            print(f"Different  {dest}")
        else:
            print(f"Missing    {dest}")
        changes[dest] = data
    if not changes:
        print(f"All {len(SCRIPTS)} installed scripts match this checkout.")
        return True
    if check:
        return False
    if replacements and not upgrade:
        raise ValueError(
            "Review differing copies first. Use --upgrade to back up and replace them."
        )
    directory.mkdir(parents=True, exist_ok=True)
    if replacements:
        backup = Path(tempfile.mkdtemp(prefix="Hopper-toolkit-backup-", dir=directory.parent))
        print(f"Backups    {backup}")
        for path in replacements:
            shutil.copy2(path, backup / path.name)
    for path, data in changes.items():
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            stage = Path(tmp) / "script"
            stage.write_bytes(data)
            if path in replacements:
                os.replace(stage, path)
            else:
                os.link(stage, path)  # fail if a new copy appeared during installation
    print("In Hopper choose Scripts → Reload Script Folder Content.")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--directory",
        type=Path,
        default=Path.home() / "Library/Application Support/Hopper/Scripts",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Report differences without writing")
    mode.add_argument("--upgrade", action="store_true", help="Back up and replace different copies")
    args = parser.parse_args()
    try:
        if not install(args.directory, check=args.check, upgrade=args.upgrade):
            raise SystemExit(1)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()

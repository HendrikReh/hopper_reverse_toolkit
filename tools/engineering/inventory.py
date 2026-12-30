"""Build or verify local release evidence for the current committed revision."""

import argparse
import hashlib
import json
import plistlib
import shutil
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

import hopper_object
import hopper_toolkit
from _workspace import Workspace
from tools import build_app, install_hopper, sync_hopper

ROOT = build_app.ROOT
VERSION = hopper_toolkit.VERSION
APP = f"Hopper-Investigations-{VERSION}-arm64.zip"
SCRIPTS = f"Hopper-Toolkit-{VERSION}-Scripts.zip"
SOURCE = "Source.zip"
MANIFEST = "manifest.json"
SUMS = "SHA256SUMS.txt"
ARTIFACTS = (
    APP,
    SCRIPTS,
    SOURCE,
    "Relocation.o",
    "examples.zip",
    "SBOM.json",
    "Release-notes.md",
    "Qualification.json",
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def sha(path):
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
        return digest.hexdigest()


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def archive(path, files):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in sorted(files.items()):
            z.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)


def contents(path, expected):
    with zipfile.ZipFile(path) as z:
        if sorted(z.namelist()) != sorted(expected):
            raise ValueError(f"Incorrect members in {path.name}")
        for name, data in expected.items():
            if z.getinfo(name).file_size != len(data) or z.read(name) != data:
                raise ValueError(f"Changed archive member {name}")


def scripts(source):
    programs = sync_hopper.build(source)
    if set(programs) != set(install_hopper.SCRIPTS) or len(programs) != 10:
        raise ValueError("Unexpected script inventory")
    for name, text in programs.items():
        if (source / name).read_bytes() != text.encode():
            raise ValueError(f"Generator drift in {name}")
    return {install_hopper.SCRIPTS[name]: text.encode() for name, text in programs.items()}


def examples(source):
    return {
        str(p.relative_to(source)): p.read_bytes()
        for p in (source / "examples").rglob("*")
        if p.is_file()
    }


def sbom(source, commit):
    import tomllib

    lock = tomllib.loads((source / "uv.lock").read_text())
    packages = [
        {
            "type": "library",
            "name": p["name"],
            "version": p["version"],
            "purl": f"pkg:pypi/{p['name']}@{p['version']}",
        }
        for p in lock["package"]
        if "registry" in p["source"]
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "hopper-reverse-toolkit",
                "version": VERSION,
                "properties": [
                    {"name": "git.commit", "value": commit},
                    {
                        "name": "scope",
                        "value": "All locked Python groups, including optional and development dependencies. Menu scripts use the standard library.",
                    },
                ],
            }
        },
        "components": packages,
    }


def validate_info(info, commit):
    expected = {
        "SourceCommit": commit,
        "SourceModified": False,
        "CFBundleShortVersionString": VERSION,
        "CFBundleVersion": VERSION,
        "CFBundleIdentifier": "com.hendrikreh.HopperInvestigations",
        "CFBundleExecutable": build_app.PRODUCT,
        "LSMinimumSystemVersion": "14.0",
    }
    for key, value in expected.items():
        if info.get(key) != value or type(info[key]) is not type(value):
            raise ValueError(f"App revision or platform mismatch in {key}")


def verify_distribution(app):
    mac = build_app.macos_release
    mac.verify(app, mac.release_team())


def check_app(package, source, commit, folder, release):
    name = build_app.NAME + ".app"
    with zipfile.ZipFile(package) as z:
        seen = set()
        total = 0
        for member in z.infolist():
            path = Path(member.filename)
            total += member.file_size
            if (
                not path.parts
                or path.parts[0] not in {name, "__MACOSX"}
                or ".." in path.parts
                or path in seen
                or stat.S_ISLNK(member.external_attr >> 16)
                or total > 256 << 20
            ):
                raise ValueError("Unexpected application archive")
            seen.add(path)
    subprocess.run(["ditto", "-x", "-k", package, folder], check=True)
    app = folder / name
    bundle = app / "Contents"
    validate_info(plistlib.loads((bundle / "Info.plist").read_bytes()), commit)
    resources = bundle / "Resources"
    engine = resources / "Engine"
    expected = set(build_app.ENGINE) | {
        str(p.relative_to(source)) for p in (source / "src/hopper_core").rglob("*.py")
    }
    actual = {str(p.relative_to(engine)) for p in engine.rglob("*") if p.is_file()}
    if expected != actual or any(sha(engine / p) != sha(source / p) for p in expected):
        raise ValueError("App engine differs from source")
    if (
        sha(resources / "LICENSE") != sha(source / "LICENSE")
        or not (resources / "AppIcon.icns").stat().st_size
    ):
        raise ValueError("Missing or incorrect resources")
    binary = bundle / "MacOS" / build_app.PRODUCT
    if subprocess.check_output(["xcrun", "lipo", "-archs", binary], text=True).strip() != "arm64":
        raise ValueError("Unexpected native architecture")
    subprocess.run(["codesign", "--verify", "--strict", "--deep", app], check=True)
    if release:
        verify_distribution(app)
    workspace = Workspace(resources / "StateUniversal")
    if len(list(workspace.records())) != 6:
        raise ValueError("Incomplete bundled example")


def validate_files(directory, manifest, commit):
    if manifest["commit"] != commit or manifest["toolkit"] != VERSION:
        raise ValueError("Mixed revision")
    if set(manifest["artifacts"]) != set(ARTIFACTS) or {p.name for p in directory.iterdir()} != set(
        ARTIFACTS
    ) | {MANIFEST, SUMS}:
        raise ValueError("Incomplete or unexpected inventory")
    for name, digest in manifest["artifacts"].items():
        if (directory / name).is_symlink() or sha(directory / name) != digest:
            raise ValueError(f"Changed artifact {name}")
    if (directory / SUMS).read_text() != checksums(directory):
        raise ValueError("Checksum list mismatch")


def checksums(directory):
    return "".join(f"{sha(directory / name)}  {name}\n" for name in sorted((*ARTIFACTS, MANIFEST)))


def metadata(source, commit, release):
    return {
        "commit": commit,
        "toolkit": VERSION,
        "generator_sha256": sha(source / "tools/sync_hopper.py"),
        "lock_sha256": sha(source / "uv.lock"),
        "hopper": "6",
        "python": ">=3.10",
        "macOS": ">=14.0 arm64",
        "report_schema": 1,
        "analysis": "schema 1 offline, legacy analysis version may be absent",
        "workspace": "hopper-workspace-2",
        "signing": "Developer ID and stapled ticket verified"
        if release
        else "local signature checked, distribution unverified",
    }


def inventory(directory, app=None, release=False):
    commit = git("rev-parse", "HEAD").decode().strip()
    if release and git("status", "--porcelain"):
        raise ValueError("Release checks require a clean checkout")
    creating = app is not None
    with tempfile.TemporaryDirectory() as temp:
        stage = Path(temp)
        original = stage / SOURCE
        git("archive", "--format=zip", "--output", original, commit)
        source = stage / "source"
        with zipfile.ZipFile(original) as z:
            z.extractall(source)
        for path in [
            "tools/sync_hopper.py",
            "tools/install_hopper.py",
            "tools/build_app.py",
            "tools/macos_release.py",
            "hopper_toolkit.py",
        ]:
            if sha(source / path) != sha(ROOT / path):
                raise ValueError(f"Uncommitted generator or toolkit change in {path}")
        meta = metadata(source, commit, release)
        notes = (
            f"# Candidate {commit}\n\n".encode()
            + git("show", "-s", "--format=%s", commit)
            + b"\n"
            + (source / "CHANGELOG.md").read_bytes()
        )
        if creating:
            directory.mkdir(parents=True, exist_ok=False)
            shutil.copyfile(app, directory / APP)
            shutil.copyfile(original, directory / SOURCE)
            archive(directory / SCRIPTS, scripts(source))
            archive(directory / "examples.zip", examples(source))
            subprocess.run(
                [
                    "xcrun",
                    "clang",
                    "-arch",
                    "arm64",
                    "-arch",
                    "arm64e",
                    "-O1",
                    "-c",
                    "examples/Relocation.c",
                    "-o",
                    directory / "Relocation.o",
                ],
                cwd=source,
                check=True,
            )
            (directory / "SBOM.json").write_bytes(encode(sbom(source, commit)))
            (directory / "Release-notes.md").write_bytes(notes)
        else:
            manifest = json.loads((directory / MANIFEST).read_bytes())
            validate_files(directory, manifest, commit)
            if manifest != {**meta, "artifacts": manifest["artifacts"]}:
                raise ValueError("Manifest metadata mismatch")
        if sha(original) != sha(directory / SOURCE) or (
            directory / "SBOM.json"
        ).read_bytes() != encode(sbom(source, commit)):
            raise ValueError("Source or SBOM mismatch")
        if (directory / "Release-notes.md").read_bytes() != notes:
            raise ValueError("Release notes mismatch")
        contents(directory / SCRIPTS, scripts(source))
        contents(directory / "examples.zip", examples(source))
        obj = directory / "Relocation.o"
        images = hopper_object.identities(obj)
        if set(images) != {"arm64", "arm64e"} or any(
            not any(
                r["target"] == "_add" for r in hopper_object.inventory(obj, image)["relocations"]
            )
            for image in images.values()
        ):
            raise ValueError("Incorrect relocation example")
        check_app(directory / APP, source, commit, stage / "app", release)
        if creating:
            evidence = {
                **meta,
                "disposition": "hold pending release review",
                "live_hopper": "unverified",
                "checks": [
                    "clean committed source",
                    "ten regenerated menu scripts",
                    "app engine and sample",
                    "both object slices",
                ],
                "swift": subprocess.check_output(
                    ["xcrun", "swiftc", "--version"], text=True
                ).strip(),
                "clang": subprocess.check_output(
                    ["xcrun", "clang", "--version"], text=True
                ).splitlines()[0],
            }
            (directory / "Qualification.json").write_bytes(encode(evidence))
            manifest = {**meta, "artifacts": {name: sha(directory / name) for name in ARTIFACTS}}
            (directory / MANIFEST).write_bytes(encode(manifest))
            (directory / SUMS).write_text(checksums(directory))
            validate_files(directory, manifest, commit)
        report = json.loads((directory / "Qualification.json").read_bytes())
        if any(report.get(k) != v for k, v in meta.items()):
            raise ValueError("Mixed qualification evidence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--app", type=Path, help="Existing local or distribution ZIP")
    mode.add_argument("--verify", action="store_true")
    parser.add_argument(
        "--release",
        action="store_true",
        help="Require distribution credentials and notarization verification",
    )
    args = parser.parse_args()
    output = ROOT / "build/inventory"
    if args.app:
        output.parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as temp:
            path = Path(temp) / "candidate"
            inventory(path, args.app.resolve(), args.release)
            if output.exists():
                output.rename(Path(temp) / "previous")
            path.rename(output)
    else:
        inventory(output, release=args.release)
    print("Verified local inventory", output)


if __name__ == "__main__":
    main()

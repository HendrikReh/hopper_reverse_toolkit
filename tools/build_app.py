"""Build, check and package the Apple Silicon macOS app with Command Line Tools."""

import argparse
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import macos_release

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import hopper_mcp as mcp
import hopper_toolkit as h

NAME = "Hopper Investigations"
PRODUCT = "HopperInvestigations"
ENGINE = (
    "investigations.py",
    "_review_page.py",
    "_workspace.py",
    "hopper_crash.py",
    "hopper_mcp.py",
    "hopper_object.py",
    "hopper_review.py",
    "hopper_toolkit.py",
    "hopper_explain_call.py",
    "hopper_explain_value.py",
    "hopper_explain_memory.py",
    "requirements-mcp.txt",
)
SWIFTC = ("xcrun", "swiftc", "-parse-as-library", "-target", "arm64-apple-macosx14.0")


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def copyright_notice():
    """Show the license holder in the About dialog without a second copy to maintain."""
    for line in (ROOT / "LICENSE").read_text(encoding="utf-8").splitlines():
        if line.startswith("Copyright ©"):
            return line
    raise ValueError("LICENSE has no copyright line")


def source_info(root=ROOT):
    """Identify the checkout. A source archive has no commit, even inside another repository."""
    def git(*args):
        return subprocess.check_output(
            ["git", "-C", root, *args], text=True, stderr=subprocess.DEVNULL).strip()

    try:
        if Path(git("rev-parse", "--show-toplevel")).resolve() != Path(root).resolve():
            return {}
        commit, date = git("log", "-1", "--format=%H %cs").split()
        return {"SourceCommit": commit, "SourceCommitDate": date,
                "SourceModified": bool(git("status", "--porcelain"))}
    except (OSError, subprocess.CalledProcessError):
        return {}


def example(dest):
    binary = ROOT / "examples/StateUniversal"
    workspace = mcp.initialize(dest, [binary])
    for arch, offsets in (
        ("arm64e", [0x14C0, 0xF28, 0xF30, 0xF38]),
        ("arm64", [0x138C]),
        ("arm64e", [0x14CC]),
    ):
        with h.AnalysisContext(binary, arch) as ctx:
            for offset in offsets:
                workspace.share(h.inspect_site(ctx, 0x100000000 + offset)[1])


def build(stage):
    app = stage / f"{NAME}.app"
    contents = app / "Contents"
    resources = contents / "Resources"
    engine = resources / "Engine"
    engine.mkdir(parents=True)
    (contents / "MacOS").mkdir()
    info = {
        "CFBundleName": NAME,
        "CFBundleDisplayName": NAME,
        "CFBundleIdentifier": "com.hendrikreh.HopperInvestigations",
        "CFBundleExecutable": PRODUCT,
        "CFBundlePackageType": "APPL",
        "CFBundleIconFile": "AppIcon",
        "CFBundleShortVersionString": h.VERSION,
        "CFBundleVersion": h.VERSION,
        "LSMinimumSystemVersion": "14.0",
        "NSHumanReadableCopyright": copyright_notice(),
        **source_info(),
        "NSHighResolutionCapable": True,
        "NSPrincipalClass": "NSApplication",
        "CFBundleDocumentTypes": [
            {
                "CFBundleTypeName": "Hopper investigation manifest",
                "CFBundleTypeRole": "Viewer",
                "LSHandlerRank": "Alternate",
                "LSItemContentTypes": ["public.json"],
            }
        ],
    }
    (contents / "Info.plist").write_bytes(plistlib.dumps(info))
    for name in ENGINE:
        shutil.copyfile(ROOT / name, engine / name)
    shutil.copyfile(ROOT / "LICENSE", resources / "LICENSE")
    example(resources / "StateUniversal")
    icons = stage / "AppIcon.iconset"
    icons.mkdir()
    run("xcrun", "swift", "tools/AppIcon.swift", "docs/assets/favicon.svg", icons)
    run("iconutil", "-c", "icns", icons, "-o", resources / "AppIcon.icns")
    checks = stage / "checks"
    run(
        *SWIFTC,
        "macOS/Core.swift",
        "macOS/Guidance.swift",
        "macOS/Model.swift",
        "tests/InvestigationChecks.swift",
        "-o",
        checks,
    )
    sample = stage / "Relocation.o"
    run("xcrun", "clang", "-arch", "arm64", "-O1", "-c", "examples/Relocation.c", "-o", sample)
    run(checks, resources, sample)
    sources = sorted((ROOT / "macOS").glob("*.swift"))
    run(*SWIFTC, "-O", *sources, "-o", contents / "MacOS" / PRODUCT)
    run("codesign", "--force", "--sign", "-", app)
    run("codesign", "--verify", "--strict", app)
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true", help="Ad hoc development build without Apple submission")
    args = parser.parse_args()
    team = None if args.local else macos_release.release_team()
    output = ROOT / ("build/local" if args.local else "build")
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        app = build(Path(tmp))
        dest = output / app.name
        archive = output / f"Hopper-Investigations-{h.VERSION}-arm64.zip"
        package = Path(tmp) / archive.name
        macos_release.app_zip(app, package, team)
        if dest.exists():
            if dest.is_symlink() or not (dest / "Contents" / "MacOS" / PRODUCT).is_file():
                raise ValueError(f"Unexpected build output at {dest}")
            dest.rename(Path(tmp) / "previous.app")
        app.rename(dest)
        package.replace(archive)
        print(dest, archive, sep="\n")


if __name__ == "__main__":
    main()

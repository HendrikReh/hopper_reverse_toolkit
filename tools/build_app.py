"""Build, check and package the Apple Silicon macOS app with Command Line Tools."""

import argparse
import json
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

import _services as services
import hopper_toolkit as h

NAME = "Hopper Investigations"
PRODUCT = "HopperInvestigations"
ENGINE = (
    "investigations.py",
    "_review_page.py",
    "_services.py",
    "_workspace.py",
    "_recovery.py",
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
    workspace = services.initialize(dest, [binary])
    for arch, offsets in (
        ("arm64e", [0x14C0, 0xF28, 0xF30, 0xF38]),
        ("arm64", [0x138C]),
        ("arm64e", [0x14CC]),
    ):
        with h.AnalysisContext(binary, arch) as ctx:
            for offset in offsets:
                workspace.share(h.inspect_site(ctx, 0x100000000 + offset)[1])


def crash_sample(stage):
    """A small program and a report of its null pointer read. The program is never run."""
    binary = stage / "Shop"
    run("xcrun", "clang", "-arch", "arm64", "-O1", "tests/fixtures/Crash.c", "-o", binary)
    names = subprocess.run(
        ["xcrun", "nm", binary], check=True, capture_output=True, text=True
    ).stdout.split("\n")
    symbols = {n.split()[2]: int(n.split()[0], 16) for n in names if " T " in n}
    image, _ = h.select_image(binary, "arm64")
    base = int(image["preferred_base"], 16)

    def frame(index, offset, symbol, location):
        return {"imageIndex": index, "imageOffset": offset, "symbol": symbol, "symbolLocation": location}

    registers = [{"value": 0}] * 29
    body = {
        "procName": "Shop",
        "osVersion": {"train": "macOS 27.3", "build": "26C62"},
        "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV", "rawCodes": [1, 24]},
        "faultingThread": 0,
        "threads": [
            {
                "triggered": True,
                "queue": "com.apple.main-thread",
                "threadState": {"flavor": "ARM_THREAD_STATE64", "x": registers},
                "frames": [
                    frame(0, symbols["_read_node"] - base, "read_node", 0),
                    frame(0, symbols["_main"] - base + 4, "main", 4),  # Follows no call.
                    frame(1, 6652, "start", 6652),
                ],
            }
        ],
        "usedImages": [
            {"name": "Shop", "arch": "arm64", "uuid": image["uuid"], "base": 1 << 32, "size": 1 << 20},
            {
                "name": "dyld",
                "arch": "arm64e",
                "uuid": "01010101-0101-0101-0101-010101010101",
                "path": "/usr/lib/dyld",
                "base": 6 << 30,
                "size": 1 << 20,
            },
        ],
        "sharedCache": {"base": 6 << 30, "size": 1 << 30},
    }
    report = stage / "Shop.ips"
    header = {"bug_type": "309", "app_version": "1.2", "build_version": "45"}
    report.write_text(json.dumps(header) + "\n" + json.dumps(body))
    return report, binary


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
    core = engine / "src" / "hopper_core"
    core.mkdir(parents=True)
    source = ROOT / "src" / "hopper_core"
    for module in source.rglob("*.py"):
        target = core / module.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(module, target)
    for name in ENGINE:
        shutil.copyfile(ROOT / name, engine / name)
    shutil.copyfile(ROOT / "LICENSE", resources / "LICENSE")
    example(resources / "StateUniversal")
    icons = stage / "AppIcon.iconset"
    icons.mkdir()
    run("xcrun", "swift", "tools/AppIcon.swift", "docs/assets/favicon.svg", icons)
    run("iconutil", "-c", "icns", icons, "-o", resources / "AppIcon.icns")
    sources = sorted((ROOT / "macOS").glob("*.swift"))
    checks = stage / "checks"
    # The checks have their own entry point in place of the app's.
    views = [s for s in sources if s.name != "Investigations.swift"]
    run(*SWIFTC, *views, "tests/InvestigationChecks.swift", "-o", checks)
    sample = stage / "Relocation.o"
    # Exercise sidebar search past its preview limit using a disposable object.
    source = stage / "Relocation.c"
    source.write_text(
        (ROOT / "examples/Relocation.c").read_text()
        + "".join(f"int example_symbol_{i:04d};\n" for i in range(1500))
    )
    run("xcrun", "clang", "-arch", "arm64", "-O1", "-c", source, "-o", sample)
    run(checks, resources, sample, *crash_sample(stage))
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

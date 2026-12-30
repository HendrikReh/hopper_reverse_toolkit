"""Independent source constraints and Apple tool observations for owned fixtures."""

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import hopper_object

FIXTURES = Path(__file__).resolve().parents[2] / "tests/fixtures/oracle"


def check_state(decision, dispatch):
    # Quote.swift band returns a tuple on each branch, never independent lanes.
    paths = decision["paths"]
    if decision["status"] != "candidate" or any(p["status"] != "candidate" for p in paths):
        raise ValueError("Unsupported completeness")
    if sorted((p["outputs"]["x0"], p["outputs"]["x1"]) for p in paths) != [(2, 3), (7, 9)]:
        raise ValueError("Incorrect joint return")
    # main.swift selects Standard for ordinary orders and Express for rush.
    flow = dispatch["call"]["result_flow"]
    expected = {"StateDemo.Standard": 3 * 4 + 2 + 1, "StateDemo.Express": (5 + 2) * 8 + 1}
    candidate = dispatch["candidate"]
    rows = flow["alternatives"]
    if (
        flow["status"] != "candidate"
        or candidate["confidence"] != "candidate"
        or candidate["type"] != "StateDemo.Standard"
        or len(rows) != len(expected)
        or {r["class"]: r["value"] for r in rows} != expected
        or candidate["implementation"] != dispatch["destination"]["site"]
        or not any(
            r["class"] == candidate["type"] and r["method"] == candidate["implementation"]
            for r in rows
        )
    ):
        raise ValueError("Incorrect dispatch candidate")


def apple(*args):
    return subprocess.check_output(["xcrun", *args], text=True, timeout=60)


def examine(obj, arch, symbol):
    # Obtain reference symbols and branch sites independently of our Mach-O reader.
    symbols = apple("nm", "-j", obj).splitlines()
    disassembly = apple("otool", "-tvV", obj)
    relocations = apple("otool", "-rv", obj)
    targets = re.findall(r"^([0-9a-f]+)\s+.*\bBR26\b.*\s_sink$", relocations, re.MULTILINE)
    instructions = {
        int(pc, 16): op
        for pc, op in re.findall(r"^([0-9a-f]+)\s+(b|bl)\s", disassembly, re.MULTILINE)
    }
    branches = [(pc, instructions[int(pc, 16)]) for pc in targets]
    if symbol not in symbols or not branches:
        raise ValueError(f"Missing emitted entry or branch for {symbol}: {disassembly[:600]}")
    report = hopper_object.inventory(obj, hopper_object.identities(obj)[arch])
    if symbol not in {s["name"] for s in report["symbols"]}:
        raise ValueError("Missing symbol")
    emitted = [(int(addr, 16), opcode) for addr, opcode in branches]
    observed = [
        (int(r["source"].split("+")[-1], 16), r["instruction"].split(" · ")[1].split()[0])
        for r in report["relocations"]
        if r["target"] == "_sink" and r["type"] == "BRANCH26"
    ]
    if sorted(observed) != sorted(emitted):
        raise ValueError(f"Branch disagreement: {observed} vs {emitted}")
    return {
        "entry": symbol,
        "branches": emitted,
        "sha256": report["image"]["sha256"],
        "bytes": obj.stat().st_size,
    }


def matrix():
    with tempfile.TemporaryDirectory() as folder:
        obj = Path(folder) / "probe.o"
        for src in sorted(FIXTURES.glob("probe.*")):
            swift = src.suffix == ".swift"
            compiler = "swiftc" if swift else "clang"
            for arch in ("arm64", "arm64e"):
                for level, flag in zip(
                    ("-O0", "-O2", "-Os"), ("-Onone", "-O", "-Osize"), strict=True
                ):
                    option = flag if swift else level
                    case = {
                        "source": src.name,
                        "source_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
                        "arch": arch,
                        "option": option,
                    }
                    if not shutil.which("xcrun"):
                        yield {**case, "skip": "Apple tools unavailable"}
                        continue
                    args = ["-parse-as-library", "-emit-object"] if swift else ["-c"]
                    result = subprocess.run(
                        [
                            "xcrun",
                            compiler,
                            "-target",
                            arch + "-apple-macos14.0",
                            option,
                            *args,
                            src,
                            "-o",
                            obj,
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=90,
                    )
                    if result.returncode:
                        if re.search(
                            "unsupported (target|architecture)|unable to load standard library|unable to find utility",
                            result.stderr,
                            re.IGNORECASE,
                        ):
                            yield {**case, "skip": result.stderr[:300]}
                            continue
                        raise ValueError(result.stderr)
                    symbol = "+[Probe increment:]" if src.suffix == ".m" else "_probe"
                    yield {**case, **examine(obj, arch, symbol)}


if __name__ == "__main__":
    print(json.dumps(list(matrix()), indent=2))

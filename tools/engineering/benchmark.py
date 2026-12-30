"""Local qualification benchmarks. Invoke with python -m tools.engineering.benchmark."""

import argparse
import hashlib
import json
import math
import platform
import resource
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import _workspace as workspace
import hopper_export_callgraph as graph
import hopper_mcp
import hopper_object
import hopper_toolkit
import investigations
from tests import test_crash, test_objects

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "tests/fixtures/compatibility"


def large_object(count=1500):
    """Expand the existing test object's external symbol table, keeping its relocation."""
    original = test_objects.sample()
    head = bytearray(original[:220])
    symbols = bytearray(original[220:252])
    strings = bytearray(original[252:])
    for i in range(2, count):
        symbols.extend(struct.pack("<IBBHQ", len(strings), 1, 0, 0, 0))
        strings.extend(f"_example_symbol_{i}\0".encode())
    struct.pack_into("<III", head, 196, count, 220 + len(symbols), len(strings))
    return head + symbols + strings


def measure(action):
    counts = {"report_loads": 0, "report_digests": 0, "metadata_digests": 0}
    load = workspace.Workspace.load
    digest = workspace.report_digest

    def counted_load(ws, rid):
        counts["report_loads"] += 1
        return load(ws, rid)

    def counted_digest(record):
        counts["report_digests" if "tool" in record else "metadata_digests"] += 1
        return digest(record)

    with (
        patch.object(workspace.Workspace, "load", counted_load),
        patch.object(workspace, "report_digest", counted_digest),
    ):
        before = resource.getrusage(resource.RUSAGE_SELF)
        cpu = time.process_time()
        start = time.perf_counter()
        blocks = sys.getallocatedblocks()
        action()
        net_blocks = sys.getallocatedblocks() - blocks
        wall_ms = (time.perf_counter() - start) * 1000
        cpu_ms = (time.process_time() - cpu) * 1000
        after = resource.getrusage(resource.RUSAGE_SELF)
    return {
        **counts,
        "net_allocated_blocks": net_blocks,
        "wall_ms": round(wall_ms, 3),
        "cpu_ms": round(cpu_ms, 3),
        "process_peak_bytes": after.ru_maxrss * (1 if sys.platform == "darwin" else 1024),
        "input_blocks": after.ru_inblock - before.ru_inblock,
        "output_blocks": after.ru_oublock - before.ru_oublock,
    }


def run_case(name, data, action, repeats):
    rounds = [measure(action) for _ in range(repeats)]
    warm = sorted(r["wall_ms"] for r in rounds[1:])
    return {
        "name": name,
        "fixture_sha256": hashlib.sha256(data).hexdigest(),
        "input_bytes": len(data),
        "first": rounds[0],
        "warm": rounds[1:],
        "warm_stdev_ms": statistics.pstdev(warm),
        "warm_median_ms": statistics.median(warm),
        "warm_p95_ms": warm[math.ceil(0.95 * len(warm)) - 1],
    }


def workspace_case(size, repeats, *, reads=False):
    record = json.loads((ARCHIVE / "decision.json").read_bytes())
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        paths = []
        for i in range(size):
            path = folder / f"{i}.json"
            path.write_text(json.dumps({**record, "hopper": {"label": str(i)}}))
            paths.append(path)
        fixture = b"".join(p.read_bytes() for p in paths)
        targets = [folder / f"case{i}" for i in range(repeats)]
        for target in targets:
            workspace.Workspace.create(target, [record["image"]])
        pending = iter(targets)

        def ingest():
            result = investigations.execute(
                {"workspace": next(pending), "operation": "import", "paths": paths}
            )
            if len(result["reports"]) != size:
                raise ValueError("Incomplete benchmark import")

        yield run_case(f"import-{size}", fixture, ingest, repeats)
        yield run_case(
            f"open-{size}",
            fixture,
            lambda: investigations.execute({"workspace": targets[-1], "operation": "open"}),
            repeats,
        )

        if reads:
            session = hopper_mcp.Session(targets[-1], [])
            ids = [rid for rid, _ in session.ws.records()]

            def search():
                matches = investigations.execute(
                    {
                        "operation": "search",
                        "workspace": targets[-1],
                        "searchIDs": ids,
                        "text": "arm64e",
                    }
                )
                if set(matches) != set(ids):
                    raise ValueError("Incomplete search")

            yield run_case(f"search-{size}", fixture, search, repeats)
            selected = iter(ids * repeats)
            yield run_case(
                f"switch-{size}",
                fixture,
                lambda: investigations.execute(
                    {"operation": "detail", "workspace": targets[-1], "report": next(selected)}
                ),
                repeats,
            )
            yield run_case(f"mcp-read-{size}", fixture, lambda: session.inspect(ids[0]), repeats)


def reuse_cases(folder, path, offset, repeats):
    ws = hopper_mcp.initialize(folder / path.name, [path])
    session = hopper_mcp.Session(ws.root, [path])
    key = next(k for k, i in ws.images.items() if i["architecture"] == "arm64e")
    expected = None
    for reuse in [False, True]:

        def query(reuse=reuse):
            nonlocal expected
            if not reuse:
                session.cache = hopper_mcp.LiveCache()
            result = session.analyze("auto", hex(0x100000000 + offset), key)
            if expected is not None and expected != result:
                raise ValueError("Inconsistent warm result")
            expected = result

        session.cache = hopper_mcp.LiveCache()
        row = run_case(
            f"{path.name}-{'reuse' if reuse else 'recompute'}", path.read_bytes(), query, repeats
        )
        cache = session.cache
        yield {
            **row,
            "hits": cache.hits,
            "misses": cache.misses if reuse else repeats,
            "peak_cached_bytes": cache.peak,
            "evictions": cache.evictions,
        }


def other_cases(folder, repeats):
    edges = {
        "calls": [{"source": hex(i), "target": hex(i + 1), "call_type": 2} for i in range(25000)]
    }
    yield run_case(
        "graph-25000",
        json.dumps(edges).encode(),
        lambda: graph.write_json(folder / "graph.json", edges),
        repeats,
    )
    obj = folder / "inventory.o"
    obj.write_bytes(large_object())
    image = hopper_object.identities(obj)["arm64"]
    yield run_case(
        "object-1500", obj.read_bytes(), lambda: hopper_object.inventory(obj, image), repeats
    )
    raw = test_crash.data(test_crash.bad_access())
    binary = folder / "Shop"
    binary.write_bytes(test_crash.program(test_crash.WORDS, (test_crash.LOAD, test_crash.MAIN)))
    yield run_case(
        "crash", raw + binary.read_bytes(), lambda: test_crash.crash.explain(raw, binary), repeats
    )
    for name, offset in [
        ("PreviewUniversal", 0x1090),
        ("DispatchUniversal", 0x1504),
        ("StateUniversal", 0x14CC),
    ]:
        if not shutil.which("xcrun"):
            yield {"name": name, "skipped": "requires Apple tools"}
            continue
        path = ROOT / "examples" / name

        def analyze(path=path, offset=offset):
            with hopper_toolkit.AnalysisContext(path, "arm64e") as ctx:
                hopper_toolkit.inspect_site(ctx, 0x100000000 + offset)

        yield run_case(name, path.read_bytes(), analyze, repeats)
        yield from reuse_cases(folder, path, offset, repeats)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=4)
    parser.add_argument("--sizes", nargs="+", type=int, default=[16, 64, 128, 256])
    args = parser.parse_args()
    if args.repeats < 2 or not all(1 <= n <= 256 for n in args.sizes):
        parser.error("Use at least two runs and sizes between 1 and 256")
    git = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, check=False, capture_output=True, text=True
    )
    compiler = (
        subprocess.run(
            ["cc", "--version"], check=False, capture_output=True, text=True
        ).stdout.splitlines()
        if shutil.which("cc")
        else []
    )
    print(
        json.dumps(
            {
                "format": 2,
                "hardware": subprocess.check_output(
                    ["sysctl", "-n", "machdep.cpu.brand_string"], text=True
                ).strip()
                if sys.platform == "darwin"
                else platform.processor(),
                "dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT))
                if not git.returncode
                else None,
                "machine": platform.machine(),
                "system": platform.system(),
                "release": platform.release(),
                "python": platform.python_version(),
                "toolkit": hopper_toolkit.VERSION,
                "revision": git.stdout.strip() if not git.returncode else None,
                "compiler": compiler[0] if compiler else None,
                "repeats": args.repeats,
            }
        ),
        flush=True,
    )
    with tempfile.TemporaryDirectory() as temp:
        for case in other_cases(Path(temp), args.repeats):
            print(json.dumps(case), flush=True)
    for size in args.sizes:
        for case in workspace_case(size, args.repeats, reads=True):
            print(json.dumps(case), flush=True)


if __name__ == "__main__":
    main()

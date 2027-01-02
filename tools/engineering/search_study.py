"""Measure late matches on a synthetic, already opened native workspace."""

import json
import platform
import sqlite3
import statistics
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path

import hopper_object
import investigations as app
from tests.phase0.test_baseline import ROOT, read
from tools.engineering.benchmark import large_object

TERM = "_example_symbol_1499"


def samples(action, expected):
    times = []
    for _ in range(6):
        start = time.perf_counter()
        actual = action()
        times.append(1000 * (time.perf_counter() - start))
        if set(actual) != expected:
            raise ValueError("Incomplete search")
    return times


def summarize(times):
    return {
        "first_ms": times[0],
        "median_ms": statistics.median(times[1:]),
        "max_ms": max(times[1:]),
        "samples_ms": times,
    }


def trial(ws, snapshot, rows, folder):
    ids = {row["id"] for row in rows}
    request = {
        "operation": "search",
        "workspace": ws.root,
        "searchIDs": sorted(ids),
        "generation": snapshot["generation"],
        "text": TERM,
    }
    fallback = samples(lambda: app.execute(request), ids) if rows else None
    with closing(sqlite3.connect(":memory:")) as db:
        start = time.perf_counter()
        db.execute("CREATE TABLE evidence(generation TEXT, id TEXT, body TEXT)")
        db.executemany(
            "INSERT INTO evidence VALUES (?,?,?)",
            [(snapshot["generation"], r["id"], r["completeSearch"]) for r in rows],
        )
        build = 1000 * (time.perf_counter() - start)

        def search():
            return [
                r[0]
                for r in db.execute(
                    "SELECT id FROM evidence WHERE generation=? AND instr(body,?)>0",
                    (snapshot["generation"], TERM),
                )
            ]

        sql = samples(search, ids)
        storage = (
            db.execute("PRAGMA page_count").fetchone()[0]
            * db.execute("PRAGMA page_size").fetchone()[0]
        )
    selection = [r for r in snapshot["reports"] if not r["searchTruncated"] or r["id"] in ids]
    path = folder / "snapshot.json"
    path.write_text(json.dumps({**snapshot, "reports": selection}))
    native = json.loads(subprocess.check_output([folder / "search", path, TERM], timeout=90))
    unicode_native = json.loads(
        subprocess.check_output([folder / "search", path, "_example_ſymbol_1499"], timeout=90)
    )
    return {
        "reports": len(selection),
        "truncated": len(rows),
        "payload_bytes": path.stat().st_size,
        "supplement_bytes": len(json.dumps({"searchFolds": snapshot["searchFolds"]}))
        + sum(len(json.dumps({"completeSearch": r["completeSearch"]})) for r in rows),
        "native": summarize(native),
        "unicode_native": summarize(unicode_native),
        "helper": summarize(fallback) if rows else None,
        "sqlite": summarize(sql),
        "sqlite_build_ms": build,
        "sqlite_bytes": storage,
    }


def main():
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        subprocess.run(
            [
                "xcrun",
                "swiftc",
                "-O",
                "-parse-as-library",
                ROOT / "macOS/Core.swift",
                ROOT / "tools/engineering/SearchStudy.swift",
                "-o",
                folder / "search",
            ],
            check=True,
        )
        path = folder / "inventory.o"
        path.write_bytes(large_object(1500))
        obj = hopper_object.inventory(path, hopper_object.identities(path)["arm64"])
        decision = read("decision")
        reports = [
            {**record, "hopper": {"label": str(i)}}
            for record, count in ((decision, 224), (obj, 32))
            for i in range(count)
        ]
        ws = app.Workspace.create(folder / "case", [obj["image"], decision["image"]], reports)
        start = time.perf_counter()
        snapshot = app.snapshot(ws)
        rebuild = 1000 * (time.perf_counter() - start)
        rows = [r for r in snapshot["reports"] if r["searchTruncated"]]
        if len(rows) != 32 or any(TERM in r["keywords"] for r in rows):
            raise ValueError("Expected 32 late matches beyond the preview")
        print(
            json.dumps(
                {
                    "platform": platform.platform(),
                    "python": platform.python_version(),
                    "sqlite": sqlite3.sqlite_version,
                    "revision": subprocess.check_output(
                        ["git", "rev-parse", "HEAD"], text=True
                    ).strip(),
                    "dirty": bool(subprocess.check_output(["git", "status", "--porcelain"])),
                    "snapshot_rebuild_ms": rebuild,
                }
            ),
            flush=True,
        )
        for count in (0, 1, 16, 32):
            print(json.dumps(trial(ws, snapshot, rows[:count], folder)), flush=True)


if __name__ == "__main__":
    main()

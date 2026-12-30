"""Measured branch floors and portable work budgets. Wall time remains diagnostic."""

import json
from pathlib import Path


def check_work(rows, sizes):
    by_name = {r["name"]: r for r in rows}
    for size in sizes:
        for operation, passes in [("import", 2), ("open", 1)]:
            name = f"{operation}-{size}"
            if name not in by_name or not by_name[name].get("warm"):
                raise ValueError(f"Missing benchmark {name}")
            row = by_name[name]
            for sample in [row["first"], *row["warm"]]:
                for field, limit in [("report_loads", size), ("report_digests", passes * size)]:
                    if not 0 < sample[field] <= limit:
                        raise ValueError(f"{name} exceeds {field} budget of {limit}")


FLOORS = {
    "services": ("_services.py", 94),
    "core": ("src/hopper_core/", 92),
    "adapter": ("adapters/cli/", 94),
    "identity": ("src/hopper_core/reports.py", 100),
    "evidence": ("src/hopper_core/evidence.py", 100),
    "validation": (("src/hopper_core/codec.py", "src/hopper_core/wire.py"), 100),
    "privacy": ("src/hopper_core/disclosure.py", 100),
    "transactions": ("_workspace.py", 100),
    "MCP": ("hopper_mcp.py", 93),
}


def check_coverage(report):
    for name, (prefix, minimum) in FLOORS.items():
        group = [
            data["summary"] for path, data in report["files"].items() if path.startswith(prefix)
        ]
        covered = sum(s["covered_branches"] for s in group)
        total = sum(s["num_branches"] for s in group)
        if not total or 100 * covered < minimum * total:
            raise ValueError(f"{name} branches {covered}/{total} below {minimum}% or missing")
        print(f"{name} {covered}/{total} ({100 * covered / total:.2f}%)")


def check_corpus(data):
    sizes = [16, 64, 128, 256]
    names = {"graph-25000", "object-1500", "crash"}
    names.update(
        f"{case}-{size}"
        for case in ("import", "open", "search", "switch", "mcp-read")
        for size in sizes
    )
    names.update(
        f"{case}Universal{suffix}"
        for case in ("Preview", "State", "Dispatch")
        for suffix in ("", "-reuse", "-recompute")
    )
    if (
        not data
        or data[0].get("repeats", 0) < 5
        or len(data) != len(names) + 1
        or {row["name"] for row in data[1:]} != names
    ):
        raise ValueError("Incomplete qualification corpus")
    check_work(data[1:], sizes)
    for row in data[1:]:
        if "skipped" in row or len(row["warm"]) != data[0]["repeats"] - 1:
            raise ValueError(f"Missing Apple benchmark {row['name']}")
        if row["name"].endswith("-reuse") and (
            row["misses"] != 1
            or row["hits"] != data[0]["repeats"] - 1
            or row["peak_cached_bytes"] > 64 << 20
        ):
            raise ValueError(f"Cache regression for {row['name']}")


if __name__ == "__main__":
    check_coverage(json.loads(Path("build/coverage.json").read_bytes()))
    data = [json.loads(line) for line in Path("build/qualification.jsonl").read_text().splitlines()]
    check_corpus(data)
    for row in data[1:]:
        print(row["name"], row["warm_median_ms"], row["warm_p95_ms"], "ms median/p95")

"""Operation-local summaries. Cache only exact integer specializations."""

import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any, NamedTuple


class FunctionSummary(NamedTuple):
    operations: tuple[tuple[int, int], ...]
    end: int
    terminal: int
    inputs: tuple[int, ...]
    outputs: tuple[int, ...]
    memory: tuple[tuple[int, str], ...]
    nested: tuple[int, ...]
    incomplete: tuple[int, ...]
    dependencies: tuple[tuple[int, tuple[int, ...]], ...]

    @property
    def body(self) -> tuple[tuple[tuple[int, int], ...], int, int]:
        return self.operations, self.end, self.terminal


def function_summary(
    ops: tuple[tuple[int, int], ...],
    end: int,
    terminal: int,
    decoder: Callable[..., Any],
    arm64e: bool,
) -> FunctionSummary:
    inputs: set[int] = set()
    writes: set[int] = set()
    memory: list[tuple[int, str]] = []
    calls: list[int] = []
    unresolved: list[int] = []
    last: dict[int, int] = {}
    edges: list[tuple[int, tuple[int, ...]]] = []
    flags = None
    for pc, word in ops:
        operation = decoder(pc, word, arm64e=arm64e)
        producers = {last[r] for r in operation.reads if r in last}
        if operation.flags == "read" and flags is not None:
            producers.add(flags)
        if operation.flags != "preserve" and operation.flags != "read":
            flags = pc if operation.flags == "write" else None
        edges.append((pc, tuple(sorted(producers))))
        last.update({r: pc for r in operation.writes})
        inputs.update(set(operation.reads) - writes)
        writes.update(operation.writes)
        if operation.memory != "none":
            memory.append((pc, operation.memory))
        if operation.control == "call":
            calls.append(pc)
        if operation.control not in ("next", "call") or (
            operation.control == "call" and operation.name != "bl"
        ):
            unresolved.append(pc)
    return FunctionSummary(
        ops,
        end,
        terminal,
        tuple(sorted(inputs)),
        tuple(sorted(writes)),
        tuple(memory),
        tuple(calls),
        tuple(unresolved),
        tuple(edges),
    )


class Specializations:
    """Never cross a checked image lifetime. Reuse cannot bypass recursive budgets."""

    def __init__(self) -> None:
        self.entries: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}

    def evaluate(
        self,
        context: tuple[Any, ...],
        compute: Callable[[], tuple[dict[str, Any], list[dict[str, Any]]]],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        # Include producer evidence. Identical numbers from different callers are distinct.
        try:
            key = json.dumps(context, separators=(",", ":"), allow_nan=False)
        except (ValueError, TypeError):
            return compute()
        if len(key) > 32768:
            return compute()
        cached = self.entries.get(key)
        if cached is not None:
            return deepcopy(cached)
        result = compute()
        if len(self.entries) >= 64:
            del self.entries[next(iter(self.entries))]
        self.entries[key] = deepcopy(result)
        return result

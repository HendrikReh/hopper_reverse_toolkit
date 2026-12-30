"""Citation identity and checked dependency queries, independent of presentation."""

from collections import defaultdict, deque
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .domain import Address, Space
from .reports import checked_id, report_digest


@dataclass(frozen=True)
class Evidence:
    source: str
    location: Address
    observed: str
    operation: str
    provenance: str

    @property
    def id(self) -> str:
        return report_digest(
            [
                "evidence/1",
                checked_id(self.source),
                self.location.space.value,
                self.location.value,
                self.observed,
                self.operation,
                self.provenance,
            ]
        )


def citations(report: dict[str, Any], steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Schema 1 stores a canonical operation string. Never use a translated display label."""
    image = report["image"]
    obj = image["format"] == "Mach-O object"
    slide = 0 if obj else int(image["preferred_base"], 16) - int(image["image_base"], 16)
    result: list[dict[str, Any]] = []
    for step in steps:
        loc = Address(int(step["address"], 16) + slide, Space.SLICE if obj else Space.PREFERRED)
        item = Evidence(
            image["sha256"],
            loc,
            step["bytes"].removeprefix("0x").lower(),
            step.get("operation", step["instruction"]),
            report["tool"],
        )
        result.append(
            {
                **step,
                "evidence_id": item.id,
                "location": {"space": loc.space.value, "value": hex(loc.value)},
            }
        )
    return result


class Kind(str, Enum):
    EVIDENCE = "evidence"
    ASSUMPTION = "assumption"
    CLAIM = "claim"


@dataclass(frozen=True)
class Node:
    id: str
    kind: Kind
    dependencies: tuple[str, ...] = ()
    statement: str = ""


class Dependencies:
    """Edges point from a claim to the evidence, premises or claims it needs."""

    MAX_NODES = 65536
    MAX_EDGES = 131072
    MAX_DEPTH = 64

    def __init__(self, nodes: tuple[Node, ...]):
        if len(nodes) > self.MAX_NODES or sum(len(n.dependencies) for n in nodes) > self.MAX_EDGES:
            raise ValueError("Dependency graph exceeds budget")
        self._nodes = {checked_id(n.id): n for n in nodes}
        if len(self._nodes) != len(nodes):
            raise ValueError("Duplicate dependency ID")
        reverse: dict[str, list[str]] = defaultdict(list)
        counts = {n.id: len(n.dependencies) for n in nodes}
        depths = {n.id: 0 for n in nodes}
        queue = deque(n.id for n in nodes if not n.dependencies)
        for node in nodes:
            if node.dependencies and node.kind != Kind.CLAIM:
                raise ValueError("Only a claim may have dependencies")
            for key in node.dependencies:
                if key not in counts:
                    raise ValueError("Dangling dependency")
                reverse[key].append(node.id)
        while queue:
            key = queue.popleft()
            for parent in reverse.get(key, ()):
                depths[parent] = max(depths[parent], depths[key] + 1)
                if depths[parent] > self.MAX_DEPTH:
                    raise ValueError("Dependency depth exceeds budget")
                counts[parent] -= 1
                if not counts[parent]:
                    queue.append(parent)
        if any(counts.values()):
            raise ValueError("Cyclic dependency")
        self._reverse = dict(reverse)

    def resolve(self, key: str, *, affected: bool = False) -> tuple[Node, ...]:
        if key not in self._nodes:
            raise ValueError("Unknown dependency")
        seen: set[str] = set()
        pending = [key]
        while pending:
            current = pending.pop()
            edges = (
                self._reverse.get(current, []) if affected else self._nodes[current].dependencies
            )
            for other in edges:
                if other not in seen:
                    pending.append(other)
                    seen.add(other)
        return tuple(self._nodes[k] for k in sorted(seen))


def finding_graph(proof: list[dict[str, Any]], findings: list[dict[str, Any]]) -> tuple[Node, ...]:
    """Only dependencies supplied by a finding become edges. Analyst choices stay external."""
    ids = {row["ref"]: row["evidence_id"] for row in proof}
    nodes = {key: Node(key, Kind.EVIDENCE) for key in ids.values()}
    for finding in findings:
        refs: list[int] = finding["refs"]
        if any(ref not in ids for ref in refs):
            raise ValueError("Unknown evidence reference")
        deps = {ids[ref] for ref in refs}
        for premise in finding.get("assumptions", ()):
            key = report_digest(["assumption/1", premise])
            nodes[key] = Node(key, Kind.ASSUMPTION, statement=premise)
            deps.add(key)
        keys = tuple(sorted(deps))
        claim = report_digest(
            [
                "claim/1",
                finding["text"],
                finding["status"],
                finding.get("outputs"),
                finding.get("guards"),
                keys,
            ]
        )
        nodes[claim] = Node(claim, Kind.CLAIM, keys, finding["text"])
    result = tuple(nodes[k] for k in sorted(nodes))
    Dependencies(result)
    return result

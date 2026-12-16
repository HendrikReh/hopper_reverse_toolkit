"""Select subsystem representatives and count calls once for both diagram formats."""

from __future__ import annotations

from collections import Counter, defaultdict
from heapq import nlargest
from typing import NamedTuple

from _hopper_utils import identifier, label_for, links, sanitize_label, short_label


class Group(NamedTuple):
    id: str
    label: str
    count: int
    representatives: list[dict]


def rank(function: dict) -> tuple[float, int]:
    return (
        function.get("interesting_score", 0),
        function.get("in_degree", 0) + function.get("out_degree", 0),
    )


class Architecture:
    def __init__(
        self,
        functions: list[dict],
        max_groups: int,
        max_edges: int,
        calls: list[dict] | None,
    ):
        if max_groups < 0 or max_edges < 0:
            raise ValueError("Group and edge limits must be non-negative")
        members = defaultdict(list)
        for function in functions:
            name = str(function.get("subsystem") or "application-or-unknown")
            members[name].append(function)

        self.groups = []
        group_by_address = {}
        selected = nlargest(max_groups, members, key=lambda name: len(members[name]))
        for index, name in enumerate(selected):
            group_id = f"group_{index}"
            items = members[name]
            self.groups.append(
                Group(
                    group_id,
                    sanitize_label(name),
                    len(items),
                    nlargest(3, items, key=rank),
                )
            )
            for function in items:
                if address := identifier(function, "address"):
                    group_by_address[address] = group_id

        weights = Counter()
        for source, target in links(functions, calls):
            left = group_by_address.get(source)
            right = group_by_address.get(target)
            if left and right and left != right:
                weights[left, right] += 1
        self.edges = weights.most_common(max_edges)

    def mermaid(self, *, c4: bool = False) -> str:
        if c4:
            lines = [
                "flowchart TB",
                "    User[Analyst / Reverse Engineer] --> Binary[Compiled Binary]",
                "    Binary --> System[Recovered Runtime System]",
            ]
            root = "System"
        else:
            lines = [
                "flowchart TD",
                "    Binary[Compiled Binary] --> Runtime[Recovered Runtime Architecture]",
            ]
            root = "Runtime"

        for group in self.groups:
            lines.append(f'    subgraph {group.id} ["{group.label} · functions={group.count}"]')
            for index, function in enumerate(group.representatives):
                label = short_label(label_for(function), 36 if c4 else 42)
                if not c4:
                    label += f" · score={sanitize_label(function.get('interesting_score', 0))}"
                lines.append(f'        {group.id}_{index}["{label}"]')
            lines.append("    end")

        lines.extend(f"    {root} -.-> {group.id}" for group in self.groups)
        for (source, target), weight in self.edges:
            lines.append(f"    {source} -->|calls={weight}| {target}")
        return "\n".join(lines) + "\n"

    def plantuml(self) -> str:
        lines = [
            "@startuml",
            "title Recovered C4-Style Architecture from Binary",
            "skinparam componentStyle rectangle",
            'actor "Analyst / Reverse Engineer" as Analyst',
            'rectangle "Compiled Binary" as Binary',
            'rectangle "Recovered Runtime System" as System',
            "Analyst --> Binary",
            "Binary --> System",
        ]
        for group in self.groups:
            lines.append(f'package "{group.label}" as {group.id} {{')
            for index, function in enumerate(group.representatives):
                label = short_label(label_for(function))
                lines.append(f'  component "{label}" as {group.id}_{index}')
            lines.append("}")
        lines.extend(f"System ..> {group.id}" for group in self.groups)
        for (source, target), weight in self.edges:
            lines.append(f"{source} --> {target} : calls={weight}")
        lines.append("@enduml")
        return "\n".join(lines) + "\n"

"""Join whole witness rows without taking the product of their individual registers."""

from typing import Any, NamedTuple


class Definition(NamedTuple):
    site: str
    context: tuple[int, ...]
    ordinal: int


class JointValue(NamedTuple):
    outputs: tuple[tuple[str, int, int], ...]
    guards: tuple[tuple[Definition, int, int], ...]
    assumptions: tuple[str, ...]


class OutcomeJoin:
    """Bottom is unreachable. A remainder survives every subsequent join."""

    def __init__(self, maximum: int):
        if type(maximum) is not int or maximum < 1:
            raise ValueError("Invalid outcome budget")
        self.maximum = maximum
        self.rows: list[dict[str, Any]] = []
        self.remainder: list[str] = []
        self.truncated = False

    def unresolved(self, reason: str) -> None:
        if reason not in self.remainder and len(self.remainder) < self.maximum:
            self.remainder.append(reason or "Unresolved path")

    def add(self, row: dict[str, Any], *, reachable: bool = True) -> bool:
        if not reachable or row in self.rows:
            return True
        if len(self.rows) >= self.maximum:
            self.truncated = True
            self.unresolved("Result alternative limit")
            return False
        self.rows.append(row)
        return True

    @property
    def state(self) -> str:
        if self.remainder:
            return "conditional" if self.rows else "unknown"
        return (
            "unreachable" if not self.rows else "known" if len(self.rows) == 1 else "alternatives"
        )


def joint_value(
    outputs: dict[str, dict[str, Any]],
    choices: dict[Definition, tuple[int, str | None]],
    sites: set[str],
    crossed: bool,
) -> JointValue:
    values: list[tuple[str, int, int]] = []
    for reg, output in outputs.items():
        width = output.get("width", 32 if reg.startswith("w") else 64)
        if width not in (8, 16, 32, 64):
            raise ValueError("Invalid outcome width")
        values.append((reg, output["value"] & ((1 << width) - 1), width))
    guards = tuple((key, 0, choice[0]) for key, choice in choices.items() if key.site in sites)
    assumptions = ("Stored values may change across opaque calls or aliases",) if crossed else ()
    return JointValue(tuple(values), guards, assumptions)

"""Built-in provider capabilities. Workspace data never selects a module to load."""

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any

from .limits import UnsupportedPattern


class Operation(str, Enum):
    ANALYZE = "analyze"
    VALIDATE = "validate"
    EVIDENCE = "evidence"
    SUMMARIZE = "summarize"
    COMPARE = "compare"
    VERIFY = "verify"


@dataclass(frozen=True)
class Provider:
    kind: str
    tool: str
    inputs: frozenset[str]
    schemas: tuple[int, ...] = (1,)
    operations: frozenset[Operation] = frozenset(Operation)


@dataclass(frozen=True)
class UnsupportedOperation:
    kind: str
    operation: str
    code: str = "unsupported_operation"
    recovery: str = "Choose a built-in operation and a compatible input and schema."


def _linked(kind: str) -> Provider:
    tool = "branch" if kind == "decision" else kind
    return Provider(
        kind,
        f"hopper_explain_{tool}.py",
        frozenset({"register_site" if kind == "value" else "site"}),
    )


PROVIDERS = MappingProxyType(
    {
        p.kind: p
        for p in (
            *(_linked(k) for k in ("call", "function", "branch", "decision", "memory", "value")),
            Provider("authentication", "hopper_toolkit.py", frozenset({"site"})),
            Provider("object", "hopper_object.py", frozenset({"object_slice"})),
            Provider("crash", "hopper_crash.py", frozenset({"crash_record"})),
        )
    }
)
TOOLS = MappingProxyType({p.tool: p.kind for p in PROVIDERS.values() if p.kind != "decision"})


def resolve(
    kind: str, operation: str, *, schema: int = 1, source: str | None = None
) -> Provider | UnsupportedOperation:
    provider = PROVIDERS.get(kind)
    if (
        provider is None
        or type(schema) is not int
        or schema not in provider.schemas
        or operation not in provider.operations
        or (
            source is not None and (operation != Operation.ANALYZE or source not in provider.inputs)
        )
    ):
        return UnsupportedOperation(kind, operation)
    return provider


def for_report(report: dict[str, Any], operation: Operation) -> Provider:
    tool = report["tool"]
    kind = "decision" if report.get("kind") == "decision" else TOOLS.get(tool, "")
    provider = resolve(kind, operation, schema=report.get("schema_version", 1))
    if isinstance(provider, UnsupportedOperation) or tool != provider.tool:
        raise UnsupportedPattern("Unsupported report kind, operation or schema")
    return provider

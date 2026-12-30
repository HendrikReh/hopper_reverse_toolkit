"""Projection precedes external rendering, search and comparison."""

import re
from typing import Any

_WIRE_KEYS = """
across_calls address alternatives analysis_state analysis_version app_build app_version arch
architecture argument argument_sources assumptions authentication backtrace base basis binding
bit body branch branch_site branches budgets build bytes bytes_at_pc calculation call
call_site callee_results caller callers calls candidate candidate_identity candidates capture
capture_values class class_address class_name_address code codes condition confidence
confirmed conformances constant context coverage cpu_subtype cpu_type declaring_type
description destination dispatch display_class effects empty_tag entry entry_bytes evidence
exact exception exception_backtrace expression external false fields file_offset findings flow
format frame frames function guards image image_base images immediate implementation import
import_slot imports index inherited inputs instruction instruction_count key kind layout
library limit limitations location main mask maximum method method_index method_result
mnemonic modifier modifier_value name namespace offset operation options origin os os_build
outcome outcomes outer_calculation outer_limit outer_result outputs owner partial paths
payload pc_relative position possibilities preferred_base problems process protocol
protocol_address protocols provider reads reason receiver receiver_origins recorded references
register relocations reloff replay_limit representation requirement_count requirement_index
result result_flow return_use returns role runtime runtime_success runtime_target
schema_version scope section sections selected_caller selection selector selector_address
selector_ref sha256 signal signing site size slice_offset slice_size slot_address slot_offset source
start status stores stub summary swift symbol symbol_offset symbols system tag tail_target
tails taken target target_register termination text thread tool true truncations type
type_address type_kind types unchecked uses uuid value version warnings width witness_table
witness_table_status zero_fill
"""
_BUDGET_FIELDS = frozenset(
    [
        "steps",
        "function_bytes",
        "caller_scan_bytes",
        "trace_nodes",
        "slice_bytes",
        "commands",
        "command_bytes",
        "report_bytes",
        "input_bytes",
        "threads",
        "frames",
        "messages_limit",
    ]
)
_PUBLIC_FIELDS = frozenset(_WIRE_KEYS.split())
_SENSITIVE = {
    "input_text": "strings",
    "candidate_label": "strings",
    "string": "strings",
    "strings": "strings",
    "text_candidate": "strings",
    "messages": "messages",
    "message": "messages",
    "indicator": "messages",
    "reasons": "messages",
    "subtype": "messages",
    "queue": "messages",
    "registers": "registers",
}
_PRIVATE = frozenset(
    ("notes", "note", "private_note", "raw_crash", "raw", "path", "filename", "hopper")
)
_PATH_TEXT = re.compile(r"(?:^|[\s=\"'(:])(?:~?/[^/\s]|[A-Za-z]:[\\/]|file://)")


def project(
    record: dict[str, Any], channel: str, grants: frozenset[str] = frozenset()
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Return a view and field classes omitted. Never use a projection for verification."""
    from typing import cast

    if channel == "local":
        return record, ()
    if channel not in ("html", "mcp", "prompt"):
        raise ValueError("Invalid disclosure channel")
    omitted: set[str] = set()
    protected: set[str] = set()
    overflow = False

    def remember(value: Any) -> None:
        nonlocal overflow
        if overflow:
            return
        if isinstance(value, dict):
            for v in cast(dict[str, Any], value).values():
                remember(v)
        elif isinstance(value, list):
            for v in cast(list[Any], value):
                remember(v)
        elif isinstance(value, str) and value:
            if len(protected) >= 128 or len(value) > 4096:
                overflow = True
            else:
                protected.add(value)

    def visit(value: Any, parent: str = "") -> Any:
        if isinstance(value, list):
            return [visit(v, parent) for v in cast(list[Any], value)]
        if not isinstance(value, dict):
            if isinstance(value, str) and _PATH_TEXT.search(value):
                omitted.add("paths")
                return "[withheld]"
            return value
        result: dict[str, Any] = {}
        for key, child in cast(dict[str, Any], value).items():
            category = _SENSITIVE.get(key)
            if (
                key == "registers"
                and isinstance(child, list)
                and all(
                    isinstance(reg, str) and re.fullmatch(r"[xw](?:[0-9]|[12][0-9]|30)", reg)
                    for reg in cast(list[Any], child)
                )
            ):
                result[key] = child.copy()
                continue
            if parent == "thread" and key == "name":
                category = "messages"
            if category and category not in grants:
                omitted.add(category)
                remember(child)
                if key == "messages":
                    result[key] = []
                if key == "subtype":
                    result[key] = None
            elif key in _PRIVATE or (
                not category
                and key not in _PUBLIC_FIELDS
                and not (parent == "budgets" and key in _BUDGET_FIELDS)
                and not (parent == "options" and key == "include_capture")
                and not re.fullmatch(r"[xw](?:[0-9]|[12][0-9]|30)", key)
            ):
                omitted.add("private" if key in _PRIVATE else "unknown")
                remember(child)
            else:
                result[key] = visit(child, key)
        return result

    view: dict[str, Any] = visit(record)
    if record.get("kind") == "crash" and ("registers" not in grants or "messages" not in grants):
        # Legacy summaries and fault calculations can quote raw registers indirectly.
        trace: dict[str, Any] = view["recorded"].get("exception_backtrace") or {}
        symbols: list[str] = [f.get("symbol") for f in trace.get("frames", []) if f.get("symbol")]
        view["summary"] = "Crash report"
        view["warnings"] = ["Sensitive crash details withheld. Review the original locally."]
        for finding in view["findings"]:
            status = finding["status"]
            if status == "confirmed":
                finding["text"] = " ".join(s["instruction"] for s in finding["evidence"])
            elif status == "recorded" and symbols:
                finding["text"] = "Exception thrown from " + symbols[0]
                if len(symbols) > 1:
                    finding["text"] += ". Other recorded frames include " + ", ".join(symbols[1:8])
                symbols = []
            else:
                finding["text"] = "Crash details withheld. Review locally."
        omitted.add("derived_crash_text")

    # Free text can repeat a denied value under an otherwise permitted key.
    # Limit work when many distinct secrets are present, failing closed on excess.
    if protected or overflow:
        numbers = {v for v in protected if re.fullmatch(r"0x[0-9a-fA-F]+", v)}
        labels = protected - numbers

        def repeats_secret(text: str) -> bool:
            return (
                text in protected
                or any(v in text for v in labels if len(v) >= 4)
                or any(v in labels for v in re.findall(r"\b\w{1,3}\b", text))
                or any(v in numbers for v in re.findall(r"\b0x[0-9a-fA-F]+\b", text))
            )

        def scrub(value: Any, key: str = "") -> Any:
            if isinstance(value, list):
                return [scrub(v, key) for v in cast(list[Any], value)]
            if isinstance(value, dict):
                return {k: scrub(v, k) for k, v in cast(dict[str, Any], value).items()}
            if (
                isinstance(value, str)
                and key
                not in (
                    "sha256",
                    "uuid",
                    "version",
                    "tool",
                    "kind",
                    "format",
                    "architecture",
                    "status",
                    "bytes",
                    "address",
                    "site",
                    "call_site",
                    "image_base",
                    "preferred_base",
                )
                and (overflow or repeats_secret(value))
            ):
                return "[withheld]"
            return value

        view = scrub(view)
    return view, tuple(sorted(omitted))


def diagnostic(event: str, counts: dict[str, Any]) -> dict[str, Any]:
    if event not in {
        "open",
        "import",
        "compare",
        "verify",
        "export",
        "cancel",
        "restart",
        "mcp",
        "bridge",
        "cli",
        "failure",
        "timeout",
        "busy",
    }:
        raise ValueError("Unknown event")
    return {
        "event": event,
        **{
            k: v
            for k, v in counts.items()
            if k
            in {
                "duration_ms",
                "reports",
                "generation",
                "hits",
                "misses",
                "restarts",
                "locks",
                "lock_waits",
                "failures",
                "cancelled",
                "timeouts",
                "commits",
            }
            and type(v) is int
            and 0 <= v < 1 << 53
        },
    }

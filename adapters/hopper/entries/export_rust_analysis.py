"""Export Rust-oriented function and call data from Hopper."""

# Allow crate suffixes (serde_json) and length-prefixed Rust symbols (4ring).
# Matching inside a word would classify String as ring.
CRATE = re.compile(
    r"(?<![a-z])(?:tokio|axum|hyper|serde|tracing|rustls|ring|sqlx|reqwest|tower)(?![a-z])"
)


def guess_crate(name: str) -> str:
    normalized = name.lower()
    match = CRATE.search(normalized)
    if match:
        return match.group()
    return "std" if "std::" in normalized else "unknown"


def demangle_symbols(names: Iterable[str]) -> dict[str, str]:
    """Pass distinct single-line names as data, never as rustfilt command options."""
    executable = shutil.which("rustfilt")
    if not executable or not Path(executable).is_absolute():
        return {}
    unique = list(
        dict.fromkeys(name for name in names if name and "\n" not in name and "\r" not in name)
    )
    results = {}
    for offset in range(0, len(unique), 4096):
        batch = unique[offset : offset + 4096]
        # Mach-O adds one linker underscore to both Rust v0 and legacy symbols.
        symbols = [name[1:] if name.startswith(("__R", "__ZN")) else name for name in batch]
        try:
            output = subprocess.run(
                [executable],
                input="\n".join(symbols) + "\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                encoding="utf-8",
                check=True,
                timeout=10,
            ).stdout
        except (OSError, UnicodeError, subprocess.SubprocessError):
            break
        lines = output.removesuffix("\n").split("\n")
        if len(lines) == len(batch):
            for name, symbol, text in zip(batch, symbols, lines):
                results[name] = text if text and text != symbol else name
    return results


def procedure_size(segment: Any, proc: Any, info: dict[str, Any], warnings: list[str]) -> int:
    start = int(info["start"], 16)
    if info["end"] is not None:
        return max(0, int(info["end"], 16) - start)
    # Hopper 6 has no procedure bounds. Count block bytes without including gaps.
    size = 0
    for index in range(info["basic_block_count"]):
        try:
            block = proc.getBasicBlock(index)
            size += max(0, block_end(segment, proc, block) - block.getStartingAddress())
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping block {index} at {start:#x}: {error}")
    return size


def collect_analysis(document: Any) -> dict[str, Any]:
    functions, calls = [], []
    warnings = []
    context = export_context(document, warnings)
    seen = set()
    for segment in document.getSegmentsList():
        for proc, info in procedures(segment, warnings):
            entry = info["entry_point"]
            functions.append(
                {
                    "address": info["start"],
                    "name_mangled": info["name"],
                    "size": procedure_size(segment, proc, info, warnings),
                    "entry_point": entry,
                    "signature": info["signature"],
                    "basic_block_count": info["basic_block_count"],
                    "local_variable_count": len(optional(proc, "getLocalVariableList", default=())),
                    "tags": info["tags"],
                }
            )
            calls.extend(collect_calls(proc, entry, seen, warnings))

    demangled = demangle_symbols(f["name_mangled"] for f in functions)
    for function in functions:
        name = function["name_mangled"]
        function["name_demangled"] = demangled.get(name, name)
        function["crate"] = guess_crate(function["name_demangled"])

    result = {
        "tool": "hopper_export_rust_analysis.py",
        **context,
        "functions": functions,
        "calls": calls,
    }
    if warnings:
        result["warnings"] = warnings
    return result


def export_analysis(document: Any = None) -> Path:
    path, _ = export(document, collect_analysis, ".analysis.json", "hopper_analysis.json")
    return path


if HAS_HOPPER:
    export_analysis()

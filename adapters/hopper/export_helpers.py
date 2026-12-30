HOPPER_ERRORS = (
    AttributeError,
    LookupError,
    TypeError,
    ValueError,
    RuntimeError,
    OverflowError,
    OSError,
)


def optional(owner: Any, method: str, *args, default: Any = None) -> Any:
    """Read an optional property across Hopper API versions."""
    getter = getattr(owner, method, None)
    if getter is None:
        return default
    try:
        value = getter(*args)
    except HOPPER_ERRORS:
        return default
    return default if value is None else value


def to_hex(value: object) -> str | None:
    if isinstance(value, bool):
        return None
    try:
        address = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return hex(address) if address >= 0 else None


def export_context(document, warnings):
    state = optional(document, "backgroundProcessActive")
    try:
        image, _ = document_image(document)
    except HOPPER_ERRORS as error:
        image = None
        warnings.append(f"Image identity unavailable: {error}")
    return {
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "analysis_state": "unknown" if state is None else ("incomplete" if state else "ready"),
        "image": image,
    }


def tag_names(owner: Any) -> list[str]:
    return [
        str(name)
        for tag in optional(owner, "getTagList", default=())
        if tag is not None and (name := optional(tag, "getName"))
    ]


def procedures(segment: Any, warnings: list[str]) -> Iterator[tuple[Any, dict[str, Any]]]:
    """Read each procedure once. Hopper 6 exposes bounds on basic blocks."""
    try:
        indices = range(segment.getProcedureCount())
    except HOPPER_ERRORS as error:
        warnings.append(f"Procedure count unavailable: {error}")
        return
    for index in indices:
        try:
            proc = segment.getProcedureAtIndex(index)
            entry = proc.getEntryPoint()
            address = to_hex(entry)
            if address is None:
                raise ValueError("invalid entry point")
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping procedure {index}: {error}")
            continue

        info = {
            "entry_point": address,
            "start": to_hex(optional(proc, "getStartingAddress")) or address,
            "end": to_hex(optional(proc, "getEndingAddress")),
            "name": str(optional(segment, "getNameAtAddress", entry, default="")),
            "hopper_demangled": optional(segment, "getDemangledNameAtAddress", entry),
            "signature": str(optional(proc, "signatureString", default="")),
            "basic_block_count": optional(proc, "getBasicBlockCount", default=0),
            "tags": tag_names(proc),
        }
        yield proc, info


def export(
    document: Any, collect: Callable, suffix: str, fallback: str
) -> tuple[Path, dict[str, Any]]:
    if document is None and HAS_HOPPER:
        document = Document.getCurrentDocument()
    if document is None:
        raise RuntimeError("No active Hopper document.")

    # Waiting or decompiling in a batch script can deadlock Hopper's main thread.
    log = getattr(document, "log", print)
    if optional(document, "backgroundProcessActive", default=False):
        log("Warning: background analysis still active. Export may be incomplete.")

    executable = optional(document, "getExecutableFilePath")
    path = Path(f"{executable}{suffix}") if executable else Path.home() / fallback
    result = collect(document)
    write_json(path, result)
    for warning in result.get("warnings", []):
        log(f"Warning: {warning}")
    log(f"Export complete: {path}")
    return path, result

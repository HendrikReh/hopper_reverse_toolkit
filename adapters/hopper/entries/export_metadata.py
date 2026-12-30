"""Export document, segment, symbol, and procedure metadata from Hopper."""

def basic_block_details(segment: Any, proc: Any, count: int, warnings: list[str]) -> list[dict]:
    blocks = []
    for index in range(count):
        try:
            block = proc.getBasicBlock(index)
            start = to_hex(block.getStartingAddress())
            end = to_hex(block_end(segment, proc, block))
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping basic block {index}: {error}")
            continue
        successors = []
        for i in range(optional(block, "getSuccessorCount", default=0)):
            address = to_hex(optional(block, "getSuccessorAddressAtIndex", i))
            if address:
                successors.append(address)
        blocks.append(
            {
                "start": start,
                "end": end,
                "successors": successors,
                "tags": tag_names(block),
            }
        )
    return blocks


def local_variable_details(proc: Any, warnings: list[str]) -> list[dict]:
    details = []
    for variable in optional(proc, "getLocalVariableList", default=()):
        try:
            details.append(
                {
                    "name": str(variable.name() or ""),
                    "displacement": int(variable.displacement()),
                }
            )
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping local variable: {error}")
    return details


def apple_imports(document, image, warnings):
    if image is None:
        return [], []
    try:
        output = dyld_info(document.getExecutableFilePath(), image, "-linked_dylibs", "-imports")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        warnings.append(f"Apple imports unavailable: {error}")
        return [], []
    libraries, imports = [], []
    section = None
    for line in output.splitlines():
        if line.strip().startswith("-"):
            section = line.strip()
        elif section == "-linked_dylibs:":
            match = re.search(r"[/@].*", line)
            if match:
                path = match[0]
                framework = re.search(r"([^/]+)\.framework/", path)
                libraries.append(
                    {
                        "path": path,
                        "framework": framework[1] if framework else None,
                        "system": path.startswith(("/System/Library/", "/usr/lib/")),
                    }
                )
        elif section == "-imports:":
            match = re.match(r"\s*0x[\da-fA-F]+\s+(\S+)\s+\(from ([^)]+)\)", line)
            if match:
                imports.append({"symbol": match[1], "library": match[2]})
    demangled = swift_names(i["symbol"] for i in imports)
    for item in imports:
        if item["symbol"] in demangled:
            item["demangled"] = demangled[item["symbol"]]
    return libraries, imports


def string_record(document, segment, address, text):
    refs = []
    for site in optional(segment, "getReferencesOfAddress", address, default=()):
        owner = optional(document, "getSegmentAtAddress", site)
        caller = optional(owner, "getProcedureAtAddress", site)
        refs.append(
            {
                "site": to_hex(site),
                "procedure": to_hex(optional(caller, "getEntryPoint")),
            }
        )
    return {"address": to_hex(address), "value": str(text or ""), "references": refs}


def segment_details(document, segment: Any, result: dict, warnings: list[str]) -> None:
    name = str(optional(segment, "getName", default=""))
    sections = []
    for index in range(optional(segment, "getSectionCount", default=0)):
        try:
            section = segment.getSection(index)
            sections.append(
                {
                    "name": str(section.getName() or ""),
                    "start": to_hex(section.getStartingAddress()),
                    "length": int(section.getLength()),
                    "flags": int(section.getFlags()),
                }
            )
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping section {index} in {name}: {error}")

    info = {
        "name": name,
        "start": to_hex(optional(segment, "getStartingAddress")),
        "length": optional(segment, "getLength", default=0),
        "file_offset": optional(segment, "getFileOffset", default=0),
        "sections": sections,
        "procedure_count": optional(segment, "getProcedureCount", default=0),
        "string_count": optional(segment, "getStringCount", default=0),
    }
    result["segments"].append(info)
    try:
        for address in segment.getNamedAddresses():
            result["symbols"].append(
                {
                    "segment": name,
                    "hopper_demangled": optional(segment, "getDemangledNameAtAddress", address),
                    "address": to_hex(address),
                    "name": str(optional(segment, "getNameAtAddress", address, default="")),
                }
            )
    except HOPPER_ERRORS as error:
        warnings.append(f"Symbols unavailable in {name}: {error}")

    try:
        strings = segment.getStringsList()
        if strings:
            info["strings"] = [
                string_record(document, segment, address, text) for text, address in strings
            ]
    except HOPPER_ERRORS as error:
        warnings.append(f"Strings unavailable in {name}: {error}")


def collect_metadata(document: Any) -> dict[str, Any]:
    entry = to_hex(optional(document, "getEntryPoint"))
    warnings, context_warnings = [], []
    result = {
        "tool": "hopper_export_metadata.py",
        **export_context(document, context_warnings),
        "document": {
            "name": str(optional(document, "getDocumentName", default="")),
            "database_path": str(optional(document, "getDatabaseFilePath", default="")),
            "file_path": str(optional(document, "getExecutableFilePath", default="")),
            "entry_point": entry,
            "is_64_bit": optional(document, "is64Bits"),
        },
        "segments": [],
        "symbols": [],
        "procedures": [],
        "entry_points": [entry] if entry else [],
    }
    result["libraries"], result["imports"] = apple_imports(document, result["image"], warnings)
    for segment in document.getSegmentsList():
        segment_details(document, segment, result, warnings)
        for proc, info in procedures(segment, warnings):
            blocks = basic_block_details(segment, proc, info["basic_block_count"], warnings)
            info.update(
                heap_size=optional(proc, "getHeapSize", default=0),
                local_variables=local_variable_details(proc, warnings),
                basic_block_count=len(blocks),
                basic_blocks=blocks,
            )
            if result["image"]:
                address = int(info["entry_point"], 16)
                raw = optional(segment, "readBytes", address, 4)
                if isinstance(raw, bytes) and len(raw) == 4:
                    info["annotation_context"] = {
                        "offset": hex(address - int(result["image"]["image_base"], 16)),
                        "expected_bytes": raw.hex(),
                        "labels": info["name"] or None,
                        "comments": optional(segment, "getCommentAtAddress", address) or None,
                        "inline_comments": optional(segment, "getInlineCommentAtAddress", address)
                        or None,
                    }
            result["procedures"].append(info)
    warnings.extend(context_warnings)
    if warnings:
        result["warnings"] = warnings
    return result


def export_hopper_metadata(document: Any = None) -> tuple[Path, dict[str, Any]]:
    return export(document, collect_metadata, ".hopper_export.json", "hopper_export.json")


if HAS_HOPPER:
    export_hopper_metadata()

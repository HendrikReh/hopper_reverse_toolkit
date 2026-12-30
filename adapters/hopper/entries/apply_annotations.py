"""Apply a reviewed JSON file to the active Hopper document."""

try:
    HAS_HOPPER = Document is not None
except NameError:
    Document = None
    HAS_HOPPER = False

FIELDS = {
    "labels": "name",
    "comments": "comment",
    "inline_comments": "comment",
    "tags": "tag",
    "colors": "color",
    "bookmarks": "name",
}


def parse_address(value: object) -> int:
    if isinstance(value, str):
        text = value.strip().lower()
        if re.fullmatch(r"0x[0-9a-f]+|[0-9]+", text):
            value = int(text, 16 if text.startswith("0x") else 10)
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("Expected an unsigned 64-bit address")
    return value


def parse_color(value: object) -> int:
    if isinstance(value, str):
        text = value.strip().lower()
        if re.fullmatch(r"(?:#|0x)?[0-9a-f]{1,8}", text):
            value = int(text.removeprefix("#"), 16)
    if type(value) is not int or not 0 <= value < 2**32:
        raise ValueError("Expected a 32-bit color")
    return value


def is_mach_document(document):
    for segment in document.getSegmentsList():
        if segment.getName() == "__TEXT":
            return True
        if (
            segment.getName() == "TEXT"
            and hasattr(segment, "readBytes")
            and segment.readBytes(segment.getStartingAddress(), 4) == MACH64
        ):
            return True
    path = document.getExecutableFilePath()
    if path and Path(path).is_file():
        with Path(path).open("rb") as file:
            magic = file.read(4)
        return magic == MACH64 or magic in FAT_FORMATS
    return False


def verify_identity(document, payload):
    if "schema_version" not in payload and "image" not in payload:
        if is_mach_document(document):
            raise ValueError("Mach-O annotations require a versioned image and byte checks")
        return None
    if (
        type(payload.get("schema_version")) is not int
        or payload["schema_version"] != SCHEMA_VERSION
    ):
        raise ValueError("Unsupported annotation schema")
    image = payload.get("image")
    if not isinstance(image, dict):
        raise TypeError("Missing image identity")
    if document.backgroundProcessActive():
        raise ValueError("Wait for Hopper analysis to finish before applying annotations")
    current, _ = document_image(document)
    for key in (
        "format",
        "uuid",
        "architecture",
        "cpu_type",
        "cpu_subtype",
        "sha256",
        "preferred_base",
    ):
        if type(image.get(key)) is not type(current[key]) or image[key] != current[key]:
            raise ValueError(f"Image mismatch ({key}). No annotations applied.")
    return parse_address(image.get("image_base")), parse_address(current["image_base"])


def current_value(document, segment, address, kind, value):
    if kind == "labels":
        return segment.getNameAtAddress(address) or None
    if kind == "comments":
        return segment.getCommentAtAddress(address) or None
    if kind == "inline_comments":
        return segment.getInlineCommentAtAddress(address) or None
    if kind == "tags":
        return next(
            (t.getName() for t in document.getTagListAtAddress(address) if t.getName() == value),
            None,
        )
    if kind == "colors":
        return document.getColorAtAddress(address) if document.hasColorAtAddress(address) else None
    if document.hasBookmarkAtAddress(address):
        return document.getBookmarkName(address) or ""
    return None


def check_record(document, segment, address, kind, value, record):
    expected = record.get("expected_bytes")
    if not isinstance(expected, str) or not re.fullmatch(r"[a-fA-F0-9]{8}", expected):
        raise ValueError("Expected four bytes in expected_bytes")
    if segment.readBytes(address, 4) != bytes.fromhex(expected):
        raise ValueError(f"Bytes changed at {address:#x}")
    if "expected_value" not in record:
        raise ValueError("Missing expected_value")
    before = current_value(document, segment, address, kind, value)
    if (before is not None and before == value) or (
        kind == "bookmarks" and value is None and before == ""
    ):
        return False
    if type(before) is not type(record["expected_value"]) or before != record["expected_value"]:
        raise ValueError(f"Existing {kind} conflict at {address:#x}")
    return True


def validated_annotations(document: Any, payload: dict):
    """Validate the entire payload before making any change to the live document."""
    if not isinstance(payload, dict) or payload.keys() - FIELDS.keys() - {
        "schema_version",
        "image",
    }:
        raise ValueError("Expected an object with known annotation categories")
    bases = verify_identity(document, payload)
    seen = set()
    for kind, field in FIELDS.items():
        records = payload.get(kind, [])
        if not isinstance(records, list):
            raise TypeError(f"{kind} must be a list")
        for index, record in enumerate(records):
            try:
                if not isinstance(record, dict):
                    raise TypeError("Expected an object")
                address = parse_address(record.get("address"))
                if bases:
                    offset = parse_address(record.get("offset"))
                    if address != bases[0] + offset:
                        raise ValueError("Inconsistent image-relative offset")
                    address = parse_address(bases[1] + offset)
                segment = document.getSegmentAtAddress(address)
                if segment is None:
                    raise ValueError(f"Unmapped address {address:#x}")
                value = record.get(field)
                if kind == "colors":
                    value = parse_color(value)
                elif kind != "bookmarks" or value is not None:
                    if not isinstance(value, str) or not value.strip() or "\0" in value:
                        raise ValueError(f"Expected non-empty text for {field}")
                    value.encode("utf-8")
                if bases:
                    key = (kind, address, value if kind == "tags" else None)
                    if key in seen:
                        raise ValueError("Duplicate annotation")
                    seen.add(key)
                    if not check_record(document, segment, address, kind, value, record):
                        continue
            except (TypeError, ValueError, OverflowError) as error:
                raise ValueError(f"{kind}[{index}] {error}") from error
            yield kind, address, segment, value, record


def preview_annotations(document, payload):
    return describe_changes(validated_annotations(document, payload))


def describe_changes(changes):
    return [
        {
            "kind": kind,
            "address": hex(address),
            "before": record.get("expected_value"),
            "after": value,
        }
        for kind, address, _, value, record in changes
    ]


def apply_annotations(document: Any, payload: dict[str, Any], *, reviewed=None) -> dict[str, int]:
    changes = list(validated_annotations(document, payload))
    if reviewed is not None and describe_changes(changes) != reviewed:
        raise ValueError("The changes no longer match the preview. Review the file again.")
    summary = dict.fromkeys(FIELDS, 0)
    try:
        for kind, address, segment, value, record in changes:
            if "image" in payload and not check_record(
                document, segment, address, kind, value, record
            ):
                continue
            if kind == "labels":
                result = document.setNameAtAddress(address, value)
            elif kind == "comments":
                result = segment.setCommentAtAddress(address, value)
            elif kind == "inline_comments":
                result = segment.setInlineCommentAtAddress(address, value)
            elif kind == "tags":
                result = document.addTagAtAddress(document.buildTag(value), address)
            elif kind == "colors":
                result = document.setColorAtAddress(value, address)
            else:
                result = document.setBookmarkAtAddress(address, value)
            if result is False:
                raise RuntimeError(f"Hopper rejected {kind} at {address:#x}")
            summary[kind] += 1
            if "image" in payload:
                document.log(f"Applied {kind} at {address:#x}")
    finally:
        if any(summary.values()):
            document.refreshView()
    return summary


def run() -> None:
    document = Document.getCurrentDocument()
    if document is None:
        raise RuntimeError("No active Hopper document.")
    try:
        executable = document.getExecutableFilePath()
    except (AttributeError, RuntimeError, OSError):
        executable = None
    start_dir = Path(executable).parent if executable else Path.home()
    selected = Document.askFile("Select annotations JSON", str(start_dir), False)
    if not selected:
        return
    with Path(selected).open(encoding="utf-8") as stream:
        payload = json.load(stream)
    preview = preview_annotations(document, payload)
    if not preview:
        document.log("No changes to apply.")
        return
    lines = [
        f"{item['kind']} {item['address']}  {item['before']!r} → {item['after']!r}"
        for item in preview
    ]
    if "image" not in payload:
        lines.insert(0, "Legacy annotations. Identity and previous values are unverified.")
    else:
        image = payload["image"]
        lines.insert(0, f"{image['architecture']}  {image['uuid']}")
    document.log("\n".join(lines))
    if (
        Document.message(
            "\n".join(lines[:12])[:1600] + f"\nReview all {len(preview)} changes in the log.",
            ["Cancel", "Apply"],
        )
        != 1
    ):
        return
    if Document.getCurrentDocument() != document:
        raise ValueError("The active document changed during review")
    summary = apply_annotations(document, payload, reviewed=preview)
    document.log(f"Applied annotations from {selected}: {summary}")


if HAS_HOPPER:
    try:
        run()
    except (ValueError, TypeError, OSError, RuntimeError) as error:
        Document.message(str(error), ["Close"])

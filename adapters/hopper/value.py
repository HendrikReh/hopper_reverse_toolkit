MAX_STRINGS = 1024


def constructed_strings(path, arch=None, document=None):
    """Report contiguous MOVZ/MOVN + MOVK sequences as possible text."""
    if document is None:
        image, header = select_image(path, arch)
    else:
        path = document.getExecutableFilePath()
        image, header = document_image(document)
    if image["architecture"] not in ("arm64", "arm64e"):
        raise ValueError("Select an arm64 or arm64e image")
    strings = []
    with Path(path).open("rb") as file:
        text = Text(file, image, header)
        flow = Flow(text, header, document)
        sections = [(a, b) for a, b, _, s in text.sections if s == "__text"]
        if len(sections) != 1:
            raise ValueError("Expected one __text section")
        start, end = sections[0]
        if (end - start) % 4 or end - start > MAX_CALLER_SCAN:
            raise ValueError("String scan requires aligned __text up to 4 MiB")
        data = flow.checked(start, end - start)
        boundaries = set(flow.starts)
        for offset, (word,) in enumerate(struct.iter_unpack("<I", data)):
            if word & 0x7F800000 not in (0x52800000, 0x12800000) or word & 31 == 31:
                continue
            pc = start + offset * 4
            if not flow.starts or pc < flow.starts[0]:
                continue
            reg = word & 31
            # At most four 16-bit lanes. Ignore longer or mixed-width sequences.
            chain = [word]
            while len(chain) <= 4:
                following = pc + 4 * len(chain)
                if following >= end or following in boundaries:
                    break
                next_word = struct.unpack_from("<I", data, following - start)[0]
                if next_word & 0x7F80001F != (0x72800000 | reg):
                    break
                chain.append(next_word)
            if len(chain) < 2 or len(chain) > 4 or any(w >> 31 != word >> 31 for w in chain):
                continue
            machine = Registers(flow)
            for i, w in enumerate(chain):
                machine.execute(pc + 4 * i, w, pc + 4 * i + 4)
            value = machine.read(reg)
            label = printable(value)
            if label:
                strings.append(
                    {
                        **value,
                        "status": "candidate",
                        "address": text.display(pc),
                        "register": ("x" if word >> 31 else "w") + str(reg),
                        "text_candidate": label,
                    }
                )
                if len(strings) > MAX_STRINGS:
                    raise ValueError("More than 1024 candidates. Select a smaller image.")
    return {
        "tool": "hopper_explain_value.py",
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        **analysis_contract("hopper.strings", {"caller_scan_bytes": MAX_CALLER_SCAN, "candidates": MAX_STRINGS}),
        "image": image,
        "strings": strings,
        "analysis_state": "offline"
        if document is None
        else "incomplete"
        if document.backgroundProcessActive()
        else "ready",
    }


def explain_value(path, address, register, arch=None, document=None, caller=None, after=False):
    """Report one general-purpose register immediately before or after a selected instruction."""
    register = register.lower().strip()
    if not re.fullmatch(r"[xw](?:[0-9]|[12][0-9]|30)", register):
        raise ValueError("Choose a register x0–x30 or w0–w30")
    if document is None:
        image, header = select_image(path, arch)
    else:
        path = document.getExecutableFilePath()
        image, header = document_image(document)
    if image["architecture"] not in ("arm64", "arm64e"):
        raise ValueError("Select an arm64 or arm64e image")
    with Path(path).open("rb") as file:
        text = Text(file, image, header)
        pc = address - text.slide
        if pc % 4 or text.location(pc)[0] != "__text":
            raise ValueError("Select an aligned instruction in __text")
        raw = text.read(pc, 4)
        if document is not None:
            segment = document.getSegmentAtAddress(address)
            if not segment or segment.readBytes(address, 4) != raw:
                raise ValueError("Selected instruction differs from the original image")
        report = {
            "tool": "hopper_explain_value.py",
            "version": VERSION,
            "schema_version": SCHEMA_VERSION,
            **flow_contract(register=register, position="after" if after else "before"),
            "image": image,
            "site": hex(address),
            "register": register,
            "bytes": raw.hex(),
            "position": "after" if after else "before",
            "analysis_state": "offline"
            if document is None
            else "incomplete"
            if document.backgroundProcessActive()
            else "ready",
        }
        if caller is not None:
            report["selected_caller"] = hex(caller)
        report["uses"] = []
        try:
            flow = Flow(text, header, document)
            # A loop can defeat the backwards trace without hiding later consumers.
            report["uses"] = follow_uses(flow, pc, int(register[1:]), after)
            report["across_calls"] = follow_across_calls(flow, pc, int(register[1:]), after)
            details = flow.trace(
                pc, [register], None if caller is None else caller - text.slide, after
            )
            report["result"] = details.pop("inputs")[register]
            details.pop("receiver_origins")
            report.update(details)
        except TraceLimit as error:
            report["result"] = unknown(str(error))
        return report


def describe_value(report):
    if "strings" in report:
        lines = ["Possible ASCII strings in immediate instructions"]
        if report["analysis_state"] == "incomplete":
            lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
        for i, item in enumerate(report["strings"], 1):
            lines.append(f"{i}. {item['address']}  {item['register']}  {item['text_candidate']!r}")
        if not report["strings"]:
            lines.append("No matching constructions found")
        return "\n".join(lines)
    result = report["result"]
    lines = [
        f"{report['image']['architecture']}  {report['register']} {report['position']} {report['site']}",
        value_label(result),
    ]
    if report.get("callers"):
        lines.append("Direct callers  " + ", ".join(report["callers"]))
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    for value in result.get("alternatives", []):
        label = value.get("caller") or "Path"
        lines.append(f"  {label}  {value_label(value)}")
    return "\n".join(lines + show_steps(evidence_steps(result)))

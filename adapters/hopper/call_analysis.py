def page_address(pc, word, register):
    if word & 0x9F00001F != 0x90000000 | register:
        raise ValueError("Expected ADRP in the linker stub")
    pages = ((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3)
    return (pc & ~0xFFF) + signed(pages, 21) * 4096


def stub_addresses(text, target, section):
    """Recognize the two standard ld64 import sequences, with an optional selector load."""
    selector = None
    pc = target
    if section == "__objc_stubs":
        page, load = struct.unpack("<II", text.read(pc, 8))
        if load & 0xFFC003FF != 0xF9400021:  # ldr x1, [x1, #imm]
            raise ValueError("Unsupported selector load")
        selector = page_address(pc, page, 1) + ((load >> 10) & 4095) * 8
        pc += 8
    page, op, branch = struct.unpack("<III", text.read(pc, 12))
    if op & 0xFFC003FF == 0xF9400210 and branch == 0xD61F0200:
        slot = page_address(pc, page, 16) + ((op >> 10) & 4095) * 8
        return selector, slot, "br x16", pc + 8
    if (
        op & 0xFFC003FF == 0x91000231
        and branch == 0xF9400230
        and int.from_bytes(text.read(pc + 12, 4), "little") == 0xD71F0A11
    ):
        slot = page_address(pc, page, 17) + ((op >> 10) & 4095)
        return selector, slot, "braa x16, x17", pc + 12
    raise ValueError("Unrecognized import stub")


def add_flow(result, text, header, site, word, document, bindings=None, caller=None):
    registers = ["x0", "x1", "x2"]
    target_reg = None
    if indirect_call(word):
        target_reg = f"x{word >> 5 & 31}"
        if target_reg != "x31":
            registers.append(target_reg)
    try:
        engine = Flow(text, header, document, bindings)
        info = engine.trace(site, registers, None if caller is None else caller - text.slide)
        next_word = engine.words(engine.entry(site)).get(site + 4)
        if next_word and next_word & 0xFF8003FF in (0x91000000, 0xD1000000):
            n = (next_word >> 10 & 4095) << (12 if next_word >> 22 & 1 else 0)
            op = "sub" if next_word >> 30 & 1 else "add"
            info["return_use"] = {
                **engine.step(site + 4, next_word, f"{op} x0, x0, #{n}"),
                "operation": op,
                "immediate": n,
                "status": "confirmed",
            }
    except TraceLimit as error:
        info = {
            "inputs": {reg: unknown(str(error)) for reg in registers},
            "receiver_origins": [],
            "callers": [],
            "scope": str(error),
        }
    if target_reg:
        info["target_register"] = target_reg
    result["flow"] = info


class ObjCBindings:
    """Match class pointers by fixup address, independently of method listing order."""

    def __init__(self, text, fixups, candidates):
        self.fixups = fixups
        self.classes = {}
        names = {c["class"]: c["display_class"] for c in candidates if c["kind"] == "-"}
        if not names:
            return

        def rebase(slot, section):
            row = fixups.get(slot)
            if (
                row
                and row[1] == section
                and row[3] in ("rebase", "auth-rebase")
                and re.fullmatch(r"0x[0-9a-fA-F]+", row[4])
            ):
                return int(row[4], 16)
            return 0

        for slot, row in fixups.items():
            if row[1] != "__objc_classlist":
                continue
            cls = rebase(slot, "__objc_classlist")
            # class_t.bits contains a tagged class_ro_t pointer. Its name
            # field follows four 32-bit words and the ivar layout pointer.
            ro = rebase(cls + 32, "__objc_data") & ~7
            name = rebase(ro + 24, "__objc_const") or rebase(ro + 24, "__objc_data")
            section, _, size = text.location(name)
            if not (cls and ro and section in ("__objc_classname", "__cstring")):
                continue
            raw, zero, _ = text.read(name, min(size, 1024)).partition(b"\0")
            key = raw.decode("utf8", errors="replace")
            if zero and key in names:
                self.classes[cls] = {
                    "class": names[key],
                    "class_address": text.display(cls),
                    "class_name_address": text.display(name),
                }

    def symbol(self, flow, target):
        text = flow.text
        section = text.location(target)[0]
        if section not in STUB_SECTIONS:
            return None
        try:
            selector, slot, _, last = stub_addresses(text, target, section)
        except ValueError:
            return None
        flow.checked(target, last - target + 4)
        row = self.fixups.get(slot)
        if not row or row[3] not in ("auth-bind", "bind"):
            return None
        if row[4] == "libobjc/_objc_msgSend" and selector:
            row = self.fixups.get(selector)
            if (
                row
                and row[1] == "__objc_selrefs"
                and row[3] in ("rebase", "auth-rebase")
                and re.fullmatch(r"0x[0-9a-fA-F]+", row[4])
            ):
                literal = int(row[4], 16)
                section, _, size = text.location(literal)
                if (
                    section in ("__objc_methname", "__cstring")
                    and size >= 5
                    and flow.checked(literal, 5) == b"init\0"
                ):
                    return "init"
            return None
        return row[4]

    def accessor(self, flow, target):
        # A short, straight-line class accessor with a single return.
        try:
            if flow.text.location(target)[0] != "__text" or flow.entry(target) != target:
                return None
            words = flow.words(target)
        except TraceLimit:
            return None
        if len(words) > 16 or list(words.values())[-1] not in (
            0xD65F03C0,
            0xD65F0FFF,
            0xD65F0BFF,
        ):
            return None
        regs = Registers(flow)
        for pc, w in list(words.items())[:-1]:
            if w >> 26 == 0x25:
                dest = branch_target(pc, w)
                if self.symbol(flow, dest) != "libobjc/_objc_opt_self":
                    return None
                arg = regs.read(0)
                regs.regs = {
                    0: {
                        **arg,
                        "evidence": arg["evidence"] + [flow.step(pc, w, "bl _objc_opt_self")],
                    }
                }
            elif branch_edges(pc, w) == (pc + 4,) and not indirect_call(w):
                regs.execute(pc, w, pc + 4)
            else:
                return None
        return regs.read(0)

    def returned(self, flow, target, first, condition, step):
        if not self.classes:
            return None
        symbol = self.symbol(flow, target)
        if symbol in ("libobjc/_objc_allocWithZone", "libobjc/_objc_alloc"):
            if first.get("kind") == "address":
                info = self.classes.get(first["value"] - flow.text.slide)
                if info:
                    first = {
                        **info,
                        "kind": "class",
                        "status": "candidate",
                        "evidence": first["evidence"],
                    }
            if first.get("kind") == "class":
                return {
                    **first,
                    "kind": "object",
                    "condition": first.get("condition") or condition,
                    "evidence": first["evidence"] + [{**step, "instruction": "bl " + symbol}],
                }
        elif symbol == "init" and first.get("kind") == "object":
            # Initializers may substitute a different object.
            return {
                **first,
                "evidence": first["evidence"] + [{**step, "instruction": "send init"}],
            }
        elif symbol is None:
            value = self.accessor(flow, target)
            if value and value.get("kind") == "address":
                info = self.classes.get(value["value"] - flow.text.slide)
                if info:
                    return {
                        **info,
                        "status": "candidate",
                        "kind": "class",
                        "condition": condition,
                        "evidence": [step] + value["evidence"],
                    }
        return None


def flow_steps(flow):
    by_address = {}
    for origin in flow["receiver_origins"]:
        branch = origin.get("condition")
        if branch:
            for step in [*branch.get("evidence", []), branch]:
                by_address[step["address"]] = step
        for step in evidence_steps(origin):
            by_address[step["address"]] = step
    for value in flow["inputs"].values():
        for step in evidence_steps(value):
            by_address[step["address"]] = step
    if "return_use" in flow:
        step = flow["return_use"]
        by_address[step["address"]] = step
    return list(by_address.values())


def describe_origins(flow):
    lines = []
    lines.append("  x0  possible receiver origins")
    for origin in flow["receiver_origins"]:
        branch = origin.get("condition")
        label = "    " + value_label(origin)
        if branch:
            outcome = "taken" if branch["taken"] else "fallthrough"
            op = branch["instruction"]
            if "register" in branch:
                op += " " + branch["register"]
            if "bit" in branch:
                op += f", #{branch['bit']}"
            label += f" via {op} at {branch['address']} ({outcome})"
            if "input_text" in branch:
                label += f" · possible helper input {branch['input_text']!r}"
        lines.append(label)
    if flow["inputs"]["x0"]["status"] == "unknown":
        lines.append("    Additional unresolved path")
    return lines


def describe_flow(report):
    flow = report["flow"]
    lines = ["Register inputs before the call (" + flow["scope"] + ")"]
    if flow["callers"]:
        lines.append("Callers  " + ", ".join(flow["callers"]))
    for reg, value in flow["inputs"].items():
        if reg == "x0" and flow["receiver_origins"]:
            lines.extend(describe_origins(flow))
        else:
            role = " (target register)" if reg == flow.get("target_register") else ""
            lines.append(f"  {reg}{role}  {value_label(value)}")
    if "selector" in report:
        lines.append(f"Stub replaces x1 with selector {report['selector']}")
    if "return_use" in flow:
        effect = flow["return_use"]
        lines.append(f"After return  {effect['address']}  {effect['instruction']}")
    return lines


def method_candidates(text, selector):
    candidates = []
    for entry, kind, name in text.bindings["methods"].get(selector, ()):
        if text.location(entry)[0] != "__text":
            continue
        method = {"class": name, "kind": kind, "entry": text.display(entry)}
        # Only follow a recognizable argument adapter or an immediate tail branch.
        if text.location(entry)[2] >= 8:
            first, second = struct.unpack("<II", text.read(entry, 8))
            pc, word = (entry + 4, second) if first == 0xAA0203E0 else (entry, first)
            if word & 0xFC000000 == 0x14000000:
                body = branch_target(pc, word)
                if text.location(body)[0] == "__text":
                    method["tail_target"] = text.display(body)
        candidates.append(method)
    names = swift_names(m["class"] for m in candidates)
    for method in candidates:
        method["display_class"] = names.get(method["class"], method["class"])
    return candidates


def read_bindings(path, text):
    output = dyld_info(path, text.image, "-fixups", "-objc")
    fixups, methods = {}, {}
    method = re.compile(r"\s*(0x[\dA-Fa-f]+)\s+([+-])\[(\S+) ([^\]]+)\]\s*")
    for line in output.splitlines():
        match = method.fullmatch(line)
        if match:
            methods.setdefault(match[4], []).append((int(match[1], 16), match[2], match[3]))
            continue
        fields = line.split()
        if (
            len(fields) >= 5
            and re.fullmatch(r"0x[0-9a-fA-F]+", fields[2])
            and fields[3] in ("bind", "auth-bind", "rebase", "auth-rebase")
        ):
            fixups[int(fields[2], 16)] = fields
    return {"fixups": fixups, "methods": methods, "names": {}, "selectors": {}}


def explain_stub(path, text, target, section, result):
    ref, slot, branch, pc = stub_addresses(text, target, section)
    result["stub"] = {
        "section": section,
        "branch": branch,
        "branch_site": text.display(pc),
        "import_slot": text.display(slot),
    }
    if not text.bindings:
        text.bindings.update(read_bindings(path, text))
    fixups = text.bindings["fixups"]
    binding = fixups.get(slot)
    if not binding or binding[3] not in ("auth-bind", "bind") or "/" not in binding[4]:
        raise ValueError("Import binding unavailable")
    library, symbol = binding[4].rsplit("/", 1)
    names = text.bindings["names"]
    if symbol not in names:
        names[symbol] = swift_names([symbol]).get(symbol, symbol)
    result["import"] = {
        "library": library,
        "symbol": symbol,
        "binding": binding[3],
        "section": binding[1],
        "name": names[symbol],
    }
    result["kind"] = "import"
    if ref is None or symbol != "_objc_msgSend":
        return
    record = fixups.get(ref)
    if not record or record[1] != "__objc_selrefs" or record[3] not in ("rebase", "auth-rebase"):
        raise ValueError("Unresolved selector reference")
    string = int(record[4], 16)
    name, _, size = text.location(string)
    if name not in ("__objc_methname", "__cstring"):
        raise ValueError("Selector is outside the expected string sections")
    value, end, _ = text.read(string, min(size, 4096)).partition(b"\0")
    selector = value.decode("utf-8")
    if not end or not selector or not selector.isprintable():
        raise ValueError("Invalid selector")
    selectors = text.bindings["selectors"]
    if selector not in selectors or text.document is not None:
        selectors[selector] = method_candidates(text, selector)
    result.update(
        kind="objc",
        selector=selector,
        selector_ref=text.display(ref),
        selector_address=text.display(string),
        receiver=None,
        candidates=[m.copy() for m in selectors[selector]],
    )
    return ObjCBindings(text, fixups, result["candidates"])





class AnalysisContext:
    """One checked slice for a bounded batch. Discard all caches on exit."""

    def __init__(self, path, arch=None, document=None):
        self.document = document
        self.path = Path(document.getExecutableFilePath() if document is not None else path)
        self.arch = arch

    def stamp(self):
        info = self.path.stat()
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def __enter__(self):
        self.original = self.stamp()
        if self.document is None:
            self.image, self.header = select_image(self.path, self.arch)
        else:
            self.image, self.header = document_image(self.document)
        if self.image["architecture"] not in ("arm64", "arm64e"):
            raise ValueError("Select an arm64 or arm64e image")
        self.file = self.path.open("rb")
        try:
            self.text = Text(self.file, self.image, self.header)
            self.text.document = self.document
            self.verify()
            return self
        except BaseException:
            self.file.close()
            raise

    def __exit__(self, *exc):
        self.file.close()
        if exc[0] is None:
            self.verify()

    def verify(self):
        if self.stamp() != self.original:
            raise ValueError("Original image changed during analysis. Reopen the file.")
        if self.document is not None:
            base = int(self.image["image_base"], 16)
            segment = self.document.getSegmentAtAddress(base)
            if (
                self.path != Path(self.document.getExecutableFilePath())
                or not segment
                or segment.readBytes(base, len(self.header)) != self.header
            ):
                raise ValueError("Document mapping changed during analysis")

    def flow(self):
        self.verify()
        return Flow(self.text, self.header, self.document)

    def transfer(self, address):
        self.verify()
        text = self.text
        pc = address - text.slide
        section = text.location(pc)[0]
        if pc % 4 or section not in STUB_SECTIONS | {"__text"}:
            raise ValueError("Expected an aligned instruction in code or stubs")
        data = text.read(pc, 4)
        word = int.from_bytes(data, "little")
        kind, op, dest = "unknown", None, None
        if section in STUB_SECTIONS:
            op = {0xD61F0200: "br", 0xD71F0A11: "braa"}.get(word)
            if op:
                kind = "stub"
        elif word >> 26 in (5, 37):
            target = branch_target(pc, word)
            dest = text.display(target)
            if word >> 26 == 37:
                kind, op = "call", "bl"
            else:
                kind, op = "branch", "b"
                try:
                    flow = self.flow()
                    if text.location(target)[0] in STUB_SECTIONS or (
                        flow.entry(target) == target and flow.entry(pc) != target
                    ):
                        kind = "tail"
                except TraceLimit:
                    pass
        elif indirect_call(word):
            kind, op = "call", indirect_call(word)
        elif len(branch_edges(pc, word)) == 2:
            kind, op = "branch", branch_mnemonic(word)
            dest = text.display(branch_edges(pc, word)[1])
        return {"kind": kind, "mnemonic": op, "target": dest, "bytes": data.hex()}

    def explain_tail(self, address):
        transfer = self.transfer(address)
        if transfer["kind"] != "tail":
            raise ValueError("Expected a cross-function branch")
        report = {"warnings": [], "target": transfer["target"]}
        target = int(transfer["target"], 16) - self.text.slide
        section = self.text.location(target)[0]
        if section in STUB_SECTIONS:
            try:
                explain_stub(self.path, self.text, target, section, report)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                report["warnings"].append(f"Tail stub analysis incomplete: {error}")
        return report

    def explain(self, address, caller=None):
        self.verify()
        path, image, header = self.path, self.image, self.header
        text, document = self.text, self.document
        site = address - text.slide
        section, file_offset, _ = text.location(site)
        if site % 4 or section != "__text":
            raise ValueError("Select an aligned instruction in __text")
        raw = text.read(site, 4)
        word = int.from_bytes(raw, "little")
        direct = word & 0xFC000000 == 0x94000000
        mnemonic = "bl" if direct else indirect_call(word)
        if not mnemonic:
            raise ValueError(f"{address:#x} is not a supported call instruction")
        result = {
            "tool": "hopper_explain_call.py",
            "version": VERSION,
            "schema_version": SCHEMA_VERSION,
            **flow_contract(),
            "image": image.copy(),
            "analysis_state": "offline",
            "call_site": hex(address),
            "offset": hex(address - int(image["image_base"], 16)),
            "file_offset": file_offset,
            "bytes": raw.hex(),
            "mnemonic": mnemonic,
            "kind": "direct" if direct else "indirect",
            "target": None,
            "warnings": [],
        }
        if document is not None:
            segment = document.getSegmentAtAddress(address)
            if not segment or segment.readBytes(address, 4) != raw:
                raise ValueError("The selected instruction differs from the original image")
            result["analysis_state"] = (
                "incomplete" if document.backgroundProcessActive() else "ready"
            )
            result["hopper"] = hopper_context(segment, address)
        bindings = None
        if direct:
            target = branch_target(site, word)
            result["target"] = text.display(target)
            target_section = text.location(target)[0]
            if target_section in STUB_SECTIONS:
                try:
                    bindings = explain_stub(path, text, target, target_section, result)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    result["warnings"].append(f"Stub analysis incomplete: {error}")
            elif target_section != "__text":
                result["warnings"].append("Destination outside known code and import sections")
            elif document is not None:
                result["target_name"] = document.getNameAtAddress(target + text.slide)
        if caller is not None:
            result["selected_caller"] = hex(caller)
        add_flow(result, text, header, site, word, document, bindings, caller)
        if not direct or result.get("selector"):
            result["dispatch"] = analyze_dispatch(self, site, word, result, caller)
        result["result_flow"] = analyze_result(self, site, result, caller)

        return result


def explain(path, address, arch=None, document=None, caller=None):
    with AnalysisContext(path, arch, document) as context:
        return context.explain(address, caller)


def hopper_context(segment, address):
    proc = segment.getProcedureAtAddress(address)
    instruction = segment.getInstructionAtAddress(address)
    block = proc.getBasicBlockAtAddress(address) if proc else None
    return {
        "caller": hex(proc.getEntryPoint()) if proc else None,
        "caller_name": segment.getNameAtAddress(proc.getEntryPoint()) if proc else None,
        "caller_demangled": segment.getDemangledNameAtAddress(proc.getEntryPoint())
        if proc
        else None,
        "block": hex(block.getStartingAddress()) if block else None,
        "instruction": instruction.getInstructionString() if instruction else None,
        "operands": [
            str(instruction.getRawArgument(i)) for i in range(instruction.getArgumentCount())
        ]
        if instruction
        else [],
        "references": [hex(x) for x in segment.getReferencesFromAddress(address) or ()],
        "call_references": [
            {
                "type": ref.type(),
                "target": hex(ref.toAddress()) if ref.toAddress() is not None else None,
            }
            for ref in (proc.getAllCallees() or ())
            if ref and ref.fromAddress() == address
        ]
        if proc
        else [],
        "inline_comment": segment.getInlineCommentAtAddress(address) or None,
    }


def proposal(report):
    """Propose only static facts. Never assert a particular receiver from a selector."""
    if report["analysis_state"] == "incomplete" or report["warnings"] or not report["target"]:
        raise ValueError("Incomplete or unresolved call. No annotation proposed.")
    if "selector" in report:
        comment = "Sends " + report["selector"]
    elif "import" in report:
        item = report["import"]
        comment = f"Calls {item['name']} from {item['library']}"
    else:
        comment = f"Calls image offset {int(report['target'], 16) - int(report['image']['image_base'], 16):#x}"
    return _comment_proposal(report, comment)


def _comment_proposal(report, comment):
    return {
        "schema_version": SCHEMA_VERSION,
        "image": report["image"],
        "inline_comments": [
            {
                "address": report["call_site"],
                "offset": report["offset"],
                "expected_bytes": report["bytes"],
                "expected_value": report.get("hopper", {}).get("inline_comment"),
                "comment": comment,
            }
        ],
    }


def describe(report):
    lines = [f"{report['image']['architecture']}  {report['call_site']}  {report['mnemonic']}"]
    context = report.get("hopper", {})
    caller = context.get("caller_demangled") or context.get("caller_name") or context.get("caller")
    if caller:
        lines.append(f"Caller  {caller}")
    if not report["target"]:
        if not report.get("dispatch"):
            lines.append("Indirect call. Runtime destination unverified.")
    else:
        name = report.get("target_name")
        lines.append(f"Direct target  {report['target']}" + (f"  {name}" if name else ""))
    if report.get("dispatch"):
        lines.extend(dispatch_lines(report))
    if "stub" in report:
        stub = report["stub"]
        lines.append(f"{stub['section']}  {stub['branch']} via {stub['import_slot']}")
    if "import" in report:
        item = report["import"]
        lines.append(f"{item['library']} / {item['name']} ({item['binding']})")
    if "selector" in report:
        lines.append(f"Sends {report['selector']} via {report['selector_ref']}. Receiver unknown.")
        lines.append(f"Matching methods in this image ({len(report['candidates'])})")
        for index, m in enumerate(report["candidates"], 1):
            tail = " → " + m["tail_target"] if "tail_target" in m else ""
            lines.append(
                f"  {index}. {m['kind']}[{m['display_class']} {report['selector']}]  {m['entry']}{tail}"
            )
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    lines.extend(report["warnings"])
    if "flow" in report:
        lines.extend(describe_flow(report))
    if report.get("result_flow", {}).get("alternatives"):
        lines.append(describe_results(report))
    return "\n".join(lines)


def call_dialog(report):
    """Fit the branch evidence and return use into Hopper's short message sheet."""
    flow = report["flow"]
    if report.get("dispatch") and report.get("kind") == "indirect":
        lines = [
            f"{report['image']['architecture']}  {report['call_site']}  {report['mnemonic']}  {flow.get('target_register', '')}"
        ]
        lines.extend(dispatch_lines(report))
        arg = flow["inputs"].get("x0", {})
        if "value" in arg:
            lines.append("Input x0  " + value_label(arg))
        if flow.get("return_use"):
            lines.append("After return  " + flow["return_use"]["instruction"])
        if report["analysis_state"] == "incomplete":
            lines.append("Analysis in progress. Repeat after it finishes.")
        return dialog_text("\n".join(lines))
    if not flow["receiver_origins"] or "selector" not in report:
        return dialog_text(describe(report))
    inputs = flow["inputs"]
    lines = [
        f"{report['image']['architecture']}  {report['call_site']}  {report['mnemonic']} → {report['target']}",
        f"{report['stub']['section']}  {report['stub']['branch']} via {report['stub']['import_slot']}",
        f"{report['import']['symbol']} ({report['import']['binding']})  ·  x1 ← {report['selector']}",
        f"Sends {report['selector']} via {report['selector_ref']}. Receiver unknown.",
    ]
    if report["analysis_state"] == "incomplete":
        lines.append("Hopper is still analyzing. Repeat after analysis finishes.")
    lines.extend(report["warnings"])
    lines.append(f"x2  {value_label(inputs['x2'])}  ({flow['scope']})")
    if "return_use" in flow:
        effect = flow["return_use"]
        lines.append(f"After return  {effect['address']}  {effect['instruction']}")
    lines.append("Go to method… and Go to evidence… use the numbers in the log.")
    lines.extend(describe_origins(flow))
    if report.get("dispatch"):
        lines.extend(dispatch_lines(report))
    return dialog_text("\n".join(lines))





def call_steps(report):
    """Keep the original flow numbering, then add dispatch and candidate evidence."""
    steps = flow_steps(report["flow"])
    dispatch = report.get("dispatch") or {}
    seen = {(s["address"], s["instruction"]) for s in steps}
    results = report.get("result_flow", {})
    for item in [
        dispatch,
        *dispatch.get("candidates", []),
        *results.get("alternatives", []),
        *results.get("callee_results", []),
        {"evidence": results.get("uses", [])},
    ]:
        for step in item.get("evidence", []):
            key = (step["address"], step["instruction"])
            if key not in seen:
                steps.append(step)
                seen.add(key)
    return steps


def verify_selection(ctx):
    if Document.getCurrentDocument() != ctx.document:
        raise ValueError("Active document changed")
    ctx.verify()


def dispatch_action(ctx, message, buttons):
    choice = Document.message(dialog_text(message), buttons)
    verify_selection(ctx)
    if choice is None or not 0 <= choice < len(buttons):
        return buttons[0]
    return buttons[choice]


def save_investigation(ctx, report, candidate, destination, summary, steps):
    output = Document.askFile("Save investigation (.json or .md)", str(ctx.path.parent), True)
    if not output:
        return
    verify_selection(ctx)
    check_outputs(ctx.path, ctx.document.getDatabaseFilePath(), output)
    if Path(output).suffix.lower() in (".md", ".markdown"):
        evidence = steps + (destination["evidence"] if destination else [])
        save_markdown(output, "Dispatch investigation", summary, evidence)
    else:
        write_json(output, make_investigation(report, candidate, destination))


def result_proposal(report):
    rows = report["result_flow"]["alternatives"]
    if not rows or report["analysis_state"] == "incomplete" or report["warnings"]:
        raise ValueError("No supported result to propose")
    values = ", ".join(dict.fromkeys(str(row["value"]) for row in rows))
    return _comment_proposal(
        report, f"Possible wrapper results {values} (conditional, runtime choice unknown)"
    )


def selected_results(report, candidate):
    """Filter the dialog only. The saved investigation retains every candidate."""
    if not candidate:
        return report
    result = report["result_flow"]
    candidates = report.get("dispatch", {}).get("candidates", [])
    identity = _result_identity(candidate)
    rows = []
    ambiguous = False
    for row in result["alternatives"]:
        if not _matches_result(row, candidate):
            continue
        if row.get("call_site", report.get("call_site")) != report.get("call_site"):
            continue
        matches = [c for c in candidates if _matches_result(row, c)]
        if candidates and (not matches or any(_result_identity(c) != identity for c in matches)):
            ambiguous = True
            break
        rows.append(row)
    if not candidates and len(rows) > 1:
        # Without the original candidate list we cannot partition legacy paths
        # that disagree about the receiver, entry or caller.
        ambiguous = any(
            row.get(key) != rows[0].get(key)
            for row in rows[1:] for key in ("class", "method", "caller")
        )
    limits = list(result["limitations"])
    if ambiguous:
        rows = []
        limits.insert(0, "Ambiguous candidate identity. Reanalyze before proposing a result.")
    elif not rows:
        limits.insert(0, "No supported result for this implementation.")
    return {
        **report,
        "result_flow": {
            **result,
            "alternatives": rows,
            "limitations": limits,
            "status": "candidate" if rows else "unknown",
        },
    }


def result_menu(ctx, report, origin=None, candidate=None, destination=None):
    """Stay on the selected call unless the user explicitly follows a numbered step."""
    verify_selection(ctx)
    doc = ctx.document
    call = int(report["call_site"], 16)
    origin = call if origin is None else origin
    view = selected_results(report, candidate)
    result = view["result_flow"]
    steps = call_steps(view)
    if destination:
        steps = steps + destination["evidence"]
    message = describe_results(view)
    if candidate:
        message = "Selected " + candidate["implementation"] + "\n" + message
    summary = message
    if destination:
        summary += "\n\nDestination function\n" + destination["summary"]
    doc.log("\n".join([summary, *show_steps(steps)]))
    buttons = ["Back", "Show Evidence…", "Compare Paths…", "Follow Uses…", "Save Investigation…"]
    if result["alternatives"] and report["analysis_state"] == "ready" and not report["warnings"]:
        buttons.append("Save Proposal…")
    if not result["alternatives"] and not candidate and origin == call:
        buttons.append("Why Unknown?")
    if origin != call:
        buttons.append("Go to call…")
    if candidate:
        buttons.append("Go to destination…")
    while True:
        primary = buttons
        if len(buttons) > 6:
            primary = [b for b in buttons if b not in ("Save Proposal…", "Save Investigation…")]
            if len(primary) > 5:
                primary.remove("Compare Paths…")
            primary.append("More…")
        action = dispatch_action(ctx, message, primary)
        if action == "More…":
            action = dispatch_action(
                ctx, "Review and navigation", ["Back", *[b for b in buttons if b not in primary]]
            )
            if action == "Back":
                continue
        if action == "Back":
            return False
        if action == "Compare Paths…":
            comparison = describe_comparison(report, compare_paths(ctx, report))
            doc.log(comparison)
            dispatch_action(ctx, comparison, ["Back"])
        elif action == "Show Evidence…":
            doc.log("\n".join(show_steps(steps)))
            selected = Document.ask("Evidence number from the log")
            if selected:
                index = int(selected) - 1
                if not 0 <= index < len(steps):
                    raise ValueError("Choose an evidence number from the log")
                verify_selection(ctx)
                navigate(doc, origin, int(steps[index]["address"], 16))
            return True
        elif action == "Why Unknown?":
            show_unknown(doc, report)
        elif action == "Follow Uses…":
            visit_uses(
                doc, origin, result["uses"], follow_across_calls(ctx.flow(), call - ctx.text.slide)
            )
            return True
        elif action == "Go to call…":
            navigate(doc, origin, call)
            return True
        elif action == "Go to destination…":
            navigate(doc, origin, int(candidate["implementation"], 16))
            return True
        elif action == "Save Investigation…":
            save_investigation(ctx, report, candidate, destination, summary, call_steps(view))
        elif action == "Save Proposal…":
            output = Document.askFile("Save JSON proposal for review", str(ctx.path.parent), True)
            if output:
                verify_selection(ctx)
                check_outputs(ctx.path, doc.getDatabaseFilePath(), output)
                write_json(output, result_proposal(view))

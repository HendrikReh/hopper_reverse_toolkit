"""Integer expressions for supported AArch64 call paths."""

from hopper_explain_call import (
    CONDITIONS,
    decode_arm64,
    function_summary,
    Registers,
    TraceLimit,
    branch_edges,
    branch_target,
    indirect_call,
    logical_mask,
    numeric,
    result_operation,
    unknown,
)

_RESULT_RETURNS = (0xD65F03C0, 0xD65F0FFF, 0xD65F0BFF)


def _operand(value):
    return value.get("expression", str(value.get("value", "?")))


class _Expressions(Registers):
    """Reuse the path interpreter. Carry arithmetic text only alongside proven integers."""

    def __init__(self, flow, fields=()):
        super().__init__(flow)
        self.fields = {field["offset"]: field for field in fields}
        self.used = []
        self.failure = ""

    def memory(self, pc, w, base, reg, offset, size):
        context = self.read(base).get("context_base")
        super().memory(pc, w, base, reg, offset, size)
        if not context or reg == 31:
            return
        if not w >> 22 & 1:
            raise TraceLimit("Write through the receiver may change stored fields")
        field = self.fields.get(offset)
        if not field or size != field["size"]:
            raise TraceLimit("No verified field for this load")
        label = field["owner"].split(".")[-1] + "." + field["name"]
        step = self.flow.step(pc, w, f"Load {label} at +{offset:#x}")
        self.regs[reg] = {
            **numeric(field["value"], size * 8, field["evidence"] + [step], "candidate"),
            "expression": f"{label}({field['value']})",
        }
        self.used.append(field)

    def execute(self, pc, w, next_pc):
        dst, src, rhs = w & 31, w >> 5 & 31, w >> 16 & 31
        bits = 64 if w >> 31 else 32
        a, b = self.read(src, bits), self.read(rhs, bits)
        op = result_operation(w)
        if op:
            if dst == 31:
                return
            operands = [a, b]
            if op == "madd":
                operands.append(self.read(w >> 10 & 31, bits))
            if not all("value" in v and v.get("kind") != "address" for v in operands):
                raise TraceLimit(f"Unknown {op} operand")
            x, y = a["value"], b["value"]
            if op in ("add", "sub"):
                shift = w >> 10 & 63
                right = f"({_operand(b)} × {1 << shift})" if shift else _operand(b)
                value = x + (y << shift) if op == "add" else x - (y << shift)
                text = f"({_operand(a)} {'+' if op == 'add' else '-'} {right})"
            elif op == "bic":
                value = x & ~y
                text = f"({_operand(a)} & ~{_operand(b)})"
            else:
                value = x * y
                term = ""
                if op == "madd":
                    value += operands[2]["value"]
                    term = " + " + _operand(operands[2])
                text = f"({_operand(a)} × {_operand(b)}{term})"
            if len(text) > 384:
                raise TraceLimit("Arithmetic expression exceeds the display budget")
            proof = list({s["address"]: s for v in operands for s in v["evidence"]}.values())
            proof.append(self.flow.step(pc, w, op + " " + text))
            self.regs[dst] = {
                **numeric(value, bits, proof, "candidate"),
                "expression": f"u32{text}" if bits == 32 else text,
            }
            return
        super().execute(pc, w, next_pc)
        if pc in self.flow.unsupported:
            raise TraceLimit(f"Unsupported instruction at {self.flow.text.display(pc)}")
        if dst == 31 or "value" not in self.read(dst):
            return
        result = self.read(dst)
        text = None
        if w & 0x7FE00800 == 0x1A800000:
            cond = w >> 12 & 15
            holds = self.condition_holds(cond)
            operand = _operand(a if holds else b)
            if not holds and w & 0x400:
                operand = f"({operand} + 1)"
            text = f"select({CONDITIONS[cond]} = {holds}, {operand})"
        elif w & 0x1F800000 == 0x11000000:
            amount = (w >> 10 & 4095) << (12 if w >> 22 & 1 else 0)
            text = f"({_operand(a)} {'-' if w >> 30 & 1 else '+'} {amount})"
        elif w & 0x7F800000 in (0x53000000, 0x13000000):
            r, s = w >> 16 & 63, w >> 10 & 63
            if s == bits - 1:
                text = f"({_operand(a)} {'lsr' if w >> 30 & 1 else 'asr'} {r})"
            else:
                text = f"({_operand(a)} × {1 << (bits - r)})"
        elif w & 0x1F800000 == 0x12000000:
            mask = logical_mask(w, bits)
            text = f"({_operand(a)} {('&', '|', '^', '&')[w >> 29 & 3]} {mask})"
        if text:
            if len(text) > 384:
                raise TraceLimit("Arithmetic expression exceeds the display budget")
            result["expression"] = f"u32{text}" if bits == 32 else text


def _function_summary(flow, entry):
    """Cache decoded straight-line summaries per slice, never argument or memory values."""
    text = flow.text
    if text.document is None and entry in text.result_bodies:
        return text.result_bodies[entry]
    if flow.entry(entry) != entry:
        raise TraceLimit("Destination is not a verified function entry")
    ops = []
    for pc, w in flow.words(entry).items():
        if w in _RESULT_RETURNS:
            body = function_summary(tuple(ops), pc, w, decode_arm64,
                                    text.image["architecture"] == "arm64e")
            if text.document is None:
                if len(text.result_bodies) >= 64:
                    text.result_bodies.clear()
                text.result_bodies[entry] = body
            return body
        if len(ops) >= 64 or branch_edges(pc, w) != (pc + 4,):
            break
        ops.append((pc, w))
    raise TraceLimit("Destination has no bounded straight-line return")


def _result_body(flow, entry):
    return _function_summary(flow, entry).body


def _evaluate_body(flow, entry, inputs, fields=(), chain=(), budget=None):
    if entry in chain:
        raise TraceLimit("Recursive result dependency")
    if len(chain) >= 3:
        raise TraceLimit("Call depth limit of three")
    if budget is None:
        budget = [192]
    ops, end, word = _result_body(flow, entry)
    budget[0] -= len(ops) + 1
    if budget[0] < 0:
        raise TraceLimit("Result instruction limit")
    m = _Expressions(flow, fields)
    m.regs = {
        i: dict(v)
        for i, v in inputs.items()
        if i < 8 and "value" in v and v.get("kind") != "address"
    }
    if fields:
        m.regs[20] = {**unknown("Receiver context"), "context_base": True}
    for pc, w in ops:
        if w >> 26 == 37:
            if fields:
                raise TraceLimit("Possible mutation across a nested call")
            child, _ = _evaluate_body(
                flow, branch_target(pc, w), m.regs, chain=(*chain, entry), budget=budget
            )
            m.call(pc, w)
            m.regs[0] = {
                **child,
                "evidence": [flow.step(pc, w, "Nested direct call"), *child["evidence"]],
            }
        elif indirect_call(w):
            raise TraceLimit("Nested indirect call needs separate dispatch evidence")
        else:
            m.execute(pc, w, pc + 4)
    result = m.read(0)
    if "value" not in result or result.get("kind") == "address":
        raise TraceLimit(result.get("reason", "No supported integer return"))
    return {
        **result,
        "evidence": [*result["evidence"], flow.step(end, word, "Return to caller")],
    }, m.used


def _apply_suffix(flow, site, returned):
    words = flow.words(flow.entry(site))
    step = flow.step(site, words[site], "Use candidate result")
    machine = _Expressions(flow)
    machine.regs[0] = {**returned, "evidence": [*returned["evidence"], step]}
    for pc in range(site + 4, site + 4 * 65, 4):
        w = words.get(pc)
        if w in _RESULT_RETURNS:
            value = machine.read(0)
            if "value" not in value or step not in value["evidence"]:
                raise TraceLimit("Caller overwrites the return value")
            return {**value, "evidence": [*value["evidence"], flow.step(pc, w, "Wrapper returns")]}
        if w is None or branch_edges(pc, w) != (pc + 4,) or w >> 26 == 37 or indirect_call(w):
            break
        machine.execute(pc, w, pc + 4)
    raise TraceLimit("Follow uses to inspect the branch or call after this result")

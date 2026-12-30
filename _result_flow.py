"""Path-local, conditional return calculations. The original trace is never overwritten."""

import re
import subprocess
from typing import Any
from src.hopper_core.candidates import result_identity

from _dispatch import (
    _dispatch_candidate,
    _DispatchRegisters,
    _outer_states,
    _unique_steps,
)
from _expressions import (
    _RESULT_RETURNS,
    _apply_suffix,
    _evaluate_body,
    _function_summary,
    _operand,
    _result_body,
)
from _scenarios import _callee_results, _format_path
from _swift_layout import _initialized_fields, _receiver_fields
from hopper_explain_call import (
    MAX_STEPS,
    Registers,
    AnalysisBudget,
    OutcomeJoin,
    truncation,
    TraceLimit,
    branch_edges,
    branch_target,
    follow_uses,
    indirect_call,
    numeric,
)


# Preserve the schema 1 helper exported by the historical scripts.
_result_identity = result_identity


def straight_return(flow, entry):
    """Require one linear body and a real return before evaluating an adapter."""
    if flow.entry(entry) != entry:
        return None
    words = flow.words(entry)
    body = []
    for pc, word in words.items():
        if word in _RESULT_RETURNS:
            return body, pc
        if branch_edges(pc, word) != (pc + 4,) or len(body) >= MAX_STEPS:
            break
        body.append((pc, word))
    return None


def method_calculation(value, proof):
    """Render only shifts and immediate arithmetic proven by the value trace."""
    expression = str(value)
    for step in proof:
        op = step["instruction"]
        if op.startswith("mov x") or op == "return to caller":
            continue
        match = re.fullmatch(r"(lsl|add|sub) x\d+, x\d+, #(\d+)", op)
        if not match:
            return None
        amount = int(match[2])
        if match[1] == "lsl":
            expression = f"({expression})" if " " in expression else expression
            expression += f" × {1 << amount}"
        else:
            expression += (" + " if match[1] == "add" else " - ") + str(amount)
    return expression


def possible_returns(ctx, entry, call):
    """Only propagate through a verified x2 → x0 adapter and straight-line body."""
    if "selector" not in call or call["warnings"] or call["analysis_state"] == "incomplete":
        return []
    arg = call["flow"]["inputs"]["x2"]
    if "value" not in arg or arg["status"] not in ("confirmed", "inferred"):
        return []
    text = ctx.text
    flow = ctx.flow()
    site = int(call["call_site"], 16) - text.slide
    wrapper = straight_return(flow, entry)
    if not wrapper or site not in dict(wrapper[0]):
        return []
    suffix = [item for item in wrapper[0] if item[0] > site]
    results = []
    for method in call["candidates"][:16]:
        if method["kind"] != "-" or "tail_target" not in method:
            continue
        adapter = int(method["entry"], 16) - text.slide
        dest = int(method["tail_target"], 16) - text.slide
        if flow.entry(adapter) != adapter or flow.entry(dest) != dest:
            continue
        pair = flow.words(adapter)
        if (
            pair.get(adapter) != 0xAA0203E0
            or pair.get(adapter + 4, 0) >> 26 != 5
            or branch_target(adapter + 4, pair[adapter + 4]) != dest
        ):
            continue
        body = straight_return(flow, dest)
        if not body:
            continue
        machine = Registers(flow)
        machine.regs[2] = arg.copy()
        machine.execute(adapter, pair[adapter], adapter + 4)
        hop = flow.step(adapter + 4, pair[adapter + 4], "b " + text.display(dest))
        machine.regs[0]["evidence"].append(hop)
        machine.run(body[0], body[1])
        result = machine.read(0)
        if "value" not in result or hop not in result["evidence"]:
            continue
        caller = Registers(flow)
        returned = flow.step(body[1], flow.words(dest)[body[1]], "return to caller")
        sent = flow.step(site, flow.words(entry)[site], "send " + call["selector"])
        caller.regs[0] = {**result, "evidence": [sent, *result["evidence"], returned]}
        caller.run(suffix, wrapper[1])
        final = caller.read(0)
        if "value" not in final or returned not in final["evidence"]:
            continue
        results.append(
            {
                "class": method["display_class"],
                "method": method["entry"],
                "body": method["tail_target"],
                "argument": arg["value"],
                "calculation": method_calculation(
                    arg["value"], final["evidence"][final["evidence"].index(hop) + 1 :]
                ),
                "method_result": result["value"],
                "value": final["value"],
                "status": "candidate",
                "evidence": final["evidence"],
            }
        )
    return results


class _ResultPath(_DispatchRegisters):
    """Attach conditional memory evidence without turning hints into definite registers."""

    def __init__(self, flow, index):
        super().__init__(flow, index)
        self.guard = {}
        self.guard_steps = []
        self.flag_test = None
        self.bit_load = None
        self.assumptions = {}
        self.inputs = set()

    def run(self, path, site):
        # A later branch can constrain the bit passed to an earlier selector.
        # Replay only the current prefix, once, without affecting dispatch discovery.
        super().run(path, site)
        if self.caller is None and self.feasible and self.inputs.intersection(self.guard):
            replay = _ResultPath(self.flow, self.index)
            replay.assumptions = self.guard.copy()
            Registers.run(replay, path, site)
            if replay.guard == self.guard:
                self.__dict__.update(vars(replay))

    def select_fields(self, pc, w, target, arg):
        key = arg.get("stored_bit")
        if not key:
            return False
        self.inputs.add(key)
        if key not in self.assumptions:
            return False
        ops, end, ret = _result_body(self.flow, target)
        # Only recover an aggregate when each result register is defined
        # by a conditional select from the same masked input.
        if not ops or len(ops) > 16 or ops[0][1] != 0x7200001F:
            return False
        if any(
            op & 0x7F800000 != 0x52800000 and op & 0x7FE00C00 != 0x1A800000 for _, op in ops[1:]
        ):
            return False
        outputs = {op & 31 for _, op in ops if op & 0x7FE00C00 == 0x1A800000}
        if outputs != {0, 1, 2}:
            return False
        m = Registers(self.flow)
        proof = [*arg["evidence"], self.flow.step(pc, w, "Select aggregate from stored bit")]
        m.regs[0] = numeric(self.assumptions[key], 32, proof, "candidate")
        m.run(ops, end)
        if any("value" not in m.read(i) for i in outputs):
            return False
        for i in outputs:
            self.regs[i] = {
                **m.read(i),
                "conditional": True,
                "status": "candidate",
                "evidence": [*m.read(i)["evidence"], self.flow.step(end, ret, "Return aggregate")],
            }
        return True

    def constrain(self, source, value, pc, w, evidence):
        if not source:
            return
        if source in self.guard and self.guard[source] != value:
            self.feasible = False
        self.guard[source] = value
        self.guard_steps = _unique_steps(self.guard_steps, evidence)
        self.guard_steps.append(self.flow.step(pc, w, f"Bit 0 of {source} is {value} on this path"))

    def execute(self, pc, w, next_pc):
        dst, src = w & 31, w >> 5 & 31
        origin = self.read(src).get("origin")
        tested = self.read(dst)
        prev_flags = self.flags
        super().execute(pc, w, next_pc)
        if self.flags is not prev_flags:
            self.flag_test = None
            if w & 0x7FC0001F == 0x7100001F and w >> 10 & 4095 in (0, 1):
                key = self.read(src).get("stored_bit")
                if key:
                    self.flag_test = (key, w >> 10 & 1)
        if w & 0xFFFFFC00 == 0x12000000 and dst != 31 and origin:
            self.regs[dst]["masked_origin"] = origin
        if w & 0xFEF80000 == 0x36000000:
            self.constrain(
                tested.get("origin"),
                int((next_pc != pc + 4) == bool(w >> 24 & 1)),
                pc,
                w,
                tested["evidence"],
            )
        if self.flag_test and w & 0xFF00001E == 0x54000000:
            key, compared = self.flag_test
            matched = (next_pc != pc + 4) != bool(w & 1)
            self.constrain(
                key, compared if matched else 1 - compared, pc, w, self.flags["evidence"]
            )

    def memory(self, pc, w, base, reg, offset, size):
        addr = self.read(base)
        source = self.read(reg)
        key = self.address(addr, offset) if base != 31 else (self.frame, offset)
        super().memory(pc, w, base, reg, offset, size)
        if key is None:
            return
        cell = self.cells.get(key)
        if not cell:
            return
        if not w >> 22 & 1:
            if size == 1 and cell.get("low_bit") and source.get("masked_origin"):
                cell["stored_bit"] = source["masked_origin"]
        elif reg != 31:
            if size == 1 and cell.get("low_bit"):
                self.bit_load = cell.get("stored_bit")
                if self.bit_load:
                    self.regs[reg]["stored_bit"] = self.bit_load
                    self.regs[reg]["evidence"] = _unique_steps(
                        cell["evidence"],
                        self.regs[reg]["evidence"],
                        [self.flow.step(pc, w, "Load stored bit")],
                    )
            if size == 8:
                if cell.get("conditional") and "value" in cell:
                    self.regs[reg] = {
                        **cell,
                        "evidence": _unique_steps(
                            cell["evidence"],
                            self.regs[reg]["evidence"],
                            [self.flow.step(pc, w, "Load conditional integer")],
                        ),
                    }
                for k in ("initial", "capture_map", "capture_origin"):
                    if k in cell:
                        self.regs[reg][k] = cell[k]

    def address(self, value, delta=0):
        if "frame" in value:
            return (value["frame"], value["offset"] + delta)
        if value.get("kind") == "address":
            return (-1, value["value"] - self.flow.text.slide + delta)
        return None

    def projection(self, target, key):
        """Require the inline arm of an existential projection and its exact paired metadata."""
        fr, start = key
        meta = self.cells.get((fr, start + 24), {}).get("table_hint")
        table = self.cells.get((fr, start + 32), {}).get("table_hint")
        if not meta or table not in self.index.witnesses:
            return None
        # Accept just the two audited compiler projections. In the authenticated
        # form the conditional transfer skips a trap on the success path.
        words = self.flow.words(target)
        plain = (0xF85F8028, 0xB9405108)
        signed = (
            0xF85F8C30,
            0xAA0103F1,
            0xF2E5C7F1,
            0xDAC11A30,
            0xAA1003F1,
            0xDAC147F1,
            0xEB11021F,
            0x54000040,
            0xD4388E40,
            0xB9405208,
        )
        for prefix in (plain, signed):
            if tuple(words.values())[: len(prefix)] != prefix:
                continue
            p = target + 4 * len(prefix)
            op = words.get(p, 0)
            if op & 0xFFF8001F != 0x36880008:
                return None
            end = branch_edges(p, op)[1]
            if end <= p or words.get(end) != 0xD65F03C0:
                return None
            proof = [
                self.flow.step(loc, words[loc], "Project inline Swift value")
                for loc in [*range(target, p + 4, 4), end]
            ]
            return key, table, meta, proof
        return None

    def call(self, pc, w):
        before = self.regs.copy()
        arg = self.read(0)
        bit = self.bit_load if self.boolean_load else None
        self.bit_load = None
        super().call(pc, w)
        result = self.regs[0]
        if w >> 26 != 37:
            return
        result["origin"] = self.flow.text.display(pc)
        if bit and "capture_map" in result:
            result["capture_origin"] = bit
        target = branch_target(pc, w)
        if self.flow.text.location(target)[0] != "__text":
            return
        try:
            if self.flow.entry(target) != target:
                return
            if self.select_fields(pc, w, target, arg):
                return
            if "instance" in result:
                result["initial"] = _initialized_fields(
                    self.index, self.flow, result["instance"], target, before
                )
            elif "value" in arg and arg.get("kind") != "address":
                proof = [self.flow.step(pc, w, "Pass through integer initializer")]
                first = self.flow.words(target)[target]
                if first >> 26 == 5:
                    proof.append(self.flow.step(target, first, "Forward to initializer"))
                    target = branch_target(target, first)
                    if self.flow.entry(target) != target:
                        return
                    first = self.flow.words(target)[target]
                if first != 0xD65F03C0:
                    return
                for i in (0, 1):
                    v = before.get(i, {})
                    if "value" in v and v.get("kind") != "address":
                        self.regs.setdefault(i, {"status": "unknown", "evidence": proof})[
                            "initializer"
                        ] = {
                            **v,
                            "evidence": [
                                *v["evidence"],
                                *proof,
                                self.flow.step(target, first, f"Return unchanged x{i}"),
                            ],
                        }
            elif (key := self.address(arg)) is not None:
                projection = self.projection(target, key)
                if projection:
                    result["projection"] = projection
        except (ValueError, OSError) as exc:
            self.limits.append(str(exc))


def _guard(state):
    if len(state.guard) == 1:
        key, value = next(iter(state.guard.items()))
        return {"source": key, "bit": 0, "value": value}
    return None


def _calculate_result(
    flow,
    site,
    call,
    body,
    inputs,
    label,
    fields=(),
    condition=None,
    proof=(),
    caller=None,
    outer=False,
    argument_reg=0,
    entry=None,
):
    text = flow.text
    target = int(body, 16) - text.slide
    def compute():
        return _evaluate_body(flow, target, inputs, fields)

    # Scope the cache to this verified Text. Never memoize a nested evaluation,
    # an incomplete effect summary, mutable document state, or an exception.
    if text.document is not None or _function_summary(flow, target).incomplete:
        result, used = compute()
    else:
        context = (target, site, caller, label, entry, inputs, fields, proof, condition,
                   argument_reg, outer, call.get("options"), call.get("budgets"),
                   call.get("assumptions"), call.get("selected_caller"))
        result, used = text.specializations.evaluate(context, compute)
    final = _apply_suffix(flow, site, result)
    evidence = _unique_steps(proof, final["evidence"])
    row = {
        "class": label,
        "body": body,
        "method": entry or body,
        "argument": inputs.get(argument_reg, {}).get("value"),
        "method_result": result["value"],
        "value": final["value"],
        "calculation": _operand(final),
        "condition": condition,
        "fields": used,
        "status": "candidate",
        "evidence": evidence,
        "caller": caller,
        "call_site": call["call_site"],
    }
    if outer and caller:
        try:
            last = _apply_suffix(flow, int(caller, 16) - text.slide, final)
            row.update(
                outer_result=last["value"],
                outer_calculation=_operand(last),
                evidence=_unique_steps(evidence, last["evidence"]),
            )
        except TraceLimit as error:
            row["outer_limit"] = str(error)
    return row


def _matches_result(row, candidate):
    if row["body"] != candidate["implementation"]:
        return False
    if "candidate_identity" in row:
        return row["candidate_identity"] == _result_identity(candidate)
    # Legacy rows only recorded a subset. The caller must check uniqueness.
    return all(
        row.get(field) is None or value is None or row[field] == value
        for field, value in (
            ("class", candidate.get("type")),
            ("method", candidate.get("entry", candidate["implementation"])),
            ("caller", candidate.get("caller")),
        )
    )


def _result_paths(ctx, flow, site, call, selected, limits):
    text = ctx.text
    dispatch = call.get("dispatch") or {}
    kind = dispatch.get("kind")
    if kind == "objc":
        # A thunk adapting x2 into x0 may call printing helpers before it returns.
        yield from possible_returns(ctx, flow.entry(site), call)
        for c in dispatch["candidates"][:16]:
            if c["entry"] != c["implementation"]:
                continue
            arg = call["flow"]["inputs"].get("x2", {})
            if arg.get("status") not in ("inferred", "confirmed") or "value" not in arg:
                limits.append("Message argument x2 is unresolved")
                continue
            try:
                yield _calculate_result(
                    flow,
                    site,
                    call,
                    c["implementation"],
                    {2: arg},
                    c["type"],
                    proof=c["evidence"],
                    argument_reg=2,
                )
            except TraceLimit as exc:
                limits.append(str(exc))
        return
    if not kind:
        if (
            call["kind"] != "direct"
            or text.location(int(call["target"], 16) - text.slide)[0] != "__text"
        ):
            raise TraceLimit("No local implementation for this call")
        _, _, states = flow.states(site, selected)
        for state in states:
            try:
                yield _calculate_result(
                    flow, site, call, call["target"], state.regs, "Direct call", caller=state.caller
                )
            except TraceLimit as exc:
                limits.append(str(exc))
        return
    if not dispatch.get("candidates"):
        raise TraceLimit("No verified candidate body")
    index = text.dispatch_index
    word = flow.words(flow.entry(site))[site]
    reg = word >> 5 & 31
    _, _, states = flow.states(site, selected, machine_factory=lambda f: _ResultPath(f, index))
    if kind in ("c_callback", "cpp_virtual"):
        # Enter a second time to recover forwarded arguments, keeping each path separate.
        outer = []
        for caller in dict.fromkeys(m.caller for m in states if m.caller):
            outer.extend(_outer_states(flow, index, site, index.native(caller)))
        if len(outer) > 16:
            raise TraceLimit("Too many forwarding paths")
        states = outer or states
    for m in states:
        try:
            mode, c = _dispatch_candidate(index, m, reg)
            identity = _result_identity(c)
            if mode != kind or not any(
                _result_identity(old) == identity for old in dispatch["candidates"]
            ):
                raise TraceLimit("Path does not match an accepted dispatch candidate")
            label = c.get("type") or mode.replace("_", " ")
            proof = c["evidence"]
            condition = None
            groups = [[]]
            if mode in ("swift_protocol", "swift_class", "swift_closure"):
                condition = _guard(m)
                proof = _unique_steps(proof, m.guard_steps)
            if mode in ("swift_protocol", "swift_class"):
                groups = [_receiver_fields(m, m.read(reg)["dispatch_slot"], c)]
            if mode == "swift_closure" and not c.get("capture_values"):
                target = index.native(c["implementation"])
                op = flow.words(target)[target]
                context = m.read(20)
                if op & 0xFFC003E0 != 0xF9400280 or "frame" not in context:
                    raise TraceLimit("Unknown closure context")
                offset = (op >> 10 & 4095) * 8
                cell = m.cells.get((context["frame"], context["offset"] + offset), {})
                if not cell.get("conditional") or "value" not in cell:
                    raise TraceLimit("No verified integer capture")
                groups = [
                    [
                        {
                            "name": "capture",
                            "owner": "Closure",
                            "value": cell["value"],
                            "offset": offset,
                            "size": 8,
                            "evidence": cell["evidence"],
                        }
                    ]
                ]
            if mode == "swift_closure" and c.get("capture_values"):
                offset = c["context"]["capture_offset"]
                context = m.read(20)
                cell = m.cells.get((context["frame"], context["offset"] + offset), {})
                choices = cell.get("capture_map", [])
                key = cell.get("capture_origin")
                if key in m.guard and len(choices) == 2:
                    captures = [choices[m.guard[key]]]
                else:
                    condition = None
                    captures = c["capture_values"]
                groups = [
                    [
                        {
                            "name": "capture",
                            "owner": "Closure",
                            "value": v,
                            "offset": offset,
                            "size": 8,
                            "evidence": cell["evidence"],
                        }
                    ]
                    for v in captures
                ]
            for fields in groups:
                row = _calculate_result(
                    flow,
                    site,
                    call,
                    c["implementation"],
                    m.regs,
                    label,
                    fields,
                    condition,
                    proof,
                    m.caller,
                    mode in ("c_callback", "cpp_virtual"),
                    1 if mode == "cpp_virtual" else 0,
                    c.get("entry"),
                )
                # Keep unambiguous schema 1 reports byte-compatible for replay.
                if any(_matches_result(row, old) and _result_identity(old) != identity
                       for old in dispatch["candidates"]):
                    row["candidate_identity"] = identity
                yield row
        except (TraceLimit, ValueError) as error:
            limits.append(str(error))


def analyze_result(ctx, site, report, caller):
    joined = OutcomeJoin(AnalysisBudget.alternatives)
    alternatives = joined.rows
    limits = []
    result = {"alternatives": alternatives, "uses": [], "limitations": limits, "status": "unknown"}
    try:
        if report["analysis_state"] == "incomplete":
            raise TraceLimit("Wait for Hopper analysis to finish")
        flow = ctx.flow()
        result["uses"] = follow_uses(flow, site)
        selected = None if caller is None else caller - ctx.text.slide
        for row in _result_paths(ctx, flow, site, report, selected, limits):
            row.setdefault("call_site", report["call_site"])
            if not joined.add(row):
                result["truncations"] = [truncation("alternatives", joined.maximum)]
                raise TraceLimit("Result alternative limit")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        limits.append(str(error))
    if (
        not alternatives
        and report.get("kind") == "direct"
        and report["analysis_state"] != "incomplete"
    ):
        try:
            replay = OutcomeJoin(AnalysisBudget.alternatives)
            rows = _callee_results(
                ctx.flow(), site, None if caller is None else caller - ctx.text.slide, replay
            )
            if replay.remainder:
                result["replay_limit"] = replay.remainder[0]
            if replay.truncated:
                result["truncations"] = [truncation("alternatives", replay.maximum)]
            if rows:
                result["callee_results"] = rows
        except TraceLimit as error:
            result["replay_limit"] = str(error)
    if not alternatives and not limits:
        limits.append("No supported result on the selected paths")
    if alternatives:
        result["status"] = "candidate"
    if report.get("dispatch"):
        limits.append(
            "Conditional on the implementation and incoming values. Runtime target unknown."
        )
    result["limitations"] = list(dict.fromkeys(limits))[:12]
    return result


def describe_results(report):
    result = report.get("result_flow", {})
    lines = [f"Explain Result  {report['call_site']}"]
    if result.get("callee_results"):
        lines.append("Callee returns before the caller continues")
        for row in result["callee_results"]:
            lines.append(_format_path(row))
        lines.extend(
            dict.fromkeys(t for row in result["callee_results"] for t in row["assumptions"])
        )
    for i, alt in enumerate(result.get("alternatives", []), 1):
        clause = alt.get("condition")
        guard = (
            f" · bit {clause['bit']} of {clause['source']} = {clause['value']}" if clause else ""
        )
        lines.append(f"{i}. {alt['class']}{guard}")
        lines.append(
            f"   {alt.get('calculation') or alt['method_result']} → {alt['value']} [candidate]"
        )
        if "outer_result" in alt:
            lines.append(f"   Outer caller {alt['caller']} → {alt['outer_result']}")
    return "\n".join([*lines, *result.get("limitations", [])])


def compare_paths(ctx, report):
    """Align peer wrappers by the same caller function, bit producer and test."""
    rows = report["result_flow"]["alternatives"]
    anchors = {
        (row.get("caller"), guard["source"], guard["bit"])
        for row in rows
        if (guard := row.get("condition")) and row.get("caller")
    }
    if len(anchors) != 1:
        return []
    caller, source, bit = anchors.pop()
    flow, slide = ctx.flow(), ctx.text.slide
    entry = flow.entry(int(caller, 16) - slide)
    if flow.entry(int(source, 16) - slide) != entry:
        return []
    buckets = {0: [], 1: []}

    def collect(peer):
        for row in peer["result_flow"]["alternatives"]:
            guard = row.get("condition")
            if not guard or (guard["source"], guard["bit"]) != (source, bit):
                continue
            item = {
                "kind": peer["dispatch"]["kind"],
                "call_site": peer["call_site"],
                "caller": row["caller"],
                "class": row["class"],
                "value": row["value"],
                "status": "candidate",
            }
            group = buckets[guard["value"]]
            if item not in group:
                group.append(item)

    collect(report)
    remaining = 48
    for pc, word in flow.words(entry).items():
        if word >> 26 != 37 or pc + slide == int(caller, 16):
            continue
        target = branch_target(pc, word)
        if ctx.text.location(target)[0] != "__text":
            continue
        if not remaining:
            break
        remaining -= 1
        try:
            if flow.entry(target) != target:
                continue
            body = flow.words(target)
            if len(body) > 64:
                continue
            sites = [loc for loc, w in body.items() if indirect_call(w)]
            if len(sites) == 1:
                collect(ctx.explain(sites[0] + slide, caller=pc + slide))
        except TraceLimit:
            continue
    ctx.verify()
    return [
        {"condition": {"source": source, "bit": bit, "value": value}, "results": group}
        for value, group in buckets.items()
        if group
    ]


def describe_comparison(report, comparison):
    if not comparison:
        return "No shared condition established.\n" + describe_results(report)
    lines = ["Possible results by path · runtime choices unknown"]
    for path in comparison:
        guard = path["condition"]
        lines.append(f"Bit {guard['bit']} of {guard['source']} = {guard['value']}")
        for item in path["results"]:
            name = item["kind"].replace("swift_", "").replace("_", " ")
            lines.append(f"  {item['call_site']}  {name} → {item['value']}")
    return "\n".join(lines)

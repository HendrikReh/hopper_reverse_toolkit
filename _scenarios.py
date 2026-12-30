"""Bounded candidate replay for correlated integer returns and decisions."""

from _dispatch import _unique_steps
from _expressions import _Expressions, _result_body
from hopper_explain_call import (
    AnalysisBudget,
    Storage,
    global_span,
    Definition,
    OutcomeJoin,
    joint_value,
    Registers,
    TraceLimit,
    branch_edges,
    branch_mnemonic,
    branch_target,
    follow_uses,
    logical_mask,
    numeric,
    result_operation,
    signed,
    unknown,
)


class _ForkBit(Exception):
    """Split only when the program actually masks an unknown producer."""


class _Replay(Registers):
    def __init__(self, flow, choices, depth=0):
        super().__init__(flow)
        self.choices = choices
        self.storage = Storage()
        self.vectors = {}
        self.depth = depth
        self.context = ()
        self.sequence = 0
        self.cost = [768]
        self.crossed = False
        self.paths = []
        self.loaded = []
        self.outputs = {}

    def memory(self, pc, w, base, reg, offset, size):
        pointer = self.read(base)
        if base == 31 or pointer.get("kind") != "address":
            if base != 31 and not w >> 22 & 1:
                self.storage.opaque_call()
                self.crossed = True
            return super().memory(pc, w, base, reg, offset, size)
        addr = pointer["value"] + offset
        load = w >> 22 & 1
        label = ("Load" if load else "Store") + f" {size} bytes at {addr:#x}"
        step = self.flow.step(pc, w, label)
        if load:
            v = self.storage.load(global_span(addr, size), candidate=True) or unknown("No matching store")
            if reg != 31:
                self.regs[reg] = {
                    **v,
                    "evidence": _unique_steps(pointer["evidence"], v["evidence"], [step]),
                }
            self.loaded.append(
                {
                    "offset": offset,
                    "size": size,
                    "value": v.get("value"),
                    "address": step["address"],
                    "evidence": v["evidence"],
                }
            )
        else:
            v = self.read(reg)
            stored = None
            if "value" in v:
                stored = numeric(v["value"], size * 8,
                    _unique_steps(pointer["evidence"], v["evidence"], [step]), "candidate")
            self.storage.write(global_span(addr, size), pc, stored)

    def call(self, pc, w):
        args = {k: v for k, v in self.regs.items() if k < 8}
        super().call(pc, w)
        self.vectors.clear()
        self.outputs = {}
        self.sequence += 1
        self.regs[0]["producer"] = Definition(self.flow.text.display(pc), self.context, self.sequence)
        if w >> 26 != 37 or self.depth >= 3:
            self.crossed = True
            self.storage.opaque_call()
            return
        target = branch_target(pc, w)
        try:
            if target not in self.flow.starts or self.flow.text.location(target)[0] != "__text":
                raise TraceLimit("Non-local call")
            ops, end, ret = _result_body(self.flow, target)
            if not ops:
                raise TraceLimit("No return definition")
            child = _Replay(self.flow, self.choices, self.depth + 1)
            child.context = (*self.context, pc, self.sequence)
            child.cost = self.cost
            child.storage = self.storage.copy()
            child.regs = args.copy()
            for loc, op in ops:
                child.execute(loc, op, loc + 4)
            self.crossed |= child.crossed
            self.storage = child.storage
            self.loaded.extend(child.loaded)
            start = self.flow.step(pc, w, "Call " + self.flow.text.display(target))
            finish = self.flow.step(end, ret, "Return")
            for r in range(4):
                v = child.read(r)
                if "value" not in v or v.get("kind") == "address" or v is args.get(r):
                    continue
                proof = _unique_steps([start], v["evidence"], [finish])
                self.regs[r] = {**v, "evidence": proof}
                if not r or any(u["kind"] != "argument" for u in follow_uses(self.flow, pc, r)):
                    self.outputs["x" + str(r)] = self.regs[r]
        except TraceLimit:
            self.storage.opaque_call()
            self.crossed = True

    def bit(self, v):
        key = v.get("producer")
        if not key:
            return v
        if key not in self.choices:
            raise _ForkBit(key, v.get("input_text"))
        return numeric(self.choices[key][0], 32, v["evidence"], "candidate")

    def execute(self, pc, w, next_pc):
        self.cost[0] -= 1
        if self.cost[0] < 0:
            raise TraceLimit("Replay instruction limit")
        dst, src, rhs = w & 31, w >> 5 & 31, w >> 16 & 31
        if (
            w & 0x1F800000 == 0x12000000
            and w >> 29 & 3 in (0, 3)
            and logical_mask(w, 64 if w >> 31 else 32) == 1
            and self.read(src).get("producer")
        ):
            old = self.read(src)
            self.regs[src] = self.bit(old)
            super().execute(pc, w, next_pc)
            if dst != src:
                self.regs[src] = old
            return
        if (
            w & 0x7FE0FC00 == 0x0A200000
            and self.read(src).get("value") == 1
            and self.read(rhs).get("producer")
        ):
            old = self.read(rhs)
            self.regs[rhs] = self.bit(old)
            super().execute(pc, w, next_pc)
            if dst != rhs:
                self.regs[rhs] = old
            return
        if w & 0xFFE0FC00 == 0x8AA0FC00:
            a, b = self.read(src), self.read(rhs)
            if "value" in a and "value" in b:
                self.regs[dst] = numeric(
                    a["value"] & ~(signed(b["value"], 64) >> 63),
                    64,
                    _unique_steps(
                        a["evidence"], b["evidence"], [self.flow.step(pc, w, "bic asr #63")]
                    ),
                    "candidate",
                )
            else:
                self.regs.pop(dst, None)
            return
        if w & 0xFF800000 == 0x3D800000:
            # One Q-register copy preserves the two independent 64-bit cells.
            p = self.read(src)
            if w >> 22 & 1:
                self.vectors.pop(dst, None)
            if p.get("kind") == "address":
                addr = p["value"] + (w >> 10 & 4095) * 16
                event = self.flow.step(pc, w, "Copy 16 bytes")
                if w >> 22 & 1:
                    self.vectors[dst] = [
                        (
                            {**v, "evidence": _unique_steps(v["evidence"], p["evidence"], [event])}
                            if (v := self.storage.load(global_span(addr + d, 8), candidate=True))
                            else None
                        )
                        for d in (0, 8)
                    ]
                else:
                    self.storage.write(global_span(addr, 16), pc)
                    for i, v in enumerate(self.vectors.get(dst, [])):
                        if v:
                            self.storage.write(global_span(addr + 8 * i, 8), pc, {
                                **v,
                                "evidence": _unique_steps(v["evidence"], p["evidence"], [event]),
                            })
            elif not w >> 22 & 1:
                self.storage.opaque_call()
                self.crossed = True
            return
        if result_operation(w):
            m = _Expressions(self.flow)
            m.regs = self.regs
            try:
                m.execute(pc, w, next_pc)
            except TraceLimit:
                self.regs.pop(dst, None)
            return
        super().execute(pc, w, next_pc)
        if pc in self.flow.unsupported:
            raise TraceLimit("Unsupported instruction at " + self.flow.text.display(pc))

    def advance(self, site):
        entry = self.flow.entry(site)
        words = self.flow.words(entry)
        pc = entry
        visited = set()
        while pc != site:
            if pc in visited or pc not in words or len(visited) >= 384:
                raise TraceLimit("Loop, exit or replay limit before selection")
            visited.add(pc)
            w = words[pc]
            edges = branch_edges(pc, w)
            if not edges:
                raise TraceLimit("Path returns before selection")
            if len(edges) > 1:
                if w & 0xFF000000 == 0x54000000:
                    taken = self.condition_holds(w & 15)
                    proof = (self.flags or {}).get("evidence", [])
                else:
                    v = self.read(w & 31, 64 if w >> 31 else 32)
                    proof = v["evidence"]
                    if "value" not in v:
                        raise TraceLimit("Unresolved branch input at " + self.flow.text.display(pc))
                    mask = 1 << ((w >> 19 & 31) + (32 if w >> 31 else 0)) if w & 0x02000000 else -1
                    taken = bool(v["value"] & mask) == bool(w >> 24 & 1)
                if taken is None:
                    raise TraceLimit("Unresolved flags at " + self.flow.text.display(pc))
                self.paths.extend([*proof, self.flow.step(pc, w, branch_mnemonic(w))])
                dest = edges[int(taken)]
            else:
                dest = edges[0]
            self.execute(pc, w, dest)
            pc = dest
        return words[site]


def _scenarios(flow, site, caller=None, purpose="call", join=None):
    entry = flow.entry(site)
    sources = flow.callers(entry, caller) or [None]
    for source in sources:
        pending = [{}]
        while pending:
            choices = pending.pop()
            machine = _Replay(flow, choices)
            machine.context = () if source is None else (source,)
            try:
                if source is not None:
                    op = machine.advance(source)
                    machine.enter(flow.step(source, op, "Enter selected function"))
                    machine.vectors.clear()
                w = machine.advance(site)
                machine.loaded = []
                if purpose == "call":
                    machine.execute(site, w, site + 4)
                yield machine
            except _ForkBit as fork:
                key, label = fork.args
                if len(choices) >= 2:
                    raise TraceLimit("More than two independent flag producers")
                for bit in (1, 0):
                    pending.append({**choices, key: (bit, label)})
            except TraceLimit as error:
                if join is None:
                    raise
                join.unresolved(str(error))


def _scenario_row(machine, outputs, extra=()):
    proof = _unique_steps(*(v["evidence"] for v in outputs.values()), extra)
    sites = {s["address"] for s in proof}
    value = joint_value(outputs, machine.choices, sites, machine.crossed)
    guards = []
    for key, bit, selected in value.guards:
        item = {"source": key.site, "bit": bit, "value": selected}
        label = machine.choices[key][1]
        if label:
            item["candidate_label"] = label
        guards.append(item)
    return {
        "outputs": {k: v for k,v,_ in value.outputs},
        "guards": guards,
        "evidence": proof,
        "caller": machine.caller,
        "status": "candidate",
        "assumptions": list(value.assumptions),
    }


def _callee_results(flow, site, selected, join=None):
    if join is None:
        join = OutcomeJoin(AnalysisBudget.alternatives)
    for m in _scenarios(flow, site, selected, join=join):
        if "x0" in m.outputs:
            if not join.add(_scenario_row(m, m.outputs), reachable=m.feasible):
                break
        elif m.crossed:
            join.unresolved("Opaque callee result")
    return join.rows


def _format_path(row):
    inputs = ", ".join(f"{g['source']} bit {g['bit']} = {g['value']}" for g in row["guards"])
    outputs = ", ".join(f"{k} = {v}" for k, v in row["outputs"].items())
    return (inputs + " → " if inputs else "") + outputs + " [candidate]"

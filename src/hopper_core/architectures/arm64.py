"""Supported ARM64 effects and branch primitives for the portable engine."""

from typing import NamedTuple


def signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def branch_target(site: int, word: int) -> int:
    return site + 4 * signed(word & 0x03FFFFFF, 26)


def indirect_call(word: int) -> str | None:
    # Register calls have no statically encoded destination.
    fixed = word & 0xFFFFFC1F
    if fixed in (0xD63F0000, 0xD63F081F, 0xD63F0C1F):
        return {0xD63F0000: "blr", 0xD63F081F: "blraaz", 0xD63F0C1F: "blrabz"}[fixed]
    return {0xD73F0800: "blraa", 0xD73F0C00: "blrab"}.get(word & 0xFFFFFC00)


CONDITIONS = [
    "eq",
    "ne",
    "hs",
    "lo",
    "mi",
    "pl",
    "vs",
    "vc",
    "hi",
    "ls",
    "ge",
    "lt",
    "gt",
    "le",
    "al",
    "nv",
]


def branch_mnemonic(w: int) -> str | None:
    if w & 0xFF000000 == 0x54000000:
        return "b." + CONDITIONS[w & 15]
    if w & 0x7E000000 in (0x34000000, 0x36000000):
        return ("tb" if w & 0x02000000 else "cb") + ("nz" if w & 0x01000000 else "z")
    if w & 0x7FE00C00 == 0x1A800000:
        return "csel"
    return None


def branch_edges(pc: int, w: int) -> tuple[int, ...]:
    """Static successors. Do not follow a jump as a linear fallthrough."""
    if w & 0xFC000000 == 0x14000000:
        return (branch_target(pc, w),)
    if w & 0x7E000000 == 0x36000000:
        return pc + 4, pc + 4 * signed(w >> 5 & 0x3FFF, 14)
    if w & 0x7E000000 == 0x34000000 or w & 0xFF000000 == 0x54000000:
        return pc + 4, pc + 4 * signed(w >> 5 & 0x7FFFF, 19)
    if (w & 0xFE000000 == 0xD6000000 and not indirect_call(w)) or w & 0xFF000000 == 0xD4000000:
        return ()
    return (pc + 4,)


def logical_mask(w: int, bits: int) -> int | None:
    """Expand a rotated run of ones repeated over the register width."""
    s = w >> 10 & 63
    size = ((w >> 22 & 1) << 6 | (63 - s)).bit_length() - 1
    if size < 1 or 1 << size > bits:
        return None
    width = 1 << size
    run, rot = (s & (width - 1)) + 1, (w >> 16) & (width - 1)
    if run == width:
        return None
    ones = (1 << run) - 1
    pattern = (ones >> rot | ones << (width - rot)) & ((1 << width) - 1)
    return sum(pattern << i for i in range(0, bits, width))


def register_operation(word: int) -> str | None:
    if word & 0xFFE0FC00 == 0x9B007C00:
        return "mul"
    if word & 0xFFE00000 == 0x8B000000:
        return "add"
    return None


def result_operation(word: int) -> str | None:
    """Integer register operations supported by expressions and forward uses."""
    if word & 0x7FE08000 == 0x1B000000:
        return "mul" if word >> 10 & 31 == 31 else "madd"
    if word & 0x7FE0FC00 == 0x0A200000:
        return "bic"
    if word & 0x3FE00000 == 0x0B000000 and (word >> 31 or not word & 0x8000):
        return "sub" if word >> 30 & 1 else "add"
    return None


def memory_access(w: int) -> tuple[str, int, int, int, tuple[int, ...]] | None:
    """Decode bounded integer addressing modes. Return byte offsets before writeback."""
    base = w >> 5 & 31
    load = w >> 22 & 1
    regs: tuple[int, ...] = (w & 31,)
    if w & 0x04000000:
        return None
    if w & 0x3A000000 == 0x28000000 and w >> 30 in (0, 2):
        size = 8 if w >> 31 else 4
        mode = w >> 23 & 3
        if not mode:
            return None
        offset = signed(w >> 15 & 127, 7) * size
        regs += (w >> 10 & 31,)
        if load and regs[0] == regs[1]:
            return None
    elif w >> 22 & 3 < 2:
        size = 1 << (w >> 30)
        if w & 0x3B000000 == 0x39000000:
            mode = 0
            offset = (w >> 10 & 4095) * size
        elif w & 0x3F200000 == 0x38000000 and w >> 10 & 3 != 2:
            mode = w >> 10 & 3
            offset = signed(w >> 12 & 511, 9)
        else:
            return None
    else:
        return None
    if mode in (1, 3) and base != 31 and base in regs:
        return None
    return (
        ("ld" if load else "st") + ("p" if len(regs) > 1 else "r"),
        base,
        0 if mode == 1 else offset,
        size,
        regs,
    )


class ArmOperation(NamedTuple):
    """Integer register numbers use 31 only for SP. ZR has no dependencies."""

    pc: int
    original: bytes
    name: str
    width: int
    reads: tuple[int, ...] = ()
    writes: tuple[int, ...] = ()
    flags: str = "preserve"
    memory: str = "none"
    control: str = "next"
    extension: str | None = None

    def preserves(self, register: int) -> bool:
        return self.name != "unknown" and register not in self.writes


CALL_PRESERVED = frozenset(range(19, 30))


def decode_arm64(pc: int, w: int, *, arm64e: bool = False) -> ArmOperation:
    """Describe effects, never a successful runtime target or authenticated value."""
    if (
        type(pc) is not int
        or pc % 4
        or not 0 <= pc < 1 << 64
        or type(w) is not int
        or not 0 <= w < 1 << 32
    ):
        raise ValueError("Invalid ARM64 coordinate or instruction word")
    raw = w.to_bytes(4, "little")
    bits = 64 if w >> 31 else 32
    dst, src, rhs = w & 31, w >> 5 & 31, w >> 16 & 31

    def regs(*items: int) -> tuple[int, ...]:
        return tuple(dict.fromkeys(r for r in items if r != 31))

    def unknown_effect() -> ArmOperation:
        return ArmOperation(
            pc, raw, "unknown", 0, flags="invalidate", memory="unknown", control="unknown"
        )

    indirect = indirect_call(w)
    if w >> 26 == 0x25 or indirect:
        auth = indirect not in (None, "blr")
        if auth and not arm64e:
            return unknown_effect()
        targets = () if not indirect else (src, dst) if indirect in ("blraa", "blrab") else (src,)
        return ArmOperation(
            pc,
            raw,
            indirect or "bl",
            64,
            tuple(dict.fromkeys((*range(8), *targets))),
            (*range(19), 30),
            "invalidate",
            "unknown",
            "call",
            "arm64e" if auth else None,
        )
    if w in (0xD65F0BFF, 0xD65F0FFF):
        return (
            ArmOperation(
                pc,
                raw,
                "retaa" if w == 0xD65F0BFF else "retab",
                64,
                (30, 31),
                control="return",
                extension="arm64e",
            )
            if arm64e
            else unknown_effect()
        )
    if w & 0xFFFFFC1F == 0xD65F0000:
        return ArmOperation(pc, raw, "ret", 64, regs(src), control="return")
    if w & 0xFFFFFC1F == 0xD61F0000:
        return ArmOperation(pc, raw, "br", 64, regs(src), control="indirect")
    if w >> 26 == 5:
        return ArmOperation(pc, raw, "b", 64, control="jump")
    if w & 0xFF000010 == 0x54000000:
        return ArmOperation(pc, raw, "b.cond", 64, flags="read", control="conditional")
    if w & 0x7E000000 in (0x34000000, 0x36000000):
        return ArmOperation(
            pc, raw, branch_mnemonic(w) or "branch", bits, regs(dst), control="conditional"
        )
    if w == 0xD503201F:
        return ArmOperation(pc, raw, "nop", 0)
    if w in (0xD503233F, 0xD503237F, 0xD50323BF, 0xD50323FF):
        return (
            ArmOperation(pc, raw, "pointer_auth", 64, (30, 31), (30,), extension="arm64e")
            if arm64e
            else unknown_effect()
        )
    if w & 0xFFFFE000 == 0xDAC10000 or w & 0xFFFFFFE0 in (0xDAC123E0, 0xDAC127E0):
        inputs = regs(dst) if w & 0x2000 else (*regs(dst), src)
        return (
            ArmOperation(pc, raw, "pointer_auth", 64, inputs, regs(dst), extension="arm64e")
            if arm64e
            else unknown_effect()
        )
    access = memory_access(w)
    if access:
        name, base, _, size, registers = access
        mode = (w >> 23 & 3) if len(registers) == 2 else (0 if w & 0x01000000 else w >> 10 & 3)
        wb = (base,) if mode in (1, 3) else ()
        if name.startswith("ld"):
            return ArmOperation(
                pc, raw, name, size * 8, (base,), (*regs(*registers), *wb), memory="load"
            )
        return ArmOperation(pc, raw, name, size * 8, (*regs(*registers), base), wb, memory="store")
    if w & 0x7F800000 in (0x12800000, 0x52800000, 0x72800000) and (bits == 64 or not w & 0x400000):
        keep = w >> 29 & 3 == 3
        return ArmOperation(
            pc, raw, "movk" if keep else "mov", bits, regs(dst) if keep else (), regs(dst)
        )
    if w & 0x7FE0FFE0 == 0x2A0003E0:
        return ArmOperation(pc, raw, "mov", bits, regs(rhs), regs(dst))
    if w & 0x1F000000 == 0x10000000:
        return ArmOperation(pc, raw, "adrp" if w >> 31 else "adr", 64, (), regs(dst))
    if w & 0x7FE00800 == 0x1A800000:
        return ArmOperation(
            pc, raw, "csinc" if w & 0x400 else "csel", bits, regs(src, rhs), regs(dst), "read"
        )
    if w & 0x7FE0FC00 in (0x6A000000, 0x6B000000) and dst == 31:
        return ArmOperation(
            pc, raw, "cmp" if w & 0x01000000 else "tst", bits, regs(src, rhs), (), "write"
        )
    if w & 0x1F800000 == 0x11000000:
        flags = bool(w >> 29 & 1)
        return ArmOperation(
            pc,
            raw,
            "sub" if w >> 30 & 1 else "add",
            bits,
            (src,),
            regs(dst) if flags else (dst,),
            "write" if flags else "preserve",
        )
    if w & 0x1F800000 == 0x12000000 and logical_mask(w, bits) is not None:
        op = w >> 29 & 3
        return ArmOperation(
            pc,
            raw,
            ("and", "orr", "eor", "ands")[op],
            bits,
            regs(src),
            regs(dst),
            "write" if op == 3 else "preserve",
        )
    if w & 0x7F800000 in (0x53000000, 0x13000000) and (w >> 22 & 1) == bits // 64:
        return ArmOperation(pc, raw, "bitfield", bits, regs(src), regs(dst))
    # ADDS/SUBS write NZCV even if the arithmetic evaluator only handles ADD/SUB.
    if w & 0x3FE00000 == 0x2B000000 and (bits == 64 or not w & 0x8000):
        return ArmOperation(
            pc, raw, "subs" if w >> 30 & 1 else "adds", bits, regs(src, rhs), regs(dst), "write"
        )
    arithmetic = result_operation(w)
    if arithmetic:
        addend = regs(w >> 10 & 31) if arithmetic == "madd" else ()
        return ArmOperation(
            pc,
            raw,
            arithmetic,
            bits,
            regs(src, rhs, *addend),
            regs(dst),
            "preserve",
        )
    return unknown_effect()

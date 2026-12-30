"""Exercise the same operation contract in the package and standalone engines."""

import unittest
from types import SimpleNamespace

import hopper_explain_call as call
import hopper_explain_value as value
import hopper_toolkit
from src.hopper_core.architectures.arm64 import (
    branch_edges,
    branch_mnemonic,
    decode_arm64,
    logical_mask,
    memory_access,
    register_operation,
)
from src.hopper_core.binary import instruction_words


class OperationTests(unittest.TestCase):
    def test_bytes_and_mapping(self):
        data = bytes.fromhex("6000805200040091")
        words = instruction_words(0x1000, data)
        self.assertEqual(words, {0x1000: 0x52800060, 0x1004: 0x91000400})
        decoded = [decode_arm64(pc, word) for pc, word in words.items()]
        self.assertEqual([op.width for op in decoded], [32, 64])
        self.assertEqual(b"".join(op.original for op in decoded), data)
        for pc, raw in ((1, data), (4, data[:-1]), (2**64 - 4, data), (-4, data)):
            with self.assertRaises(ValueError):
                instruction_words(pc, raw)

    def test_effects_and_control(self):
        pair = decode_arm64(0, 0xA9BF7BFD)
        self.assertEqual((pair.memory, pair.reads, pair.writes), ("store", (29, 30, 31), (31,)))
        load = decode_arm64(0, 0xA8C17BFD)
        self.assertEqual((load.memory, load.writes), ("load", (29, 30, 31)))
        self.assertEqual(decode_arm64(4, 0x71000C3F).flags, "write")
        self.assertEqual(decode_arm64(8, 0x9A820020).flags, "read")
        self.assertEqual(decode_arm64(12, 0xD61F0200).control, "indirect")
        self.assertEqual(branch_edges(12, 0xD61F0200), ())
        self.assertEqual(decode_arm64(16, 0xD65F03C0).control, "return")
        opaque = decode_arm64(16, 0xFFFFFFFF)
        self.assertFalse(opaque.preserves(19))
        self.assertEqual(
            (opaque.control, opaque.flags, opaque.memory), ("unknown", "invalidate", "unknown")
        )

    def test_local_control_flow(self):
        for word, mnemonic, edges in [
            (0x14000002, None, (0x108,)),  # B +8
            (0x17FFFFFF, None, (0xFC,)),  # B -4
            (0x54000041, "b.ne", (0x104, 0x108)),
            (0x34000040, "cbz", (0x104, 0x108)),
            (0x37000040, "tbnz", (0x104, 0x108)),
            (0x9A820020, "csel", (0x104,)),
            (0xD503201F, None, (0x104,)),
            (0xD4000001, None, ()),
        ]:
            with self.subTest(word=hex(word)):
                self.assertEqual(branch_mnemonic(word), mnemonic)
                self.assertEqual(branch_edges(0x100, word), edges)
        for pc, word in ((-4, 0), (2, 0), (4, True), (4, 1 << 32)):
            with self.assertRaises(ValueError):
                decode_arm64(pc, word)

    def test_mask_and_memory_boundaries(self):
        self.assertEqual(logical_mask(0x12001C20, 32), 0xFF)
        self.assertEqual(logical_mask(0x92011C20, 64), 0x8000007F8000007F)
        for word in (0x1200FC20, 0x12007C20, 0x12400020):
            self.assertIsNone(logical_mask(word, 32))
        self.assertEqual(memory_access(0xF9400820), ("ldr", 1, 16, 8, (0,)))
        self.assertEqual(memory_access(0xF81F8020), ("str", 1, -8, 8, (0,)))
        self.assertEqual(memory_access(0xF8408420), ("ldr", 1, 0, 8, (0,)))
        # Non-temporal pair, duplicate load targets, and base/writeback overlap.
        for word in (0xA8000440, 0xA9400040, 0xF8408400):
            self.assertIsNone(memory_access(word))

    def test_integer_effects(self):
        for word, name, control, flags in [
            (0x94000001, "bl", "call", "invalidate"),
            (0xD63F0200, "blr", "call", "invalidate"),
            (0x14000001, "b", "jump", "preserve"),
            (0x54000041, "b.cond", "conditional", "read"),
            (0x34000040, "cbz", "conditional", "preserve"),
            (0xD503201F, "nop", "next", "preserve"),
            (0xAA0203E0, "mov", "next", "preserve"),
            (0x90000000, "adrp", "next", "preserve"),
            (0xEB02003F, "cmp", "next", "write"),
            (0x12001C20, "and", "next", "preserve"),
            (0xD3401C20, "bitfield", "next", "preserve"),
            (0x2B020020, "adds", "next", "write"),
            (0x9B027C20, "mul", "next", "preserve"),
            (0x9B020C20, "madd", "next", "preserve"),
            (0x8A220020, "bic", "next", "preserve"),
            (0x8B020020, "add", "next", "preserve"),
        ]:
            with self.subTest(word=hex(word)):
                op = decode_arm64(0, word)
                self.assertEqual((op.name, op.control, op.flags), (name, control, flags))
        self.assertEqual(decode_arm64(0, 0x9B020C20).reads, (1, 2, 3))
        self.assertEqual(register_operation(0x9B027C20), "mul")
        self.assertEqual(register_operation(0x8B020020), "add")
        self.assertIsNone(register_operation(0xD503201F))

    def test_call_scope(self):
        self.assertEqual(decode_arm64(0, 0xD73F0A11).name, "unknown")
        op = decode_arm64(0, 0xD73F0A11, arm64e=True)
        self.assertEqual(op.extension, "arm64e")
        self.assertEqual((op.name, op.control, op.flags), ("blraa", "call", "invalidate"))
        self.assertTrue(op.preserves(19))
        self.assertFalse(op.preserves(0))
        self.assertTrue({16, 17}.issubset(op.reads))

    def test_incomplete_evaluation_cannot_reuse_written_values_or_flags(self):
        flow = SimpleNamespace(
            caller_limit=None, unsupported=set(), text=SimpleNamespace(display=hex)
        )
        for engine in (call, value, hopper_toolkit):
            state = engine.Registers(flow)
            state.regs = {0: engine.numeric(123, 64, []), 19: engine.numeric(7, 64, [])}
            state.flags = {"nzcv": (False, True, True, False)}
            # ADDS w0,w1,w2 has known effects even when this evaluator lacks its value.
            state.execute(0, 0x2B020020, 4)
            self.assertNotIn("value", state.read(0))
            self.assertIsNone(state.flags)
            self.assertEqual(state.read(19)["value"], 7)
            state.execute(4, 0xFFFFFFFF, 8)
            self.assertNotIn("value", state.read(19))

    def test_package_and_generated_effects_match(self):
        for word in (
            0xD73F0A11,
            0xD65F03C0,
            0xD61F0200,
            0xA8C17BFD,
            0x71000C3F,
            0x9A820020,
            0xFFFFFFFF,
        ):
            for engine in (call, value, hopper_toolkit):
                self.assertEqual(
                    engine.decode_arm64(8, word, arm64e=True), decode_arm64(8, word, arm64e=True)
                )

"""Exercise the same operation contract in the package and standalone engines."""

import unittest
from types import SimpleNamespace

import hopper_explain_call as call
import hopper_explain_value as value
import hopper_toolkit
from src.hopper_core.architectures.arm64 import branch_edges, decode_arm64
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

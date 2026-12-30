"""Decode an already mapped and verified instruction span without rebasing it."""

import struct


def instruction_words(entry: int, data: bytes) -> dict[int, int]:
    if (
        type(entry) is not int
        or entry < 0
        or entry % 4
        or not data
        or len(data) % 4
        or entry + len(data) > 1 << 64
    ):
        raise ValueError("Invalid instruction span")
    return {entry + i * 4: word for i, (word,) in enumerate(struct.iter_unpack("<I", data))}

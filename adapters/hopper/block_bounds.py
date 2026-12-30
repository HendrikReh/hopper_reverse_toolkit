def block_end(segment: Any, proc: Any, block: Any) -> int:
    """Return the first address past the block, including its final instruction."""
    end = block.getEndingAddress()
    # Hopper 6.6.3 reports the last instruction's start despite the API docstring.
    if optional(proc, "getBasicBlockAtAddress", end) == block:
        end += segment.getObjectLength(end)
    return end

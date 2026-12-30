"""Explain one integer memory access in a selected Apple silicon slice."""

def run_in_hopper():
    return memory_menu()


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, RuntimeError, TypeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    analysis_cli(explain_memory, "Explain This Memory", describe_memory)

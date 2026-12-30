"""Explain the selected Apple silicon function and its supporting instructions."""

def run_in_hopper():
    analysis_menu(explain_function, "Explain This Function", describe_function, function_proposal)


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, RuntimeError, TypeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    analysis_cli(explain_function, "Explain This Function", describe_function, function_proposal)

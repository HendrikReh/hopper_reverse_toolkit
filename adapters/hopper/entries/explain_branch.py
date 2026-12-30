"""Explain one Apple silicon conditional branch or conditional select."""

def run_in_hopper():
    analysis_menu(explain_branch, "Explain This Branch", describe_branch)


if HAS_HOPPER:
    try:
        run_in_hopper()
    except (ValueError, OSError, RuntimeError, TypeError) as error:
        Document.message(str(error), ["Close"])
elif __name__ == "__main__":
    analysis_cli(explain_branch, "Explain This Branch", describe_branch)

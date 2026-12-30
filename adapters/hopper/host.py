# Hopper injects Document and can run a script without __file__ or __main__.
try:
    HAS_HOPPER = Document is not None
except NameError:
    Document = None
    HAS_HOPPER = False

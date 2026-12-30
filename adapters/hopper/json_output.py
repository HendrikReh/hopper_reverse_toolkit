@contextmanager
def atomic_output(path: str | Path) -> Iterator[TextIO]:
    """Publish a complete file without following a pre-existing output symlink."""
    path = Path(path)
    temp = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            yield stream
        temp.replace(path)
    except BaseException:
        if temp is not None:
            temp.unlink(missing_ok=True)
        raise


def _write_graph(stream, payload):
    """Batch large top-level arrays while retaining the stdlib's fast encoder."""
    stream.write("{\n")
    for index, (key, value) in enumerate(payload.items()):
        if index:
            stream.write(",\n")
        if not isinstance(value, list) or not value:
            # Drop the enclosing object, preserving the field's indentation.
            field = json.dumps({key: value}, indent=2, allow_nan=False)
            stream.write(field.removeprefix("{\n").removesuffix("\n}"))
            continue
        stream.write("  " + json.dumps(key) + ": [\n")
        for start in range(0, len(value), 512):
            if start:
                stream.write(",\n")
            # An outer array puts each item at the same depth as in the document.
            chunk = json.dumps([value[start:start + 512]], indent=2, allow_nan=False)
            stream.write(chunk.removeprefix("[\n  [\n").removesuffix("\n  ]\n]"))
        stream.write("\n  ]")
    stream.write("\n}")


def write_json(path: str | Path, payload: Any) -> None:
    with atomic_output(path) as stream:
        if (isinstance(payload, dict) and all(isinstance(k, str) for k in payload)
                and any(isinstance(v, list) and len(v) > 512 for v in payload.values())):
            _write_graph(stream, payload)
        else:
            json.dump(payload, stream, indent=2, allow_nan=False)
        stream.write("\n")

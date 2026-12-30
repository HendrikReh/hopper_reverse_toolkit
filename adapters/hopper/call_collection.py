CALL_TYPE_NAMES = {0: "none", 1: "unknown", 2: "direct", 3: "objc"}


def collect_calls(proc: Any, source: str, seen: set, warnings: list[str]) -> Iterator[dict]:
    try:
        calls = proc.getAllCallees()
    except HOPPER_ERRORS as error:
        warnings.append(f"Calls unavailable at {source}: {error}")
        return
    for call in calls or ():
        try:
            target = to_hex(call.toAddress())
            site = to_hex(call.fromAddress())
            kind = int(call.type())
        except HOPPER_ERRORS as error:
            warnings.append(f"Skipping call at {source}: {error}")
            continue
        if target == "0xffffffffffffffff":
            target = None
        key = source, target, site, kind
        if key in seen or (target is None and site is None):
            continue
        seen.add(key)
        yield {
            "source": source,
            "target": target,
            "call_site": site,
            "call_type": kind,
            "call_type_name": CALL_TYPE_NAMES.get(kind, f"unknown-{kind}"),
        }

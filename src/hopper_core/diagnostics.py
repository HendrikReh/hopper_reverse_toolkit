"""Local-only diagnostic events. Never persist an exception or an operation payload."""

import fcntl
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Any

from .compat import parse_payload, require_record
from .disclosure import diagnostic
from .operations import RequestBudget

MAX_LOG = 1 << 20


def event(name: str, budget: RequestBudget) -> dict[str, Any]:
    counts = dict(budget.counts)
    counts["duration_ms"] = int(1000 * (time.monotonic() - budget.started))
    if budget.committed:
        counts["commits"] = 1
    return {"operation_id": budget.identifier, **diagnostic(name, counts)}


def _encode(rows: object) -> bytes:
    return (json.dumps(rows, sort_keys=True, allow_nan=False) + "\n").encode()


class LocalLog:
    """Append within one private directory. Readers check the schema again before export."""

    def __init__(self, directory: Path, workspace: Path | None = None):
        if directory.is_symlink() or (
            workspace and directory.resolve().is_relative_to(workspace.resolve())
        ):
            raise ValueError("Choose a separate diagnostics directory")
        self.directory = directory.resolve()
        self.path = self.directory / "events.jsonl"

    def _open(self, flags: int) -> int:
        if self.directory.is_symlink() or self.path.is_symlink():
            raise ValueError("Unsafe diagnostic destination")
        fd = os.open(self.path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_mode & 0o077
                or info.st_uid != os.getuid()
            ):
                raise ValueError("Use a private diagnostic log")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def append(self, name: str, budget: RequestBudget) -> bool:
        # Diagnostic failure must never change a committed operation's outcome.
        try:
            line = _encode(event(name, budget))
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = self._open(os.O_CREAT | os.O_WRONLY | os.O_APPEND)
            try:
                if os.fstat(fd).st_size + len(line) > MAX_LOG:
                    return False
                return os.write(fd, line) == len(line)
            finally:
                os.close(fd)
        except (OSError, ValueError):
            return False

    def review(self, export: Path | None = None, approval: str | None = None) -> dict[str, Any]:
        with os.fdopen(self._open(os.O_RDONLY), "rb") as stream:
            raw = stream.read(MAX_LOG + 1)
        if len(raw) > MAX_LOG:
            raise ValueError("Oversized log")
        rows: list[dict[str, Any]] = []
        for line in raw.splitlines():
            item = require_record(parse_payload(line))
            identifier = item.get("operation_id")
            name = item.get("event")
            if (
                not isinstance(identifier, str)
                or not re.fullmatch("[0-9a-f]{32}", identifier)
                or not isinstance(name, str)
            ):
                raise ValueError("Invalid event")
            clean = {"operation_id": identifier, **diagnostic(name, item)}
            if _encode(item) != _encode(clean):
                raise ValueError("Unknown diagnostic field or invalid counter")
            rows.append(clean)
        content = _encode(rows)
        digest = hashlib.sha256(content).hexdigest()
        if export is not None:
            if digest != approval:
                raise ValueError("Review the current events before export")
            with os.fdopen(
                os.open(export, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "wb"
            ) as target:
                target.write(content)
        return {"events": rows, "digest": digest, "exported": export is not None}

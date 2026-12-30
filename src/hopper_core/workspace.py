"""Local publication primitives shared with the standalone Hopper host."""

import os
import time
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile

from .operations import checkpoint, count_event


@contextmanager
def local_writer(
    root: Path, identity: os.stat_result, timeout: float = 3.0
) -> Generator[None, None, None]:
    """Lock a stable directory inode, never the manifest that will be replaced."""
    try:
        import fcntl
    except ImportError as exc:
        raise ValueError(
            "Local locking unavailable. Use the Mac app to write this workspace."
        ) from exc
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not os.path.samestat(identity, os.fstat(descriptor)):
            raise ValueError("Workspace changed")
        count_event("locks")
        deadline = time.monotonic() + timeout
        while True:
            checkpoint()
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                count_event("lock_waits")
                if time.monotonic() >= deadline:
                    raise ValueError(
                        "Workspace busy. Retry after the other writer finishes."
                    ) from exc
                time.sleep(0.025)
        yield
    finally:
        os.close(descriptor)


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_write(path: Path, data: bytes) -> None:
    """Flush before a same-directory rename and persist the new directory entry."""
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".stage-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
        temporary = None
        sync_directory(path.parent)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)

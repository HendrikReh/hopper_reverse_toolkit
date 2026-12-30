"""Bounded session storage for offline analyses of registered slices."""

import json
from collections import OrderedDict
from typing import Any

from .limits import WorkspaceLimits


class LiveCache:
    """One immutable serialized payload per ID. The session serializes access."""

    def __init__(self, limit: int = WorkspaceLimits.workspace_bytes) -> None:
        self.limit = limit
        self.entries: OrderedDict[str, tuple[str, bytes]] = OrderedDict()
        self.size = self.peak = self.hits = self.misses = self.evictions = 0

    def __contains__(self, rid: str) -> bool:
        return rid in self.entries

    def read(self, rid: str) -> dict[str, Any]:
        self.entries.move_to_end(rid)
        return json.loads(self.entries[rid][1])

    def lookup(self, key: str) -> str | None:
        for rid, (query, _) in self.entries.items():
            if query == key:
                self.hits += 1
                return rid
        self.misses += 1
        return None

    def put(self, rid: str, key: str, data: bytes) -> None:
        if rid in self.entries:
            self.size -= len(self.entries.pop(rid)[1])
        if len(data) > self.limit:
            return
        while (
            self.size + len(data) > self.limit or len(self.entries) >= WorkspaceLimits.live_reports
        ):
            self.size -= len(self.entries.popitem(last=False)[1][1])
            self.evictions += 1
        self.entries[rid] = key, data
        self.size += len(data)
        self.peak = max(self.size, self.peak)

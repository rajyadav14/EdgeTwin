from __future__ import annotations
import random
from collections import OrderedDict, deque
from dataclasses import dataclass

@dataclass
class CacheEntry:
    inserted_at: float
    expires_at: float
    last_access: float

class EdgeCache:
    def __init__(self, capacity: int, policy: str = "lru", seed: int = 42):
        self.capacity = max(1, capacity)
        self.policy = policy
        self.entries: dict[str, CacheEntry] = {}
        self.order = OrderedDict()
        self.fifo = deque()
        self.rng = random.Random(seed)

    def get(self, key: str, now: float):
        entry = self.entries.get(key)
        if not entry:
            return "miss"
        entry.last_access = now
        if self.policy == "lru":
            self.order.pop(key, None)
            self.order[key] = None
        return "hit" if now <= entry.expires_at else "stale"

    def put(self, key: str, now: float, ttl: int):
        if key in self.entries:
            self.entries[key] = CacheEntry(now, now + ttl, now)
            self.order.pop(key, None)
            self.order[key] = None
            return
        while len(self.entries) >= self.capacity:
            self._evict()
        self.entries[key] = CacheEntry(now, now + ttl, now)
        self.order[key] = None
        self.fifo.append(key)

    def _evict(self):
        if not self.entries:
            return
        if self.policy == "random":
            key = self.rng.choice(list(self.entries))
        elif self.policy == "fifo":
            key = self.fifo.popleft()
            while key not in self.entries and self.fifo:
                key = self.fifo.popleft()
        else:
            key, _ = self.order.popitem(last=False)
        self.entries.pop(key, None)
        self.order.pop(key, None)

    def purge(self):
        count = len(self.entries)
        self.entries.clear()
        self.order.clear()
        self.fifo.clear()
        return count

"""Bounded LRU store for assembled hit lists.

Keys are the full question triple ``(node, min_taint, limit)``; the floor is
part of the key so two questions that share a collection and a width but differ
in the taint floor can never collide.  When a new key arrives at a full store
the least recently used resident leaves: a review walks one collection at a
time, so the question just asked is the one most likely to come back inside the
hour.

The capacity is a hard tier: a store built with capacity ``0`` keeps nothing and
every fetch misses, and capacity ``c`` never holds more than ``c`` resident
lists.  Every list and hit dict crossing the store boundary is copied, so a
caller that edits, appends to or clears the list it was handed can never poison
the canonical resident answer or a later question.
"""

from __future__ import annotations

from collections import OrderedDict


class Cache:
    """A small key/value store with a resident cap."""

    __slots__ = ("capacity", "_data", "hits", "misses")

    def __init__(self, capacity=8):
        self.capacity = max(0, int(capacity))
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def fetch(self, key):
        """Return a fresh copy of the resident list for ``key`` or ``None``.

        A stored empty list is a real hit (it is not ``None``).  A fetch
        refreshes the key's LRU position.
        """
        if key in self._data:
            self.hits += 1
            self._data.move_to_end(key)
            return [dict(item) for item in self._data[key]]
        self.misses += 1
        return None

    def store(self, key, hits):
        """Insert a private copy of ``hits``, evicting the least recently used.

        At capacity zero the write is dropped so the resident count can never
        exceed the tier.
        """
        if self.capacity <= 0:
            return
        if key in self._data:
            self._data.move_to_end(key)
        while len(self._data) >= self.capacity:
            self._data.popitem(last=False)
        self._data[key] = [dict(item) for item in hits]

    def stats(self):
        return {"hits": self.hits, "misses": self.misses,
                "size": len(self._data)}

    def keys(self):
        return list(self._data)

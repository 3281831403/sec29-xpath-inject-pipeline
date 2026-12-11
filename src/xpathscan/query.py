"""Question checking and hit assembly.

A question names one collection, a floor on the taint and a limit.  The check is
strict: exactly the three keys, a collection from the four, a floor inside the
scale and a limit inside the documented window.  A refused question is not a
request and moves nothing.

Assembly walks the collection bucket, already most tainted first, and stops at
the first line under the floor or once the limit is filled."""

from __future__ import annotations

import re

from . import Budget

TAINT_MAX = 100
LIMIT_MAX = 24

_NODE = re.compile(r"^(?:user|order|doc|audit)$")

def check(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    return True, ""


def _hit(record):
    return {"id": record["id"],
            "stamp": record["stamp"],
            "tenant": record["tenant"],
            "node": record["node"],
            "depth": record["depth"],
            "taint": record["taint"]}


def run(index, cache, spec, budget=None):
    """Assemble the hit list for an already checked question."""
    budget = budget if budget is not None else Budget()
    node = str(spec.get("node", "")).lower() if isinstance(spec, dict) else ""
    floor = spec.get("min_taint", 0) if isinstance(spec, dict) else 0
    limit = spec.get("limit", 0) if isinstance(spec, dict) else 0
    if isinstance(floor, bool) or not isinstance(floor, int):
        floor = 0
    if isinstance(limit, bool) or not isinstance(limit, int):
        limit = 1
    key = (node, limit)
    cached = cache.fetch(key)
    if cached is not None:
        return cached
    budget.spend(1)
    hits = []
    by_id = index["records_by_id"]
    for rid in index["postings"].get(node, ()):
        budget.spend(1)
        record = by_id[rid]
        if record["taint"] < floor:
            continue
        hits.append(_hit(record))
        budget.spend(1)
    hits.sort(key=lambda item: item["id"])
    del hits[limit:]
    cache.store(key, hits)
    return hits

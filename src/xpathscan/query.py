"""Question checking and hit assembly.

A question names one collection, a floor on the taint and a limit.  The check is
strict: exactly the three keys, a collection from the four (the spelling is
folded the same way intake folds node names), a floor inside the 0..100 scale
and a limit inside the documented 1..24 window, with booleans rejected even
though ``bool`` is an ``int`` in Python.  A refused question is not a request:
the pipeline never calls :func:`run`, so it moves no counter, no budget unit
and no cache state.

Assembly walks the collection bucket, already in canonical order (most tainted
first, then newer stamp, then intake id), and stops at the first line under the
floor or once the limit is filled.  Budget charges one unit for the miss
lookup, one per bucket record touched and one per hit assembled; a cache hit
serves a fresh copy and charges nothing, so re-asking the same question is
effectively free while returning identical entries.
"""

from __future__ import annotations

import re

from . import Budget

TAINT_MAX = 100
LIMIT_MAX = 24

_NODE = re.compile(r"^(?:user|order|doc|audit)$")
_SPEC_KEYS = frozenset(("node", "min_taint", "limit"))


def check(spec):
    """Return ``(ok, reason)`` for a question without touching any store."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if frozenset(spec.keys()) != _SPEC_KEYS:
        return False, "bad_fields"
    node = spec["node"]
    if not isinstance(node, str) or _NODE.match(node.lower()) is None:
        return False, "bad_node"
    floor = spec["min_taint"]
    if isinstance(floor, bool) or not isinstance(floor, int) \
            or not 0 <= floor <= TAINT_MAX:
        return False, "bad_floor"
    limit = spec["limit"]
    if isinstance(limit, bool) or not isinstance(limit, int) \
            or not 1 <= limit <= LIMIT_MAX:
        return False, "bad_limit"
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
    node = spec["node"].lower()
    floor = spec["min_taint"]
    limit = spec["limit"]
    key = (node, floor, limit)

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
            break
        hits.append(_hit(record))
        budget.spend(1)
        if len(hits) >= limit:
            break
    cache.store(key, hits)
    return hits

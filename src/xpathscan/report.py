"""Run summary.

Ten fixed keys and nothing else: the accepted/rejected/record counts, the
per-reason refusal tally, the number of node collections in the ledger, the
two request/hit totals, the two store counters and a version.  The text form is
the same document with sorted keys and no wall-clock field, so two runs over
one batch render byte for byte the same line and a refused question leaves
every counter untouched.
"""

from __future__ import annotations

import json


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    store = state["cache"].stats()
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(sorted(stats.get("reject_reasons", {}).items())),
        "records": len(state["index"]["records"]),
        "nodes": len(state["index"]["vocab"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(store["hits"]),
        "cache_misses": int(store["misses"]),
        "version": "1",
    }


def render(report):
    """Render a summary as deterministic text."""
    return json.dumps(report, indent=1, sort_keys=True)

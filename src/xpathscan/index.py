"""Node postings over accepted gateway lines.

A question names one collection, so every accepted line is filed under the node
it selects.  Each bucket is ordered most tainted first, ties falling back to the
newer stamp and then to intake id, exactly the checklist order; the qualifying
records for any floor therefore form a prefix and a question is a short walk
with an early stop.

The ledger payload is one compact deterministic JSON document: rows are
positional arrays in the frozen ``_ROW`` column order and the node table is the
only map.  There is no timestamp, indentation or wall-clock field, so two
builds of the same batch produce byte-identical ledgers and rebuilding from the
bytes re-serialises to the same bytes with every count, rank and field in
place.
"""

from __future__ import annotations

import json

from . import Budget

_MAGIC = "XS3"
_ROW = ("id", "stamp", "tenant", "node", "expr", "depth", "taint")


def bucket_of(record):
    """The collection bucket one line belongs to."""
    return record["node"]


def _rank_key(record):
    return (-record["taint"], -record["stamp"], record["id"])


def build(records, budget=None):
    """File every line under its collection; one unit per record and per filing."""
    budget = budget if budget is not None else Budget()
    records_by_id = {record["id"]: record for record in records}
    postings = {}
    for record in records:
        budget.spend(1)
        bucket = bucket_of(record)
        budget.spend(1)
        postings.setdefault(bucket, []).append(record["id"])
    # Canonical checklist order inside every bucket.
    for ids in postings.values():
        ids.sort(key=lambda rid: _rank_key(records_by_id[rid]))
    return {
        "records": list(records),
        "records_by_id": records_by_id,
        "postings": postings,
        "vocab": sorted(postings),
    }


def serialize(index):
    """Write the index out as deterministic compact bytes."""
    payload = {
        "m": _MAGIC,
        "r": [[row[key] for key in _ROW] for row in index["records"]],
        "p": {bucket: list(ids)
              for bucket, ids in index["postings"].items()},
    }
    return json.dumps(payload, separators=(",", ":"),
                     sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output.

    The posted id lists are already in canonical ranked order in the bytes, so
    the rebuilt index keeps them as-is; re-serialising the result is byte for
    byte the original document.
    """
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown index payload")
    records = [dict(zip(_ROW, row)) for row in payload["r"]]
    postings = {bucket: list(ids) for bucket, ids in payload["p"].items()}
    return {
        "records": records,
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
    }

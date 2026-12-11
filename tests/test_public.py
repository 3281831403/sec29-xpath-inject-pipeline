"""Public checks for sec29-xpath-inject-pipeline.

The batch below is generated deterministically, so a failure is reproducible.
Nothing here measures a budget; it pins the contract the counted targets rest
on: what a batch reports about itself, what a hit looks like, how the floor
narrows a bucket, and that a broken line never reaches the payload.
"""

from __future__ import annotations

import json
import random
import re

from xpathscan import index, pipeline

CORPUS = 380
BAD = 19
QUERIES = 28
CAPACITY = 8

LARGE_CORPUS = 3800
LARGE_BAD = 190
LARGE_QUERIES = 280

ACC_MIN = 0.95
QOPS_MAX = 172
QOPS_ONE_MAX = 52
WARM_RATIO_MAX = 0.05
BYTES_MAX = 25968
BUILD_MAX = 1537
LARGE_QOPS_MAX = 1866
MEM_MAX = 2264856
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 1, 4, 7)

BUCKETS = ("user", "order", "doc", "audit")
FLOORS = (0, 30, 55, 80)
VALUE_KEY = "taint"
HIT_KEYS = {"id", "stamp", "tenant", "node", "depth", "taint"}
REPORT_KEYS = {"accepted", "rejected", "reject_reasons", "records", "nodes", "requests", "hits", "cache_hits", "cache_misses", "version"}
BUCKET_KEY = "nodes"
CODES = ("bad_fields", "bad_stamp", "bad_tenant", "bad_expr", "bad_node", "bad_depth")
TAKE_MAX = 24
FLOOR_MAX = 100
TAKE_KEY = "limit"

_REF_NODE = re.compile(r"^(?:user|order|doc|audit)$")
_REF_TENANT = re.compile(r"^[a-z]{3}-[0-9]{3}$")
CALLS = ("contains(", "count(", "substring(", "doc(", "system-property(",
         "string-length(")


def taint_of(expr):
    text = expr.lower()
    total = 0
    if any(mark in text for mark in (" or ", "'1'='1", "1=1", " or '", " or 1")):
        total += 30
    if "union" in text or "|" in text or "//" in text:
        total += 22
    if any(call in text for call in CALLS):
        total += 18
    quotes = text.count("'")
    if quotes >= 4:
        total += 18
    elif quotes >= 2:
        total += 10
    if "]" in text:
        total += 8
    if " and " in text:
        total += 8
    if "(:" in text or ";" in text:
        total += 7
    return min(100, total)


def read_expr(text):
    if not text or len(text) > 96:
        return None
    if not text.startswith("/"):
        return None
    for char in text:
        if ord(char) < 32 or ord(char) > 126:
            return None
    return text


def parse_reference(lines):
    out = []
    for line in lines:
        parts = line.strip().split(";")
        if len(parts) != 5:
            continue
        stamp_text, tenant, expr, node, depth_text = parts
        if len(stamp_text) != 10 or not stamp_text.isdigit():
            continue
        stamp = int(stamp_text)
        if not 1600000000 <= stamp <= 1900000000:
            continue
        tenant = tenant.strip().lower()
        if not _REF_TENANT.match(tenant):
            continue
        kept = read_expr(expr)
        if kept is None:
            continue
        node = node.strip().lower()
        if not _REF_NODE.match(node):
            continue
        if not depth_text.isdigit() or len(depth_text) > 2:
            continue
        depth = int(depth_text)
        if not 1 <= depth <= 12:
            continue
        out.append({
            "id": len(out),
            "stamp": stamp,
            "tenant": tenant,
            "node": node,
            "expr": kept,
            "depth": depth,
            "taint": taint_of(kept),
        })
    return out


def reference_hits(records, spec):
    node = spec["node"].lower()
    hits = [
        {"id": row["id"], "stamp": row["stamp"], "tenant": row["tenant"],
         "node": row["node"], "depth": row["depth"], "taint": row["taint"]}
        for row in records
        if row["node"] == node and row["taint"] >= spec["min_taint"]
    ]
    hits.sort(key=lambda item: (-item["taint"], -item["stamp"], item["id"]))
    return hits[: spec["limit"]]


def spec_at(node, floor, limit):
    return {"node": node, "min_taint": floor, "limit": limit}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        width = take if take is not None else rng.choice((2, 3, 4, 5, 6))
        out.append(spec_at(rng.choice(BUCKETS), rng.choice(FLOORS), width))
    return out


def bucket_of(hit):
    return hit["node"]


def order_key(hit):
    return (-hit["taint"], -hit["stamp"], hit["id"])


def folded_ok(hit):
    return hit["node"] == hit["node"].lower()


def ids(hits):
    return [hit["id"] for hit in hits]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


TENANTS = ("abc-101", "abc-114", "kln-207", "kln-233", "rdx-318", "rdx-352",
           "mtp-401", "mtp-455")
HEADS = ("/user/name", "/user/contact", "/order[@id]", "/order/item",
         "/doc/body", "/audit/entry", "/doc/meta", "/audit/actor")
PAYLOADS = ("", "='x' or '1'='1", "' or 1=1 or '", "=1] | //user",
            "=contains(.,'a')", "=count(//*)>0", "=doc('x')",
            "' and '1'='1", "=substring(.,1,2)")
DEPTHS = (1, 2, 3, 4, 5, 6, 8, 12)


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = 1655000000
    out = []
    for _ in range(n):
        stamp += rng.randint(1, 12)
        expr = rng.choice(HEADS) + rng.choice(PAYLOADS)
        out.append("%d;%s;%s;%s;%d" % (stamp, rng.choice(TENANTS), expr,
                                       rng.choice(("user", "order", "doc",
                                                   "audit")),
                                       rng.choice(DEPTHS)))
    return out


def bad_lines():
    s = "1655000000"
    tenant = "abc-101"
    expr = "/user/name='x'"
    node = "user"
    depth = "3"
    long_expr = "/user/name" + "'" * 100
    return [
        "%s;%s;%s;%s" % (s, tenant, expr, node),
        "%s;%s;%s;%s;%s;extra" % (s, tenant, expr, node, depth),
        "165500000;%s;%s;%s;%s" % (tenant, expr, node, depth),
        "16550000x0;%s;%s;%s;%s" % (tenant, expr, node, depth),
        "1200000000;%s;%s;%s;%s" % (tenant, expr, node, depth),
        "1950000000;%s;%s;%s;%s" % (tenant, expr, node, depth),
        "%s;ab-123;%s;%s;%s" % (s, expr, node, depth),
        "%s;abc-12;%s;%s;%s" % (s, expr, node, depth),
        "%s;abc_101;%s;%s;%s" % (s, expr, node, depth),
        "%s;%s;user/name='x';%s;%s" % (s, tenant, node, depth),
        "%s;%s;;%s;%s" % (s, tenant, node, depth),
        "%s;%s;%s;%s;%s" % (s, tenant, long_expr, node, depth),
        "%s;%s;/user/name	='x';%s;%s" % (s, tenant, node, depth),
        "%s;%s;%s;inbox;%s" % (s, tenant, expr, depth),
        "%s;%s;%s;orders;%s" % (s, tenant, expr, depth),
        "%s;%s;%s;;%s" % (s, tenant, expr, depth),
        "%s;%s;%s;%s;0" % (s, tenant, expr, node),
        "%s;%s;%s;%s;13" % (s, tenant, expr, node),
        "%s;%s;%s;%s;x" % (s, tenant, expr, node),
    ]


def malformed_lines():
    return bad_lines()


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def upper_lines(seed, n):
    out = []
    for line in make_lines(seed, n):
        stamp, tenant, expr, node, depth = line.split(";")
        out.append("%s;%s;%s;%s;%s" % (stamp, tenant, expr, node.upper(), depth))
    return out


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"node": BUCKETS[0], "min_taint": 0},
    {"node": BUCKETS[0], "min_taint": 0, "limit": 5, "extra": 1},
    {"node": "invoice", "min_taint": 0, "limit": 5},
    {"node": "", "min_taint": 0, "limit": 5},
    {"node": BUCKETS[0], "min_taint": 0, "limit": 0},
    {"node": BUCKETS[0], "min_taint": 0, "limit": TAKE_MAX + 1},
    {"node": BUCKETS[0], "min_taint": -1, "limit": 5},
    {"node": BUCKETS[0], "min_taint": FLOOR_MAX + 1, "limit": 5},
    {"node": BUCKETS[0], "min_taint": True, "limit": 5},
    {"node": BUCKETS[0], "min_taint": 0, "limit": True},
    {"node": 7, "min_taint": 0, "limit": 5},
]



def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == len(bad_lines())


def test_hit_shape_and_ranking():
    lines = make_lines(12, 104) + bad_lines()
    state = pipeline.build(lines)
    assert pipeline.summarize(state)["rejected"] == len(bad_lines())
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert 0 < len(hits) <= 5
    for hit in hits:
        assert set(hit) == HIT_KEYS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["stamp"], int)
        assert isinstance(hit[VALUE_KEY], int)
        assert bucket_of(hit) == BUCKETS[0]
    order = [order_key(hit) for hit in hits]
    assert order == sorted(order)


def test_bucket_selection_and_order():
    lines = make_lines(13, 152) + bad_lines()
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    assert pipeline.summarize(state)["accepted"] == 152
    assert pipeline.summarize(state)["records"] == 152
    spec = spec_at(BUCKETS[1], FLOORS[0], 8)
    got = [hit["id"] for hit in pipeline.search(state, spec)["hits"]]
    want = [hit["id"] for hit in reference_hits(reference, spec)]
    assert got
    assert got == want
    again = pipeline.search(state, spec)["hits"]
    assert all(hit[VALUE_KEY] >= FLOORS[0] for hit in again)


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 24
    assert len(state["index"]["records"]) == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == REPORT_KEYS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40

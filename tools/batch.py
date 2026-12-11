"""Batch helpers shared by bench.py."""

import random
import re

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

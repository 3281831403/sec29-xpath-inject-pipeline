"""Intake for gateway query lines.

One line carries five facts between semicolons:
``stamp;tenant;expr;node;depth``.  The stamp is epoch seconds with exactly ten
digits inside the supported window, the tenant is a three letter desk plus a
three digit number, the expression is printable ASCII that starts at a root
slash and is kept exactly as written, the node is one of four document
collections (the name is folded to lower case because the gateway hands the
same collection in several spellings) and the depth is a small positive count.

Validation order and the six reason codes are the frozen contract shared with
the reviewed checklist: field count first, then stamp, tenant, expression,
node and depth.  Each raw line costs one abstract unit to touch and each
accepted record costs one more to materialise; a refused line costs nothing
beyond the per-line touch.
"""

from __future__ import annotations

import re

from . import Budget

STAMP_LO = 1600000000
STAMP_HI = 1900000000
STAMP_DIGITS = 10
TAINT_MAX = 100
EXPR_MAX = 96
DEPTH_LO = 1
DEPTH_HI = 12
NODES = ("user", "order", "doc", "audit")
CODES = ("bad_fields", "bad_stamp", "bad_tenant", "bad_expr",
         "bad_node", "bad_depth")
CALLS = ("contains(", "count(", "substring(", "doc(", "system-property(",
         "string-length(")

_TENANT = re.compile(r"^[a-z]{3}-[0-9]{3}$")


def taint_of(expr):
    """Taint of one expression on the integer scale (0..100).

    The scoring rules are the checklist's own reading: a tautology mark is the
    heavy signal, then union/descendant-axis, a function call, loose quotes, a
    closing bracket, a conjunction and a structural separator.  Every rule is
    additive and the result is capped at the scale.
    """
    text = expr.lower()
    total = 0
    if any(mark in text for mark in (" or ", "'1'='1", "1=1", " or '",
                                     " or 1")):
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
    return min(TAINT_MAX, total)


def read_expr(text):
    """Return the expression exactly as written, or ``None`` when refused."""
    if not text or len(text) > EXPR_MAX:
        return None
    if not text.startswith("/"):
        return None
    for char in text:
        if ord(char) < 32 or ord(char) > 126:
            return None
    return text


def parse(lines, budget=None):
    """Split raw lines into records; returns ``(records, reasons)``."""
    budget = budget if budget is not None else Budget()
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        budget.spend(1)
        parts = line.strip().split(";")
        if len(parts) != 5:
            refuse("bad_fields")
            continue
        stamp_text, tenant, expr, node, depth_text = parts

        if len(stamp_text) != STAMP_DIGITS or not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        if not STAMP_LO <= stamp <= STAMP_HI:
            refuse("bad_stamp")
            continue

        tenant = tenant.strip().lower()
        if not _TENANT.match(tenant):
            refuse("bad_tenant")
            continue

        kept = read_expr(expr)
        if kept is None:
            refuse("bad_expr")
            continue

        node = node.strip().lower()
        if node not in NODES:
            refuse("bad_node")
            continue

        if not depth_text.isdigit() or len(depth_text) > 2:
            refuse("bad_depth")
            continue
        depth = int(depth_text)
        if not DEPTH_LO <= depth <= DEPTH_HI:
            refuse("bad_depth")
            continue

        budget.spend(1)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "tenant": tenant,
            "node": node,
            "expr": kept,
            "depth": depth,
            "taint": taint_of(kept),
        })
    return records, reasons

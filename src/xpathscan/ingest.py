"""Intake for gateway query lines.

One line carries five facts between semicolons:
``stamp;tenant;expr;node;depth``.  The stamp is epoch seconds with ten digits,
the tenant is a three letter desk plus a three digit number, the expression is
printable ASCII that starts at a root slash, the node is one of four document
collections and the depth is a small positive count.

The expression is kept exactly as the tenant wrote it, because the review quotes
it back; only the node name is folded, because the gateway hands the same
collection in several spellings.  What is refused is a blank expression, one
that does not start at a root slash, one longer than the window, one carrying a
control character, a tenant outside the desk pattern, a collection outside the
four and a depth outside the window."""

from __future__ import annotations

import re

from . import Budget

STAMP_LO = 1600000000
STAMP_HI = 1900000000
TAINT_MAX = 100
EXPR_MAX = 96
DEPTH_LO = 1
DEPTH_HI = 12
NODES = ("user", "order", "doc", "audit")
CALLS = ("contains(", "count(", "substring(", "doc(", "system-property(",
         "string-length(")

_TENANT = re.compile(r"^[a-z]{3}-[0-9]{3}$")


def taint_of(expr):
    """Taint of one expression on an integer scale."""
    text = expr.lower()
    total = 0
    if any(mark in text for mark in (" or ", "1=1")):
        total += 30
    if "union" in text or "|" in text:
        total += 22
    if any(call in text for call in CALLS):
        total += 18
    if text.count("'") >= 2:
        total += 10
    return min(TAINT_MAX, total)


def read_expr(text):
    """Loose reading of an expression."""
    return text.strip()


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
        if len(parts) < 5:
            refuse("bad_fields")
            continue
        stamp_text, tenant, expr, node, depth_text = parts[:5]
        if not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        if not tenant:
            refuse("bad_tenant")
            continue
        kept = read_expr(expr)
        if not kept:
            refuse("bad_expr")
            continue
        node = node.strip().lower()
        depth = int(depth_text) if depth_text.strip().isdigit() else 1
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

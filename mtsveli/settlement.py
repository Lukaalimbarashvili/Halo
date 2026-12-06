"""Settlement: the one place that decides what a rail's receipt may do to a payment record.

The callback, the status poll, the background sweep and every capture / cancel / refund hand the
rail's own answer (a receipt) to judge(). Plain code, no I/O, safe to call any number of times with
the same receipt.

Checks, in this order. A refusal (flag) changes no status:
  1. identity    the receipt is about this payment and echoes our order id
  2. vocabulary  a status we have no word for is flagged, never guessed
  3. terminal    a receipt that contradicts a finished record is flagged, not treated as a race
  4. money       currency and amounts must match, compared as integer tetri; an amount that cannot
                 be read is a mismatch
  5. order       money for an order that another payment already paid is flagged
"""
from mtsveli.rails import base

HELD_OR_TAKEN = {base.AUTHORIZED, base.SUCCEEDED, base.PARTIALLY_REFUNDED, base.REFUNDED}


def _flag(code: str, evidence: str) -> dict:
    return {"verdict": "flag", "code": code, "evidence": evidence}


def judge(record: dict, receipt: base.RailPayment, *, order_paid_by_other: bool = False) -> dict:
    """Compare a receipt with our record.

    record needs: payId, order_id, status, currency, amount_tetri, capture_tetri (what we asked to
    capture), captured_tetri, refunded_tetri, refund_requested_tetri.
    Returns {"verdict": "apply", "status", "captured_tetri", "refunded_tetri"},
            {"verdict": "noop"} or {"verdict": "flag", "code", "evidence"}.
    """
    # 1. identity
    if receipt.rail_ref != record["payId"]:
        return _flag("IDENTITY_MISMATCH", f"receipt is for {receipt.rail_ref!r}, record is {record['payId']!r}")
    if receipt.reference is not None and receipt.reference != record["order_id"]:
        return _flag("IDENTITY_MISMATCH", f"receipt names order {receipt.reference!r}, record has {record['order_id']!r}")

    # 2. vocabulary
    if receipt.status not in base.KNOWN_STATUSES:
        return _flag("UNKNOWN_STATUS", f"rail status {receipt.raw_status!r}")

    old = record["status"]
    new = receipt.status
    captured = receipt.captured_tetri
    if new == base.REFUNDED and not record.get("captured_tetri") and not captured:
        new = base.CANCELLED               # the hold was released; nothing was ever captured

    # 3. terminal records and impossible moves
    if old in base.TERMINAL_STATUSES:
        if new == old:
            return {"verdict": "noop"}
        return _flag("TERMINAL_CONTRADICTION", f"record is {old}, rail now says {receipt.raw_status!r}")
    if new == base.PENDING:
        return {"verdict": "noop"}         # still processing (also during a capture, release or refund)
    if old in (base.SUCCEEDED, base.PARTIALLY_REFUNDED) and new in (base.AUTHORIZED, base.FAILED, base.EXPIRED, base.CANCELLED):
        return _flag("TERMINAL_CONTRADICTION", f"record is {old}, rail now says {receipt.raw_status!r}")

    # 4. money
    if receipt.currency is not None and receipt.currency != record["currency"]:
        return _flag("CURRENCY_MISMATCH", f"rail {receipt.currency!r}, record {record['currency']!r}")
    refunded = record.get("refunded_tetri", 0)
    if new in HELD_OR_TAKEN or new == base.CANCELLED:
        if receipt.amount_tetri != record["amount_tetri"]:
            return _flag("AMOUNT_MISMATCH", f"rail amount {receipt.amount_tetri!r}, record {record['amount_tetri']}")
    if new in (base.SUCCEEDED, base.PARTIALLY_REFUNDED, base.REFUNDED):
        expected = record.get("capture_tetri", record["amount_tetri"])
        if captured != expected:
            return _flag("CAPTURE_MISMATCH", f"rail captured {captured!r}, expected {expected}")
        returned = receipt.returned_tetri
        if returned is None:
            if new != base.SUCCEEDED:
                return _flag("REFUND_MISMATCH", "rail reports a refund without an amount")
            returned = record["amount_tetri"] - captured
        refunded = returned - (record["amount_tetri"] - captured)     # returned = released + refunded
        if refunded < 0 or refunded > captured or refunded > record.get("refund_requested_tetri", 0):
            return _flag("REFUND_MISMATCH", f"rail returned {returned}, of which refund {refunded}; "
                                            f"we asked to refund {record.get('refund_requested_tetri', 0)}")
        if (new == base.REFUNDED) != (refunded == captured) or (new == base.SUCCEEDED and refunded)                 or (new == base.PARTIALLY_REFUNDED and not refunded):
            return _flag("REFUND_MISMATCH", f"rail status {receipt.raw_status!r} does not fit refund {refunded} of {captured}")

    # 5. the order
    if new == base.SUCCEEDED and old != base.SUCCEEDED and order_paid_by_other:
        return _flag("ORDER_ALREADY_PAID", "another payment already paid this order")

    out = {"verdict": "apply", "status": new, "captured_tetri": captured if captured is not None else record.get("captured_tetri", 0),
           "refunded_tetri": refunded}
    if new == old and out["captured_tetri"] == record.get("captured_tetri", 0) and refunded == record.get("refunded_tetri", 0):
        return {"verdict": "noop"}
    return out

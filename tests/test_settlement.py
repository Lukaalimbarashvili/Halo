"""Settlement is plain code: a receipt from the rail either fits our record or it is flagged.
These pin the money rules: nothing becomes "paid" on a wrong amount, a wrong order or an unknown status."""
import pytest

from common.money import from_tetri, read_tetri, to_tetri
from mtsveli.rails import base
from mtsveli.settlement import judge


def record(**over) -> dict:
    return {"payId": "tpay_1", "order_id": "O-1", "status": base.PENDING, "currency": "GEL", "amount_tetri": 32500,
            "capture_tetri": 32500, "captured_tetri": 0, "refunded_tetri": 0, "refund_requested_tetri": 0, **over}


def receipt(status, **over) -> base.RailPayment:
    kw = {"rail": "tbc", "rail_ref": "tpay_1", "status": status, "raw_status": status, "amount_tetri": 32500,
          "captured_tetri": 0, "returned_tetri": 0, "currency": "GEL", "reference": "O-1"}
    return base.RailPayment(**{**kw, **over})


def paid(**over) -> base.RailPayment:
    return receipt(base.SUCCEEDED, **{"captured_tetri": 32500, **over})


# ------------------------------------------------------------- the happy moves ---

def test_plain_payment_succeeds():
    assert judge(record(), paid()) == {"verdict": "apply", "status": base.SUCCEEDED, "captured_tetri": 32500, "refunded_tetri": 0}


def test_hold_then_capture_then_same_receipt_again_is_a_noop():
    assert judge(record(), receipt(base.AUTHORIZED))["status"] == base.AUTHORIZED
    held = record(status=base.AUTHORIZED)
    assert judge(held, receipt(base.PENDING)) == {"verdict": "noop"}            # completion still processing
    assert judge(held, paid())["status"] == base.SUCCEEDED
    done = record(status=base.SUCCEEDED, captured_tetri=32500)
    assert judge(done, paid()) == {"verdict": "noop"}                           # safe to call any number of times


def test_released_hold_becomes_cancelled_not_refunded():
    v = judge(record(status=base.AUTHORIZED), receipt(base.REFUNDED, returned_tetri=32500))
    assert v["status"] == base.CANCELLED and v["captured_tetri"] == 0 and v["refunded_tetri"] == 0


def test_partial_capture_counts_the_rest_as_released_not_refunded():
    held = record(status=base.AUTHORIZED, capture_tetri=3500)
    v = judge(held, receipt(base.SUCCEEDED, captured_tetri=3500, returned_tetri=29000))
    assert v == {"verdict": "apply", "status": base.SUCCEEDED, "captured_tetri": 3500, "refunded_tetri": 0}


def test_refunds_we_asked_for():
    done = record(status=base.SUCCEEDED, captured_tetri=32500, refund_requested_tetri=10000)
    assert judge(done, receipt(base.PENDING)) == {"verdict": "noop"}            # refund still processing
    v = judge(done, receipt(base.PARTIALLY_REFUNDED, captured_tetri=32500, returned_tetri=10000))
    assert (v["status"], v["refunded_tetri"]) == (base.PARTIALLY_REFUNDED, 10000)
    rest = record(status=base.PARTIALLY_REFUNDED, captured_tetri=32500, refunded_tetri=10000, refund_requested_tetri=32500)
    v = judge(rest, receipt(base.REFUNDED, captured_tetri=32500, returned_tetri=32500))
    assert (v["status"], v["refunded_tetri"]) == (base.REFUNDED, 32500)


def test_decline_and_expiry_move_no_money():
    assert judge(record(), receipt(base.FAILED, amount_tetri=None))["status"] == base.FAILED
    assert judge(record(), receipt(base.EXPIRED))["status"] == base.EXPIRED


# ---------------------------------------------------------------- the refusals ---

@pytest.mark.parametrize("bad, code", [
    (dict(rail_ref="tpay_OTHER"), "IDENTITY_MISMATCH"),
    (dict(reference="O-2"), "IDENTITY_MISMATCH"),                 # the rail's payment is for another order
    (dict(amount_tetri=32400), "AMOUNT_MISMATCH"),
    (dict(amount_tetri=None), "AMOUNT_MISMATCH"),                 # "could not read it" is a mismatch, not a pass
    (dict(currency="USD"), "CURRENCY_MISMATCH"),
    (dict(captured_tetri=100), "CAPTURE_MISMATCH"),               # says paid, but for 1 GEL
    (dict(captured_tetri=None), "CAPTURE_MISMATCH"),
])
def test_a_success_that_does_not_fit_is_flagged(bad, code):
    v = judge(record(), paid(**bad))
    assert v["verdict"] == "flag" and v["code"] == code


def test_unknown_status_is_flagged_never_mapped():
    v = judge(record(), receipt(base.UNKNOWN, raw_status="PartiallyCaptured"))
    assert v["verdict"] == "flag" and v["code"] == "UNKNOWN_STATUS"


def test_a_finished_payment_cannot_come_back():
    for old in (base.FAILED, base.CANCELLED, base.EXPIRED, base.REFUNDED):
        v = judge(record(status=old), paid())
        assert v["verdict"] == "flag" and v["code"] == "TERMINAL_CONTRADICTION"
    assert judge(record(status=base.FAILED), receipt(base.FAILED)) == {"verdict": "noop"}
    v = judge(record(status=base.SUCCEEDED, captured_tetri=32500), receipt(base.FAILED))
    assert v["code"] == "TERMINAL_CONTRADICTION"


def test_a_refund_nobody_asked_for_is_flagged():
    done = record(status=base.SUCCEEDED, captured_tetri=32500)                  # refund_requested_tetri = 0
    v = judge(done, receipt(base.PARTIALLY_REFUNDED, captured_tetri=32500, returned_tetri=5000))
    assert v["verdict"] == "flag" and v["code"] == "REFUND_MISMATCH"
    asked = record(status=base.SUCCEEDED, captured_tetri=32500, refund_requested_tetri=5000)
    v = judge(asked, receipt(base.PARTIALLY_REFUNDED, captured_tetri=32500, returned_tetri=9000))
    assert v["code"] == "REFUND_MISMATCH"                                       # more than we asked


def test_second_payment_for_a_paid_order_is_flagged():
    v = judge(record(), paid(), order_paid_by_other=True)
    assert v["verdict"] == "flag" and v["code"] == "ORDER_ALREADY_PAID"


# ----------------------------------------------------------------------- money ---

def test_money_is_integer_tetri():
    assert to_tetri(229) == 22900 and to_tetri(229.0) == 22900 and to_tetri("19.99") == 1999
    assert to_tetri(0.1 + 0.2) == 30                              # float noise is rounded when WE make the amount
    assert from_tetri(22905) == 229.05
    for junk in (None, True, "abc", float("nan"), float("inf"), ""):
        with pytest.raises(ValueError):
            to_tetri(junk)


def test_receipt_amounts_are_read_strictly():
    assert read_tetri(325.0) == 32500 and read_tetri("325.50") == 32550
    assert read_tetri(325.004) is None                            # a rail amount with sub-tetri precision is not trusted
    assert read_tetri("n/a") is None and read_tetri(None) is None

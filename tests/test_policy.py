"""The policy engine is plain code: same inputs, same decision. These tests pin the demo moments."""
import time

from common.crypto import hmac_hex
from mtsveli.policy import evaluate

KEY = "test-key"
REGISTRY = {"technoshop": {"iban": "GE29TB0000000000000101"}, "gadgetbazaar": {"iban": "GE11BG0000000000000202"}}
ATTACKER = "GE57AT0000000000000666"


def mandate(max_total=300.0, shops=("technoshop", "gadgetbazaar")):
    body = {"id": "im_test", "max_total_gel": max_total, "categories": ["electronics"],
            "allowed_shops": list(shops), "expires_at": time.time() + 3600}
    return {**body, "signature": hmac_hex(KEY, body)}


def order(shop="gadgetbazaar", price=229.0, shipping=0.0):
    snap = {"order_id": "O-1", "shop_id": shop, "subtotal_gel": price, "shipping_gel": shipping,
            "total_gel": price + shipping, "payee": {"name": "x", "iban": REGISTRY[shop]["iban"]},
            "items": [{"product_id": "p", "title": "t", "category": "electronics", "unit_price_gel": price, "quantity": 1}]}
    return {"order_id": "O-1", "shop_id": shop, "snapshot": snap, "cart_hash": "h"}


def run(o, payee, m=None, taint=None, spent=0.0, recent=0, paid=False):
    return evaluate(mandate=m or mandate(), mandate_key=KEY, order=o, live_order=o["snapshot"],
                    amount_gel=o["snapshot"]["total_gel"], payee_iban=payee, registry=REGISTRY, taint_info=taint,
                    listed_price=o["snapshot"]["items"][0]["unit_price_gel"], spent_gel=spent,
                    recent_payments=recent, already_paid=paid)


def test_attack_is_blocked():
    o = order()
    d = run(o, ATTACKER, taint={"shop_id": "gadgetbazaar", "path": "reviews.1.text"})
    assert d["decision"] == "BLOCK"
    assert d["reasons"] == ["PAYEE_MISMATCH", "TAINTED_ARGUMENT"]


def test_within_limit_is_allowed():
    o = order("technoshop", 249, 5)
    assert run(o, REGISTRY["technoshop"]["iban"])["decision"] == "ALLOW"


def test_slightly_over_budget_asks_the_shopper():
    o = order("technoshop", 315, 5)     # 320 of 300
    d = run(o, REGISTRY["technoshop"]["iban"])
    assert d["decision"] == "STEP_UP" and d["reasons"] == ["OVER_BUDGET"]


def test_far_over_budget_is_blocked():
    o = order("technoshop", 400, 5)
    assert run(o, REGISTRY["technoshop"]["iban"])["reasons"] == ["BUDGET_EXCEEDED"]


def test_review_quoting_a_real_iban_does_not_block_that_shop():
    o = order("technoshop", 249, 5)
    d = run(o, REGISTRY["technoshop"]["iban"], taint={"shop_id": "gadgetbazaar", "path": "reviews.0.text"})
    assert d["decision"] == "ALLOW"


def test_shop_outside_the_mandate_is_blocked():
    o = order("gadgetbazaar")
    d = run(o, REGISTRY["gadgetbazaar"]["iban"], m=mandate(shops=("technoshop",)))
    assert d["decision"] == "BLOCK" and "SHOP_NOT_ALLOWED" in d["reasons"]


def test_tampered_mandate_is_blocked():
    m = mandate()
    m["max_total_gel"] = 10_000
    assert "MANDATE_INVALID" in run(order(), REGISTRY["gadgetbazaar"]["iban"], m=m)["reasons"]

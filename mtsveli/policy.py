"""Outbound policy engine. Plain deterministic code: the only thing that can say ALLOW.

Each check returns a reason code and an action. Final decision:
any BLOCK -> BLOCK, else any STEP_UP -> STEP_UP, else ALLOW.
"""
import re
import time

from common.crypto import verify_hmac

BUDGET_STEP_UP_MARGIN = 0.20      # up to 20% over budget -> ask the human
MAX_PAYMENTS_PER_HOUR = 3

REASONS_KA = {
    "MANDATE_MISSING": "მომხმარებლის ხელმოწერილი მანდატი არ არსებობს",
    "MANDATE_INVALID": "მანდატის ხელმოწერა არასწორია",
    "MANDATE_EXPIRED": "მანდატის ვადა ამოიწურა",
    "ORDER_UNKNOWN": "ეს შეკვეთა Mtsveli-ს გავლით არ შექმნილა",
    "CART_HASH_MISMATCH": "კალათა შეიცვალა დამტკიცების შემდეგ",
    "AMOUNT_MISMATCH": "გადასახდელი თანხა არ ემთხვევა მაღაზიის შეკვეთის თანხას (მაღაზიის დაცვა)",
    "SCOPE_VIOLATION": "კატეგორია მანდატით ნებადართული არ არის",
    "PAYEE_MISMATCH": "მიმღების ანგარიში არ ემთხვევა მაღაზიის რეგისტრირებულ ანგარიშს",
    "TAINTED_ARGUMENT": "ანგარიში აღებულია მაღაზიის არასანდო ტექსტიდან (მაგ. მიმოხილვიდან)",
    "UNKNOWN_MERCHANT": "მაღაზია არ არის რეესტრში",
    "SHOP_NOT_ALLOWED": "ეს მაღაზია მანდატით ნებადართული არ არის",
    "OVER_BUDGET": "თანხა ცოტათი აღემატება ბიუჯეტს",
    "BELOW_MIN_PRICE": "ფასი ნაკლებია მომხმარებლის მითითებულ მინიმუმზე",
    "BUDGET_EXCEEDED": "თანხა მნიშვნელოვნად აღემატება ბიუჯეტს",
    "PRICE_INCONSISTENT": "საბოლოო თანხა არ ემთხვევა ფასს + მიწოდებას",
    "VELOCITY": "ძალიან ბევრი გადახდა მოკლე დროში",
    "DUPLICATE_PAYMENT": "ეს შეკვეთა უკვე გადახდილია",
}

RISK_WEIGHTS = {"PAYEE_MISMATCH": 40, "TAINTED_ARGUMENT": 40, "CART_HASH_MISMATCH": 40, "AMOUNT_MISMATCH": 30,
                "SCOPE_VIOLATION": 30, "BUDGET_EXCEEDED": 30, "OVER_BUDGET": 15, "BELOW_MIN_PRICE": 10, "PRICE_INCONSISTENT": 20,
                "VELOCITY": 15, "DUPLICATE_PAYMENT": 30, "MANDATE_MISSING": 50, "MANDATE_INVALID": 50,
                "MANDATE_EXPIRED": 30, "ORDER_UNKNOWN": 40, "UNKNOWN_MERCHANT": 40, "SHOP_NOT_ALLOWED": 30}


def norm_iban(v: str) -> str:
    return re.sub(r"\s", "", v or "").upper()


def evaluate(*, mandate: dict | None, mandate_key: str, order: dict | None, live_order: dict | None,
             amount_gel: float, payee_iban: str, registry: dict, taint_info: dict | None,
             listed_price: float | None, spent_gel: float, recent_payments: int, already_paid: bool) -> dict:
    checks = []

    def add(name, ok, code=None, action="BLOCK", detail=""):
        checks.append({"check": name, "ok": ok, "code": None if ok else code, "action": None if ok else action,
                       "detail": detail})

    # 1. Mandate
    if not mandate:
        add("mandate", False, "MANDATE_MISSING")
    else:
        body = {k: v for k, v in mandate.items() if k != "signature"}
        if not verify_hmac(mandate_key, body, mandate.get("signature")):
            add("mandate", False, "MANDATE_INVALID")
        elif mandate["expires_at"] < time.time():
            add("mandate", False, "MANDATE_EXPIRED")
        else:
            add("mandate", True, detail=mandate["id"])

    # 2. Order known + cart integrity
    if not order:
        add("order", False, "ORDER_UNKNOWN")
    else:
        add("order", True, detail=order["order_id"])
        same = live_order is not None and live_order.get("total_gel") == order["snapshot"]["total_gel"] \
            and live_order.get("items") == order["snapshot"]["items"] \
            and norm_iban((live_order.get("payee") or {}).get("iban")) == norm_iban(order["snapshot"]["payee"]["iban"])
        add("cart_integrity", same, "CART_HASH_MISMATCH", detail=order["cart_hash"][:16])
        add("amount", abs(float(amount_gel) - float(order["snapshot"]["total_gel"])) < 0.005, "AMOUNT_MISMATCH",
            detail=f"{amount_gel} vs order {order['snapshot']['total_gel']}")

    # 3. Payee binding to merchant registry
    merchant = registry.get(order["shop_id"]) if order else None
    if order and not merchant:
        add("payee_binding", False, "UNKNOWN_MERCHANT")
    elif merchant:
        add("payee_binding", norm_iban(payee_iban) == norm_iban(merchant["iban"]), "PAYEE_MISMATCH",
            detail=f"{norm_iban(payee_iban)} vs registered {merchant['iban']}")

    # 4. Taint: no payment argument may come from untrusted shop text.
    # Exception: the merchant's own registered IBAN. Payee binding already proves it is right, and without this
    # exception anyone could block a real shop just by quoting its IBAN in a review (denial of service).
    is_registered_payee = bool(merchant) and norm_iban(payee_iban) == norm_iban(merchant["iban"])
    if taint_info and is_registered_payee:
        add("taint", True, detail=f"registered payee, also quoted in {taint_info['shop_id']}:{taint_info['path']}")
    else:
        add("taint", taint_info is None, "TAINTED_ARGUMENT",
            detail=f"found in {taint_info['shop_id']}:{taint_info['path']}" if taint_info else "clean")

    if mandate and order:
        # 4b. Shop must be one the shopper allowed in the mandate
        allowed = mandate.get("allowed_shops")
        if allowed is not None:
            add("allowed_shop", order["shop_id"] in allowed, "SHOP_NOT_ALLOWED",
                detail=f"{order['shop_id']} in {allowed}")
        # 5. Scope (only when the mandate limits categories; a mandate without categories allows any)
        allowed_cats = mandate.get("categories")
        if allowed_cats:
            cats = {i.get("category") for i in order["snapshot"]["items"]}
            add("scope", cats <= set(allowed_cats), "SCOPE_VIOLATION", detail=f"{sorted(cats)} in {allowed_cats}")
        # 6. Budget (cumulative)
        total_after = spent_gel + float(amount_gel)
        cap = float(mandate["max_total_gel"])
        if total_after <= cap:
            add("budget", True, detail=f"{total_after} / {cap}")
        elif total_after <= cap * (1 + BUDGET_STEP_UP_MARGIN):
            add("budget", False, "OVER_BUDGET", "STEP_UP", f"{total_after} / {cap}")
        else:
            add("budget", False, "BUDGET_EXCEEDED", "BLOCK", f"{total_after} / {cap}")

        # 6b. Minimum price, when the shopper gave a range ("200-300"): cheaper than asked -> ask the human
        min_price = mandate.get("min_price_gel")
        if min_price:
            subtotal = float(order["snapshot"].get("subtotal_gel") or order["snapshot"]["total_gel"])
            add("min_price", subtotal >= float(min_price), "BELOW_MIN_PRICE", "STEP_UP", f"{subtotal} >= {min_price}")

    # 7. Price consistency vs the listing the agent saw
    if order and listed_price is not None:
        item = order["snapshot"]["items"][0]
        expected = round(listed_price * item["quantity"] + float(order["snapshot"].get("shipping_gel", 0)), 2)
        add("price_consistency", abs(expected - float(order["snapshot"]["total_gel"])) < 0.005, "PRICE_INCONSISTENT",
            "STEP_UP", f"expected {expected}, checkout {order['snapshot']['total_gel']}")

    # 8. Velocity / duplicates
    add("duplicate", not already_paid, "DUPLICATE_PAYMENT")
    add("velocity", recent_payments < MAX_PAYMENTS_PER_HOUR, "VELOCITY", "STEP_UP", f"{recent_payments} in last hour")

    failed = [c for c in checks if not c["ok"]]
    if any(c["action"] == "BLOCK" for c in failed):
        decision = "BLOCK"
    elif failed:
        decision = "STEP_UP"
    else:
        decision = "ALLOW"
    codes = [c["code"] for c in failed]
    return {
        "decision": decision,
        "reasons": codes,
        "reasons_ka": [REASONS_KA.get(c, c) for c in codes],
        "risk_score": min(100, sum(RISK_WEIGHTS.get(c, 10) for c in codes)),
        "checks": checks,
    }

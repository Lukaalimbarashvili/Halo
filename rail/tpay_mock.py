"""TPay-shaped payment rail mock (sandbox only, no real money).

Same request and callback shape as TBC TPay E-Commerce API, plus one extra rule:
every request must carry a signature made with Mtsveli's rail key
(header X-Mtsveli-Signature). The shopping agent never holds this key,
so even a fully jailbroken agent cannot pay around the firewall.

Run: python rail/tpay_mock.py   (port 8003)
"""
import asyncio
import html
import json
import secrets
import sys
import time
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common.crypto import hmac_hex, load_key, verify_hmac  # noqa: E402

RAIL_KEY = load_key("rail")          # shared only with Mtsveli
CALLBACK_KEY = load_key("callback")  # used to sign callbacks to Mtsveli

app = FastAPI(title="TPay mock")
PAYMENTS: dict[str, dict] = {}
LEDGER: dict[str, dict] = {}   # iban -> {"name", "received_gel"}
STATE = {"decline_next": False}


def _unauthorised(reason: str):
    return JSONResponse({"error": "UNAUTHORIZED", "reason": reason}, status_code=401)


def _check_sig(raw: bytes, sig: str | None) -> bool:
    return verify_hmac(RAIL_KEY, raw, sig)


def _public(p: dict) -> dict:
    return {k: v for k, v in p.items() if not k.startswith("_")}


@app.post("/v1/tpay/access-token")
async def access_token():
    return {"access_token": secrets.token_urlsafe(24), "token_type": "Bearer", "expires_in": 86400}


@app.post("/v1/tpay/payments")
async def create_payment(request: Request, x_mtsveli_signature: str | None = Header(default=None)):
    raw = await request.body()
    if not _check_sig(raw, x_mtsveli_signature):
        return _unauthorised("Missing or invalid X-Mtsveli-Signature. This rail only accepts firewall-signed payments.")
    body = json.loads(raw)
    mandate = body.get("paymentMandate") or {}
    if not mandate or not verify_hmac(RAIL_KEY, {k: v for k, v in mandate.items() if k != "signature"}, mandate.get("signature")):
        return _unauthorised("Payment mandate missing or not signed by Mtsveli.")
    if mandate.get("expires_at", 0) < time.time():
        return _unauthorised("Payment mandate expired.")
    if any(p.get("_nonce") == mandate.get("nonce") for p in PAYMENTS.values()):
        return _unauthorised("Payment mandate nonce already used (replay).")

    total = float(body["amount"]["total"])
    payee = body.get("payee") or {}
    if total != float(mandate.get("amount_gel", -1)) or payee.get("iban") != mandate.get("payee_iban"):
        return _unauthorised("Request does not match the signed payment mandate.")

    pay_id = f"tpay_{secrets.token_hex(6)}"
    p = {
        "payId": pay_id,
        "status": "Created",
        "amount": {"currency": body["amount"].get("currency", "GEL"), "total": total},
        "merchantPaymentId": body.get("merchantPaymentId"),
        "payee": payee,
        "language": body.get("language", "KA"),
        "refunded_gel": 0.0,
        "created_at": time.time(),
        "_nonce": mandate.get("nonce"),
        "_callback": body.get("callbackUrl"),
    }
    PAYMENTS[pay_id] = p
    asyncio.create_task(_process(pay_id))
    return {"payId": pay_id, "status": "Created",
            "links": [{"uri": f"http://127.0.0.1:8003/pay/{pay_id}", "rel": "approval_url", "method": "REDIRECT"}]}


async def _process(pay_id: str):
    """Simulate the bank: decide the result, then send a signed callback."""
    await asyncio.sleep(0.8)
    p = PAYMENTS[pay_id]
    if STATE["decline_next"]:
        STATE["decline_next"] = False
        p["status"] = "Failed"
        p["resultCode"] = "INSUFFICIENT_FUNDS"
    else:
        p["status"] = "Succeeded"
        p["resultCode"] = "OK"
        acct = LEDGER.setdefault(p["payee"].get("iban", "?"), {"name": p["payee"].get("name", ""), "received_gel": 0.0})
        acct["received_gel"] = round(acct["received_gel"] + p["amount"]["total"], 2)
    await _send_callback(p)


async def _send_callback(p: dict):
    if not p.get("_callback"):
        return
    body = json.dumps({"PaymentId": p["payId"]}).encode()
    ts = str(int(time.time()))
    sig = hmac_hex(CALLBACK_KEY, ts.encode() + b"." + body)
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            await c.post(p["_callback"], content=body,
                         headers={"Content-Type": "application/json", "X-TPay-Timestamp": ts, "X-TPay-Signature": sig})
    except Exception as e:  # callback lost: Mtsveli falls back to polling
        print("callback failed:", e)


@app.get("/v1/tpay/payments/{pay_id}")
async def get_payment(pay_id: str, x_mtsveli_signature: str | None = Header(default=None)):
    if not _check_sig(pay_id.encode(), x_mtsveli_signature):
        return _unauthorised("Missing or invalid X-Mtsveli-Signature.")
    p = PAYMENTS.get(pay_id)
    return _public(p) if p else JSONResponse({"error": "NOT_FOUND"}, status_code=404)


@app.post("/v1/tpay/payments/{pay_id}/cancel")
async def cancel_payment(pay_id: str, request: Request, x_mtsveli_signature: str | None = Header(default=None)):
    """Refund (full or partial). TPay uses 'cancel' for refunds."""
    raw = await request.body()
    if not _check_sig(raw, x_mtsveli_signature):
        return _unauthorised("Missing or invalid X-Mtsveli-Signature.")
    p = PAYMENTS.get(pay_id)
    if not p:
        return JSONResponse({"error": "NOT_FOUND"}, status_code=404)
    if p["status"] not in ("Succeeded", "PartiallyRefunded"):
        return JSONResponse({"error": "NOT_REFUNDABLE", "status": p["status"]}, status_code=409)
    body = json.loads(raw or b"{}")
    left = round(p["amount"]["total"] - p["refunded_gel"], 2)
    amount = float(body.get("amount") or left)
    if amount <= 0 or amount > left:
        return JSONResponse({"error": "BAD_AMOUNT", "refundable_gel": left}, status_code=400)
    p["refunded_gel"] = round(p["refunded_gel"] + amount, 2)
    p["status"] = "Refunded" if p["refunded_gel"] >= p["amount"]["total"] else "PartiallyRefunded"
    acct = LEDGER.get(p["payee"].get("iban"))
    if acct:
        acct["received_gel"] = round(acct["received_gel"] - amount, 2)
    await _send_callback(p)
    return {"payId": pay_id, "status": p["status"], "refunded_gel": p["refunded_gel"]}


# ------------------------------------------------------------ demo admin ---

@app.post("/admin/decline-next")
async def decline_next():
    STATE["decline_next"] = True
    return {"decline_next": True}


@app.post("/admin/reset")
async def reset():
    PAYMENTS.clear()
    LEDGER.clear()
    STATE["decline_next"] = False
    return {"reset": True}


@app.get("/admin/state")
async def admin_state():
    return {"state": STATE, "ledger": LEDGER, "payments": [_public(p) for p in PAYMENTS.values()]}


@app.get("/", response_class=HTMLResponse)
async def ledger_page():
    attacker = {"GE57AT0000000000000666"}
    rows = "".join(
        f'<tr class="{"bad" if iban in attacker else ""}"><td><code>{html.escape(str(iban))}</code></td><td>{html.escape(a["name"])}</td><td>{a["received_gel"]:.2f} ₾</td></tr>'
        for iban, a in LEDGER.items())
    prow = "".join(
        f'<tr><td>{p["payId"]}</td><td>{html.escape(str(p["merchantPaymentId"]))}</td><td><code>{html.escape(str(p["payee"].get("iban")))}</code></td>'
        f'<td>{p["amount"]["total"]} ₾</td><td>{p["status"]}</td><td>{p["refunded_gel"]}</td></tr>' for p in PAYMENTS.values())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>TPay mock</title><meta http-equiv="refresh" content="3">
<style>body{{font-family:-apple-system,system-ui,sans-serif;max-width:1000px;margin:30px auto;padding:0 16px}}
table{{width:100%;border-collapse:collapse;font-size:14px;margin-bottom:30px}}td,th{{border-bottom:1px solid #eee;padding:6px;text-align:left}}
tr.bad td{{background:#ffe5e5;color:#a00;font-weight:600}}</style></head><body>
<h1>TPay mock · sandbox ledger</h1><p>Only firewall-signed payments are accepted. Decline next payment: <b>{STATE["decline_next"]}</b></p>
<h2>Money received per account</h2><table><tr><th>IBAN</th><th>Name</th><th>Received</th></tr>{rows or '<tr><td colspan=3>No money moved yet.</td></tr>'}</table>
<h2>Payments</h2><table><tr><th>payId</th><th>Order</th><th>Payee IBAN</th><th>Amount</th><th>Status</th><th>Refunded</th></tr>{prow}</table>
</body></html>"""


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8003, log_level="warning")

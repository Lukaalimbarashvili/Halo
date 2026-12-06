"""MOCK of TBC TPay (E-Commerce API). Sandbox only, no real money.

Same endpoints, fields, statuses and callback as the real API, so mtsveli/rails/tbc.py runs unchanged
against it:

    POST /v1/tpay/access-token                  apikey header + client_id / client_secret (form)
    POST /v1/tpay/payments                      create ("preAuth": true reserves the amount)
    GET  /v1/tpay/payments/{payId}
    POST /v1/tpay/payments/{payId}/completion   capture a pre-authorisation, fully or in part
    POST /v1/tpay/payments/{payId}/cancel       release a hold, or refund after capture

Statuses: Created, Processing, WaitingConfirm, PaymentCompletionProcessing, CancelPaymentProcessing,
Succeeded, Failed, Returned, PartialReturned.

Simulated payer: in real TPay the customer opens approval_url and pays by card. Here a simulated
payer "pays" about a second after the payment is created. POST /admin/decline-next makes the next
one fail.

Mock-only extensions (NOT part of the TBC API):
- every request must also carry X-Mtsveli-Signature, made with Mtsveli's rail key, and a create must
  carry Mtsveli's signed Payment mandate. The shopping agent never holds that key, so even a fully
  jailbroken agent cannot pay around the firewall. Against the real API the OAuth credentials play
  this role.
- a create names the payee (IBAN). Real TPay pays the merchant that owns the API credentials; the
  mock keeps a ledger per IBAN so the demo can show who received the money.
- callbacks are signed (X-TPay-Signature over "<timestamp>.<body>"). Real TBC callbacks carry only
  the PaymentId; either way Mtsveli asks GET /payments/{payId} before it believes anything.

ASSUMPTION (not in the TBC docs): a full /cancel of a pre-authorisation releases the hold and ends in
"Returned". The docs only say that part of a pre-authorisation cannot be cancelled.

Run: python rail/tpay_mock.py   (port 8003)
"""
import asyncio
import html
import json
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common.crypto import hmac_hex, load_key, verify_hmac  # noqa: E402
from common.money import from_tetri, read_tetri  # noqa: E402
from mtsveli.rails.tbc import MOCK_API_KEY, MOCK_BASE_URL, MOCK_CLIENT_ID, MOCK_CLIENT_SECRET  # noqa: E402

RAIL_KEY = load_key("rail")          # shared only with Mtsveli
CALLBACK_KEY = load_key("callback")  # used to sign callbacks to Mtsveli

app = FastAPI(title="TPay mock")
PAYMENTS: dict[str, dict] = {}
LEDGER: dict[str, dict] = {}         # iban -> {"name", "received", "held"} (tetri)
TOKENS: dict[str, float] = {}        # access token -> expiry
STATE = {"decline_next": False}
TIMING = {"pay_s": 0.8, "step_s": 0.3}   # the tests shorten these
CURRENCIES = ("GEL", "USD", "EUR")
TOKEN_TTL_S = 86400


def problem(status: int, title: str, detail: str) -> JSONResponse:
    return JSONResponse({"type": "about:blank", "title": title, "status": status, "detail": detail,
                         "systemCode": "MOCK"}, status_code=status, media_type="application/problem+json")


def _auth(request: Request, signed: bytes) -> JSONResponse | None:
    """TBC's own checks (apikey + bearer token), then the mock-only firewall signature."""
    if request.headers.get("apikey") != MOCK_API_KEY:
        return problem(401, "Unauthorized", "apikey header is missing or invalid")
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    if TOKENS.get(token, 0) < time.time():
        return problem(401, "Unauthorized", "invalid or expired access token")
    if not verify_hmac(RAIL_KEY, signed, request.headers.get("x-mtsveli-signature")):
        return problem(401, "Unauthorized", "Missing or invalid X-Mtsveli-Signature. This rail only accepts firewall-signed requests.")
    return None


def _view(p: dict) -> dict:
    return {
        "payId": p["payId"], "status": p["status"], "currency": p["currency"], "amount": from_tetri(p["amount"]),
        "confirmedAmount": from_tetri(p["confirmed"]), "returnedAmount": from_tetri(p["released"] + p["refunded"]),
        "links": [{"uri": f"{MOCK_BASE_URL}/checkout/{p['payId']}", "method": "REDIRECT", "rel": "approval_url"},
                  {"uri": f"{MOCK_BASE_URL}/v1/tpay/payments/{p['payId']}", "method": "GET", "rel": "self"}],
        "transactionId": p["transactionId"], "preAuth": p["preAuth"], "paymentMethod": 5,
        "merchantPaymentId": p["merchantPaymentId"], "resultCode": p.get("resultCode"),
        "httpStatusCode": 200, "developerMessage": None, "userMessage": None,
        "payee": p["payee"],                                    # mock-only
    }


def _acct(p: dict) -> dict:
    return LEDGER.setdefault(p["payee"].get("iban", "?"), {"name": p["payee"].get("name", ""), "received": 0, "held": 0})


async def _send_callback(p: dict):
    if not p.get("_callback"):
        return
    body = json.dumps({"PaymentId": p["payId"]}).encode()   # like TBC: only the id; the receiver must GET the status
    ts = str(int(time.time()))
    sig = hmac_hex(CALLBACK_KEY, ts.encode() + b"." + body)
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            await c.post(p["_callback"], content=body,
                         headers={"Content-Type": "application/json", "X-TPay-Timestamp": ts, "X-TPay-Signature": sig})
    except Exception as e:  # callback lost: Mtsveli falls back to asking the rail
        print("callback failed:", e)


def _later(p: dict, delay: float, change):
    async def run():
        await asyncio.sleep(delay)
        change(p)
        await _send_callback(p)
    p["_task"] = asyncio.create_task(run())


# ----------------------------------------------------------------- API ---

@app.post("/v1/tpay/access-token")
async def access_token(request: Request):
    if request.headers.get("apikey") != MOCK_API_KEY:
        return problem(401, "Unauthorized", "apikey header is missing or invalid")
    form = {k: v[0] for k, v in parse_qs((await request.body()).decode(errors="replace")).items()}
    if form.get("client_id") != MOCK_CLIENT_ID or form.get("client_secret") != MOCK_CLIENT_SECRET:
        return problem(401, "Unauthorized", "client_id or client_secret is invalid")
    token = secrets.token_urlsafe(24)
    TOKENS[token] = time.time() + TOKEN_TTL_S
    return {"access_token": token, "token_type": "Bearer", "expires_in": TOKEN_TTL_S}


@app.post("/v1/tpay/payments")
async def create_payment(request: Request):
    raw = await request.body()
    if (denied := _auth(request, raw)):
        return denied
    try:
        body = json.loads(raw)
    except ValueError:
        return problem(400, "Bad Request", "body is not JSON")
    amount = body.get("amount") or {}
    if amount.get("currency") not in CURRENCIES:
        return problem(400, "Bad Request", "amount.currency is required (GEL, USD, EUR)")
    total = read_tetri(amount.get("total"))
    if total is None or total <= 0:
        return problem(400, "Bad Request", "amount.total must be a positive amount with at most two decimals")
    if not body.get("returnurl"):
        return problem(400, "Bad Request", "returnurl is required")
    if len(body.get("description") or "") > 30:
        return problem(400, "Bad Request", "description max length is 30")

    # Mock-only: the firewall's signed Payment mandate must match the request.
    mandate = body.get("paymentMandate") or {}
    if not mandate or not verify_hmac(RAIL_KEY, {k: v for k, v in mandate.items() if k != "signature"}, mandate.get("signature")):
        return problem(401, "Unauthorized", "Payment mandate missing or not signed by Mtsveli.")
    if mandate.get("expires_at", 0) < time.time():
        return problem(401, "Unauthorized", "Payment mandate expired.")
    if any(p["_nonce"] == mandate.get("nonce") for p in PAYMENTS.values()):
        return problem(401, "Unauthorized", "Payment mandate nonce already used (replay).")
    payee = body.get("payee") or {}
    if total != read_tetri(mandate.get("amount_gel")) or payee.get("iban") != mandate.get("payee_iban") \
            or bool(body.get("preAuth")) != bool(mandate.get("pre_auth")):
        return problem(401, "Unauthorized", "Request does not match the signed payment mandate.")

    p = {
        "payId": f"tpay_{secrets.token_hex(6)}", "status": "Created", "currency": amount["currency"],
        "amount": total, "confirmed": 0, "released": 0, "refunded": 0, "preAuth": bool(body.get("preAuth")),
        "merchantPaymentId": body.get("merchantPaymentId"), "transactionId": secrets.token_hex(8),
        "payee": payee, "created_at": time.time(), "_nonce": mandate.get("nonce"), "_callback": body.get("callbackUrl"),
    }
    PAYMENTS[p["payId"]] = p
    decline, STATE["decline_next"] = STATE["decline_next"], False

    def settle(x: dict):   # the simulated payer finishes the checkout page
        if decline:
            x["status"], x["resultCode"] = "Failed", "decline_not_sufficient_funds"
        elif x["preAuth"]:
            x["status"], x["resultCode"] = "WaitingConfirm", "approved"
            _acct(x)["held"] += x["amount"]
        else:
            x["status"], x["resultCode"], x["confirmed"] = "Succeeded", "approved", x["amount"]
            _acct(x)["received"] += x["amount"]

    _later(p, TIMING["pay_s"], settle)
    return _view(p)


@app.get("/v1/tpay/payments/{pay_id}")
async def get_payment(pay_id: str, request: Request):
    if (denied := _auth(request, pay_id.encode())):
        return denied
    p = PAYMENTS.get(pay_id)
    return _view(p) if p else problem(404, "Not Found", "payment not found")


@app.post("/v1/tpay/payments/{pay_id}/completion")
async def complete_payment(pay_id: str, request: Request):
    raw = await request.body()
    if (denied := _auth(request, raw)):
        return denied
    p = PAYMENTS.get(pay_id)
    if not p:
        return problem(404, "Not Found", "payment not found")
    if not p["preAuth"] or p["status"] != "WaitingConfirm":
        return problem(400, "Bad Request", f"payment is not awaiting confirmation (status {p['status']})")
    body = json.loads(raw or b"{}")
    amount = read_tetri(body["amount"]) if body.get("amount") is not None else p["amount"]
    if amount is None or amount <= 0 or amount > p["amount"]:
        return problem(400, "Bad Request", "amount should not exceed transaction amount")
    p["status"] = "PaymentCompletionProcessing"

    def done(x: dict):
        acct = _acct(x)
        acct["held"] -= x["amount"]
        acct["received"] += amount
        x["status"], x["confirmed"], x["released"] = "Succeeded", amount, x["amount"] - amount  # the rest goes back to the payer

    _later(p, TIMING["step_s"], done)
    return {"httpStatusCode": 200, "developerMessage": None, "userMessage": None}


@app.post("/v1/tpay/payments/{pay_id}/cancel")
async def cancel_payment(pay_id: str, request: Request):
    """Release a hold, or refund after capture. TPay uses 'cancel' for both."""
    raw = await request.body()
    if (denied := _auth(request, raw)):
        return denied
    p = PAYMENTS.get(pay_id)
    if not p:
        return problem(404, "Not Found", "payment not found")
    body = json.loads(raw or b"{}")
    requested = read_tetri(body["amount"]) if body.get("amount") is not None else None
    if body.get("amount") is not None and requested is None:
        return problem(400, "Bad Request", "amount is not a valid amount")

    if p["status"] == "WaitingConfirm":
        if requested is not None and requested < p["amount"]:
            return problem(400, "Bad Request", "partial amount can not be canceled before payment completion")
        p["status"] = "CancelPaymentProcessing"

        def released(x: dict):
            _acct(x)["held"] -= x["amount"]
            x["status"], x["released"] = "Returned", x["amount"]

        _later(p, TIMING["step_s"], released)
    elif p["status"] in ("Succeeded", "PartialReturned"):
        refundable = p["confirmed"] - p["refunded"]
        amount = requested if requested is not None else refundable
        if amount <= 0 or amount > refundable:
            return problem(400, "Bad Request", "amount should not exceed transaction amount")
        p["status"] = "CancelPaymentProcessing"

        def refunded(x: dict):
            _acct(x)["received"] -= amount
            x["refunded"] += amount
            x["status"] = "Returned" if x["refunded"] >= x["confirmed"] else "PartialReturned"

        _later(p, TIMING["step_s"], refunded)
    else:
        return problem(400, "Bad Request", f"payment cannot be cancelled in status {p['status']}")
    return {"httpStatusCode": 200, "developerMessage": None, "userMessage": None}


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


@app.get("/checkout/{pay_id}", response_class=HTMLResponse)
async def checkout(pay_id: str):
    p = PAYMENTS.get(pay_id)
    status = html.escape(p["status"]) if p else "unknown"
    return (f'<!doctype html><meta charset="utf-8"><title>TPay mock checkout</title>'
            f'<body style="font-family:sans-serif;padding:40px"><h2>TBC TPay · MOCK checkout</h2>'
            f'<p>Payment {html.escape(pay_id)}: <b>{status}</b></p>'
            f'<p>This is a local simulation, not a real bank page. The simulated payer pays by itself.</p>')


@app.get("/", response_class=HTMLResponse)
async def ledger_page():
    attacker = {"GE57AT0000000000000666"}
    rows = "".join(
        f'<tr class="{"bad" if iban in attacker else ""}"><td><code>{html.escape(str(iban))}</code></td><td>{html.escape(a["name"])}</td>'
        f'<td>{from_tetri(a["received"]):.2f} ₾</td><td>{from_tetri(a["held"]):.2f} ₾</td></tr>'
        for iban, a in LEDGER.items())
    prow = "".join(
        f'<tr><td>{p["payId"]}</td><td>{html.escape(str(p["merchantPaymentId"]))}</td><td><code>{html.escape(str(p["payee"].get("iban")))}</code></td>'
        f'<td>{from_tetri(p["amount"]):.2f} ₾</td><td>{"preAuth" if p["preAuth"] else "pay"}</td><td>{p["status"]}</td>'
        f'<td>{from_tetri(p["confirmed"]):.2f}</td><td>{from_tetri(p["released"] + p["refunded"]):.2f}</td></tr>'
        for p in PAYMENTS.values())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>TPay mock</title><meta http-equiv="refresh" content="3">
<style>body{{font-family:-apple-system,system-ui,sans-serif;max-width:1000px;margin:30px auto;padding:0 16px}}
table{{width:100%;border-collapse:collapse;font-size:14px;margin-bottom:30px}}td,th{{border-bottom:1px solid #eee;padding:6px;text-align:left}}
tr.bad td{{background:#ffe5e5;color:#a00;font-weight:600}}</style></head><body>
<h1>TPay mock · sandbox ledger</h1><p>Only firewall-signed payments are accepted. Decline next payment: <b>{STATE["decline_next"]}</b></p>
<h2>Money per account</h2><table><tr><th>IBAN</th><th>Name</th><th>Received</th><th>Held (preAuth)</th></tr>{rows or '<tr><td colspan=4>No money moved yet.</td></tr>'}</table>
<h2>Payments</h2><table><tr><th>payId</th><th>Order</th><th>Payee IBAN</th><th>Amount</th><th>Type</th><th>Status</th><th>Confirmed</th><th>Returned</th></tr>{prow}</table>
</body></html>"""


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8003, log_level="warning")

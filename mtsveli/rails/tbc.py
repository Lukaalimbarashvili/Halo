"""TBC TPay (E-Commerce) rail, written against the real API shape:

    POST /v1/tpay/access-token                  OAuth: apikey header + client_id / client_secret (form)
    POST /v1/tpay/payments                      create; "preAuth": true reserves the amount (hold)
    GET  /v1/tpay/payments/{payId}              status: the only thing Mtsveli believes
    POST /v1/tpay/payments/{payId}/completion   capture a pre-authorisation (a smaller amount captures part)
    POST /v1/tpay/payments/{payId}/cancel       release a hold, or refund after capture (amount = partial refund)

TBC_MODE=mock     the same client talks to the local mock (rail/tpay_mock.py). No real money.
TBC_MODE=sandbox  the client talks to TBC itself with merchant credentials from the environment.

READ THIS BEFORE USING sandbox MODE. TBC documents no separate TPay sandbox host: the only service URL
is https://api.tbcbank.ge, and a new merchant tests there under a testing limit (100 GEL by default)
until the "real environment" is activated in the merchant dashboard. A card paid there is a REAL card.
So sandbox mode stays switched off unless TBC_REAL_API_OK=yes is also set, on purpose.

Credentials (never in code, only in the environment):
  apikey                     the developer-portal app's API key (developers.tbcbank.ge, E-commerce product)
  client_id / client_secret  from the merchant dashboard (ecom.tbcpayments.ge, Website Management > Details)
The developer-portal app "Secret" is not used by TPay.

Mock-only extensions (never sent to TBC): the request carries the payee and Mtsveli's signed Payment
mandate, plus an X-Mtsveli-Signature header. The mock refuses anything without them, so the demo can
show that only the firewall can move money and which account received it. Against the real API the
same guarantee comes from the OAuth credentials: only Mtsveli holds them, the agent never does.

NOT VERIFIED against TBC itself (that needs a merchant contract). Request and response shapes follow
TBC's public developer documentation (developers.tbcbank.ge, read 2026-12-06):
- a callback is {"PaymentId": "..."} with no signature; the receiver answers 200 and asks GET /payments
- /cancel answers 200 with no documented body, so no JSON is expected from it
- part of a pre-authorisation cannot be cancelled; /completion with a smaller amount returns the rest
- on the day of the transaction a partial cancel is allowed only once
- a pre-authorisation must be completed within 30 days; one transaction is at most 1500 GEL
- "Returned" after a full cancel of a pre-authorisation is NOT documented; it is the mock's assumption
"""
import json
import time

import httpx

from common.crypto import hmac_hex
from common.money import from_tetri, read_tetri
from mtsveli.rails import base
from mtsveli.rails.base import RailError, RailPayment

# Fixed values for the local mock. They are not secrets: the mock accepts only these.
MOCK_API_KEY = "mock-api-key"
MOCK_CLIENT_ID = "mock-client"
MOCK_CLIENT_SECRET = "mock-secret"
MOCK_BASE_URL = "http://127.0.0.1:8003"

MODES = ("mock", "sandbox")
MIN_TIMEOUT_S = 3.0          # a blank or zero setting must never mean "wait for ever"
DESCRIPTION_MAX = 30         # TBC limit
EXPIRATION_MINUTES = 12      # TBC: "Recommended value is max 12 minutes"
MAX_TRANSACTION_TETRI = 150_000   # TBC's standard e-commerce terms: 1500 GEL per transaction

_STATUS = {
    "Created": base.PENDING, "Processing": base.PENDING,
    "PaymentCompletionProcessing": base.PENDING, "CancelPaymentProcessing": base.PENDING,
    "WaitingConfirm": base.AUTHORIZED,
    "Succeeded": base.SUCCEEDED,
    "Failed": base.FAILED,
    "Expired": base.EXPIRED,
    "Returned": base.REFUNDED,           # the settlement turns this into CANCELLED when nothing was captured
    "PartialReturned": base.PARTIALLY_REFUNDED,
}


def normalize_status(raw: str | None) -> str:
    """TBC status -> normalised status. A status we have no word for is UNKNOWN, never guessed."""
    return _STATUS.get(raw or "", base.UNKNOWN)


class TBCRail:
    name = "tbc"
    supports_hold = True

    def __init__(self, *, mode: str = "mock", base_url: str | None = None, api_key: str | None = None,
                 client_id: str | None = None, client_secret: str | None = None,
                 callback_url: str = "", return_url: str = "", mtsveli_key: str | None = None,
                 timeout: float | None = 10.0, transport: httpx.AsyncBaseTransport | None = None,
                 real_api_ok: bool = False):
        self.mode = mode
        self.real_api_ok = real_api_ok
        if mode == "mock":
            self.base_url = (base_url or MOCK_BASE_URL).rstrip("/")
            self.api_key, self.client_id, self.client_secret = MOCK_API_KEY, MOCK_CLIENT_ID, MOCK_CLIENT_SECRET
        else:
            self.base_url = (base_url or "").rstrip("/")
            self.api_key, self.client_id, self.client_secret = api_key, client_id, client_secret
        self.callback_url = callback_url
        self.return_url = return_url
        self.mtsveli_key = mtsveli_key if mode == "mock" else None   # never used against TBC itself
        self.timeout = max(float(timeout or 0), MIN_TIMEOUT_S)
        self._transport = transport
        self._token: str | None = None
        self._token_exp = 0.0

    # ----------------------------------------------------------- plumbing ---

    def available(self) -> tuple[bool, str]:
        if self.mode not in MODES:
            return False, f"TBC_MODE must be one of {MODES}; got {self.mode!r}"
        if self.mode == "sandbox" and not self.real_api_ok:
            return False, "sandbox mode talks to TBC's real API (real cards, test limit); set TBC_REAL_API_OK=yes to allow it"
        missing = [n for n, v in (("TBC_BASE_URL", self.base_url), ("TBC_API_KEY", self.api_key),
                                  ("TBC_CLIENT_ID", self.client_id), ("TBC_CLIENT_SECRET", self.client_secret)) if not v]
        if missing:
            return False, "missing " + ", ".join(missing)
        return True, ""

    def info(self) -> dict:
        ok, reason = self.available()
        return {"name": self.name, "mode": self.mode, "base_url": self.base_url, "available": ok, "reason": reason,
                "simulated": self.mode == "mock", "currency": "GEL",
                "supports": {"hold": True, "partial_capture": True, "partial_cancel_before_capture": False, "refund": True}}

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout, transport=self._transport)

    def _need(self):
        ok, reason = self.available()
        if not ok:
            raise base.RailUnavailable(f"tbc rail is unavailable: {reason}")

    async def _access_token(self) -> str:
        if self._token and time.time() < self._token_exp:
            return self._token
        try:
            async with self._client() as c:
                r = await c.post("/v1/tpay/access-token", headers={"apikey": self.api_key},
                                 data={"client_id": self.client_id, "client_secret": self.client_secret})
        except httpx.HTTPError as e:
            raise RailError(f"access-token: {type(e).__name__}", code="RAIL_UNREACHABLE", sent=False) from e
        if r.status_code != 200:
            raise RailError(f"access-token failed: HTTP {r.status_code}", code="RAIL_AUTH_FAILED",
                            http_status=r.status_code, body=_json(r), sent=False)
        data = _json(r) or {}
        if not data.get("access_token"):
            raise RailError("access-token answer has no token", code="RAIL_AUTH_FAILED", sent=False)
        self._token = data["access_token"]
        try:
            ttl = float(data.get("expires_in") or 86400)
        except (TypeError, ValueError):
            ttl = 86400.0
        self._token_exp = time.time() + max(ttl - 60, 30)    # refresh a minute early
        return self._token

    async def _request(self, method: str, path: str, body: dict | None = None, *, sign: bytes | None = None,
                       expect_json: bool = True) -> dict:
        """One call, never repeated here. On a 401 the cached token is dropped so the NEXT call gets a
        new one; this call is not re-sent (a re-sent create is how one order becomes two payments)."""
        self._need()
        token = await self._access_token()
        raw = json.dumps(body, ensure_ascii=False).encode() if body is not None else None
        headers = {"apikey": self.api_key, "Authorization": f"Bearer {token}"}
        if raw is not None:
            headers["Content-Type"] = "application/json"
        if self.mtsveli_key:
            headers["X-Mtsveli-Signature"] = hmac_hex(self.mtsveli_key, raw if raw is not None else (sign or b""))
        try:
            async with self._client() as c:
                r = await c.request(method, path, content=raw, headers=headers)
        except (httpx.ConnectError, httpx.ConnectTimeout) as e:
            raise RailError(f"{method} {path}: {type(e).__name__}", code="RAIL_UNREACHABLE", sent=False) from e
        except httpx.HTTPError as e:
            raise RailError(f"{method} {path}: {type(e).__name__}", code="RAIL_NO_ANSWER", sent=True) from e
        data = _json(r)
        if r.status_code == 401:
            self._token = None
        if r.status_code >= 400:
            detail = (data or {}).get("detail") or (data or {}).get("userMessage") or ""
            raise RailError(f"{method} {path} failed: HTTP {r.status_code} {detail}".strip(), code="RAIL_REJECTED",
                            http_status=r.status_code, body=data, sent=True)
        if data is None:
            if not expect_json:
                return {}
            raise RailError(f"{method} {path}: answer is not JSON", code="RAIL_BAD_ANSWER", sent=True)
        return data

    def _receipt(self, d: dict) -> RailPayment:
        links = d.get("links") or []
        approval = next((ln.get("uri") for ln in links if isinstance(ln, dict) and ln.get("rel") == "approval_url"), None)
        return RailPayment(
            rail=self.name, rail_ref=str(d.get("payId") or ""), status=normalize_status(d.get("status")),
            raw_status=str(d.get("status")), amount_tetri=read_tetri(d.get("amount")),
            captured_tetri=read_tetri(d["confirmedAmount"]) if d.get("confirmedAmount") is not None else None,
            returned_tetri=read_tetri(d["returnedAmount"]) if d.get("returnedAmount") is not None else None,
            currency=d.get("currency"), reference=d.get("merchantPaymentId"), approval_url=approval,
            error=d.get("resultCode") if d.get("status") == "Failed" else None, raw=d)

    # ---------------------------------------------------------- interface ---

    async def _create(self, *, reference: str, amount_tetri: int, description: str, pre_auth: bool,
                      payee: dict | None, payment_mandate: dict | None) -> RailPayment:
        if not 0 < amount_tetri <= MAX_TRANSACTION_TETRI:
            raise RailError(f"amount is outside TBC's limit per transaction ({from_tetri(MAX_TRANSACTION_TETRI)} GEL)",
                            code="RAIL_REJECTED", sent=False)
        gel = from_tetri(amount_tetri)
        body = {
            "amount": {"currency": "GEL", "total": gel, "subtotal": gel, "tax": 0, "shipping": 0},
            "returnurl": self.return_url,
            "callbackUrl": self.callback_url,
            "preAuth": bool(pre_auth),
            "language": "KA",
            "merchantPaymentId": reference,
            "description": (description or "Mtsveli")[:DESCRIPTION_MAX],
            "expirationMinutes": EXPIRATION_MINUTES,
            "methods": [5],                 # 5 = card
        }
        if self.mode == "mock":             # mock-only extensions, see the module docstring
            body["payee"] = payee or {}
            body["paymentMandate"] = payment_mandate or {}
        d = await self._request("POST", "/v1/tpay/payments", body)
        rp = self._receipt(d)
        if not rp.rail_ref:
            raise RailError("create answer has no payId", code="RAIL_BAD_ANSWER", body=d, sent=True)
        if rp.amount_tetri is None:         # the create answer may omit the amount; the status call is the receipt
            rp.amount_tetri = amount_tetri
        if rp.reference is None:
            rp.reference = reference
        return rp

    async def pay(self, *, reference: str, amount_tetri: int, description: str = "", payee: dict | None = None,
                  payment_mandate: dict | None = None, **_) -> RailPayment:
        return await self._create(reference=reference, amount_tetri=amount_tetri, description=description,
                                  pre_auth=False, payee=payee, payment_mandate=payment_mandate)

    async def hold(self, *, reference: str, amount_tetri: int, description: str = "", payee: dict | None = None,
                   payment_mandate: dict | None = None, **_) -> RailPayment:
        return await self._create(reference=reference, amount_tetri=amount_tetri, description=description,
                                  pre_auth=True, payee=payee, payment_mandate=payment_mandate)

    async def status(self, rail_ref: str) -> RailPayment:
        return self._receipt(await self._request("GET", f"/v1/tpay/payments/{rail_ref}", sign=rail_ref.encode()))

    async def capture(self, rail_ref: str, amount_tetri: int) -> RailPayment:
        """Complete a pre-authorisation. A smaller amount captures part; TBC returns the rest to the payer."""
        await self._request("POST", f"/v1/tpay/payments/{rail_ref}/completion", {"amount": from_tetri(amount_tetri)},
                            expect_json=False)
        return await self.status(rail_ref)

    async def cancel(self, rail_ref: str) -> RailPayment:
        """Release a whole hold. TBC does not allow cancelling part of a pre-authorisation."""
        await self._request("POST", f"/v1/tpay/payments/{rail_ref}/cancel", {}, expect_json=False)
        return await self.status(rail_ref)

    async def refund(self, rail_ref: str, amount_tetri: int) -> RailPayment:
        """Refund (part of) a captured payment. TBC uses the same /cancel endpoint with an amount."""
        await self._request("POST", f"/v1/tpay/payments/{rail_ref}/cancel", {"amount": from_tetri(amount_tetri)},
                            expect_json=False)
        return await self.status(rail_ref)

    async def test_connection(self) -> dict:
        """Connectivity check: gets a fresh access token. Never returns or logs the token."""
        self._need()
        self._token = None
        await self._access_token()
        return {"ok": True, "mode": self.mode, "base_url": self.base_url}


def _json(r: httpx.Response) -> dict | None:
    try:
        data = r.json()
    except (json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None

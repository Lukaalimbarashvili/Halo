"""The TBC TPay client against the TPay mock, in one process (no ports, no network).

These pin the rail verbs the firewall relies on: OAuth token, pay, hold (preAuth), capture (completion),
release and refund (cancel), and that the mock refuses anything the firewall did not sign."""
import asyncio
import importlib
import secrets
import time

import httpx
import pytest

from common.crypto import hmac_hex
from mtsveli.rails import base
from mtsveli.rails.tbc import MOCK_API_KEY, TBCRail, normalize_status

mock = importlib.import_module("rail.tpay_mock")
IBAN = "GE29TB0000000000000101"


@pytest.fixture(autouse=True)
def fresh_mock():
    mock.PAYMENTS.clear()
    mock.LEDGER.clear()
    mock.TOKENS.clear()
    mock.STATE["decline_next"] = False
    mock.TIMING.update(pay_s=0.02, step_s=0.02)
    yield


def make_rail(**kw) -> TBCRail:
    return TBCRail(mode="mock", base_url="http://tpay.test", callback_url="", return_url="http://mtsveli.test/",
                   mtsveli_key=mock.RAIL_KEY, transport=httpx.ASGITransport(app=mock.app), **kw)


def mandate(amount_gel: float, pre_auth: bool = False, iban: str = IBAN, **over) -> dict:
    body = {"type": "PaymentMandate", "id": "pm_test", "nonce": secrets.token_hex(8), "order_id": "O-1",
            "amount_gel": amount_gel, "payee_iban": iban, "pre_auth": pre_auth, "expires_at": time.time() + 300, **over}
    return {**body, "signature": hmac_hex(mock.RAIL_KEY, body)}


async def until(rail: TBCRail, pay_id: str, wanted: str) -> base.RailPayment:
    for _ in range(100):
        r = await rail.status(pay_id)
        if r.status == wanted:
            return r
        await asyncio.sleep(0.01)
    raise AssertionError(f"payment never became {wanted}; last was {r.raw_status}")


def test_pay_succeeds_and_reports_money_in_tetri():
    async def go():
        rail = make_rail()
        created = await rail.pay(reference="O-1", amount_tetri=22900, payee={"iban": IBAN, "name": "TechnoShop"},
                                 payment_mandate=mandate(229.0))
        assert created.status == base.PENDING and created.raw_status == "Created"
        assert created.approval_url and created.reference == "O-1"
        done = await until(rail, created.rail_ref, base.SUCCEEDED)
        assert (done.amount_tetri, done.captured_tetri, done.returned_tetri, done.currency) == (22900, 22900, 0, "GEL")
        assert mock.LEDGER[IBAN]["received"] == 22900
    asyncio.run(go())


def test_hold_reserves_then_capture_takes_the_money():
    async def go():
        rail = make_rail()
        held = await rail.hold(reference="O-1", amount_tetri=32500, payee={"iban": IBAN, "name": "TechnoShop"},
                               payment_mandate=mandate(325.0, pre_auth=True))
        auth = await until(rail, held.rail_ref, base.AUTHORIZED)
        assert auth.raw_status == "WaitingConfirm" and auth.captured_tetri == 0
        assert mock.LEDGER[IBAN] == {"name": "TechnoShop", "received": 0, "held": 32500}   # reserved, not taken
        await rail.capture(held.rail_ref, 32500)
        done = await until(rail, held.rail_ref, base.SUCCEEDED)
        assert done.captured_tetri == 32500
        assert mock.LEDGER[IBAN]["received"] == 32500 and mock.LEDGER[IBAN]["held"] == 0
    asyncio.run(go())


def test_partial_capture_returns_the_rest():
    async def go():
        rail = make_rail()
        held = await rail.hold(reference="O-1", amount_tetri=22400, payee={"iban": IBAN}, payment_mandate=mandate(224.0, pre_auth=True))
        await until(rail, held.rail_ref, base.AUTHORIZED)
        await rail.capture(held.rail_ref, 3500)
        done = await until(rail, held.rail_ref, base.SUCCEEDED)
        assert (done.captured_tetri, done.returned_tetri) == (3500, 18900)
    asyncio.run(go())


def test_release_gives_the_whole_hold_back():
    async def go():
        rail = make_rail()
        held = await rail.hold(reference="O-1", amount_tetri=32500, payee={"iban": IBAN}, payment_mandate=mandate(325.0, pre_auth=True))
        await until(rail, held.rail_ref, base.AUTHORIZED)
        await rail.cancel(held.rail_ref)
        gone = await until(rail, held.rail_ref, base.REFUNDED)       # TBC "Returned"
        assert gone.raw_status == "Returned" and gone.captured_tetri == 0 and gone.returned_tetri == 32500
        assert mock.LEDGER[IBAN] == {"name": "", "received": 0, "held": 0}
    asyncio.run(go())


def test_part_of_a_hold_cannot_be_cancelled():
    async def go():
        rail = make_rail()
        held = await rail.hold(reference="O-1", amount_tetri=32500, payee={"iban": IBAN}, payment_mandate=mandate(325.0, pre_auth=True))
        await until(rail, held.rail_ref, base.AUTHORIZED)
        with pytest.raises(base.RailError) as e:
            await rail.refund(held.rail_ref, 10000)
        assert e.value.code == "RAIL_REJECTED" and e.value.http_status == 400
    asyncio.run(go())


def test_partial_then_full_refund():
    async def go():
        rail = make_rail()
        paid = await rail.pay(reference="O-1", amount_tetri=22900, payee={"iban": IBAN}, payment_mandate=mandate(229.0))
        await until(rail, paid.rail_ref, base.SUCCEEDED)
        await rail.refund(paid.rail_ref, 10000)
        part = await until(rail, paid.rail_ref, base.PARTIALLY_REFUNDED)
        assert (part.captured_tetri, part.returned_tetri) == (22900, 10000)
        with pytest.raises(base.RailError):
            await rail.refund(paid.rail_ref, 20000)                  # more than what is left
        await rail.refund(paid.rail_ref, 12900)
        full = await until(rail, paid.rail_ref, base.REFUNDED)
        assert full.returned_tetri == 22900 and mock.LEDGER[IBAN]["received"] == 0
    asyncio.run(go())


def test_bank_decline_charges_nothing():
    async def go():
        rail = make_rail()
        mock.STATE["decline_next"] = True
        p = await rail.pay(reference="O-1", amount_tetri=22900, payee={"iban": IBAN}, payment_mandate=mandate(229.0))
        failed = await until(rail, p.rail_ref, base.FAILED)
        assert failed.error == "decline_not_sufficient_funds" and IBAN not in mock.LEDGER
    asyncio.run(go())


def test_mock_refuses_what_the_firewall_did_not_sign():
    async def go():
        rail = make_rail()
        payee = {"iban": IBAN}
        # a mandate signed with some other key (an agent that forged one)
        forged = {**mandate(229.0), "signature": "0" * 64}
        with pytest.raises(base.RailError) as e:
            await rail.pay(reference="O-1", amount_tetri=22900, payee=payee, payment_mandate=forged)
        assert e.value.http_status == 401
        # a signed mandate for another amount, payee or type of payment
        for bad in (mandate(1.0), mandate(229.0, iban="GE57AT0000000000000666"), mandate(229.0, pre_auth=True)):
            with pytest.raises(base.RailError):
                await rail.pay(reference="O-1", amount_tetri=22900, payee=payee, payment_mandate=bad)
        # an expired one, and a replayed one
        with pytest.raises(base.RailError):
            await rail.pay(reference="O-1", amount_tetri=22900, payee=payee, payment_mandate=mandate(229.0, expires_at=time.time() - 1))
        once = mandate(229.0)
        await rail.pay(reference="O-1", amount_tetri=22900, payee=payee, payment_mandate=once)
        with pytest.raises(base.RailError):
            await rail.pay(reference="O-1", amount_tetri=22900, payee=payee, payment_mandate=once)
        assert len(mock.PAYMENTS) == 1
    asyncio.run(go())


def test_requests_without_the_firewall_signature_or_token_are_refused():
    async def go():
        transport = httpx.ASGITransport(app=mock.app)
        async with httpx.AsyncClient(base_url="http://tpay.test", transport=transport) as c:
            # no token at all
            r = await c.post("/v1/tpay/payments", json={}, headers={"apikey": MOCK_API_KEY})
            assert r.status_code == 401
            # wrong client secret
            r = await c.post("/v1/tpay/access-token", headers={"apikey": MOCK_API_KEY},
                             data={"client_id": "mock-client", "client_secret": "nope"})
            assert r.status_code == 401
        # a valid TBC token but no firewall key: what a jailbroken agent with stolen API credentials would have
        no_key = make_rail()
        no_key.mtsveli_key = None
        with pytest.raises(base.RailError) as e:
            await no_key.pay(reference="O-1", amount_tetri=22900, payee={"iban": IBAN}, payment_mandate=mandate(229.0))
        assert e.value.http_status == 401 and not mock.PAYMENTS
    asyncio.run(go())


def test_token_is_fetched_once_and_reused():
    async def go():
        rail = make_rail()
        assert (await rail.test_connection())["ok"]
        await rail.pay(reference="O-1", amount_tetri=100, payee={"iban": IBAN}, payment_mandate=mandate(1.0))
        await rail.pay(reference="O-2", amount_tetri=100, payee={"iban": IBAN}, payment_mandate=mandate(1.0))
        assert len(mock.TOKENS) == 1
    asyncio.run(go())


def test_sandbox_mode_needs_credentials_and_never_sends_mock_extensions():
    assert TBCRail(mode="sandbox", base_url="https://api.example", real_api_ok=True).available()[0] is False
    creds = dict(base_url="https://api.example", api_key="k", client_id="id", client_secret="sec")
    ok, why = TBCRail(mode="sandbox", **creds).available()            # real API: off until someone says yes
    assert ok is False and "TBC_REAL_API_OK" in why
    assert TBCRail(mode="live", base_url="x", api_key="a", client_id="b", client_secret="c").available()[0] is False
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access-token"):
            seen["token_headers"] = dict(request.headers)
            seen["token_body"] = request.content.decode()
            return httpx.Response(200, json={"access_token": "t", "token_type": "Bearer", "expires_in": 86400})
        seen["headers"] = dict(request.headers)
        seen["body"] = request.content.decode()
        return httpx.Response(200, json={"payId": "tpay_1", "status": "Created", "links": []})

    async def go():
        rail = TBCRail(mode="sandbox", base_url="https://api.example", api_key="k", client_id="id", client_secret="sec",
                       callback_url="https://m.example/callbacks/tpay", return_url="https://m.example/",
                       mtsveli_key="must-not-be-used", transport=httpx.MockTransport(handler), real_api_ok=True)
        assert rail.available() == (True, "")
        r = await rail.hold(reference="O-1", amount_tetri=32500, description="x" * 80, payee={"iban": IBAN},
                            payment_mandate={"secret": "internal"})
        assert r.rail_ref == "tpay_1" and r.amount_tetri == 32500
    asyncio.run(go())
    assert seen["token_headers"]["apikey"] == "k" and "client_id=id" in seen["token_body"]
    assert seen["headers"]["authorization"] == "Bearer t" and "x-mtsveli-signature" not in seen["headers"]
    body = __import__("json").loads(seen["body"])
    assert "payee" not in body and "paymentMandate" not in body          # upstream fields are writes: send only TBC's own
    assert body["preAuth"] is True and body["amount"]["total"] == 325.0 and len(body["description"]) == 30
    assert body["merchantPaymentId"] == "O-1" and body["returnurl"] and body["callbackUrl"]


def test_amount_over_the_tbc_limit_is_refused_before_anything_is_sent():
    async def go():
        rail = make_rail()
        for amount in (150_001, 0, -5):
            with pytest.raises(base.RailError) as e:
                await rail.pay(reference="O-1", amount_tetri=amount, payee={"iban": IBAN}, payment_mandate=mandate(1.0))
            assert e.value.code == "RAIL_REJECTED" and e.value.sent is False
        assert not mock.PAYMENTS and not mock.TOKENS
    asyncio.run(go())


def test_unknown_status_is_not_guessed():
    assert normalize_status("Succeeded") == base.SUCCEEDED
    assert normalize_status("SomethingNew") == base.UNKNOWN
    assert normalize_status(None) == base.UNKNOWN

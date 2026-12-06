"""The Solana rail against a fake RPC node (tests/fake_solana.py) that decodes the real transaction
bytes and applies the SPL Token delegate rules. No network. These pin the rail's own logic: it pays
as a capped delegate, only to the shop's registered account, and believes only what it reads back.

NOT covered here: the real chain. Run scripts/solana_setup.py and pay once on devnet for that."""
import asyncio
import json
import time

import pytest

pytest.importorskip("solders")
pytest.importorskip("spl")

from spl.token.instructions import get_associated_token_address  # noqa: E402

from mtsveli.rails import base  # noqa: E402
from mtsveli.rails import solana as sol  # noqa: E402
from mtsveli.settlement import judge  # noqa: E402
from tests.fake_solana import FakeChain  # noqa: E402

SHOP_IBAN = "GE29TB0000000000000101"
ATTACKER_IBAN = "GE57AT0000000000000666"
PAYEE = {"iban": SHOP_IBAN, "name": "TechnoShop"}


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A shopper with 1000 GELT who lets Mtsveli spend at most 300, and one registered shop."""
    monkeypatch.setattr(sol, "CONFIRM_WAIT_S", 0.0)
    user = sol.load_keypair("user", create=True, folder=tmp_path)
    shield = sol.load_keypair("shield", create=True, folder=tmp_path)
    shop = sol.load_keypair("merchant-technoshop", create=True, folder=tmp_path)
    mint = sol.load_keypair("mint", create=True, folder=tmp_path).pubkey()
    user_ata = get_associated_token_address(user.pubkey(), mint)
    shop_ata = get_associated_token_address(shop.pubkey(), mint)
    (tmp_path / "state.json").write_text(json.dumps({
        "network": "devnet", "mint": str(mint), "user": str(user.pubkey()), "userAta": str(user_ata),
        "shield": str(shield.pubkey()),
        "merchants": {"technoshop": {"owner": str(shop.pubkey()), "ata": str(shop_ata), "iban": SHOP_IBAN}}}))
    chain = FakeChain()
    chain.add_account(user_ata, mint, user.pubkey(), 100_000)
    chain.add_account(shop_ata, mint, shop.pubkey(), 0)
    chain.accounts[str(user_ata)].update(delegate=str(shield.pubkey()), delegated=30_000)
    rail = sol.SolanaRail(folder=tmp_path, url="http://devnet.test", transport=chain.transport)

    class W:
        pass
    w = W()
    w.rail, w.chain, w.user_ata, w.shop_ata, w.folder = rail, chain, str(user_ata), str(shop_ata), tmp_path
    w.balance = lambda ata: chain.accounts[ata]["amount"]
    return w


def record(receipt: base.RailPayment, **over) -> dict:
    """The record Mtsveli's server keeps for a payment, as the settlement sees it."""
    return {"payId": receipt.rail_ref, "order_id": "O-1", "status": base.PENDING, "currency": "GELT",
            "amount_tetri": receipt.amount_tetri, "capture_tetri": receipt.amount_tetri, "captured_tetri": 0,
            "refunded_tetri": 0, "refund_requested_tetri": 0, **over}


def test_pay_moves_tokens_to_the_registered_shop_and_is_read_back(world):
    async def go():
        r = await world.rail.pay(reference="O-1", amount_tetri=22_900, shop_id="technoshop", payee=PAYEE)
        assert r.status == base.SUCCEEDED and r.captured_tetri == 22_900 and r.currency == "GELT"
        assert r.reference == "O-1"                                  # echoed by the on-chain memo, not by our file
        assert r.tx["signature"] in world.chain.txs and "cluster=devnet" in r.tx["explorer"]
        assert world.balance(world.shop_ata) == 22_900 and world.balance(world.user_ata) == 77_100
        assert world.chain.accounts[world.user_ata]["delegated"] == 7_100     # the cap shrank by what was spent
        assert judge(record(r), r)["status"] == base.SUCCEEDED
    asyncio.run(go())


def test_the_chain_refuses_a_payment_above_the_cap(world):
    async def go():
        r = await world.rail.pay(reference="O-1", amount_tetri=30_001, shop_id="technoshop", payee=PAYEE)
        assert r.status == base.FAILED and "cap" in r.error
        assert world.balance(world.shop_ata) == 0 and world.balance(world.user_ata) == 100_000
        assert judge(record(r), r)["status"] == base.FAILED
    asyncio.run(go())


def test_an_unregistered_payee_has_no_destination(world):
    async def go():
        for shop_id, payee in (("technoshop", {"iban": ATTACKER_IBAN}), ("nosuchshop", PAYEE)):
            with pytest.raises(base.RailError) as e:
                await world.rail.pay(reference="O-1", amount_tetri=100, shop_id=shop_id, payee=payee)
            assert e.value.code == "RAIL_REJECTED" and e.value.sent is False
        assert not world.rail.ledger and not world.chain.sent        # nothing was recorded or sent
    asyncio.run(go())


def test_hold_moves_nothing_then_capture_pays_or_cancel_releases(world):
    async def go():
        held = await world.rail.hold(reference="O-1", amount_tetri=20_000, shop_id="technoshop", payee=PAYEE)
        assert held.status == base.AUTHORIZED and not world.chain.sent and world.balance(world.shop_ata) == 0
        assert judge(record(held), held)["status"] == base.AUTHORIZED
        paid = await world.rail.capture(held.rail_ref, 20_000)
        assert paid.status == base.SUCCEEDED and world.balance(world.shop_ata) == 20_000
        assert judge(record(held, status=base.AUTHORIZED), paid)["status"] == base.SUCCEEDED

        other = await world.rail.hold(reference="O-2", amount_tetri=5_000, shop_id="technoshop", payee=PAYEE)
        gone = await world.rail.cancel(other.rail_ref)
        v = judge(record(other, order_id="O-2", status=base.AUTHORIZED), gone)
        assert v["status"] == base.CANCELLED and world.balance(world.shop_ata) == 20_000
        with pytest.raises(base.RailError):
            await world.rail.capture(other.rail_ref, 5_000)          # a released hold cannot be captured
    asyncio.run(go())


def test_refund_goes_back_to_the_shopper_only(world):
    async def go():
        paid = await world.rail.pay(reference="O-1", amount_tetri=22_900, shop_id="technoshop", payee=PAYEE)
        part = await world.rail.refund(paid.rail_ref, 10_000)
        assert part.status == base.PARTIALLY_REFUNDED and part.returned_tetri == 10_000
        assert world.balance(world.user_ata) == 87_100 and world.balance(world.shop_ata) == 12_900
        done = record(paid, status=base.SUCCEEDED, captured_tetri=22_900, refund_requested_tetri=10_000)
        assert judge(done, part)["refunded_tetri"] == 10_000
        full = await world.rail.refund(paid.rail_ref, 12_900)
        assert full.status == base.REFUNDED and world.balance(world.shop_ata) == 0
    asyncio.run(go())


def test_revoke_takes_the_permission_back_and_approve_sets_a_new_cap(world):
    async def go():
        assert (await world.rail.overview())["allowance_gelt"] == 300.0
        await world.rail.revoke()
        ov = await world.rail.overview()
        assert ov["allowance_gelt"] == 0 and ov["delegate_is_mtsveli"] is False
        r = await world.rail.pay(reference="O-1", amount_tetri=100, shop_id="technoshop", payee=PAYEE)
        assert r.status == base.FAILED and world.balance(world.shop_ata) == 0
        await world.rail.approve(5_000)
        ov = await world.rail.overview()
        assert ov["allowance_gelt"] == 50.0 and ov["delegate_is_mtsveli"] is True and ov["balance_gelt"] == 1000.0
        r = await world.rail.pay(reference="O-2", amount_tetri=5_000, shop_id="technoshop", payee=PAYEE)
        assert r.status == base.SUCCEEDED
    asyncio.run(go())


def test_overspend_demo_fails_on_chain_and_moves_nothing(world):
    async def go():
        res = await world.rail.overspend()
        assert res["failed_on_chain"] is True and res["tried_gelt"] == 800.0 and res["allowance_gelt"] == 300.0
        assert res["signature"] in world.chain.txs                   # it landed, as a FAILED transaction
        assert world.balance(world.user_ata) == 100_000 and world.balance(world.shop_ata) == 0
        assert world.chain.accounts[world.user_ata]["delegated"] == 30_000
    asyncio.run(go())


def test_a_lost_answer_is_settled_from_the_chain_and_never_sent_twice(world):
    async def go():
        world.chain.drop_answer = True
        r = await world.rail.pay(reference="O-1", amount_tetri=22_900, shop_id="technoshop", payee=PAYEE)
        assert r.status == base.SUCCEEDED and len(world.chain.sent) == 1     # the signature was written before sending
        again = await world.rail.status(r.rail_ref)
        assert again.status == base.SUCCEEDED and len(world.chain.sent) == 1
        assert world.balance(world.shop_ata) == 22_900
    asyncio.run(go())


def test_a_transaction_that_never_lands_is_pending_then_failed(world):
    async def go():
        world.chain.lose_transaction = True
        r = await world.rail.pay(reference="O-1", amount_tetri=22_900, shop_id="technoshop", payee=PAYEE)
        assert r.status == base.PENDING
        world.rail.ledger[r.rail_ref]["submitted_at"] = time.time() - sol.LANDING_WINDOW_S - 1
        late = await world.rail.status(r.rail_ref)
        assert late.status == base.FAILED and "never landed" in late.error and len(world.chain.sent) == 1
    asyncio.run(go())


def test_a_shop_that_received_less_than_the_amount_is_flagged(world):
    async def go():
        world.chain.skim = 900                                       # the chain delivered 9 GELT less
        r = await world.rail.pay(reference="O-1", amount_tetri=22_900, shop_id="technoshop", payee=PAYEE)
        assert r.captured_tetri == 22_000                            # read back from the chain, not assumed
        v = judge(record(r), r)
        assert v["verdict"] == "flag" and v["code"] == "CAPTURE_MISMATCH"
    asyncio.run(go())


def test_mainnet_is_refused_and_an_unset_rail_is_unavailable(tmp_path, monkeypatch):
    with pytest.raises(RuntimeError):
        sol.SolanaRail(folder=tmp_path, url="https://api.mainnet-beta.solana.com")
    monkeypatch.setenv("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
    with pytest.raises(RuntimeError):
        sol.rpc_url()
    rail = sol.SolanaRail(folder=tmp_path, url="http://devnet.test")
    ok, why = rail.available()
    assert ok is False and "solana_setup" in why and rail.info()["supports"]["hold"] is False

    async def go():
        with pytest.raises(base.RailUnavailable):
            await rail.pay(reference="O-1", amount_tetri=100, shop_id="technoshop", payee=PAYEE)
    asyncio.run(go())


def test_read_transfer_is_strict_about_what_it_saw():
    assert sol.read_transfer(None, mint="M", owner="S") == {"found": False}
    failed = {"meta": {"err": {"InstructionError": [0, {"Custom": 1}]}, "logMessages": ["x"]}}
    assert sol.read_transfer(failed, mint="M", owner="S")["err"]
    ok = {"slot": 5, "meta": {"err": None,
                              "preTokenBalances": [{"mint": "M", "owner": "S", "uiTokenAmount": {"amount": "100"}}],
                              "postTokenBalances": [{"mint": "M", "owner": "S", "uiTokenAmount": {"amount": "350"}},
                                                    {"mint": "OTHER", "owner": "S", "uiTokenAmount": {"amount": "999"}}]},
          "transaction": {"message": {"instructions": [{"program": "spl-memo", "parsed": "mtsveli|O-1|sol_1|250"}]}}}
    seen = sol.read_transfer(ok, mint="M", owner="S")
    assert seen["delta"] == 250 and seen["memo"] == "mtsveli|O-1|sol_1|250"
    assert sol.read_transfer(ok, mint="M", owner="SOMEONE-ELSE")["delta"] == 0     # another owner's balance does not count

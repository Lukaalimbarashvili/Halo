"""Solana DEVNET payment rail, with the same interface as the TBC rail. Devnet only: mainnet is refused.

How money moves. The shopper owns a token account of the test token GELT and has signed an SPL
`approve` that makes Mtsveli a *delegate* with a capped allowance. Mtsveli pays a shop with
`transferChecked` from the shopper's account, signed as delegate. The token program itself refuses
any transfer above what is left of the allowance, so even a compromised Mtsveli server cannot spend
past the cap the shopper set, and the shopper can take the permission back at any time (`revoke`).

Who gets paid. The destination is the shop's registered token account from Mtsveli's own state file.
The agent never supplies it; an IBAN that is not the shop's registered one has no destination here.

Honest limits:
- GELT is a devnet test token with 2 decimals. It is not GEL and not a stablecoin. No real value.
- SPL tokens have no pre-authorisation. A hold moves and locks NOTHING on-chain: it is recorded here
  and only the approved amount is transferred later. There is no escrow.
- Custody is MOCK: the shopper's key and the shops' keys are kept in .solana/ on this host so the
  demo can sign `approve` and refunds. In production the shopper signs in their own wallet and a
  refund is signed by the shop. .solana/ is gitignored and never sent to the browser or the agent.
- A payment's status is read back from the chain (the shop's balance must have grown by exactly the
  amount), never taken from this file alone.

Set up once with: python scripts/solana_setup.py
"""
import asyncio
import base64
import json
import os
import secrets
import time
from pathlib import Path

import httpx
from solders.hash import Hash
from solders.keypair import Keypair
from solders.message import Message
from solders.pubkey import Pubkey
from solders.transaction import Transaction
from spl.memo.constants import MEMO_PROGRAM_ID
from spl.memo.instructions import create_memo
from spl.memo.models import MemoParams
from spl.token.constants import TOKEN_PROGRAM_ID
from spl.token.instructions import approve_checked, revoke, transfer_checked
from spl.token.models import ApproveCheckedParams, RevokeParams, TransferCheckedParams

from common.money import from_tetri
from mtsveli.rails import base
from mtsveli.rails.base import RailError, RailPayment

ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_RPC_URL = "https://api.devnet.solana.com"
DECIMALS = 2                    # GELT has 2 decimals, so one base unit = one "tetri"
TOKEN = "GELT"
RPC_TIMEOUT_S = 20.0
CONFIRM_WAIT_S = 30.0           # how long one call waits for a transaction to be confirmed
# A transaction is only valid while its recent blockhash is (about 150 slots, 60-90 s). If it has not
# landed well after that, it never will: the payment is FAILED and nothing moved.
LANDING_WINDOW_S = 150.0
MEMO_PREFIX = "mtsveli"


def norm_iban(v: str | None) -> str:
    return "".join((v or "").split()).upper()


def explorer_tx(sig: str) -> str:
    return f"https://explorer.solana.com/tx/{sig}?cluster=devnet"


def explorer_addr(addr: str) -> str:
    return f"https://explorer.solana.com/address/{addr}?cluster=devnet"


def state_dir() -> Path:
    return Path(os.getenv("SOLANA_STATE_DIR") or ROOT / ".solana")


def rpc_url() -> str:
    url = (os.getenv("SOLANA_RPC_URL") or DEFAULT_RPC_URL).strip()
    if "mainnet" in url.lower():
        raise RuntimeError("Mtsveli refuses to run the Solana rail against mainnet. Devnet only.")
    return url


def load_keypair(name: str, *, create: bool = False, folder: Path | None = None) -> Keypair | None:
    """Keys are JSON arrays of 64 bytes, the same format the Solana CLI uses."""
    folder = folder or state_dir()
    path = folder / f"{name}.json"
    if path.exists():
        return Keypair.from_bytes(bytes(json.loads(path.read_text())))
    if not create:
        return None
    folder.mkdir(parents=True, exist_ok=True)
    kp = Keypair()
    path.write_text(json.dumps(list(bytes(kp))))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return kp


class RpcError(Exception):
    def __init__(self, message: str, data: dict | None = None):
        super().__init__(message)
        self.data = data or {}

    @property
    def logs(self) -> list[str]:
        return list(self.data.get("logs") or [])


class Rpc:
    """Minimal JSON-RPC client. Plain JSON in and out, so answers are easy to check and to fake in tests."""

    def __init__(self, url: str, transport: httpx.AsyncBaseTransport | None = None, timeout: float = RPC_TIMEOUT_S):
        self.url = url
        self._transport = transport
        self._timeout = max(float(timeout or 0), 5.0)

    async def call(self, method: str, params: list | None = None):
        async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as c:
            r = await c.post(self.url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []})
        r.raise_for_status()
        body = r.json()
        if body.get("error"):
            err = body["error"]
            raise RpcError(str(err.get("message") or err), err.get("data") if isinstance(err.get("data"), dict) else None)
        return body.get("result")

    async def blockhash(self) -> Hash:
        res = await self.call("getLatestBlockhash", [{"commitment": "confirmed"}])
        return Hash.from_string(res["value"]["blockhash"])

    async def send(self, tx: Transaction, *, skip_preflight: bool = False) -> str:
        return await self.call("sendTransaction", [base64.b64encode(bytes(tx)).decode(), {
            "encoding": "base64", "skipPreflight": skip_preflight, "preflightCommitment": "confirmed", "maxRetries": 5}])

    async def transaction(self, sig: str) -> dict | None:
        return await self.call("getTransaction", [sig, {"encoding": "jsonParsed", "commitment": "confirmed",
                                                        "maxSupportedTransactionVersion": 0}])

    async def confirm(self, sig: str, wait_s: float | None = None) -> dict | None:
        """Wait until the transaction is confirmed (or failed) and return it; None if it is not there yet."""
        deadline = time.time() + (CONFIRM_WAIT_S if wait_s is None else wait_s)
        while True:
            res = await self.call("getSignatureStatuses", [[sig], {"searchTransactionHistory": True}])
            st = (res or {}).get("value", [None])[0]
            if st and (st.get("err") or st.get("confirmationStatus") in ("confirmed", "finalized")):
                tx = await self.transaction(sig)
                if tx:
                    return tx
            if time.time() >= deadline:
                return None
            await asyncio.sleep(1.0)

    async def token_account(self, address: str) -> dict | None:
        res = await self.call("getAccountInfo", [address, {"encoding": "jsonParsed", "commitment": "confirmed"}])
        value = (res or {}).get("value")
        try:
            return value["data"]["parsed"]["info"] if value else None
        except (KeyError, TypeError):
            return None


def read_transfer(tx: dict | None, *, mint: str, owner: str) -> dict:
    """What a confirmed transaction did to one owner's balance of one token. Pure: no network.

    Returns {"found": False} when the transaction is not on the chain (yet),
    {"found": True, "err": ...} when it failed on-chain, otherwise
    {"found": True, "err": None, "delta": <base units>, "memo": <text or None>, "slot": ...}.
    """
    if not tx:
        return {"found": False}
    meta = tx.get("meta") or {}
    if meta.get("err"):
        return {"found": True, "err": meta["err"], "logs": (meta.get("logMessages") or [])[-4:]}

    def balance(rows) -> int:
        for b in rows or []:
            if b.get("mint") == mint and b.get("owner") == owner:
                return int(b["uiTokenAmount"]["amount"])
        return 0

    memo = None
    for ix in (((tx.get("transaction") or {}).get("message") or {}).get("instructions") or []):
        if ix.get("program") == "spl-memo" or ix.get("programId") == str(MEMO_PROGRAM_ID):
            memo = ix.get("parsed") if isinstance(ix.get("parsed"), str) else None
    return {"found": True, "err": None, "slot": tx.get("slot"), "memo": memo,
            "delta": balance(meta.get("postTokenBalances")) - balance(meta.get("preTokenBalances"))}


def human_error(e: Exception) -> str:
    logs = " ".join(getattr(e, "logs", []) or [])
    text = f"{e} {logs}"
    if "insufficient funds" in text.lower() or "custom program error: 0x1" in text:
        return "on-chain: insufficient funds or allowance (the shopper's spending cap is reached)"
    if "owner does not match" in text.lower() or "custom program error: 0x4" in text:
        return "on-chain: signer is not the owner or delegate (was the permission revoked?)"
    return str(e).split("\n")[0][:200] or type(e).__name__


class SolanaRail:
    name = "solana"
    supports_hold = True         # recorded off-chain only; see the module docstring

    def __init__(self, *, folder: Path | None = None, url: str | None = None,
                 transport: httpx.AsyncBaseTransport | None = None):
        self.folder = folder or state_dir()
        self.url = url or rpc_url()
        if "mainnet" in self.url.lower():
            raise RuntimeError("Mtsveli refuses to run the Solana rail against mainnet. Devnet only.")
        self.rpc = Rpc(self.url, transport)
        self.reload()

    # ------------------------------------------------------------- state ---

    def reload(self):
        try:
            self.state = json.loads((self.folder / "state.json").read_text())
        except (OSError, ValueError):
            self.state = {}
        try:
            self.ledger = json.loads((self.folder / "ledger.json").read_text())
        except (OSError, ValueError):
            self.ledger = {}
        self.shield = load_keypair("shield", folder=self.folder)     # delegate + fee payer
        self.user = load_keypair("user", folder=self.folder)         # MOCK custody of the shopper's key

    def _save(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        (self.folder / "ledger.json").write_text(json.dumps(self.ledger, indent=1))

    def available(self) -> tuple[bool, str]:
        if not (self.state.get("mint") and self.state.get("userAta") and self.shield and self.user):
            return False, "not set up: run `python scripts/solana_setup.py`"
        return True, ""

    def info(self) -> dict:
        ok, reason = self.available()
        return {"name": self.name, "network": "devnet", "rpc": self.url, "available": ok, "reason": reason,
                "simulated": False, "currency": TOKEN, "mint": self.state.get("mint"),
                "supports": {"hold": False, "partial_capture": True, "refund": True, "on_chain_spending_cap": True}}

    def _need(self):
        ok, reason = self.available()
        if not ok:
            raise base.RailUnavailable(f"solana rail is unavailable: {reason}")

    def destination_for(self, shop_id: str | None, payee_iban: str | None) -> dict:
        """The shop's registered payout account. Chosen from Mtsveli's own state, never from the agent."""
        m = (self.state.get("merchants") or {}).get(shop_id or "")
        if not m:
            raise RailError(f"shop {shop_id!r} has no registered Solana payout account", code="RAIL_REJECTED", sent=False)
        if norm_iban(payee_iban) != norm_iban(m.get("iban")):
            raise RailError("the payee is not this shop's registered account, so it has no Solana destination",
                            code="RAIL_REJECTED", sent=False)
        return m

    # ---------------------------------------------------------- transfers ---

    def _tx(self, instructions: list, signers: list[Keypair], blockhash: Hash) -> Transaction:
        return Transaction(signers, Message.new_with_blockhash(instructions, self.shield.pubkey(), blockhash), blockhash)

    def _transfer_ixs(self, source: str, dest: str, authority: Pubkey, units: int, memo: str) -> list:
        return [
            transfer_checked(TransferCheckedParams(
                program_id=TOKEN_PROGRAM_ID, source=Pubkey.from_string(source), mint=Pubkey.from_string(self.state["mint"]),
                dest=Pubkey.from_string(dest), owner=authority, amount=int(units), decimals=DECIMALS)),
            create_memo(MemoParams(program_id=MEMO_PROGRAM_ID, signer=self.shield.pubkey(), message=memo.encode()[:180])),
        ]

    async def _pay_now(self, rec: dict, units: int):
        """Send the transfer for a ledger row once. The signature is known BEFORE sending and written
        first, so a lost answer leaves a row that status() can settle from the chain. Never re-sent."""
        memo = f"{MEMO_PREFIX}|{rec['order_id']}|{rec['ref']}|{units}"
        try:
            tx = self._tx(self._transfer_ixs(self.state["userAta"], rec["dest"], self.shield.pubkey(), units, memo),
                          [self.shield], await self.rpc.blockhash())
        except (httpx.HTTPError, RpcError) as e:
            rec.update(state="Failed", error=f"could not prepare the transfer: {human_error(e)}")
            self._save()
            return
        rec.update(state="Submitted", sig=str(tx.signatures[0]), sent=units, submitted_at=time.time())
        self._save()
        try:
            await self.rpc.send(tx)
        except RpcError as e:               # refused before it was broadcast (e.g. the cap is reached): nothing moved
            rec.update(state="Failed", error=human_error(e))
            self._save()
            return
        except httpx.HTTPError:             # no answer: it may or may not land; status() will find out
            return
        try:
            await self.rpc.confirm(rec["sig"])
        except (httpx.HTTPError, RpcError):
            pass

    def _new(self, reference: str, amount_tetri: int, shop_id: str | None, payee: dict | None, state: str) -> dict:
        self._need()
        m = self.destination_for(shop_id, (payee or {}).get("iban"))
        ref = f"sol_{secrets.token_hex(6)}"
        rec = self.ledger[ref] = {"ref": ref, "order_id": reference, "shop_id": shop_id, "dest": m["ata"],
                                  "dest_owner": m["owner"], "amount": int(amount_tetri), "state": state,
                                  "created_at": time.time(), "refunds": []}
        self._save()
        return rec

    async def pay(self, *, reference: str, amount_tetri: int, shop_id: str | None = None, payee: dict | None = None,
                  **_) -> RailPayment:
        rec = self._new(reference, amount_tetri, shop_id, payee, "New")
        await self._pay_now(rec, amount_tetri)
        return await self.status(rec["ref"])

    async def hold(self, *, reference: str, amount_tetri: int, shop_id: str | None = None, payee: dict | None = None,
                   **_) -> RailPayment:
        """No on-chain pre-authorisation exists for SPL tokens: the hold is recorded here only."""
        rec = self._new(reference, amount_tetri, shop_id, payee, "HeldOffChain")
        return await self.status(rec["ref"])

    async def capture(self, rail_ref: str, amount_tetri: int) -> RailPayment:
        rec = self.ledger.get(rail_ref)
        if not rec or rec["state"] != "HeldOffChain":
            raise RailError(f"nothing is held for {rail_ref}", code="RAIL_REJECTED", sent=False)
        if not 0 < amount_tetri <= rec["amount"]:
            raise RailError("capture amount must not exceed the held amount", code="RAIL_REJECTED", sent=False)
        await self._pay_now(rec, amount_tetri)
        return await self.status(rail_ref)

    async def cancel(self, rail_ref: str) -> RailPayment:
        rec = self.ledger.get(rail_ref)
        if not rec or rec["state"] != "HeldOffChain":
            raise RailError(f"nothing is held for {rail_ref}", code="RAIL_REJECTED", sent=False)
        rec["state"] = "Released"
        self._save()
        return await self.status(rail_ref)

    async def refund(self, rail_ref: str, amount_tetri: int) -> RailPayment:
        """The shop sends GELT back to the shopper. The shop's key is MOCK custody in this demo."""
        rec = self.ledger.get(rail_ref)
        if not rec or rec["state"] != "Confirmed":
            raise RailError("no confirmed transfer to refund", code="RAIL_REJECTED", sent=False)
        merchant = load_keypair(f"merchant-{rec['shop_id']}", folder=self.folder)
        if not merchant:
            raise RailError("the shop's key is not available for a refund", code="RAIL_REJECTED", sent=False)
        memo = f"{MEMO_PREFIX}|{rec['order_id']}|{rail_ref}|refund|{amount_tetri}"
        try:
            tx = self._tx(self._transfer_ixs(rec["dest"], self.state["userAta"], merchant.pubkey(), amount_tetri, memo),
                          [self.shield, merchant], await self.rpc.blockhash())
        except (httpx.HTTPError, RpcError) as e:
            raise RailError(f"refund could not be prepared: {human_error(e)}", code="RAIL_UNREACHABLE", sent=False) from e
        row = {"sig": str(tx.signatures[0]), "amount": int(amount_tetri), "at": time.time(), "confirmed": False}
        rec["refunds"].append(row)
        self._save()
        try:
            await self.rpc.send(tx)
        except RpcError as e:
            rec["refunds"].remove(row)
            self._save()
            raise RailError(f"refund refused: {human_error(e)}", code="RAIL_REJECTED", sent=True) from e
        except httpx.HTTPError as e:
            raise RailError(f"refund: {type(e).__name__}", code="RAIL_NO_ANSWER", sent=True) from e
        try:
            await self.rpc.confirm(row["sig"])
        except (httpx.HTTPError, RpcError):
            pass
        return await self.status(rail_ref)

    # -------------------------------------------------------------- status ---

    def _receipt(self, rec: dict, status: str, *, captured: int | None = None, returned: int | None = None,
                 reference: str | None = None, error: str | None = None) -> RailPayment:
        tx = {"network": "devnet", "token": TOKEN, "destination": rec["dest"]}
        if rec.get("sig"):
            tx.update(signature=rec["sig"], explorer=explorer_tx(rec["sig"]))
        return RailPayment(rail=self.name, rail_ref=rec["ref"], status=status, raw_status=rec["state"],
                           amount_tetri=rec["amount"], captured_tetri=captured, returned_tetri=returned, currency=TOKEN,
                           reference=reference, tx=tx, error=error or rec.get("error"),
                           raw={k: v for k, v in rec.items()})

    async def status(self, rail_ref: str) -> RailPayment:
        """Read the payment back from the chain. Our own file only says which transaction to look at."""
        rec = self.ledger.get(rail_ref)
        if not rec:
            raise RailError(f"unknown payment {rail_ref}", code="RAIL_REJECTED", sent=False)
        if rec["state"] == "HeldOffChain":
            return self._receipt(rec, base.AUTHORIZED, captured=0, returned=0, reference=rec["order_id"])
        if rec["state"] == "Released":
            return self._receipt(rec, base.REFUNDED, captured=0, returned=rec["amount"], reference=rec["order_id"])
        if not rec.get("sig"):
            return self._receipt(rec, base.FAILED, reference=rec["order_id"])
        try:
            seen = read_transfer(await self.rpc.transaction(rec["sig"]), mint=self.state["mint"], owner=rec["dest_owner"])
        except (httpx.HTTPError, RpcError) as e:
            raise RailError(f"status: {human_error(e)}", code="RAIL_UNREACHABLE", sent=False) from e
        if not seen["found"]:
            if rec["state"] == "Failed":
                return self._receipt(rec, base.FAILED, reference=rec["order_id"])
            if time.time() - rec.get("submitted_at", 0) > LANDING_WINDOW_S:
                rec.update(state="Failed", error="the transaction never landed (its blockhash expired); nothing moved")
                self._save()
                return self._receipt(rec, base.FAILED, reference=rec["order_id"])
            return self._receipt(rec, base.PENDING, reference=rec["order_id"])
        if seen["err"]:
            rec.update(state="Failed", error=f"failed on-chain: {json.dumps(seen['err'])}")
            self._save()
            return self._receipt(rec, base.FAILED, reference=rec["order_id"])

        rec["state"] = "Confirmed"
        refunded = 0
        for row in rec["refunds"]:
            if not row.get("confirmed"):
                back = read_transfer(await self.rpc.transaction(row["sig"]), mint=self.state["mint"], owner=self.state["user"])
                row["confirmed"] = bool(back["found"] and not back.get("err") and back.get("delta") == row["amount"])
            if row.get("confirmed"):
                refunded += row["amount"]
        self._save()
        captured = seen["delta"]                         # what the shop really received; the settlement compares it
        memo = (seen.get("memo") or "").split("|")       # mtsveli|<order id>|<ref>|<units>: the chain echoes our keys
        reference = memo[1] if len(memo) >= 3 and memo[0] == MEMO_PREFIX and memo[2] == rec["ref"] else None
        status = base.SUCCEEDED if not refunded else (base.REFUNDED if refunded >= captured else base.PARTIALLY_REFUNDED)
        return self._receipt(rec, status, captured=captured, returned=(rec["amount"] - captured) + refunded,
                             reference=reference)

    # ------------------------------------------------- the spending cap ---

    async def _send_and_confirm(self, instructions: list, signers: list[Keypair], *, skip_preflight: bool = False) -> tuple[str, dict | None]:
        self._need()
        try:
            tx = self._tx(instructions, signers, await self.rpc.blockhash())
            sig = await self.rpc.send(tx, skip_preflight=skip_preflight)
            return sig, await self.rpc.confirm(sig)
        except RpcError as e:
            raise RailError(human_error(e), code="RAIL_REJECTED", sent=True) from e
        except httpx.HTTPError as e:
            raise RailError(f"Solana RPC: {type(e).__name__}", code="RAIL_UNREACHABLE", sent=True) from e

    async def approve(self, amount_tetri: int) -> dict:
        """The shopper (owner) sets or replaces Mtsveli's spending cap. In production they sign this in their wallet."""
        ix = approve_checked(ApproveCheckedParams(
            program_id=TOKEN_PROGRAM_ID, source=Pubkey.from_string(self.state["userAta"]),
            mint=Pubkey.from_string(self.state["mint"]), delegate=self.shield.pubkey(), owner=self.user.pubkey(),
            amount=int(amount_tetri), decimals=DECIMALS))
        sig, _ = await self._send_and_confirm([ix], [self.shield, self.user])
        return {"allowance_gelt": from_tetri(amount_tetri), "signature": sig, "explorer": explorer_tx(sig)}

    async def revoke(self) -> dict:
        ix = revoke(RevokeParams(program_id=TOKEN_PROGRAM_ID, account=Pubkey.from_string(self.state["userAta"]),
                                 owner=self.user.pubkey()))
        sig, _ = await self._send_and_confirm([ix], [self.shield, self.user])
        return {"allowance_gelt": 0, "signature": sig, "explorer": explorer_tx(sig)}

    async def overspend(self) -> dict:
        """Demo: Mtsveli's own key tries to move more than the cap. Sent without the pre-check, so the
        transaction lands and FAILS on-chain, with an Explorer link as proof."""
        self._need()
        acct = await self.rpc.token_account(self.state["userAta"]) or {}
        allowance = int((acct.get("delegatedAmount") or {}).get("amount") or 0)
        amount = allowance + 50_000                       # 500 GELT over whatever the cap is now
        dest = next(iter((self.state.get("merchants") or {}).values()))["ata"]
        memo = f"{MEMO_PREFIX}|overspend-demo|{amount}"
        sig, tx = await self._send_and_confirm(
            self._transfer_ixs(self.state["userAta"], dest, self.shield.pubkey(), amount, memo), [self.shield],
            skip_preflight=True)
        meta = (tx or {}).get("meta") or {}
        return {"signature": sig, "explorer": explorer_tx(sig), "tried_gelt": from_tetri(amount),
                "allowance_gelt": from_tetri(allowance), "failed_on_chain": bool(meta.get("err")),
                "error": meta.get("err"), "logs": (meta.get("logMessages") or [])[-4:]}

    async def overview(self) -> dict:
        ok, reason = self.available()
        if not ok:
            return {"ready": False, "error": reason, "network": "devnet", "rpc": self.url}
        try:
            acct = await self.rpc.token_account(self.state["userAta"]) or {}
            lamports = (await self.rpc.call("getBalance", [str(self.shield.pubkey())]) or {}).get("value", 0)
        except (httpx.HTTPError, RpcError) as e:
            return {"ready": False, "error": f"Solana RPC: {human_error(e)}", "network": "devnet", "rpc": self.url}
        delegate = acct.get("delegate")
        recent = [r for r in self.ledger.values() if r.get("sig")][-6:][::-1]
        return {
            "ready": True, "network": "devnet", "rpc": self.url, "token": TOKEN,
            "mint": self.state["mint"], "mint_url": explorer_addr(self.state["mint"]),
            "user": self.state["user"], "user_account": self.state["userAta"],
            "user_account_url": explorer_addr(self.state["userAta"]),
            "shield": str(self.shield.pubkey()), "shield_sol": lamports / 1_000_000_000,
            "balance_gelt": from_tetri(int((acct.get("tokenAmount") or {}).get("amount") or 0)),
            "allowance_gelt": from_tetri(int((acct.get("delegatedAmount") or {}).get("amount") or 0)) if delegate else 0,
            "delegate": delegate, "delegate_is_mtsveli": delegate == str(self.shield.pubkey()),
            "merchants": {k: {"iban": v.get("iban"), "account": v["ata"], "url": explorer_addr(v["ata"])}
                          for k, v in (self.state.get("merchants") or {}).items()},
            "recent": [{"ref": r["ref"], "order_id": r["order_id"], "gelt": from_tetri(r.get("sent", r["amount"])),
                        "state": r["state"], "explorer": explorer_tx(r["sig"]), "error": r.get("error")} for r in recent],
        }

    async def test_connection(self) -> dict:
        try:
            v = await self.rpc.call("getVersion")
        except (httpx.HTTPError, RpcError) as e:
            raise RailError(f"Solana RPC: {human_error(e)}", code="RAIL_UNREACHABLE", sent=False) from e
        ok, reason = self.available()
        return {"ok": True, "rpc": self.url, "version": (v or {}).get("solana-core"), "ready": ok, "reason": reason}

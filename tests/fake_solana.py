"""A tiny in-memory stand-in for a Solana RPC node, for tests only.

It decodes the REAL transaction bytes the rail sends and applies the three SPL Token rules the rail
relies on, the way the token program does:
  - TransferChecked: the authority must sign and be the owner or the delegate; a delegate can move at
    most its remaining allowance (error 0x1 otherwise), and the allowance shrinks by what it moved
  - ApproveChecked / Revoke: only the owner sets or clears the delegate
It answers in the jsonParsed shapes the rail reads. It is NOT the chain: it proves the rail's own
logic and the bytes it builds, not Solana itself.
"""
import base64
import json

import httpx
from solders.transaction import Transaction
from spl.memo.constants import MEMO_PROGRAM_ID
from spl.token.constants import TOKEN_PROGRAM_ID

TRANSFER_CHECKED, APPROVE_CHECKED, REVOKE = 12, 13, 5


class FakeChain:
    def __init__(self):
        self.accounts: dict[str, dict] = {}     # token account -> {"mint", "owner", "amount", "delegate", "delegated"}
        self.txs: dict[str, dict] = {}
        self.sent: list[str] = []               # every signature that reached sendTransaction
        self.drop_answer = False                # the node applies the transaction but the client gets no answer
        self.lose_transaction = False           # the node accepts it but it never lands
        self.skim = 0                           # a broken chain that delivers this many units less (to test verification)

    def add_account(self, address, mint, owner, amount=0):
        self.accounts[str(address)] = {"mint": str(mint), "owner": str(owner), "amount": int(amount),
                                       "delegate": None, "delegated": 0}

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    # ------------------------------------------------------------ JSON-RPC ---

    def _handle(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method, params = body["method"], body.get("params") or []
        try:
            result = getattr(self, "_" + method)(*params)
        except RpcFailure as e:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": str(e), "data": e.data}})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})

    def _getVersion(self):
        return {"solana-core": "fake"}

    def _getBalance(self, _address, *_):
        return {"value": 1_000_000_000}

    def _getLatestBlockhash(self, *_):
        return {"value": {"blockhash": "11111111111111111111111111111111", "lastValidBlockHeight": 1}}

    def _getAccountInfo(self, address, *_):
        a = self.accounts.get(address)
        if not a:
            return {"value": None}
        return {"value": {"data": {"parsed": {"info": {
            "mint": a["mint"], "owner": a["owner"], "tokenAmount": {"amount": str(a["amount"]), "decimals": 2},
            "delegate": a["delegate"], "delegatedAmount": {"amount": str(a["delegated"]), "decimals": 2}}}}}}

    def _getSignatureStatuses(self, sigs, *_):
        return {"value": [{"confirmationStatus": "confirmed", "err": self.txs[s]["meta"]["err"]} if s in self.txs else None
                          for s in sigs]}

    def _getTransaction(self, sig, *_):
        return self.txs.get(sig)

    def _sendTransaction(self, raw_b64, opts=None):
        tx = Transaction.from_bytes(base64.b64decode(raw_b64))
        sig = str(tx.signatures[0])
        self.sent.append(sig)
        if self.lose_transaction:
            return sig
        keys = [str(k) for k in tx.message.account_keys]
        signers = set(keys[:tx.message.header.num_required_signatures])
        before = {k: dict(v) for k, v in self.accounts.items()}
        memo, err, logs = None, None, []
        for i, ix in enumerate(tx.message.instructions):
            program = keys[ix.program_id_index]
            accts = [keys[j] for j in bytes(ix.accounts)]
            data = bytes(ix.data)
            if program == str(MEMO_PROGRAM_ID):
                memo = data.decode()
                continue
            if program != str(TOKEN_PROGRAM_ID):
                continue
            code = self._token(data, accts, signers)
            if code:
                err = {"InstructionError": [i, {"Custom": code}]}
                logs = ["Program log: Error: insufficient funds" if code == 1 else "Program log: Error: owner does not match",
                        f"Program {TOKEN_PROGRAM_ID} failed: custom program error: {hex(code)}"]
                break
        if err:
            self.accounts = before                               # a failed transaction changes nothing
            if not (opts or {}).get("skipPreflight"):
                raise RpcFailure(f"Transaction simulation failed: Error processing Instruction 0: custom program error: {hex(code)}",
                                 {"err": err, "logs": logs})
        self.txs[sig] = {
            "slot": 1000 + len(self.txs),
            "meta": {"err": err, "logMessages": logs,
                     "preTokenBalances": self._balances(before), "postTokenBalances": self._balances(self.accounts)},
            "transaction": {"message": {"instructions": [{"program": "spl-memo", "programId": str(MEMO_PROGRAM_ID), "parsed": memo}]
                                        if memo else []}},
        }
        if self.drop_answer:
            raise httpx.ReadTimeout("the node applied the transaction but the answer was lost")
        return sig

    # -------------------------------------------------------- token rules ---

    def _token(self, data: bytes, accts: list[str], signers: set[str]) -> int:
        kind = data[0]
        amount = int.from_bytes(data[1:9], "little") if len(data) >= 9 else 0
        if kind == TRANSFER_CHECKED:
            source, _mint, dest, authority = accts[:4]
            src, dst = self.accounts[source], self.accounts[dest]
            if authority not in signers:
                return 4
            if authority == src["owner"]:
                pass
            elif authority == src["delegate"]:
                if amount > src["delegated"]:
                    return 1                                     # the spending cap: enforced by the token program
                src["delegated"] -= amount
                if src["delegated"] == 0:
                    src["delegate"] = None
            else:
                return 4
            if amount > src["amount"]:
                return 1
            src["amount"] -= amount
            dst["amount"] += amount - self.skim
        elif kind == APPROVE_CHECKED:
            source, _mint, delegate, owner = accts[:4]
            if owner not in signers or owner != self.accounts[source]["owner"]:
                return 4
            self.accounts[source].update(delegate=delegate, delegated=amount)
        elif kind == REVOKE:
            source, owner = accts[:2]
            if owner not in signers or owner != self.accounts[source]["owner"]:
                return 4
            self.accounts[source].update(delegate=None, delegated=0)
        return 0

    @staticmethod
    def _balances(accounts: dict) -> list[dict]:
        return [{"accountIndex": i, "mint": a["mint"], "owner": a["owner"],
                 "uiTokenAmount": {"amount": str(a["amount"]), "decimals": 2}} for i, a in enumerate(accounts.values())]


class RpcFailure(Exception):
    def __init__(self, message: str, data: dict):
        super().__init__(message)
        self.data = data

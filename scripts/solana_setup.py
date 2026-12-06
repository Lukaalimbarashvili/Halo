"""One-time Solana DEVNET setup for the demo. Safe to run again: it only adds what is missing.

  1. keys: shopper (token owner, MOCK custody), Mtsveli (delegate + fee payer), one per registered shop
  2. devnet SOL for Mtsveli, to pay transaction fees (airdrop)
  3. the test token GELT (2 decimals; a TEST token, not GEL and not a stablecoin)
  4. token accounts, and 1000 GELT minted to the shopper
  5. the shopper signs SPL approve: Mtsveli may spend at most SOLANA_ALLOWANCE GELT from their account

Everything is written to .solana/ (gitignored). Devnet only: a mainnet RPC URL is refused.

Run: python scripts/solana_setup.py
"""
import asyncio
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import os  # noqa: E402

import httpx  # noqa: E402
from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env")

from solders.message import Message  # noqa: E402
from solders.system_program import CreateAccountParams, create_account  # noqa: E402
from solders.transaction import Transaction  # noqa: E402
from spl.token.constants import MINT_LEN, TOKEN_PROGRAM_ID  # noqa: E402
from spl.token.instructions import (approve_checked, create_idempotent_associated_token_account,  # noqa: E402
                                    get_associated_token_address, initialize_mint2, mint_to_checked)
from spl.token.models import ApproveCheckedParams, InitializeMint2Params, MintToCheckedParams  # noqa: E402

from common.money import from_tetri, to_tetri  # noqa: E402
from mtsveli.rails.solana import (DECIMALS, Rpc, RpcError, explorer_addr, explorer_tx, human_error,  # noqa: E402
                                  load_keypair, rpc_url, state_dir)

LAMPORTS_PER_SOL = 1_000_000_000
MIN_FEE_SOL = 0.05               # enough for the setup and many demo payments
START_BALANCE_GELT = 1000
FAUCET = "https://faucet.solana.com"


async def main() -> int:
    folder = state_dir()
    rpc = Rpc(rpc_url())
    allowance = to_tetri(os.getenv("SOLANA_ALLOWANCE") or 300)
    registry = json.loads((ROOT / "mtsveli" / "registry.json").read_text())
    print(f"Solana RPC: {rpc.url}")

    user = load_keypair("user", create=True, folder=folder)
    shield = load_keypair("shield", create=True, folder=folder)
    mint_kp = load_keypair("mint", create=True, folder=folder)
    merchants = {shop_id: load_keypair(f"merchant-{shop_id}", create=True, folder=folder) for shop_id in registry}
    print(f"shopper (owner, MOCK custody): {user.pubkey()}")
    print(f"mtsveli (delegate, fee payer):  {shield.pubkey()}")

    async def send(instructions, signers) -> str:
        blockhash = await rpc.blockhash()
        tx = Transaction(signers, Message.new_with_blockhash(instructions, shield.pubkey(), blockhash), blockhash)
        sig = await rpc.send(tx)
        if not await rpc.confirm(sig, wait_s=60):
            raise RuntimeError(f"transaction {sig} was not confirmed in time; run the script again")
        return sig

    # 2. SOL for fees
    balance = (await rpc.call("getBalance", [str(shield.pubkey())]))["value"]
    if balance < MIN_FEE_SOL * LAMPORTS_PER_SOL:
        try:
            print("requesting a devnet airdrop (1 SOL)...")
            sig = await rpc.call("requestAirdrop", [str(shield.pubkey()), LAMPORTS_PER_SOL])
            await rpc.confirm(sig, wait_s=60)
            balance = (await rpc.call("getBalance", [str(shield.pubkey())]))["value"]
        except (RpcError, httpx.HTTPError) as e:
            print(f"\nAirdrop failed ({human_error(e)}). Devnet faucets are rate-limited.")
        if balance < MIN_FEE_SOL * LAMPORTS_PER_SOL:
            print(f"\nMtsveli has no devnet SOL for fees. Get some at {FAUCET} for this address, then run this script again:")
            print(f"  {shield.pubkey()}\n")
            return 1
    print(f"mtsveli SOL: {balance / LAMPORTS_PER_SOL}")

    # 3. GELT mint (mint authority = Mtsveli; it is a demo test token)
    mint = mint_kp.pubkey()
    if not (await rpc.call("getAccountInfo", [str(mint), {"encoding": "base64"}]))["value"]:
        rent = await rpc.call("getMinimumBalanceForRentExemption", [MINT_LEN])
        await send([
            create_account(CreateAccountParams(from_pubkey=shield.pubkey(), to_pubkey=mint, lamports=rent,
                                               space=MINT_LEN, owner=TOKEN_PROGRAM_ID)),
            initialize_mint2(InitializeMint2Params(decimals=DECIMALS, program_id=TOKEN_PROGRAM_ID, mint=mint,
                                                   mint_authority=shield.pubkey(), freeze_authority=None)),
        ], [shield, mint_kp])
        print(f"GELT mint created: {mint}")

    # 4. token accounts + the shopper's balance
    user_ata = get_associated_token_address(user.pubkey(), mint)
    owners = [user.pubkey()] + [kp.pubkey() for kp in merchants.values()]
    for i in range(0, len(owners), 4):          # a few per transaction keeps it under the size limit
        await send([create_idempotent_associated_token_account(shield.pubkey(), o, mint) for o in owners[i:i + 4]], [shield])
    acct = await rpc.token_account(str(user_ata)) or {}
    if int((acct.get("tokenAmount") or {}).get("amount") or 0) < to_tetri(START_BALANCE_GELT) // 2:
        await send([mint_to_checked(MintToCheckedParams(program_id=TOKEN_PROGRAM_ID, mint=mint, dest=user_ata,
                                                        mint_authority=shield.pubkey(), amount=to_tetri(START_BALANCE_GELT),
                                                        decimals=DECIMALS))], [shield])
        print(f"minted {START_BALANCE_GELT} GELT to the shopper")

    # 5. the spending cap: the shopper (owner) approves Mtsveli as delegate
    sig = await send([approve_checked(ApproveCheckedParams(
        program_id=TOKEN_PROGRAM_ID, source=user_ata, mint=mint, delegate=shield.pubkey(), owner=user.pubkey(),
        amount=allowance, decimals=DECIMALS))], [shield, user])

    state = {
        "network": "devnet", "mint": str(mint), "user": str(user.pubkey()), "userAta": str(user_ata),
        "shield": str(shield.pubkey()), "approveSig": sig, "updatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "merchants": {shop_id: {"owner": str(kp.pubkey()), "ata": str(get_associated_token_address(kp.pubkey(), mint)),
                                "iban": registry[shop_id]["iban"]} for shop_id, kp in merchants.items()},
    }
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "state.json").write_text(json.dumps(state, indent=1))

    acct = await rpc.token_account(str(user_ata)) or {}
    print(f"\nspending cap: Mtsveli may spend {from_tetri(int(acct['delegatedAmount']['amount']))} GELT ({explorer_tx(sig)})")
    print(f"shopper balance: {from_tetri(int(acct['tokenAmount']['amount']))} GELT")
    print(f"shopper token account: {explorer_addr(str(user_ata))}")
    print("\nDone. Restart Mtsveli and choose the Solana rail in the dashboard.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except (RpcError, httpx.HTTPError, RuntimeError) as e:
        print(f"\nSetup stopped: {human_error(e)}")
        raise SystemExit(1)

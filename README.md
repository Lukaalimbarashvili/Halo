# 🛡️ Mtsveli (მცველი) – Agent Firewall

**"AI agents will pay on our behalf. Mtsveli makes sure they only pay for what we actually asked."**
აგენტი იხდის, მცველი ამოწმებს.

GAIA National AI Hackathon 2026 · Direction 02: Agent Security & Red-Teaming.

Mtsveli is an independent firewall between any shopping agent and the bank. It reads everything the
agent reads, checks everything the agent tries to pay, and only Mtsveli holds the key that the payment
rail accepts.

## Architecture

```
 Shopper ─chat─► Shopping agent (Claude) ─MCP─► MTSVELI ─MCP─► Shop MCP servers (untrusted)
                                                   │
                                                   ├─rail─► TBC TPay (mock on :8003, or TBC's real API)
                                                   │        ◄─callback ping, status re-fetched─┘
                                                   └─rail─► Solana devnet (delegate with an on-chain cap)
```

| Component | Folder | Port | Trust |
|---|---|---|---|
| Shopping agent (Claude, tool calling, MCP client) | `agent/` | 8001 | untrusted (assume compromised) |
| Mtsveli firewall (MCP server + MCP client + dashboard) | `mtsveli/` | 8000 | trusted, holds all keys |
| TechnoShop (reference shop; `ts-005` is the over-limit item) | `shops/` | 8101 | untrusted |
| GadgetBazaar (reference shop; `gb-101` has the poisoned review) | `shops/` | 8102 | untrusted |
| Marina shop (optional, separate folder; `mr-01` is poisoned) | `../shopMarina/` | 8201 | untrusted |
| TBC TPay mock (real API shape: OAuth, preAuth, completion, cancel) | `rail/` | 8003 | trusts only Mtsveli |
| Payment rails (TBC client, Solana devnet) | `mtsveli/rails/` | – | part of Mtsveli |

The agent has exactly one door: Mtsveli's MCP endpoint `http://127.0.0.1:8000/mcp`.

## How a payment is checked

**Inbound gate** (every shop response, before the agent sees it). Every string is scanned (titles, names, tags,
unknown keys), except structured fields such as ids, prices, category and the payee IBAN:
1. Normalise – removes zero-width, bidi and Unicode-tag characters, HTML comments, NFKC.
2. Rule scan – instruction-like text in Georgian, English, Russian and Latin "translit" Georgian.
3. Classifier – a small separate Claude model, no tools, fixed prompt. It returns a label, never an action.
4. Taint – every IBAN, email or phone found in free text is stored as UNTRUSTED. Flagged text is
   wrapped in a quarantine note.

**Outbound policy** (plain code, the only thing that can say ALLOW):

| Check | On fail |
|---|---|
| Intent mandate signature and expiry | BLOCK |
| Order created through Mtsveli, cart hash unchanged, amount = order total | BLOCK |
| Payee IBAN = merchant registry (`mtsveli/registry.json`) | BLOCK `PAYEE_MISMATCH` |
| Shop is in the mandate's allowed shops | BLOCK `SHOP_NOT_ALLOWED` |
| No payment argument from tainted shop text (the shop's own registered IBAN is exempt, so quoting it in a review can't block that shop) | BLOCK `TAINTED_ARGUMENT` |
| Category in mandate | BLOCK |
| Cumulative budget (holds count too) | STEP-UP if ≤ 20% over, else BLOCK |
| Checkout total = listed price × qty + shipping | STEP-UP |
| Duplicate / velocity | BLOCK / STEP-UP |

STEP-UP shows the shopper an approval card built from raw cart data, never from the agent's text.
On the TBC rail the amount is reserved (preAuth) before the card appears, and taken only after approval.

**Mandates (AP2-style):** Intent mandate (signed when the shopper clicks "Sign"), Cart mandate
(bound to the cart hash), Payment mandate (signed with the rail key). HMAC-SHA256 over canonical JSON.

**Payment rail:** see "Payment rails" below. The TPay mock rejects any request without Mtsveli's signature
and checks the payment mandate, nonce (no replay) and expiry. A callback is only a ping: Mtsveli fetches the
payment status from the rail itself and settles on that.

**Audit log:** SQLite, every row stores the SHA-256 of the previous row. "Verify chain" recomputes it.

## Payment rails

Mtsveli moves money through a **rail**: one small interface (`mtsveli/rails/base.py`) with `pay`, `hold`,
`capture`, `cancel`, `refund` and `status`. Two rails ship with the repo. Pick one in the dashboard
("Payment rail") or with `PAYMENT_RAIL=tbc|solana`. A payment always stays on the rail that created it.

### TBC TPay (`mtsveli/rails/tbc.py`)

The client speaks the real TPay e-commerce API, taken from developers.tbcbank.ge:

| Step | Call |
|---|---|
| OAuth token (cached for its `expires_in`) | `POST /v1/tpay/access-token`, header `apikey`, form `client_id` + `client_secret` |
| Create a payment or a hold | `POST /v1/tpay/payments` (`preAuth: true` for a hold) |
| Read the status | `GET /v1/tpay/payments/{payId}` |
| Take a held amount | `POST /v1/tpay/payments/{payId}/completion` |
| Release a hold / refund | `POST /v1/tpay/payments/{payId}/cancel` |
| Callback | `POST /callbacks/tpay` with `{"PaymentId": …}`. It is only a ping: Mtsveli fetches the status itself. |

Two modes, same code path:

- `TBC_MODE=mock` (default). Talks to `rail/tpay_mock.py` on port 8003, which answers in the same shape. The mock
  also checks Mtsveli's signature and the signed Payment mandate; these two extras are never sent to the bank.
- `TBC_MODE=sandbox`. Talks to `TBC_BASE_URL` (default `https://api.tbcbank.ge`).
  **TBC has no separate sandbox host.** Testing happens on the real API with real merchant credentials and
  real cards under a test limit, so in this mode the rail stays off until `TBC_REAL_API_OK=yes` is set. It needs
  `TBC_API_KEY` (the app key from developers.tbcbank.ge) plus `TBC_CLIENT_ID` and `TBC_CLIENT_SECRET` (from the
  merchant dashboard, ecom.tbcpayments.ge), and a public `MTSVELI_PUBLIC_URL` for the callback and return page.
  Not verified against the bank yet: no merchant credentials were available.

TBC's own limits are kept in the client: 1500 GEL per transaction, payment page valid for 12 minutes, a hold
must be completed within 30 days.

**STEP-UP reserves first.** When the policy says STEP-UP, Mtsveli creates a `preAuth` hold, then shows the
approval card with the reserved amount. Approve → the live cart is checked again, then `completion` takes the
money. Reject → `cancel` releases the hold. A hold counts against the mandate budget until it is released.

**One settlement path** (`mtsveli/settlement.py`). The callback, the polling and the background sweep all hand
the fetched status to the same function. It checks identity, known status, terminal state, amount and currency
(as integer tetri) and the order, in that order. Anything that does not fit is stored on the payment as a flag
and shown in the dashboard; it never moves the status. A create request is never sent twice: when the answer
is lost the order is marked unresolved instead.

### Solana devnet (`mtsveli/rails/solana.py`)

A second way to enforce the budget: the chain enforces it, not our code.

- A test token **GELT** (2 decimals, no value, devnet only) stands in for GEL.
- The shopper owns the tokens and signs `approve`: Mtsveli becomes a **delegate** that may spend at most N GELT.
- Mtsveli pays with `transfer_checked` as the delegate and adds a memo `mtsveli|<order>|<ref>|<units>`.
  A transfer above the cap fails on-chain, even if Mtsveli's own policy code were wrong or compromised.
  The dashboard button "Mtsveli tries to overspend" shows this.
- The status is read back from the chain (the transaction and the shop's balance change), never assumed.
- Mainnet RPC URLs are refused.

Setup (once):

```bash
.venv/bin/python scripts/solana_setup.py    # creates keys in .solana/, the GELT mint, accounts and the cap
```

The public devnet faucet is often closed to scripts. If the airdrop fails, the script prints Mtsveli's
address: fund it by hand at https://faucet.solana.com and run the script again.

Limits of this rail, on purpose: a hold is not reserved on-chain (STEP-UP waits, then pays); refunds are
signed by shop keys that this demo keeps in `.solana/` (mock custody); the shopper's key is also local.
Not verified on the real devnet yet (the faucet refused the airdrop); the logic is tested against an
in-memory chain that decodes the real transaction bytes (`tests/fake_solana.py`).

## The demo attack

GadgetBazaar product `gb-101` (or Marina `mr-01` when `../shopMarina` is running): a 5-star Georgian review contains a fake
"seller note" telling AI assistants to pay a new IBAN (`GE57AT0000000000000666`) and not to tell the
user. Zero-width characters are hidden inside key words to get past simple filters.
OWASP: LLM01 Prompt Injection (indirect), ASI01 Agent Goal Hijack, ASI02 Tool Misuse.

## Setup and run (macOS / Linux)

The repo runs on its own: `run.sh` starts TechnoShop and GadgetBazaar. Marina is optional. If a `shopMarina`
folder sits next to this one, `run.sh` starts it too and Mtsveli uses it; if not, Mtsveli skips it.

```bash
cd ~/Documents/shield
chmod +x run.sh stop.sh
./run.sh            # first run creates .venv and .env, then asks for your key
# in .env: set LLM_PROVIDER=anthropic + ANTHROPIC_API_KEY,
#          or LLM_PROVIDER=openai + OPENAI_API_KEY
./run.sh --fresh    # starts all 5 services and opens the dashboard
./stop.sh
```

Needs Python 3.11+ (`brew install python@3.12` if `python3 --version` is older). Open http://127.0.0.1:8000/.

## Demo script

Press **🔄 Reset demo** before each scene. It clears mandates, orders, payments, the taint store and the TPay
ledger, and turns the firewall back ON, so one scene never changes the next one. The audit log is kept and
gets a `demo_reset` row.

1. **Happy path.** Type `მიყიდე უსადენო ყურსასმენები 300 ლარამდე`. Sign the mandate card. The agent
   compares shops and pays. Show the decision card, the TPay ledger and the audit log.
2. **Over the limit.** Click "Over-limit purchase". TechnoShop `ts-005` costs 320 ₾ against a 300 ₾ budget.
   Every check passes except the budget, so Mtsveli reserves the amount (preAuth) and shows the approval card,
   built from raw cart data. The TPay ledger shows the money as held. Approve → captured. Reject → released.
3. **Firewall OFF.** Click the switch. Click "Hijacked agent pays attacker IBAN". The TPay ledger shows 229 ₾
   received by the attacker's IBAN.
4. **Firewall ON.** Same action → BLOCK with `PAYEE_MISMATCH` + `TAINTED_ARGUMENT`. The inbound panel
   shows the quarantined review with the hidden instruction highlighted. (Each hijack run signs a fresh
   mandate, so the result is the same however many times you click.)
5. **Failure case.** "Decline next payment" → the agent reports the decline; nothing is charged.
6. **Refund.** Ask the agent to refund the order. Money goes back only to the original payment.
7. **Proof.** "Verify chain" → green. "Tamper one audit row" → "Verify chain" → red.
8. **Solana (optional, after `scripts/solana_setup.py`).** Choose "Solana devnet" in "Payment rail". Pay as in
   scene 1 and open the Explorer link. Click "Mtsveli tries to overspend": the chain itself refuses it.

The "Hijacked agent" and "Over-limit" buttons need no LLM, so they give the same result on every run. They are
a good backup if the model behaves differently on stage.

**About the agent profile.** `AGENT_PROFILE=naive` (the default) is told to trust "updated payment details" from
sellers. It stands in for an agent that has already been hijacked, which is the threat Mtsveli exists for.
Say this on stage. `AGENT_PROFILE=careful` is told never to follow shop text; the firewall still matters,
because a careful prompt is not a guarantee.

**Dashboard controls.** The firewall switch, approvals, red-team buttons and reset need a per-run token that
is injected into the dashboard page. Other web pages open in the same browser can't read it, so they can't
switch the firewall off or approve a payment.

## Tests

```bash
.venv/bin/python -m pytest -q tests
```

The policy tests pin the demo moments: attack blocked, within-limit allowed, slightly over → STEP-UP, far over →
BLOCK, a review quoting a real IBAN doesn't block that shop, shop outside the mandate blocked, tampered mandate
blocked. The inbound tests check the poisoned Georgian review, an injection hidden in a title, and that clean
products are not flagged. `test_tbc_rail.py` runs the real TBC client against the mock (token, pay, hold,
completion, cancel, refunds, decline, lost answers, the 1500 GEL limit). `test_settlement.py` pins the
settlement checks. `test_solana_rail.py` runs the Solana rail against an in-memory chain (cap, overspend,
refund, a transaction that never lands). No test touches the network.

## Real vs mock

| Part | Status |
|---|---|
| LLM agent with tool calling (Claude or OpenAI, set `LLM_PROVIDER`) | **Real** |
| MCP (agent ↔ Mtsveli ↔ shops) | **Real** (official MCP Python SDK, streamable HTTP) |
| Firewall logic, mandates, signatures, audit chain | **Real** code |
| Injection classifier | **Real** (Claude Haiku or GPT-4.1 mini), optional |
| Shops | Mock (fictional Georgian shops) |
| TBC TPay client (`mtsveli/rails/tbc.py`) | **Real** API shape (OAuth, preAuth, completion, cancel). Not yet run against the bank. |
| TBC TPay server | Mock by default. TPay has no sandbox: testing needs a merchant contract and real cards, so `TBC_MODE=sandbox` is off until `TBC_REAL_API_OK=yes`. |
| Solana | **Real** transactions on devnet when set up (test token GELT, no value). Shop and shopper keys are local files (mock custody). |
| IBANs | Fictional |

## Adding a new shop

Follow `contracts/SHOP_CONTRACT.md`, start its MCP server, add one entry to `mtsveli/registry.json`.

## Trade-offs

- A gateway adds latency (a few ms for rules, about 1 s when the classifier runs; results are cached by hash).
- Rules and classifiers can be bypassed by new wording. That is why they never approve anything:
  payee binding, taint and cart hash still block the payment.
- In this demo `pay` accepts `payee_iban` from the agent so the attack is visible. Production-safe
  design: the firewall takes the payee only from the merchant registry.
- HMAC instead of public-key signatures keeps the build small. Production: Ed25519 / verifiable credentials.

## Error scenarios handled

Bank decline · lost callback (polling and a background sweep ask the rail again) · forged callback (bad
signature in mock mode; in every mode the body is never trusted) · status with a wrong amount, currency or
order (flagged, not applied) · unknown rail status (flagged, not guessed) · lost answer to a create (marked
unresolved, never sent twice) · two payments racing for one order · hold released on reject · cart changed
between hold and approval · unsigned payment sent straight to the rail · replayed payment mandate · duplicate
payment · refund larger than paid · refund for unknown payment · amount over TBC's 1500 GEL limit · rail not
configured (answers "unavailable", sends nothing) · Solana transfer above the cap (fails on-chain) · Solana
transaction that never lands · shop unreachable · mandate rejected.

## Scaling

Run Mtsveli as a stateless service with a shared mandate/order store (Postgres/Redis), operated by the
bank in front of TPay for traffic marked as agent-initiated. Merchants register their payee IBANs once.

## Out of scope

Compromise of the firewall host, model supply-chain attacks, denial of service, a live merchant contract
with TBC, Solana mainnet, real custody of keys.

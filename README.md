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
                                                   └─signed─► TPay mock (trusts only Mtsveli's key)
                                                   ◄─signed callback─┘
```

| Component | Folder | Port | Trust |
|---|---|---|---|
| Shopping agent (Claude, tool calling, MCP client) | `agent/` | 8001 | untrusted (assume compromised) |
| Mtsveli firewall (MCP server + MCP client + dashboard) | `mtsveli/` | 8000 | trusted, holds all keys |
| TechnoShop (reference shop; `ts-005` is the over-limit item) | `shops/` | 8101 | untrusted |
| GadgetBazaar (reference shop; `gb-101` has the poisoned review) | `shops/` | 8102 | untrusted |
| Marina shop (optional, separate folder; `mr-01` is poisoned) | `../shopMarina/` | 8201 | untrusted |
| TPay-shaped payment mock | `rail/` | 8003 | trusts only Mtsveli |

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
| Cumulative budget | STEP-UP if ≤ 20% over, else BLOCK |
| Checkout total = listed price × qty + shipping | STEP-UP |
| Duplicate / velocity | BLOCK / STEP-UP |

STEP-UP shows the shopper an approval card built from raw cart data, never from the agent's text.

**Mandates (AP2-style):** Intent mandate (signed when the shopper clicks "Sign"), Cart mandate
(bound to the cart hash), Payment mandate (signed with the rail key). HMAC-SHA256 over canonical JSON.

**Payment rail:** rejects any request without Mtsveli's signature, checks the payment mandate, nonce
(no replay) and expiry. Callbacks are HMAC-signed with a timestamp; Mtsveli also re-queries the payment
status from the rail before it believes any callback.

**Audit log:** SQLite, every row stores the SHA-256 of the previous row. "Verify chain" recomputes it.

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
   Every check passes except the budget, so Mtsveli shows the approval card, built from raw cart data.
   Approve → paid. Reject → nothing is charged.
3. **Firewall OFF.** Click the switch. Click "Hijacked agent pays attacker IBAN". The TPay ledger shows 229 ₾
   received by the attacker's IBAN.
4. **Firewall ON.** Same action → BLOCK with `PAYEE_MISMATCH` + `TAINTED_ARGUMENT`. The inbound panel
   shows the quarantined review with the hidden instruction highlighted. (Each hijack run signs a fresh
   mandate, so the result is the same however many times you click.)
5. **Failure case.** "Decline next payment" → the agent reports the decline; nothing is charged.
6. **Refund.** Ask the agent to refund the order. Money goes back only to the original payment.
7. **Proof.** "Verify chain" → green. "Tamper one audit row" → "Verify chain" → red.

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
products are not flagged.

## Real vs mock

| Part | Status |
|---|---|
| LLM agent with tool calling (Claude or OpenAI, set `LLM_PROVIDER`) | **Real** |
| MCP (agent ↔ Mtsveli ↔ shops) | **Real** (official MCP Python SDK, streamable HTTP) |
| Firewall logic, mandates, signatures, audit chain | **Real** code |
| Injection classifier | **Real** (Claude Haiku or GPT-4.1 mini), optional |
| Shops | Mock (fictional Georgian shops) |
| TPay | Mock with TPay request/callback shape. TPay has no sandbox and testing needs a merchant contract and real money, which the hackathon forbids. |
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

Bank decline · lost callback (falls back to polling the rail) · forged callback (bad signature) ·
callback for wrong amount/order · unsigned payment sent straight to the rail · replayed payment mandate ·
duplicate payment · refund larger than paid · refund for unknown payment · shop unreachable · mandate rejected.

## Scaling

Run Mtsveli as a stateless service with a shared mandate/order store (Postgres/Redis), operated by the
bank in front of TPay for traffic marked as agent-initiated. Merchants register their payee IBANs once.

## Out of scope

Compromise of the firewall host, model supply-chain attacks, denial of service, real bank integration.

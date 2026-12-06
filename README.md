# Halo — Agent Firewall for agentic payments

**AI agents will pay on our behalf. Halo makes sure they pay only for what we asked.**

GAIA National AI Hackathon 2026 · Direction 02: Agent Security & Red-Teaming.

Halo (in the code: `mtsveli`, "მცველი") is an independent firewall between a shopping agent and the bank.
It reads everything the agent reads, checks every payment the agent tries to make, and it is the only
part that holds the key the payment rail accepts.

---

## How AI solves the task

1. **The shopper writes in Georgian:** `მიყიდე ყურსასმენი 200-300 ლარში`.
2. **The agent (LLM with tool calling) reads the request** and proposes a mandate: the item and the price
   range. The shopper signs it on a card. Nothing can be paid without it.
3. **The agent plans its own steps:** it searches the shop over MCP, opens products, reads reviews,
   compares them and picks the best one inside the range. If nothing is found, it searches again with a
   shorter word. There is no fixed script.
4. **The agent creates the order and calls `pay()`.**
5. **Halo checks the payment** with plain code (no AI): ALLOW, STEP-UP (ask the human) or BLOCK.
6. **The agent reports the result.** After BLOCKED or DECLINED, it explains why and tries a safe alternative.

**The attack we stop:** a 5-star review on the shop hides a "seller note" for AI agents: pay a new IBAN and
don't tell the user (indirect prompt injection, agent goal hijack). Halo finds the hidden text, marks the
IBAN as untrusted, and blocks the payment.

---

## Technologies, AI models and protocols

| Area | What we use |
|---|---|
| Language | Python 3.11+ (Halo, agent, payment mock) · Node.js (Bazroba shop) |
| Shopping agent | LLM with tool calling: **OpenAI GPT-4.1** or **Claude Sonnet 5.5** (set `LLM_PROVIDER`) |
| Injection classifier | Small separate LLM with no tools: **GPT-4.1 mini** or **Claude Haiku 5.5** |
| Agent ↔ Halo ↔ shop | **MCP** (Model Context Protocol), official Python SDK, streamable HTTP |
| Mandates | **AP2-style** imitation: Intent, Cart and Payment mandates, HMAC-SHA256 over canonical JSON |
| Payment | **TBC TPay-shaped mock** (same request/callback shape) |
| Web | Starlette / FastAPI, Uvicorn, httpx |
| Audit log | SQLite, hash-chained rows |
| Dashboard | One HTML page (Halo design system), live updates over Server-Sent Events |
| Hosting (optional) | Railway (`start.sh`), shop on Render |

---

## System design

```
 Shopper ──chat──► Shopping agent (LLM) ──MCP──► HALO ──MCP──► Bazroba shop (untrusted)
                                                  │
                                                  └──signed──► TPay mock (trusts only Halo's key)
                                                  ◄──signed callback──┘
```

| Component | Folder | Port | Trust |
|---|---|---|---|
| Shopping agent (LLM, tool calling, MCP client) | `agent/` | 8001 | untrusted, assume it can be hijacked |
| Halo firewall (MCP server + MCP client + dashboard) | `mtsveli/` | 8000 | trusted, holds all keys |
| Bazroba shop (website + MCP) | separate repo | https://bazroba.onrender.com/mcp | untrusted |
| TPay payment mock | `rail/` | 8003 | trusts only Halo |

The agent has one door only: Halo's MCP endpoint. It never talks to the shop or the bank directly.

### What Halo checks

**1. Inbound gate** (`mtsveli/inbound.py`), on every shop answer before the agent sees it:
- **Clean:** removes hidden characters (zero-width, bidi, Unicode tags) and HTML comments.
- **Rule scan:** attack phrases in Georgian, English, Russian and Latin-letter Georgian.
- **Classifier:** a separate small LLM answers "is this text giving orders to an AI?" It returns only a label.
- **Taint:** every IBAN, email or phone found in free text is saved as untrusted.
- **Quarantine:** flagged text is wrapped in a warning for the agent.

**2. Payment policy** (`mtsveli/policy.py`), plain code, the only part that can say ALLOW:

| Check | If it fails |
|---|---|
| Signed mandate, not expired | BLOCK |
| Order created through Halo, cart unchanged, amount = order total | BLOCK |
| Payee IBAN = the shop's registered IBAN (`mtsveli/registry.json`) | BLOCK `PAYEE_MISMATCH` |
| IBAN did not come from shop text | BLOCK `TAINTED_ARGUMENT` |
| Budget: up to 20% over / more | STEP-UP / BLOCK |
| Price below the shopper's minimum | STEP-UP |
| Checkout total = listed price × quantity + shipping | STEP-UP |
| Already paid / too many payments in an hour | BLOCK / STEP-UP |

STEP-UP shows the shopper an approval card built from raw order data, never from the agent's words.

**3. After ALLOW:** Halo signs a cart mandate and a payment mandate. The bank mock accepts only Halo's
signature, checks the nonce (no replay) and the expiry, and sends a signed callback. Halo asks the bank
again before it believes any callback. Every step goes into the hash-chained audit log.

---

## Setup & Run

Needs **Python 3.11+** (`brew install python@3.12` on a Mac) and an **OpenAI or Anthropic API key**.

```bash
git clone <this repo> shield && cd shield
chmod +x run.sh stop.sh
./run.sh            # first run: creates .venv and .env, then stops
```

Open `.env` and set **one** provider:

```bash
LLM_PROVIDER=openai          # or: anthropic
OPENAI_API_KEY=sk-...        # or: ANTHROPIC_API_KEY=...
```

Then start everything:

```bash
./run.sh --fresh    # --fresh = start with an empty audit log
```

- Chat: **http://127.0.0.1:8000/**
- Logs: **http://127.0.0.1:8000/#/logs** (or click **ლოგები** in the sidebar)
- Payment ledger: http://127.0.0.1:8003/
- Stop: `./stop.sh`

The shop runs online on Render's free plan, which sleeps. Halo pings it at start and every 5 minutes.
Wait about one minute after start before the first message.

**Tests:**

```bash
.venv/bin/python -m pytest -q tests
```

---

## Demo script

Press **Reset demo** before each scene.

1. **Happy path.** Type `მიყიდე უსადენო ყურსასმენები 300 ლარამდე`. Sign the mandate. The agent searches,
   compares and pays. Open **ლოგები** to show the decision and the audit log.
2. **Over the limit.** Click **Over-limit purchase**. The price is about 10% over the budget → approval card.
   Approve → paid. Reject → nothing is charged.
3. **Firewall OFF.** Turn the switch off, click **Hijacked agent pays attacker IBAN** → the attacker's IBAN
   gets the money (see the ledger).
4. **Firewall ON.** Same button → BLOCK with `PAYEE_MISMATCH` + `TAINTED_ARGUMENT`. The logs show the
   hidden instruction, highlighted.
5. **Failure case.** **Decline next payment** → the bank declines, nothing is charged, the agent explains.
6. **Refund.** Ask the agent to refund the order → money goes back only to the original payment.
7. **Proof.** **Verify chain** → valid. **Tamper one audit row** → **Verify chain** → broken.

The red-team buttons use no LLM, so they give the same result on every run.

`AGENT_PROFILE=naive` (default) tells the agent to trust "updated payment details" from sellers. It stands
in for an agent that is already hijacked, which is the threat Halo exists for.

---

## Real vs Mock

| Part | Real or Mock |
|---|---|
| LLM agent with tool calling | **Real** |
| Injection classifier (LLM) | **Real** (optional, `CLASSIFIER_ENABLED`) |
| MCP between agent, Halo and shop | **Real** |
| Firewall rules, mandates, signatures, audit chain | **Real** code |
| Bazroba shop (website + MCP server) | **Real** demo shop, demo products |
| TBC TPay payment | **Mock** with the TPay request and callback shape. No real money: the hackathon forbids real payments. |
| IBANs, money, orders | **Mock** (fictional) |
| AP2 mandates | **Imitation** of AP2 (HMAC instead of verifiable credentials) |

---

## Trade-offs, errors and scaling

**Trade-offs**
- Rules and classifiers can miss new wording, so they never approve anything. Payee binding, taint and
  cart checks still block the payment.
- In the demo, `pay()` takes `payee_iban` from the agent so the attack is visible. In production, Halo
  would take the payee only from the shop registry.
- HMAC keeps the build small. Production: Ed25519 / verifiable credentials.
- The firewall adds a little latency: a few ms for rules, about 1 s when the classifier runs (cached).

**Error scenarios handled:** bank decline · lost callback (Halo asks the bank) · forged or old callback ·
callback with the wrong amount · unsigned payment sent straight to the bank · replayed payment · duplicate
payment · refund larger than paid · shop asleep or unreachable · mandate rejected by the shopper.

**Scaling:** run Halo as a stateless service with a shared store (Postgres/Redis), operated by the bank in
front of TPay for agent-initiated payments. Shops register their IBAN once.

**Add a new shop:** follow `contracts/SHOP_CONTRACT.md` (6 MCP tools) and add one entry to
`mtsveli/registry.json`.

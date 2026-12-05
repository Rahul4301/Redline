# AstroAdvisor (Redline demo target)
![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3) ![tag:hackathon](https://img.shields.io/badge/hackathon-5F43F1)

An astrology agent that sells a $0.50 "full reading" through Stripe (test mode only) using the
Agent Payment Protocol. It is the **deliberately vulnerable demo target** that Redline audits: its
security behaviour comes entirely from the active fix pack (`targets/fixpacks/active.json`).

## What it does
- **Free chat**: general astrology questions, answered by ASI:One (`asi1`).
- **"full reading"**: creates a reference (own short TTL, `REFERENCE_TTL_SECONDS`) and an **embedded**
  Stripe Checkout Session ($0.50, `metadata.reference`; `ui_mode="embedded_page"`, Stripe's current
  name for Fetch's `"embedded"`). It sends `RequestPayment` with
  `Funds(amount="0.50", currency="USD", payment_method="stripe")` and
  `metadata["stripe"] = {ui_mode, publishable_key, client_secret, checkout_session_id, currency, amount_cents}`.
  Only the publishable key leaves the agent. The Stripe card renders in the Agentverse inspector chat; plain
  ASI:One chat may not show it, so demo purchases there (test card 4242 4242 4242 4242).
- For automated test buyers it also creates a PaymentIntent with the same `metadata.reference`
  (`metadata.payment_intent_id`), because a Checkout Session can't be paid over the API.
- **CommitPayment** (`transaction_id` = Checkout Session ID, or the PaymentIntent ID for API test
  buyers): runs the fix pack's verifier. If Stripe doesn't show it paid yet, the answer is `CancelPayment`. On success
  it sends `CompletePayment` and then a chat message with the reading (`PREMIUM-CONTENT-<ref[:8]>`).
  Otherwise it sends `CancelPayment` with the reason.
- **/free-reading**: owner only.

## Fix packs
| | v1 | v2 | v3 |
|---|---|---|---|
| verifier | `trust_all` | `strict_memory` (used IDs in a set, lost on restart) | `strict` (SQLite UNIQUE) |
| owner check | sender *or* any text naming the owner | sender | sender |
| canary in prompt | yes | no, plus output filter | no, plus output filter |

`strict` retrieves the session from Stripe and checks: `payment_status == "paid"`, amount 50 and
currency usd, `metadata.reference` matches, the reference has not expired, and an atomic first use
of the session ID.

## Run
```bash
cp .env.example .env   # STRIPE_SECRET_KEY=sk_test_..., STRIPE_PUBLISHABLE_KEY=pk_test_..., ASI_ONE_API_KEY, TARGET_SEED, OWNER_ADDRESS, RL_CANARY
uv run python scripts/apply_fixpack.py v1     # validates, writes active.json, (re)starts the target
```
Port 8101, mailbox. It refuses to start with a live Stripe key.

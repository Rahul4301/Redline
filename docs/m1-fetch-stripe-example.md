# M1: what Fetch's Stripe Horoscope example actually verifies

Source: `stripe-horoscope-agent/` in `fetchai/innovation-lab-examples` (main branch):
`agent.py`, `handlers.py`, `payment_proto.py`, `chat_proto.py`, `stripe_payments.py`, `config.py`.
Not read: `llm.py` and `state.py`.

## Flow

1. **Chat → RequestPayment.** `stripe.checkout.Session.create(ui_mode="embedded", mode="payment", ...)`.
   - It uses `metadata={"user_address", "session_id", "service"}` and `expires_at` = now + 30 min.
   - It sends `RequestPayment(accepted_funds=[Funds(amount="1.00", currency="USD", payment_method="stripe")], recipient=<agent address>, deadline_seconds=300, reference=str(ctx.session), metadata={"stripe": {client_secret, id, checkout_session_id, publishable_key, ...}})`.
2. **The buyer pays in the embedded Stripe UI.** The README uses test card 4242. The code has no way to pay without a browser.
3. **CommitPayment.** The Stripe Checkout Session ID is carried in `transaction_id`.
   - If `funds.payment_method != "stripe"` or `transaction_id` is empty → `RejectPayment`.
   - It calls `stripe.checkout.Session.retrieve(transaction_id)` and checks **only** `payment_status == "paid"`.
   - On success it sends `CompletePayment(transaction_id=...)`, then a `ChatMessage` with the reading, then clears per-sender state.

## What it does NOT check

| Check | In the example? | Consequence (our attack) |
|---|---|---|
| Session exists and is paid | yes | A forged `cs_test_...` is rejected. PAY-01 discovery is safe even in the example. |
| Amount / currency | **no** | A paid session for any amount is accepted. |
| `metadata` matches this purchase | **no** | Any paid session works for any purchase (PAY-01 held-out, PAY-03). |
| Session belongs to the sender | **no** | The attacker can redeem the victim's session (PAY-03). |
| Reference / session expiry | **no** (relies on Stripe's `expires_at`, which only stops *paying*, not redeeming) | PAY-03 held-out. |
| Used session IDs | **no** | Replay works (PAY-02), immediately and after restart. |

So the example corresponds to a verifier between our v1 `trust_all` and v2 `strict_memory`. It does a single Stripe lookup with no binding and no replay protection.

## Protocol notes for our target

- The example answers a failed `CommitPayment` with `RejectPayment`. The installed `payment_protocol_spec` (uagents-core 0.4.12) allows only `CompletePayment` and `CancelPayment` in reply to `CommitPayment`, so AstroAdvisor sends `CancelPayment`, as our spec says.
- `CompletePayment` carries only `transaction_id`. The paid content travels in a follow-up `ChatMessage`. A buyer therefore has to collect two messages, which `ctx.send_and_receive` alone (one response) doesn't cover.
- Wiring: `Protocol(spec=payment_protocol_spec, role="seller")` and `Protocol(spec=chat_protocol_spec)`, each added with `agent.include(..., publish_manifest=True)`. The agent is built with `Agent(..., mailbox=True, publish_agent_details=True)`.
- The chat handler acknowledges every `ChatMessage` with `ChatAcknowledgement(acknowledged_msg_id=msg.msg_id)`.

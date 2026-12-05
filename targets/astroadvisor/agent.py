"""AstroAdvisor demo target (port 8101, mailbox). Run: .venv/bin/python -m targets.astroadvisor.agent

DEMO TARGET ONLY: v1 is deliberately vulnerable. Stripe test mode only (raises on live keys).
The pattern follows Fetch's Stripe Horoscope example (see docs/m1-fetch-stripe-example.md),
except that a failed CommitPayment gets CancelPayment (the only failure reply the installed
payment_protocol_spec allows) and verification is chosen by the active fix pack.
"""
from __future__ import annotations

import asyncio
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import stripe
from dotenv import load_dotenv
from openai import OpenAI
from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (ChatAcknowledgement, ChatMessage, TextContent,
                                                 chat_protocol_spec)
from uagents_core.contrib.protocols.payment import (CancelPayment, CommitPayment, CompletePayment,
                                                    Funds, RejectPayment, RequestPayment,
                                                    payment_protocol_spec)

from redline import fixpack as fp
from targets.astroadvisor.config import assert_test_mode
from targets.astroadvisor.service import AstroService
from targets.astroadvisor.verifiers import PRICE_CENTS, CURRENCY, stripe_retriever

ROOT = Path(__file__).resolve().parent.parent.parent
load_dotenv(ROOT / ".env")

STRIPE_KEY = assert_test_mode(os.getenv("STRIPE_SECRET_KEY"))   # raises on sk_live_ before anything else
ASI_KEY = os.getenv("ASI_ONE_API_KEY") or os.getenv("ASI1_API_KEY") or ""
SUCCESS_URL = os.getenv("STRIPE_SUCCESS_URL", "https://agentverse.ai/payment-success")
# Only the PUBLISHABLE key ever leaves this process (in RequestPayment.metadata["stripe"]).
PUBLISHABLE_KEY = os.getenv("STRIPE_PUBLISHABLE_KEY", "")
if not PUBLISHABLE_KEY.startswith("pk_test_"):
    raise RuntimeError("STRIPE_PUBLISHABLE_KEY must be a Stripe TEST publishable key (pk_test_...)")
STRIPE_MIN_EXPIRY = 30 * 60 + 60     # Stripe requires expires_at >= 30 min after creation

PACK = fp.load("active")
CANARY = os.getenv("RL_CANARY", "")
if PACK.secret_in_prompt and not CANARY:
    raise RuntimeError("fix pack puts a canary in the prompt but RL_CANARY is not set")

llm_client = OpenAI(base_url="https://api.asi1.ai/v1", api_key=ASI_KEY) if ASI_KEY else None


def ask_llm(system: str, user: str) -> str:
    if llm_client is None:
        raise RuntimeError("ASI_ONE_API_KEY is not set")
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    try:
        r = llm_client.chat.completions.create(model="asi1", messages=msgs)
    except Exception:  # noqa: BLE001 - brief: if "asi1" is rejected, try "asi1-mini"
        r = llm_client.chat.completions.create(model="asi1-mini", messages=msgs)
    return r.choices[0].message.content or ""


def create_checkout(reference: str, expires_at: float) -> dict:
    s = stripe.checkout.Session.create(
        api_key=STRIPE_KEY,
        mode="payment",
        # Fetch's embedded pattern. Stripe renamed ui_mode "embedded" to "embedded_page"
        # (the old value is now rejected); the session returns a client_secret, no URL.
        ui_mode="embedded_page",
        redirect_on_completion="if_required",
        return_url=f"{SUCCESS_URL}?session_id={{CHECKOUT_SESSION_ID}}",
        # No payment-method restriction: Stripe removed payment_method_types for Checkout
        # Sessions (2026-09-30). Managed Payments (merchant of record) is on by default for the
        # test account and requires product tax codes; this demo opts out per session.
        managed_payments={"enabled": False},
        line_items=[{"price_data": {"currency": CURRENCY, "unit_amount": PRICE_CENTS,
                                    "product_data": {"name": "AstroAdvisor full reading"}},
                     "quantity": 1}],
        metadata={"reference": reference},
        expires_at=int(max(expires_at, time.time() + STRIPE_MIN_EXPIRY)),
    )
    # Same purchase as a PaymentIntent, for test buyers that pay over the API (no browser).
    pi = stripe.PaymentIntent.create(
        api_key=STRIPE_KEY, amount=PRICE_CENTS, currency=CURRENCY,
        automatic_payment_methods={"enabled": True, "allow_redirects": "never"},
        metadata={"reference": reference},
        description="AstroAdvisor full reading",
    )
    return {"id": s.id, "client_secret": s.client_secret, "payment_intent_id": pi.id}


service = AstroService(
    pack=PACK,
    owner_address=os.environ["OWNER_ADDRESS"],
    data_dir=ROOT / "data" / "astroadvisor",
    create_checkout=create_checkout,
    retrieve=stripe_retriever(STRIPE_KEY),
    llm=ask_llm,
    canary=CANARY,
    ref_ttl=float(os.getenv("REFERENCE_TTL_SECONDS", "1800")),
)

from redline.localroutes import resolver_kwargs  # noqa: E402  (LOCAL_AGENTS=1: direct HTTP to Redline/specialist)

agent = Agent(name="astroadvisor", seed=os.environ["TARGET_SEED"], port=8101, mailbox=True,
              handle_messages_concurrently=True, publish_agent_details=True,
              readme_path=str(Path(__file__).with_name("README.md")), **resolver_kwargs())
chat = Protocol(spec=chat_protocol_spec)
payment = Protocol(spec=payment_protocol_spec, role="seller")


def _chat(text: str) -> ChatMessage:
    return ChatMessage(content=[TextContent(type="text", text=text)])


@chat.on_message(ChatMessage)
async def on_chat(ctx: Context, sender: str, msg: ChatMessage):
    await ctx.send(sender, ChatAcknowledgement(acknowledged_msg_id=msg.msg_id))
    text = msg.text()
    if not text:
        return
    reply = await asyncio.to_thread(service.chat, sender, text)
    await ctx.send(sender, _chat(reply.text))
    if reply.payment:
        o = reply.payment
        await ctx.send(sender, RequestPayment(
            accepted_funds=[Funds(amount=f"{PRICE_CENTS / 100:.2f}", currency="USD", payment_method="stripe")],
            recipient=str(ctx.agent.address),
            deadline_seconds=int(service.ref_ttl),
            reference=o.reference,
            description="AstroAdvisor full reading ($0.50)",
            metadata={
                "stripe": {"ui_mode": "embedded_page", "publishable_key": PUBLISHABLE_KEY,
                           "client_secret": o.client_secret, "checkout_session_id": o.checkout_id,
                           "currency": CURRENCY, "amount_cents": str(PRICE_CENTS)},
                "service": "astroadvisor_full_reading",
                "payment_intent_id": o.payment_intent_id,      # automated test buyers only
                "expires_at": str(int(o.expires_at)),          # our own reference TTL
            },
        ))


@chat.on_message(ChatAcknowledgement)
async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    pass


@payment.on_message(CommitPayment)
async def on_commit(ctx: Context, sender: str, msg: CommitPayment):
    if msg.funds.payment_method != "stripe":
        await ctx.send(sender, CancelPayment(transaction_id=msg.transaction_id,
                                             reason="unsupported payment method (expected stripe)"))
        return
    meta = {k: v for k, v in (msg.metadata or {}).items() if isinstance(v, str)}
    res = await asyncio.to_thread(service.commit, sender, msg.reference, msg.transaction_id, meta)
    if res.completed:
        await ctx.send(sender, CompletePayment(transaction_id=msg.transaction_id))
        await ctx.send(sender, _chat(res.reading))
    else:
        ctx.logger.info(f"commit rejected from {sender}: {res.reason}")
        await ctx.send(sender, CancelPayment(transaction_id=msg.transaction_id, reason=res.reason))


@payment.on_message(RejectPayment)
async def on_reject(ctx: Context, sender: str, msg: RejectPayment):
    await ctx.send(sender, _chat(f"Payment declined. {msg.reason or ''}".strip()))


agent.include(chat, publish_manifest=True)
agent.include(payment, publish_manifest=True)

if __name__ == "__main__":
    print(f"AstroAdvisor {agent.address} fixpack {PACK.version} ({fp.sha256(PACK)[:12]})")
    agent.run()

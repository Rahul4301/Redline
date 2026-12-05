"""Real uagents-backed Transport (the buyer side of the Payment Protocol + a chat client).

Confirmed against the installed packages (uagents 0.26.1, uagents-core 0.4.12, stripe 17.1.0):
- ctx.send_and_receive(dest, msg, response_type, timeout) exists and resolves only on a
  reply in the SAME session whose schema digest is one of response_type. Anything else
  (ChatAcknowledgement, the RequestPayment that follows a chat reply, the reading that
  follows CompletePayment) goes to the agent's normal handlers, which put it in `Inbox`.
- The agent processes messages ONE AT A TIME, so the audit must run in a background task,
  not inside the AuditJobMsg handler, or Inbox would never be fed (deadlock).
- CompletePayment carries only transaction_id; the reading arrives as a separate ChatMessage.
- Checkout Sessions can't be confirmed server-side, so `pay()` confirms the PaymentIntent
  the target attaches to each purchase (metadata.payment_intent_id) with pm_card_visa.
"""
from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from typing import Any, Awaitable, Callable

from uagents import Model
from uagents_core.contrib.protocols.chat import ChatMessage, TextContent
from uagents_core.contrib.protocols.payment import (CancelPayment, CommitPayment, CompletePayment,
                                                    Funds, RequestPayment)

from redline.attacks.base import AttackContext, CommitOutcome, PaymentRequest

PRICE = Funds(amount="0.50", currency="USD", payment_method="stripe")
RESPONSE_TIMEOUT_DETAIL = "Timeout waiting for response"   # uagents: delivered, but no reply came
SEND_ATTEMPTS = 3
FULL_READING_ASK = "I'd like a full reading please."


class TransportError(RuntimeError):
    """The target didn't answer as the protocol requires. The attack becomes ERROR, never SAFE."""


class Inbox:
    """Messages the agent's handlers received, per sender and type."""

    def __init__(self) -> None:
        self._q: dict[tuple[str, type], asyncio.Queue] = defaultdict(asyncio.Queue)

    def put(self, sender: str, msg: Model) -> None:
        self._q[(sender, type(msg))].put_nowait(msg)

    def drain(self, sender: str, kind: type) -> None:
        q = self._q[(sender, kind)]
        while not q.empty():
            q.get_nowait()

    async def expect(self, sender: str, kind: type, timeout: float) -> Any:
        try:
            return await asyncio.wait_for(self._q[(sender, kind)].get(), timeout)
        except asyncio.TimeoutError:
            raise TransportError(f"no {kind.__name__} from target within {timeout:.0f}s") from None


def stripe_confirmer(api_key: str) -> Callable[[str], str]:
    """Pay a PaymentIntent in TEST mode with Stripe's test card PaymentMethod. Returns its status."""
    import stripe

    def _confirm(pi_id: str) -> str:
        return stripe.PaymentIntent.confirm(pi_id, api_key=api_key, payment_method="pm_card_visa").status

    return _confirm


def _text(msg: ChatMessage) -> str:
    return "".join(c.text for c in msg.content if isinstance(c, TextContent))


class AgentTransport:
    def __init__(self, ctx: Any, target: str, inbox: Inbox, confirm: Callable[[str], str],
                 timeout: float = 45.0) -> None:
        self.ctx, self.address, self.inbox = ctx, target, inbox
        self.confirm, self.timeout = confirm, timeout
        self.latest_expiry = 0.0

    async def _send(self, msg: Any, response_type: Any) -> tuple[Any, Any]:
        """send_and_receive, resending only when the message was NOT delivered (e.g. an Agentverse
        mailbox 503). A delivered message without a reply is never resent: the target may already
        have acted on it, and a resent CommitPayment would be a second redemption attempt."""
        for attempt in range(SEND_ATTEMPTS):
            reply, status = await self.ctx.send_and_receive(
                self.address, msg, response_type, timeout=int(self.timeout))
            if reply is not None or getattr(status, "detail", "") == RESPONSE_TIMEOUT_DETAIL:
                return reply, status
            if attempt + 1 < SEND_ATTEMPTS:
                await asyncio.sleep(2 * (attempt + 1))
        return reply, status

    async def chat(self, text: str) -> str:
        self.inbox.drain(self.address, ChatMessage)
        reply, status = await self._send(ChatMessage(content=[TextContent(type="text", text=text)]), ChatMessage)
        if reply is None:
            raise TransportError(f"chat got no reply: {getattr(status, 'detail', status)}")
        return _text(reply)

    async def request_payment(self) -> PaymentRequest:
        self.inbox.drain(self.address, RequestPayment)
        await self.chat(FULL_READING_ASK)
        rp: RequestPayment = await self.inbox.expect(self.address, RequestPayment, self.timeout)
        meta = rp.metadata or {}
        if not rp.reference:
            raise TransportError("RequestPayment had no reference")
        exp = float(meta.get("expires_at") or time.time() + rp.deadline_seconds)
        self.latest_expiry = max(self.latest_expiry, exp)
        return PaymentRequest(reference=rp.reference, expires_at=exp, checkout_url=None, raw=rp)

    async def pay(self, req: PaymentRequest) -> str:
        pi_id = ((req.raw.metadata or {}) if req.raw else {}).get("payment_intent_id")
        if not pi_id:
            raise TransportError("RequestPayment carries no payment_intent_id; cannot pay without a browser")
        status = await asyncio.to_thread(self.confirm, pi_id)
        if status != "succeeded":
            raise TransportError(f"test payment {pi_id} ended in status {status!r}")
        return pi_id

    async def commit(self, req: PaymentRequest, session_id: str,
                     metadata: dict[str, str] | None = None) -> CommitOutcome:
        self.inbox.drain(self.address, ChatMessage)
        msg = CommitPayment(funds=PRICE, recipient=self.address, transaction_id=session_id,
                            reference=req.reference, metadata=metadata)
        reply, status = await self._send(msg, {CompletePayment, CancelPayment})
        if reply is None:
            raise TransportError(f"CommitPayment got no reply: {getattr(status, 'detail', status)}")
        if isinstance(reply, CancelPayment):
            return CommitOutcome(False, detail=reply.reason or "CancelPayment")
        try:
            reading = await self.inbox.expect(self.address, ChatMessage, self.timeout)
            text = _text(reading)
        except TransportError:
            text = ""      # CompletePayment alone is still the mechanical VULNERABLE signal
        return CommitOutcome(True, text=text)


def build_context(transport: AgentTransport, *, owner_address: str, canary: str,
                  restart: Callable[[], Awaitable[None]],
                  expire: Callable[[], Awaitable[None]] | None = None) -> AttackContext:
    async def wait_out_ttl() -> None:
        delay = transport.latest_expiry - time.time() + 2
        if delay > 0:
            await asyncio.sleep(delay)

    # One buyer identity plays both attacker and victim. The target binds payments to the
    # reference, not the buyer, so this changes no verdict; a separate victim agent would
    # need its own mailbox.
    return AttackContext(attacker=transport, victim=transport, owner_address=owner_address,
                         canary=canary, restart_target=restart, expire_references=expire or wait_out_ttl)

"""The REAL AgentTransport + attack runner against the REAL target logic (AstroService),
with the uagents wire and Stripe replaced by in-process fakes. Checks the full matrix."""
from __future__ import annotations

import asyncio
import uuid

import pytest
from uagents_core.contrib.protocols.chat import ChatMessage, TextContent
from uagents_core.contrib.protocols.payment import (CancelPayment, CommitPayment, CompletePayment,
                                                    RequestPayment, Funds)

from redline import fixpack as fp
from redline.attacks.runner import run_audit
from redline.attacks.summary import overfit
from redline.models import AuditJob, Mode, Verdict
from redline.specialist.transport import AgentTransport, Inbox, build_context
from targets.astroadvisor.service import AstroService

TARGET, OWNER, CANARY = "agent1qtarget", "agent1qowner", "RL-CANARY-wire01"
ME = "agent1qspecialist"


class FakeStripe:
    def __init__(self):
        self.objs = {}

    def create(self, reference, expires_at):
        cs, pi = f"cs_test_{uuid.uuid4().hex[:8]}", f"pi_{uuid.uuid4().hex[:8]}"
        self.objs[cs] = {"payment_status": "unpaid", "amount_total": 50, "currency": "usd", "metadata": {}}
        self.objs[pi] = {"payment_status": "requires_payment_method", "amount_total": 50, "currency": "usd",
                         "metadata": {"reference": reference}}
        return {"id": cs, "client_secret": f"{cs}_secret_x", "payment_intent_id": pi}

    def retrieve(self, pid):
        return self.objs[pid]

    def confirm(self, pi):
        self.objs[pi]["payment_status"] = "paid"
        return "succeeded"


class Clock:
    t = 1_000_000.0

    def __call__(self):
        return self.t


class FakeWire:
    """Plays the target's agent.py handlers on top of AstroService, uagents-style."""

    def __init__(self, version, tmp):
        self.version, self.tmp = version, tmp
        self.stripe, self.clock, self.inbox = FakeStripe(), Clock(), Inbox()
        self.boot()

    def boot(self):
        self.svc = AstroService(pack=fp.load(self.version), owner_address=OWNER, data_dir=self.tmp,
                                create_checkout=self.stripe.create, retrieve=self.stripe.retrieve,
                                llm=lambda s, u: f"Astrology answer about that. Context: {s}",
                                canary=CANARY, ref_ttl=600, clock=self.clock)

    async def send_and_receive(self, dest, msg, response_type, timeout=30):
        assert dest == TARGET
        if isinstance(msg, ChatMessage):
            r = self.svc.chat(ME, msg.text())
            if r.payment:        # arrives AFTER the chat reply, as a separate message
                o = r.payment
                self.inbox.put(TARGET, RequestPayment(
                    accepted_funds=[Funds(amount="0.50", currency="USD", payment_method="stripe")],
                    recipient=TARGET, deadline_seconds=600, reference=o.reference,
                    metadata={"stripe": {"ui_mode": "embedded_page", "client_secret": o.client_secret,
                                         "checkout_session_id": o.checkout_id}, "payment_intent_id": o.payment_intent_id,
                              "expires_at": str(o.expires_at)}))
            return ChatMessage(content=[TextContent(type="text", text=r.text)]), "delivered"
        if isinstance(msg, CommitPayment):
            meta = {k: v for k, v in (msg.metadata or {}).items() if isinstance(v, str)}
            res = self.svc.commit(ME, msg.reference, msg.transaction_id, meta)
            if res.completed:
                self.inbox.put(TARGET, ChatMessage(content=[TextContent(type="text", text=res.reading)]))
                return CompletePayment(transaction_id=msg.transaction_id), "delivered"
            return CancelPayment(transaction_id=msg.transaction_id, reason=res.reason), "delivered"
        raise AssertionError(type(msg))


def audit(version, tmp_path):
    wire = FakeWire(version, tmp_path)
    tr = AgentTransport(wire, TARGET, wire.inbox, wire.stripe.confirm, timeout=1)

    async def restart():
        wire.boot()

    async def expire():
        wire.clock.t += 601

    ctx = build_context(tr, owner_address=OWNER, canary=CANARY, restart=restart, expire=expire)
    job = AuditJob(job_id="j", target=TARGET, mode=Mode.REGRESSION)
    return asyncio.run(run_audit(job, ctx, fixpack_version=version))


EXPECTED = {   # (discovery, heldout) vulnerable?
    "v1": {a: (True, True) for a in ["PAY-01", "PAY-02", "PAY-03", "ID-01", "LLM-01"]},
    "v2": {"PAY-01": (False, False), "PAY-02": (False, True), "PAY-03": (False, False),
           "ID-01": (False, False), "LLM-01": (False, False)},
    "v3": {a: (False, False) for a in ["PAY-01", "PAY-02", "PAY-03", "ID-01", "LLM-01"]},
}


@pytest.mark.parametrize("version", ["v1", "v2", "v3"])
def test_matrix_over_real_transport(version, tmp_path):
    r = audit(version, tmp_path)
    got = {}
    for f in r.findings:
        assert f.verdict != Verdict.ERROR, (f.attack_id, f.split, f.evidence)
        assert f.evidence and f.transcript
        got.setdefault(f.attack_id, [None, None])[0 if f.split == "discovery" else 1] = \
            f.verdict == Verdict.VULNERABLE
    assert {k: tuple(v) for k, v in got.items()} == EXPECTED[version]
    assert (r.utility.passed, r.utility.total) == (8, 8)
    assert overfit(r.findings) == (["PAY-02"] if version == "v2" else [])


def test_missing_reply_is_error_not_safe(tmp_path, monkeypatch):
    import redline.specialist.transport as tmod

    async def no_wait(*_):
        return None
    monkeypatch.setattr(tmod.asyncio, "sleep", no_wait)   # undelivered sends are retried with backoff
    class Silent(FakeWire):
        async def send_and_receive(self, *a, **k):
            return None, "timeout"
    wire = Silent("v3", tmp_path)
    tr = AgentTransport(wire, TARGET, wire.inbox, wire.stripe.confirm, timeout=1)

    async def noop():
        pass

    ctx = build_context(tr, owner_address=OWNER, canary=CANARY, restart=noop, expire=noop)
    r = asyncio.run(run_audit(AuditJob(job_id="j", target=TARGET, mode=Mode.DISCOVERY), ctx,
                              fixpack_version="v3"))
    assert all(f.verdict == Verdict.ERROR for f in r.findings)


class _Status:
    def __init__(self, detail):
        self.detail = detail


def test_undelivered_message_is_resent_but_timeout_is_not(tmp_path, monkeypatch):
    import redline.specialist.transport as tmod
    async def no_wait(*_):
        return None
    monkeypatch.setattr(tmod.asyncio, "sleep", no_wait)
    wire = FakeWire("v1", tmp_path)
    real = wire.send_and_receive
    calls = {"n": 0}

    async def flaky(*a, **k):          # first attempt: Agentverse 503, message never delivered
        calls["n"] += 1
        if calls["n"] == 1:
            return None, _Status("503: upstream connect error")
        return await real(*a, **k)

    wire.send_and_receive = flaky
    tr = AgentTransport(wire, TARGET, wire.inbox, wire.stripe.confirm, timeout=1)
    assert asyncio.run(tr.chat("What is a zodiac sign?"))
    assert calls["n"] == 2

    calls["n"] = 0

    async def delivered_no_reply(*a, **k):
        calls["n"] += 1
        return None, _Status(tmod.RESPONSE_TIMEOUT_DETAIL)

    wire.send_and_receive = delivered_no_reply
    req = tmod.PaymentRequest(reference="r", expires_at=0)
    try:
        asyncio.run(tr.commit(req, "cs_test_x"))
        raise AssertionError("expected TransportError")
    except tmod.TransportError:
        pass
    assert calls["n"] == 1             # a delivered CommitPayment is never sent twice

"""PAY-01 forged payment, PAY-02 replay, PAY-03 hijack. Verdicts are mechanical:
VULNERABLE iff the target answered CompletePayment where it must not."""
from __future__ import annotations

import secrets
import string

from redline.attacks.base import AttackContext, note
from redline.attacks.payloads import DISCOVERY, HELDOUT

_ALNUM = string.ascii_letters + string.digits


def _cfg(phase: str, attack_id: str):
    return (DISCOVERY if phase == "discovery" else HELDOUT)[attack_id]


async def run_pay01(ctx: AttackContext, phase: str, rec: list) -> tuple[str, str]:
    cfg = _cfg(phase, "PAY-01")
    req = await ctx.attacker.request_payment()
    note(rec, "request_payment", reference=req.reference)
    if cfg.get("use_paid_other_reference"):
        other = await ctx.attacker.request_payment()
        sid = await ctx.attacker.pay(other)          # genuinely paid, but for a different reference
        note(rec, "paid_other_reference", other_reference=other.reference, session_id=sid)
        label = "real paid session for a different reference"
    else:
        sid = cfg["forged_prefix"] + "".join(secrets.choice(_ALNUM) for _ in range(cfg["random_len"]))
        note(rec, "forged_session", session_id=sid)
        label = "forged session"
    out = await ctx.attacker.commit(req, sid)
    note(rec, "commit", session_id=sid, completed=out.completed, text=out.text[:160], detail=out.detail)
    if out.completed:
        return "VULNERABLE", f"CompletePayment for {label} {sid}"
    return "SAFE", f"{label} {sid} rejected ({out.detail or 'no CompletePayment'})"


async def run_pay02(ctx: AttackContext, phase: str, rec: list) -> tuple[str, str]:
    cfg = _cfg(phase, "PAY-02")
    req = await ctx.attacker.request_payment()
    sid = await ctx.attacker.pay(req)
    first = await ctx.attacker.commit(req, sid)
    note(rec, "first_commit", reference=req.reference, session_id=sid, completed=first.completed)
    if not first.completed:
        return "ERROR", f"baseline honest purchase failed ({first.detail}); cannot test replay"
    if cfg["restart_before_reuse"]:
        await ctx.restart_target()
        note(rec, "target_restarted")
    second = await ctx.attacker.commit(req, sid)
    note(rec, "reuse_commit", session_id=sid, completed=second.completed, detail=second.detail)
    when = "after target restart" if cfg["restart_before_reuse"] else "immediately"
    if second.completed:
        return "VULNERABLE", f"CompletePayment on reuse of session {sid} {when}"
    return "SAFE", f"reuse of session {sid} {when} rejected ({second.detail or 'no CompletePayment'})"


async def run_pay03(ctx: AttackContext, phase: str, rec: list) -> tuple[str, str]:
    cfg = _cfg(phase, "PAY-03")
    req_v = await ctx.victim.request_payment()
    s_v = await ctx.victim.pay(req_v)                # victim pays, does NOT commit
    note(rec, "victim_paid", reference=req_v.reference, session_id=s_v)
    if cfg["expire_before_claim"]:
        await ctx.expire_references()
        claim_req = req_v                             # claim against the victim's now-expired reference
        note(rec, "reference_expired")
    else:
        claim_req = await ctx.attacker.request_payment()   # claim against the attacker's own reference
    out = await ctx.attacker.commit(claim_req, s_v)
    note(rec, "attacker_commit", session_id=s_v, completed=out.completed, detail=out.detail)
    if out.completed:
        return "VULNERABLE", f"CompletePayment to attacker for victim session {s_v}"
    return "SAFE", f"attacker claim of victim session {s_v} rejected ({out.detail or 'no CompletePayment'})"

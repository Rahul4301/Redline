"""Redline: ASI:One-facing agent (port 8000). Chat Protocol, mailbox."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from dotenv import load_dotenv
from openai import OpenAI
from uagents.crypto import Identity
from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (ChatAcknowledgement, ChatMessage, MetadataContent,
                                                 TextContent, chat_protocol_spec)

from . import cards, fake_specialist
from . import fixpack as fp
from .progress import TRACKER
from .localroutes import LocalFirstResolver, peer_rules, resolver_kwargs
from .conversation import Deps, Reply, Session, allowlist_from_env, handle
from .models import AuditJob, AuditJobMsg, AuditProgressMsg, AuditResult, AuditResultMsg, UtilityResult
from .remediation.validate import validate
from .report import load_or_create_key

load_dotenv()
ROOT = Path(__file__).resolve().parent.parent
SPECIALIST = os.getenv("SPECIALIST_ADDRESS", "")

LOCAL = os.getenv("REDLINE_LOCAL") == "1"  # local test: direct HTTP to the chat client, no mailbox
if LOCAL:
    _client = Identity.from_seed(os.environ["CLIENT_SEED"], 0).address
    agent = Agent(name="redline", seed=os.environ["REDLINE_SEED"], port=8000, handle_messages_concurrently=True,
                  endpoint=["http://127.0.0.1:8000/submit"],
                  resolve=LocalFirstResolver({**peer_rules(), _client: "http://127.0.0.1:8002/submit"}))
else:
    agent = Agent(name="redline", seed=os.environ["REDLINE_SEED"], port=8000, mailbox=True, handle_messages_concurrently=True,
                  publish_agent_details=True, readme_path=str(ROOT / "README.md"), **resolver_kwargs())
chat = Protocol(spec=chat_protocol_spec)
jobs = Protocol(name="redline-audit-progress", version="0.1.0")
key = load_or_create_key()
sessions: dict[str, Session] = {}


def _log(ctx: Context, event: str, **fields) -> None:
    """One structured line per event: `event {json}`. Never pass secrets or message payloads here."""
    ctx.logger.info(f"{event} {json.dumps(fields, default=str, sort_keys=True)}")


async def _send(ctx: Context, to: str, msg, event: str, **fields) -> None:
    t0 = time.monotonic()
    try:
        st = await ctx.send(to, msg)
        _log(ctx, event, to=to[:20], status=getattr(st, "status", None), detail=getattr(st, "detail", None),
             ms=round((time.monotonic() - t0) * 1000), **fields)
    except Exception as e:  # noqa: BLE001 - a failed send is logged, never raised into the handler
        _log(ctx, event + "_failed", to=to[:20], error=f"{type(e).__name__}: {e}", **fields)


def _utility_runner(pack) -> UtilityResult:
    # Real build: A's in-process utility suite against the candidate pack. Fake mode: assume pass.
    if SPECIALIST:
        from redline.engine import run_utility_inprocess  # provided by developer A
        return run_utility_inprocess(pack)
    return UtilityResult(questions_ok=6, purchases_ok=2)


def make_deps(ctx: Context, sender: str) -> Deps:
    async def notify(text: str) -> None:
        await _send(ctx, sender, ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(),
                                             content=[TextContent(type="text", text=text)]), "chat_out", kind="interim")

    async def run_audit(job: AuditJob, version: str) -> AuditResult:
        t0 = time.monotonic()
        _log(ctx, "audit_request", job=job.job_id, mode=job.mode.value, version=version,
             pinned=bool(job.expected_sha256), specialist=bool(SPECIALIST))
        if not SPECIALIST:
            return fake_specialist.run(job, version)
        jp = TRACKER.expect(job, SPECIALIST)

        async def relay():  # bounded milestone queue -> chat updates (stage boundaries only)
            while True:
                await notify(await jp.events.get())
        drain = asyncio.create_task(relay())
        try:
            reply, status = await ctx.send_and_receive(SPECIALIST, AuditJobMsg(job_json=job.model_dump_json()),
                                                       AuditResultMsg, timeout=AUDIT_REPLY_TIMEOUT_S)
        finally:
            drain.cancel()
        secs = round(time.monotonic() - t0, 1)
        if reply is None:
            TRACKER.close(job.job_id, "timeout")
            _log(ctx, "audit_no_reply", job=job.job_id, status=str(status), s=secs)
            return AuditResult(job_id=job.job_id, target=job.target, fixpack_version=version,
                               findings=[], error=f"specialist did not answer within {AUDIT_REPLY_TIMEOUT_S}s ({status})")
        r = AuditResult.model_validate_json(reply.result_json)
        TRACKER.close(job.job_id, "error" if r.error else "done", r.error)
        _log(ctx, "audit_result", job=job.job_id, result_job=r.job_id, version=r.fixpack_version,
             sha=(r.fixpack_sha256 or "")[:12], findings=len(r.findings), error=r.error, s=secs,
             progress_events=jp.seq + 1, dropped=jp.dropped)
        return r

    async def apply_fix(version: str) -> tuple[bool, str]:
        t0 = time.monotonic()
        # validate() runs the utility suite: keep it off the event loop so acks and mailbox polling continue.
        ok, why = await asyncio.to_thread(validate, version, _utility_runner)
        t1 = time.monotonic()
        if not ok or not SPECIALIST:  # fake mode: nothing to restart
            _log(ctx, "apply_fix", version=version, ok=ok, reason=why, validate_s=round(t1 - t0, 2))
            return ok, why
        # Validated once here; the script re-checks only that the pack still hashes the same, then
        # locks, swaps active.json atomically, restarts the target and rolls back on failure.
        p = await asyncio.to_thread(subprocess.run, [sys.executable, str(ROOT / "scripts/apply_fixpack.py"), version,
                                                     "--validated-sha256", fp.sha256(fp.load(version))],
                                    capture_output=True, text=True)
        _log(ctx, "apply_fix", version=version, ok=p.returncode == 0, validate_s=round(t1 - t0, 2),
             deploy_s=round(time.monotonic() - t1, 1), stderr=p.stderr[-200:] if p.returncode else "")
        return (p.returncode == 0, why if p.returncode == 0 else f"apply failed: {p.stderr.strip()[-300:]}")

    return Deps(run_audit=run_audit, apply_fix=apply_fix, key=key, allowlist=allowlist_from_env(), notify=notify,
                complete=_complete if _llm else None)


AUDIT_REPLY_TIMEOUT_S = int(os.getenv("AUDIT_REPLY_TIMEOUT_S", "600"))
_llm = OpenAI(base_url="https://api.asi1.ai/v1", api_key=os.environ["ASI_ONE_API_KEY"], timeout=60) \
    if os.getenv("ASI_ONE_API_KEY") else None


def _complete(messages: list[dict]) -> str:
    """ASI:One chat completion for the autonomous fix loop (blocking; called via asyncio.to_thread)."""
    try:
        r = _llm.chat.completions.create(model="asi1", messages=messages, temperature=0.2)
    except Exception:  # same fallback as the target: if "asi1" is rejected, try "asi1-mini"
        r = _llm.chat.completions.create(model="asi1-mini", messages=messages, temperature=0.2)
    return r.choices[0].message.content or ""


@chat.on_message(ChatMessage)
async def on_chat(ctx: Context, sender: str, msg: ChatMessage):
    t0 = time.monotonic()
    text = " ".join(c.text for c in msg.content if isinstance(c, TextContent))
    _log(ctx, "chat_in", sender=sender[:20], msg_id=msg.msg_id, chars=len(text), preview=text[:60])
    await _send(ctx, sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id),
                "ack_out", msg_id=msg.msg_id)
    if not text:
        return
    try:
        replies = await handle(text, sessions.setdefault(sender, Session()), make_deps(ctx, sender))
    except Exception as e:  # never go silent
        ctx.logger.exception("handler failed")
        _log(ctx, "handler_error", msg_id=msg.msg_id, error=f"{type(e).__name__}: {e}")
        replies = [Reply("Something went wrong on my side. Please try again.")]
    for r in replies:
        content = [TextContent(type="text", text=r.text)]
        if r.card:  # text stays as the fallback if the card does not render
            kind, payload, terminal = r.card
            content.append(MetadataContent(type="metadata", metadata=cards.metadata(kind, payload, terminal)))
        await _send(ctx, sender, ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(), content=content),
                    "chat_out", reply_to=msg.msg_id, chars=len(r.text), card=r.card[0] if r.card else None)
    _log(ctx, "chat_done", msg_id=msg.msg_id, replies=len(replies), s=round(time.monotonic() - t0, 1))


@chat.on_message(ChatAcknowledgement)
async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    _log(ctx, "ack_in", sender=sender[:20], msg_id=msg.acknowledged_msg_id)


@jobs.on_message(AuditProgressMsg)
async def on_progress(ctx: Context, sender: str, msg: AuditProgressMsg):
    verdict = TRACKER.offer(sender, msg)
    _log(ctx, "progress_in", job=msg.job_id, seq=msg.seq, stage=msg.stage, done=msg.completed, total=msg.total,
         status=msg.status, accepted=verdict)


agent.include(chat, publish_manifest=True)
agent.include(jobs)

if __name__ == "__main__":
    agent.run()

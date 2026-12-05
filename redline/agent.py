"""Redline: ASI:One-facing agent (port 8000). Chat Protocol, mailbox."""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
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
from .localroutes import LocalFirstResolver, peer_rules, resolver_kwargs
from .conversation import Deps, Reply, Session, allowlist_from_env, handle
from .models import AuditJob, AuditJobMsg, AuditResult, AuditResultMsg, UtilityResult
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
key = load_or_create_key()
sessions: dict[str, Session] = {}


def _utility_runner(pack) -> UtilityResult:
    # Real build: A's in-process utility suite against the candidate pack. Fake mode: assume pass.
    if SPECIALIST:
        from redline.engine import run_utility_inprocess  # provided by developer A
        return run_utility_inprocess(pack)
    return UtilityResult(questions_ok=6, purchases_ok=2)


def make_deps(ctx: Context, sender: str) -> Deps:
    async def notify(text: str) -> None:
        await ctx.send(sender, ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(),
                                           content=[TextContent(type="text", text=text)]))

    async def run_audit(job: AuditJob, version: str) -> AuditResult:
        if not SPECIALIST:
            return fake_specialist.run(job, version)
        reply, status = await ctx.send_and_receive(SPECIALIST, AuditJobMsg(job_json=job.model_dump_json()),
                                                   AuditResultMsg, timeout=600)
        if reply is None:
            return AuditResult(job_id=job.job_id, target=job.target, fixpack_version=version,
                               findings=[], error=f"specialist did not answer ({status})")
        return AuditResult.model_validate_json(reply.result_json)

    async def apply_fix(version: str) -> tuple[bool, str]:
        ok, why = validate(version, _utility_runner)
        if not ok or not SPECIALIST:  # fake mode: nothing to restart
            return ok, why
        p = await asyncio.to_thread(subprocess.run, [sys.executable, str(ROOT / "scripts/apply_fixpack.py"), version],
                                    capture_output=True, text=True)
        return (p.returncode == 0, why if p.returncode == 0 else f"apply script failed: {p.stderr[-200:]}")

    return Deps(run_audit=run_audit, apply_fix=apply_fix, key=key, allowlist=allowlist_from_env(), notify=notify,
                complete=_complete if _llm else None)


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
    await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc),
                                               acknowledged_msg_id=msg.msg_id))
    text = " ".join(c.text for c in msg.content if isinstance(c, TextContent))
    if not text:
        return
    try:
        replies = await handle(text, sessions.setdefault(sender, Session()), make_deps(ctx, sender))
    except Exception:  # never go silent
        ctx.logger.exception("handler failed")
        replies = [Reply("Something went wrong on my side. Please try again.")]
    for r in replies:
        content = [TextContent(type="text", text=r.text)]
        if r.card:  # text stays as the fallback if the card does not render
            kind, payload, terminal = r.card
            content.append(MetadataContent(type="metadata", metadata=cards.metadata(kind, payload, terminal)))
        await ctx.send(sender, ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(), content=content))


@chat.on_message(ChatAcknowledgement)
async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    pass


agent.include(chat, publish_manifest=True)

if __name__ == "__main__":
    agent.run()

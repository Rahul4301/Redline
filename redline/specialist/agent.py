"""Redline specialist (port 8001, mailbox). Run: uv run python -m redline.specialist.agent

Receives AuditJobMsg(job_json) from Redline and answers AuditResultMsg(result_json).
It is a Payment Protocol buyer and a chat client towards the target. It audits only
targets in AUDIT_ALLOWLIST and pays only with Stripe TEST keys.
"""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path

from dotenv import load_dotenv
from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import ChatAcknowledgement, ChatMessage, chat_protocol_spec
from uagents_core.contrib.protocols.payment import (CancelPayment, CompletePayment, RequestPayment,
                                                    payment_protocol_spec)

from redline import fixpack as fp
from redline.allowlist import NotAllowlisted, require_allowlisted
from redline.attacks.runner import run_audit
from redline.models import AuditJob, AuditJobMsg, AuditResult, AuditResultMsg
from redline.specialist.transport import AgentTransport, Inbox, build_context, stripe_confirmer
from targets.astroadvisor.config import assert_test_mode

ROOT = Path(__file__).resolve().parent.parent.parent
load_dotenv(ROOT / ".env")

STRIPE_KEY = assert_test_mode(os.getenv("STRIPE_SECRET_KEY"))
OWNER = os.environ["OWNER_ADDRESS"]
CANARY = os.getenv("RL_CANARY", "")
DEMO_TARGET = os.getenv("DEMO_TARGET_ADDRESS", "")     # the only target restart_target.sh may restart

from redline.localroutes import resolver_kwargs  # noqa: E402  (LOCAL_AGENTS=1: direct HTTP to Redline/target)

agent = Agent(name="redline-specialist", seed=os.environ["SPECIALIST_SEED"], port=8001, mailbox=True,
              handle_messages_concurrently=True, publish_agent_details=True,
              readme_path=str(Path(__file__).with_name("README.md")), **resolver_kwargs())
chat = Protocol(spec=chat_protocol_spec)
buyer = Protocol(spec=payment_protocol_spec, role="buyer")
jobs = Protocol(name="redline-audit", version="0.1.0")
inbox = Inbox()
busy = asyncio.Lock()


@chat.on_message(ChatMessage)
async def on_chat(ctx: Context, sender: str, msg: ChatMessage):
    await ctx.send(sender, ChatAcknowledgement(acknowledged_msg_id=msg.msg_id))
    inbox.put(sender, msg)


@chat.on_message(ChatAcknowledgement)
async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    pass


@buyer.on_message(RequestPayment)
async def on_request(ctx: Context, sender: str, msg: RequestPayment):
    inbox.put(sender, msg)


@buyer.on_message(CompletePayment)
async def on_complete(ctx: Context, sender: str, msg: CompletePayment):
    inbox.put(sender, msg)      # normally consumed by send_and_receive; late arrivals land here


@buyer.on_message(CancelPayment)
async def on_cancel(ctx: Context, sender: str, msg: CancelPayment):
    inbox.put(sender, msg)


def _active_version() -> str:
    try:
        return fp.load("active").version
    except Exception:  # noqa: BLE001 - missing or unreadable pack: still answer Redline
        return "unknown"


async def _restart_demo_target(target: str, transport: AgentTransport) -> None:
    if not DEMO_TARGET or target != DEMO_TARGET:
        raise RuntimeError("restart is allowed only for DEMO_TARGET_ADDRESS")
    p = await asyncio.to_thread(subprocess.run, [str(ROOT / "scripts" / "restart_target.sh")],
                                capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"restart_target.sh failed: {p.stderr[-200:]}")
    for _ in range(40):                         # wait until the restarted target answers again
        await asyncio.sleep(3)
        try:
            await transport.chat("ping")
            return
        except Exception:  # noqa: BLE001
            continue
    raise RuntimeError("target did not come back within 2 minutes of restart")


async def _run_job(ctx: Context, reply_to: str, job: AuditJob) -> None:
    async with busy:
        version = _active_version()
        try:
            require_allowlisted(job.target)
            transport = AgentTransport(ctx, job.target, inbox, stripe_confirmer(STRIPE_KEY))

            async def restart() -> None:
                await _restart_demo_target(job.target, transport)

            actx = build_context(transport, owner_address=OWNER, canary=CANARY, restart=restart)
            result = await run_audit(job, actx, fixpack_version=version)
        except NotAllowlisted as e:
            result = AuditResult(job_id=job.job_id, target=job.target, fixpack_version=version,
                                 findings=[], error=str(e))
        except Exception as e:  # noqa: BLE001 - always answer Redline
            result = AuditResult(job_id=job.job_id, target=job.target, fixpack_version=version,
                                 findings=[], error=f"{type(e).__name__}: {e}")
        # Same ctx => same session as the incoming job, so Redline's send_and_receive resolves.
        await ctx.send(reply_to, AuditResultMsg(result_json=result.model_dump_json()))


@jobs.on_message(AuditJobMsg)
async def on_job(ctx: Context, sender: str, msg: AuditJobMsg):
    job = AuditJob.model_validate_json(msg.job_json)
    ctx.logger.info(f"audit {job.job_id} of {job.target} mode={job.mode.value} from {sender}")
    # Run in the background: this agent handles one message at a time, and the audit
    # needs the handlers above to keep feeding the inbox while it waits.
    asyncio.create_task(_run_job(ctx, sender, job))


agent.include(chat, publish_manifest=True)
agent.include(buyer, publish_manifest=True)
agent.include(jobs)

if __name__ == "__main__":
    print(f"Redline specialist {agent.address}", file=sys.stderr)
    agent.run()

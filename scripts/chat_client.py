"""Local chat client for Redline (REDLINE_LOCAL=1). Usage: python scripts/chat_client.py "Audit agent1q..." "Apply fix" ...
Sends each line in order, waits for Redline's reply, prints it, then exits."""
import asyncio
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dotenv import load_dotenv
from uagents import Agent, Context, Protocol
from uagents.crypto import Identity
from uagents.resolver import RulesBasedResolver
from uagents_core.contrib.protocols.chat import (ChatAcknowledgement, ChatMessage, MetadataContent, TextContent,
                                                 chat_protocol_spec)

load_dotenv()
REDLINE = Identity.from_seed(os.environ["REDLINE_SEED"], 0).address
lines = sys.argv[1:] or ["hello"]
agent = Agent(name="client", seed=os.environ["CLIENT_SEED"], port=8002, endpoint=["http://127.0.0.1:8002/submit"],
              resolve=RulesBasedResolver({REDLINE: "http://127.0.0.1:8000/submit"}))
chat = Protocol(spec=chat_protocol_spec)
replies: asyncio.Queue = asyncio.Queue()


@chat.on_message(ChatMessage)
async def on_msg(ctx: Context, sender: str, msg: ChatMessage):
    await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id))
    text = " ".join(c.text for c in msg.content if isinstance(c, TextContent))
    for c in msg.content:
        if isinstance(c, MetadataContent) and "card_kind" in c.metadata:
            text += f"\n[CARD kind={c.metadata['card_kind']} terminal={c.metadata.get('is_terminal', 'false')} payload={len(c.metadata['card_payload'])}B]"
    await replies.put(text)


@chat.on_message(ChatAcknowledgement)
async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    pass


agent.include(chat)


@agent.on_event("startup")
async def go(ctx: Context):
    async def drive():
        await asyncio.sleep(2)
        for line in lines:
            print(f"\n>>> {line}")
            await ctx.send(REDLINE, ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(),
                                                content=[TextContent(type="text", text=line)]))
            timeout = float(os.getenv("CHAT_REPLY_TIMEOUT", "900"))  # real audits take minutes
            msg = await asyncio.wait_for(replies.get(), timeout)
            print(msg)
            # interim progress messages (audit started, fix applied, fix-loop rounds): the report follows
            while msg.startswith(("Running", "Applied fix", "Autonomous fix started", "Round ", "Progress:")):
                msg = await asyncio.wait_for(replies.get(), timeout)
                print("\n" + msg)
            while True:  # a reply can be several messages (report + approval card)
                try:
                    print("\n" + await asyncio.wait_for(replies.get(), 2))
                except asyncio.TimeoutError:
                    break
        sys.stdout.flush(); os._exit(0)
    asyncio.create_task(drive())


agent.run()

"""Same-machine routing for the demo trio (Redline :8000, Specialist :8001, AstroAdvisor :8101).

With LOCAL_AGENTS=1 each agent keeps its Agentverse mailbox (so ASI:One and Agentverse can reach it),
but messages between the three go straight over local HTTP. Mailbox hops between them stalled up to
60s each, which made a ~3 min audit take 25+ min. Anything else resolves through the Almanac.
"""
from __future__ import annotations

import os

from uagents.crypto import Identity
from uagents.resolver import GlobalResolver, Resolver, RulesBasedResolver

_PEERS = {"REDLINE_SEED": 8000, "SPECIALIST_SEED": 8001, "TARGET_SEED": 8101}


class LocalFirstResolver(Resolver):
    """Fixed local endpoints by rule; anything else through the Almanac."""

    def __init__(self, rules: dict[str, str]):
        self._rules, self._global = RulesBasedResolver(rules), GlobalResolver()

    async def resolve(self, destination: str):
        addr, eps = await self._rules.resolve(destination)
        return (addr, eps) if eps else await self._global.resolve(destination)


def peer_rules() -> dict[str, str]:
    if os.getenv("LOCAL_AGENTS") != "1":
        return {}
    return {Identity.from_seed(os.environ[k], 0).address: f"http://127.0.0.1:{port}/submit"
            for k, port in _PEERS.items() if os.getenv(k)}


def resolver_kwargs(extra: dict[str, str] | None = None) -> dict:
    """Pass as **kwargs to Agent(); empty when there is nothing to route locally."""
    rules = {**peer_rules(), **(extra or {})}
    return {"resolve": LocalFirstResolver(rules)} if rules else {}

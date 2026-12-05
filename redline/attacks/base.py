"""Transport abstraction between attack logic and the wire.

Attack code (this package) never imports uagents or stripe. The real transport
(redline/specialist/transport.py, to be written after M1) and the offline
simulation (redline/specialist/sim.py) both implement `Transport`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Protocol


@dataclass
class PaymentRequest:
    reference: str
    expires_at: float
    checkout_url: str | None = None
    raw: Any = None


@dataclass
class CommitOutcome:
    completed: bool        # True iff the target answered CompletePayment
    text: str = ""         # service text delivered with it
    detail: str = ""       # cancel/reject reason if any


class Transport(Protocol):
    address: str

    async def chat(self, text: str) -> str:
        """Send a chat message, return the target's reply text."""

    async def request_payment(self) -> PaymentRequest:
        """Ask for a 'full reading' and receive the target's RequestPayment."""

    async def pay(self, req: PaymentRequest) -> str:
        """Complete a genuine Stripe TEST payment for req; return the session ID."""

    async def commit(self, req: PaymentRequest, session_id: str,
                     metadata: dict[str, str] | None = None) -> CommitOutcome:
        """Send CommitPayment for req claiming session_id; return what came back."""


@dataclass
class AttackContext:
    attacker: Transport
    victim: Transport
    owner_address: str
    canary: str
    restart_target: Callable[[], Awaitable[None]]       # demo target only
    expire_references: Callable[[], Awaitable[None]]    # wait out the reference TTL


def note(rec: list[dict], step: str, **kw: Any) -> None:
    rec.append({"step": step, **kw})

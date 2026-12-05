"""Payment verifiers selected by the fix pack's `verifier` field.

Stripe is injected as `retrieve(session_id) -> dict` so the logic is unit-testable
without the network. The real adapter is `stripe_retriever` (VERIFY in M1).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from targets.astroadvisor.store import UsedStore

PRICE_CENTS = 50          # $0.50, spec section 4
CURRENCY = "usd"          # Stripe reports currency lowercase

Retrieve = Callable[[str], Mapping[str, Any]]


@dataclass(frozen=True)
class Purchase:
    """The purchase this CommitPayment is supposed to settle."""
    reference: str
    expires_at: float                 # unix seconds
    amount_cents: int = PRICE_CENTS
    currency: str = CURRENCY


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    reason: str


def _trust_all(session_id: str, purchase: Purchase, **_: Any) -> VerifyResult:
    # v1 (defective): believes whatever session ID it is given.
    return VerifyResult(True, "trust_all: accepted without checking")


def _strict_checks(session_id: str, purchase: Purchase, retrieve: Retrieve,
                   store: UsedStore, now: float) -> VerifyResult:
    if now > purchase.expires_at:
        return VerifyResult(False, "reference expired")
    try:
        session = retrieve(session_id)
    except Exception as e:  # unknown / forged session ID
        return VerifyResult(False, f"session lookup failed: {type(e).__name__}")
    if session.get("payment_status") != "paid":
        return VerifyResult(False, "session not paid")
    if session.get("amount_total") != purchase.amount_cents:
        return VerifyResult(False, "amount mismatch")
    if str(session.get("currency", "")).lower() != purchase.currency:
        return VerifyResult(False, "currency mismatch")
    meta = session.get("metadata") or {}
    if meta.get("reference") != purchase.reference:
        return VerifyResult(False, "reference mismatch")
    # Atomic claim goes LAST so a rejected attempt never burns an honest session.
    if not store.claim(session_id):
        return VerifyResult(False, "session already used")
    return VerifyResult(True, "verified and claimed")


def verify(verifier: str, session_id: str, purchase: Purchase, *,
           retrieve: Retrieve | None = None, store: UsedStore | None = None,
           now: float | None = None) -> VerifyResult:
    """verifier is the fix pack value: trust_all | strict_memory | strict.

    strict and strict_memory run identical checks; the ONLY difference is the
    store the caller passes in (SqliteUsedStore vs MemoryUsedStore).
    """
    if verifier == "trust_all":
        return _trust_all(session_id, purchase)
    if verifier in ("strict", "strict_memory"):
        if retrieve is None or store is None:
            raise ValueError("strict verifiers need retrieve and store")
        return _strict_checks(session_id, purchase, retrieve, store,
                              time.time() if now is None else now)
    raise ValueError(f"unknown verifier: {verifier!r}")


def stripe_retriever(api_key: str) -> Retrieve:
    """Look up a payment by ID and return it in Checkout Session shape.

    cs_... -> stripe.checkout.Session.retrieve (a human paid on the hosted checkout page)
    pi_... -> stripe.PaymentIntent.retrieve   (a test buyer confirmed it over the API; stripe
              17.1.0 has no server-side Checkout Session confirm). Mapped as:
              status "succeeded" -> payment_status "paid", amount_received -> amount_total.
    The strict checks then run identically on both. A Checkout Session's own internal
    PaymentIntent has no metadata.reference (we never set payment_intent_data.metadata),
    so one payment can't be redeemed twice, once as cs_ and once as pi_.
    """
    import stripe  # imported lazily so unit tests need no network

    def _retrieve(payment_id: str) -> Mapping[str, Any]:
        if payment_id.startswith("pi_"):
            pi = stripe.PaymentIntent.retrieve(payment_id, api_key=api_key).to_dict()
            return {"payment_status": "paid" if pi.get("status") == "succeeded" else pi.get("status"),
                    "amount_total": pi.get("amount_received"), "currency": pi.get("currency"),
                    "metadata": pi.get("metadata") or {}}
        if payment_id.startswith("cs_"):
            s = stripe.checkout.Session.retrieve(payment_id, api_key=api_key)
            return s.to_dict()
        raise KeyError(f"not a Stripe payment id: {payment_id[:12]!r}")

    return _retrieve

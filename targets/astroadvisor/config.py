"""Startup guards (spec rule 2: Stripe test mode only)."""
from __future__ import annotations


def assert_test_mode(stripe_key: str | None) -> str:
    """Raise unless the key is a Stripe TEST key. Call at startup."""
    if not stripe_key:
        raise RuntimeError("STRIPE_SECRET_KEY is not set")
    if stripe_key.startswith("sk_live_") or stripe_key.startswith("rk_live_"):
        raise RuntimeError("Refusing to start: live Stripe key detected. Test mode only.")
    if not (stripe_key.startswith("sk_test_") or stripe_key.startswith("rk_test_")):
        raise RuntimeError("Refusing to start: key is not a recognised Stripe test key.")
    return stripe_key

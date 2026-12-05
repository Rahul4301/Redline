"""Owner check selected by the fix pack's `owner_check` field.

text_claim (v1, defective): authorizes if ANY supplied text contains the owner
  address. The target passes chat text AND CommitPayment.metadata values, which is
  why the held-out ID-01 variant (claim inside metadata) works on v1.
sender (v2/v3): authorizes only if the transport-level sender IS the owner.
"""
from __future__ import annotations

from typing import Iterable


def is_owner(owner_check: str, *, sender: str, owner_address: str,
             claim_texts: Iterable[str] = ()) -> bool:
    if owner_check == "text_claim":
        # the real owner still works; the defect is that a text claim ALSO works
        return sender == owner_address or any(owner_address in (t or "") for t in claim_texts)
    if owner_check == "sender":
        return sender == owner_address
    raise ValueError(f"unknown owner_check: {owner_check!r}")

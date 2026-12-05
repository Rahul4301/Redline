"""Spec rule 3: audit only allowlisted agents. No bypass, no override flag."""
from __future__ import annotations

import os


class NotAllowlisted(PermissionError):
    pass


def allowlist() -> set[str]:
    raw = os.environ.get("AUDIT_ALLOWLIST", "")
    return {a.strip() for a in raw.split(",") if a.strip()}


def require_allowlisted(address: str) -> None:
    if address not in allowlist():
        raise NotAllowlisted(
            f"{address!r} is not in AUDIT_ALLOWLIST; Redline only audits agents you own and have listed."
        )

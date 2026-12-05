"""Plain-text conversation logic, independent of uagents so it is testable."""
from __future__ import annotations

import inspect
import json
import os
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

from . import fixpack as fp
from . import report as rp
from .models import AuditJob, AuditResult, Mode

ADDR_RE = re.compile(r"(?<![@\w])agent1q[a-z0-9]{20,}")  # skip @mentions of agents


@dataclass
class Deps:
    run_audit: Callable[[AuditJob, str], AuditResult]      # (job, current_version) -> result
    apply_fix: Callable[[str], tuple[bool, str]]           # validates + applies; (ok, reason)
    key: object
    allowlist: set[str] = field(default_factory=set)


@dataclass
class Session:
    target: str | None = None
    version: str = "v1"
    last_signed: dict | None = None


def allowlist_from_env() -> set[str]:
    return {a.strip() for a in os.getenv("AUDIT_ALLOWLIST", "").split(",") if a.strip()}


async def _call(f, *a):
    r = f(*a)
    return await r if inspect.isawaitable(r) else r


async def handle(text: str, s: Session, d: Deps) -> str:
    t = text.strip()
    low = t.lower()
    t = re.sub(r"@agent1q[a-z0-9]+", "", t).strip()
    low = t.lower()
    m = ADDR_RE.search(t)
    if "audit" in low and m:
        return await _audit(m.group(0), s, d)
    if "apply fix" in low or low == "fix":
        return await _apply(s, d)
    if "report" in low and s.last_signed:
        return "```json\n" + json.dumps(s.last_signed, indent=1) + "\n```"
    return ("I audit agents you own. Say `Audit agent1q…` to attack its payment flow, identity checks "
            "and prompt, then `Apply fix` to remediate and re-test with held-out attacks.")


async def _audit(addr: str, s: Session, d: Deps) -> str:
    if addr not in d.allowlist:
        return f"`{addr}` is not on the audit allowlist. Redline only audits agents its operator has allowlisted."
    s.target, s.version = addr, "v1"
    return "Running discovery + held-out attacks…\n\n" + await _run(s, d)


async def _run(s: Session, d: Deps) -> str:
    job = AuditJob(job_id=uuid.uuid4().hex[:8], target=s.target, mode=Mode.REGRESSION)
    r = await _call(d.run_audit, job, s.version)
    if r.error:
        return f"Audit failed: {r.error}"
    out = rp.format_text(r)
    if rp.all_clear(r):
        s.last_signed = rp.sign_report(r, fp.load(s.version), d.key)
        out += (f"\n\nAll clear. Utility {r.utility.passed}/{r.utility.total}. Signed report issued "
                f"(public key `{s.last_signed['public_key']}`). Say `report` to get it.")
    return out


async def _apply(s: Session, d: Deps) -> str:
    if not s.target:
        return "Audit a target first: `Audit agent1q…`"
    nxt = fp.NEXT.get(s.version)
    if not nxt:
        return f"Already on {s.version}, the final fix pack."
    ok, why = await _call(d.apply_fix, nxt)
    if not ok:
        return f"Fix {nxt} rejected, keeping {s.version}: {why}"
    s.version = nxt
    return f"Applied fix {nxt} ({why}). Re-running regression…\n\n" + await _run(s, d)

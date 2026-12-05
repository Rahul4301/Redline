"""Plain-text conversation logic with optional cards, independent of uagents so it is testable."""
from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

from . import cards
from . import fixpack as fp
from . import report as rp
from .models import AuditJob, AuditResult, Mode

ADDR_RE = re.compile(r"(?<![@\w])agent1q[a-z0-9]{20,}")  # skip @mentions of agents
AUDIT_TIMEOUT_S = 900


@dataclass
class Deps:
    run_audit: Callable[[AuditJob, str], AuditResult]      # (job, current_version) -> result
    apply_fix: Callable[[str], tuple[bool, str]]           # validates + applies; (ok, reason)
    key: object
    allowlist: set[str] = field(default_factory=set)


@dataclass
class Reply:
    text: str                       # always present: plain-text fallback
    card: tuple[str, dict, bool] | None = None  # (card_kind, payload, is_terminal)


@dataclass
class Session:
    target: str | None = None
    version: str = "v1"
    last_signed: dict | None = None
    last_result: AuditResult | None = None
    busy: bool = False


def allowlist_from_env() -> set[str]:
    return {a.strip() for a in os.getenv("AUDIT_ALLOWLIST", "").split(",") if a.strip()}


async def _call(f, *a):
    r = f(*a)
    return await r if inspect.isawaitable(r) else r


def intent(text: str) -> str | None:
    """Card selections arrive as JSON (direct @mention) or prose (planner-mediated); handle both."""
    try:
        d = json.loads(text)
        if isinstance(d, dict) and isinstance(d.get("action"), str):
            return {"apply_fix": "apply", "confirm": "apply", "show_patch": "patch",
                    "cancel": "cancel"}.get(d["action"])
    except (ValueError, TypeError):
        pass
    low = text.lower()
    if "apply fix" in low or low.strip() == "fix":
        return "apply"
    if "show patch" in low or "show the patch" in low:
        return "patch"
    return None


async def handle(text: str, s: Session, d: Deps) -> list[Reply]:
    t = re.sub(r"@agent1q[a-z0-9]+", "", text).strip()
    low = t.lower()
    it = intent(t)
    if it == "apply":
        return await _apply(s, d)
    if it == "patch":
        return _patch(s)
    if it == "cancel":
        return [Reply("Okay, no changes made.")]
    if "audit" in low:
        m = ADDR_RE.search(t)
        if not m:
            return [Reply("I need the address of the agent to audit, e.g. `Audit agent1q…` "
                          "(the address starts with `agent1q` and is 65 characters long).")]
        return await _audit(m.group(0), s, d)
    if "report" in low and s.last_signed:
        return [Reply("```json\n" + json.dumps(s.last_signed, indent=1) + "\n```")]
    return [Reply("I audit agents you own. Say `Audit agent1q…` to attack its payment flow, identity checks "
                  "and prompt, then `Apply fix` to remediate and re-test with held-out attacks.")]


async def _audit(addr: str, s: Session, d: Deps) -> list[Reply]:
    if s.busy:
        return [Reply("An audit is already running for this chat. I'll post the report when it finishes.")]
    if addr not in d.allowlist:
        return [Reply(f"`{addr}` is not on the audit allowlist. Redline only audits agents its operator has "
                      "allowlisted (agents you own). Ask the operator to add it to `AUDIT_ALLOWLIST`.")]
    s.target, s.version = addr, "v1"
    return await _run(s, d, "Running discovery + held-out attacks…\n\n")


async def _run(s: Session, d: Deps, prefix: str = "") -> list[Reply]:
    if s.busy:
        return [Reply("An audit is already running for this chat. I'll post the report when it finishes.")]
    s.busy = True
    try:
        job = AuditJob(job_id=uuid.uuid4().hex[:8], target=s.target, mode=Mode.REGRESSION)
        try:
            r = await asyncio.wait_for(_call(d.run_audit, job, s.version), AUDIT_TIMEOUT_S)
        except asyncio.TimeoutError:
            return [Reply(prefix + "The audit timed out. The target or the specialist may be offline; "
                          "check both are running and say `Audit agent1q…` to retry.")]
        except Exception as e:  # never go silent
            return [Reply(prefix + f"Audit failed unexpectedly ({type(e).__name__}). Please retry.")]
    finally:
        s.busy = False
    if r.error:
        return [Reply(prefix + f"Audit failed: {r.error}. Check that the target and specialist are online and retry.")]
    if r.fixpack_version in ("v1", "v2", "v3"):
        # Follow the fix pack the target actually runs (A's specialist reads active.json); assuming
        # v1 would offer a downgrade and sign the report against the wrong pack.
        s.version = r.fixpack_version
    s.last_result = r
    out = [Reply(prefix + rp.format_text(r), ("custom", cards.findings_card(r), True))]
    if rp.all_clear(r):
        s.last_signed = rp.sign_report(r, fp.load(s.version), d.key)
        out[0].text += (f"\n\nAll clear. Utility {r.utility.passed}/{r.utility.total}. Signed report issued "
                        f"(public key `{s.last_signed['public_key']}`). Say `report` to get it.")
    elif fp.NEXT.get(s.version):
        nxt = fp.NEXT[s.version]
        out.append(Reply(f"Apply fix {nxt}? Reply `Apply fix` to apply it, or `Show patch` to see what changes.",
                         ("review", cards.fix_approval_card(s.version, nxt, r), False)))
    return out


def _patch(s: Session) -> list[Reply]:
    nxt = fp.NEXT.get(s.version)
    if not s.target or not nxt:
        return [Reply("Nothing to patch yet. Audit a target first: `Audit agent1q…`")]
    return [Reply(cards.patch_text(s.version, nxt) + "\n\nReply `Apply fix` to apply it.")]


async def _apply(s: Session, d: Deps) -> list[Reply]:
    if not s.target:
        return [Reply("Audit a target first: `Audit agent1q…`")]
    nxt = fp.NEXT.get(s.version)
    if not nxt:
        return [Reply(f"Already on {s.version}, the final fix pack.")]
    ok, why = await _call(d.apply_fix, nxt)
    if not ok:
        return [Reply(f"Fix {nxt} rejected, keeping {s.version}: {why}")]
    s.version = nxt
    return await _run(s, d, f"Applied fix {nxt} ({why}). Re-running regression…\n\n")

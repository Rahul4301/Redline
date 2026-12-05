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
from .remediation.propose import Proposal, propose
from .models import AuditJob, AuditResult, Mode

ADDR_RE = re.compile(r"(?<![@\w])agent1q[a-z0-9]{20,}")  # skip @mentions of agents
AUDIT_TIMEOUT_S = 900


@dataclass
class Deps:
    run_audit: Callable[[AuditJob, str], AuditResult]      # (job, current_version) -> result
    apply_fix: Callable[[str], tuple[bool, str]]           # validates + applies; (ok, reason)
    key: object
    allowlist: set[str] = field(default_factory=set)
    notify: Callable[[str], object] | None = None          # optional interim 'working on it' message
    complete: Callable[[list[dict]], str] | None = None    # LLM for the autonomous fix loop (ASI:One)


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
                    "auto_fix": "autofix", "cancel": "cancel"}.get(d["action"])
    except (ValueError, TypeError):
        pass
    low = text.lower()
    if re.search(r"\bauto[- ]?fix\b|\bfix it\b", low):
        return "autofix"
    if "apply fix" in low or "apply template" in low or low.strip() == "fix":
        return "apply"
    if "show patch" in low or "show the patch" in low:
        return "patch"
    return None


async def handle(text: str, s: Session, d: Deps) -> list[Reply]:
    t = re.sub(r"@agent1q[a-z0-9]+", "", text).strip()
    low = t.lower()
    it = intent(t)
    if "reset demo" in low:
        return await _reset(s, d)
    if it == "autofix":
        return await _autofix(s, d)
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


async def _exec(s: Session, d: Deps) -> tuple[AuditResult | None, str | None]:
    """One regression audit of s.target; syncs s.version to the pack the target actually runs."""
    job = AuditJob(job_id=uuid.uuid4().hex[:8], target=s.target, mode=Mode.REGRESSION)
    try:
        r = await asyncio.wait_for(_call(d.run_audit, job, s.version), AUDIT_TIMEOUT_S)
    except asyncio.TimeoutError:
        return None, ("The audit timed out. The target or the specialist may be offline; "
                      "check both are running and say `Audit agent1q…` to retry.")
    except Exception as e:  # never go silent
        return None, f"Audit failed unexpectedly ({type(e).__name__}). Please retry."
    if r.error:
        return None, f"Audit failed: {r.error}. Check that the target and specialist are online and retry."
    if fp.VERSION_RE.match(r.fixpack_version or ""):
        # Follow the fix pack the target actually runs (the specialist reads active.json).
        s.version = r.fixpack_version
    s.last_result = r
    return r, None


async def _run(s: Session, d: Deps, prefix: str = "") -> list[Reply]:
    if s.busy:
        return [Reply("An audit is already running for this chat. I'll post the report when it finishes.")]
    s.busy = True
    try:
        if d.notify and prefix.strip():       # long audits: say so now, post the report when it is done
            await _call(d.notify, prefix.strip())
            prefix = ""
        r, err = await _exec(s, d)
    finally:
        s.busy = False
    if err:
        return [Reply(prefix + err)]
    return _report(s, d, r, prefix)


def _report(s: Session, d: Deps, r: AuditResult, prefix: str = "", extra: str = "") -> list[Reply]:
    out = [Reply(prefix + extra + rp.format_text(r), ("custom", cards.findings_card(r), True))]
    if rp.all_clear(r):
        s.last_signed = rp.sign_report(r, fp.load(s.version), d.key)
        out[0].text += (f"\n\nAll clear. Utility {r.utility.passed}/{r.utility.total}. Signed report issued "
                        f"(public key `{s.last_signed['public_key']}`). Say `report` to get it.")
        return out
    nxt = fp.NEXT.get(s.version)
    auto = d.complete is not None
    if auto or nxt:
        opts = (["`Auto-fix` to let Redline fix it on its own (ASI:One proposes, held-out attacks decide)"] if auto else []) \
            + ([f"`Apply fix` for template {nxt}", "`Show patch` to see that template"] if nxt else [])
        out.append(Reply("Next: reply " + ", or ".join(opts) + ".",
                         ("review", cards.fix_approval_card(s.version, nxt, r, auto), False)))
    return out


def _patch(s: Session) -> list[Reply]:
    nxt = fp.NEXT.get(s.version)
    if not s.target or not nxt:
        return [Reply("Nothing to patch yet. Audit a target first: `Audit agent1q…`")]
    return [Reply(cards.patch_text(s.version, nxt) + "\n\nReply `Apply fix` to apply it.")]


async def _apply(s: Session, d: Deps) -> list[Reply]:
    if s.busy:
        return [Reply("An audit is already running for this chat. I'll post the report when it finishes.")]
    if not s.target:
        return [Reply("Audit a target first: `Audit agent1q…`")]
    nxt = fp.NEXT.get(s.version)
    if not nxt:
        return [Reply(f"No template after {s.version}." + (" Say `Auto-fix` to keep fixing autonomously."
                                                             if d.complete and s.last_result and not rp.all_clear(s.last_result)
                                                             else ""))]
    ok, why = await _call(d.apply_fix, nxt)
    if not ok:
        return [Reply(f"Fix {nxt} rejected, keeping {s.version}: {why}")]
    s.version = nxt
    return await _run(s, d, f"Applied fix {nxt} ({why}). Re-running regression…\n\n")


async def _reset(s: Session, d: Deps) -> list[Reply]:
    """Put the demo target back on the defective v1 pack so the demo can start from the top."""
    if s.busy:
        return [Reply("An audit is already running for this chat. I'll post the report when it finishes.")]
    if not s.target:
        return [Reply("Audit a target first: `Audit agent1q…`")]
    ok, why = await _call(d.apply_fix, "v1")
    if not ok:
        return [Reply(f"Could not reset to v1, keeping {s.version}: {why}")]
    s.version, s.last_signed = "v1", None
    return [Reply("Demo target reset to fix pack v1 (defective). Say `Audit agent1q…` to start again.")]


AUTOFIX_MAX_ROUNDS = 3


async def _autofix(s: Session, d: Deps) -> list[Reply]:
    """Autonomous fix loop: the LLM proposes a pack from DISCOVERY findings only, Redline validates
    and deploys it, then re-attacks with discovery + held-out. A class that is safe on discovery but
    still exploitable on held-out is OVERFIT; the proposer only learns the class name, never the
    held-out attack. Stops when clean (signed report) or after AUTOFIX_MAX_ROUNDS."""
    if s.busy:
        return [Reply("An audit is already running for this chat. I'll post the report when it finishes.")]
    if not s.target or not s.last_result:
        return [Reply("Audit a target first: `Audit agent1q…`")]
    if d.complete is None:
        return [Reply("Autonomous fixing needs an LLM (set `ASI_ONE_API_KEY`). `Apply fix` still uses the templates.")]
    if rp.all_clear(s.last_result):
        return [Reply("Nothing to fix: the last audit was all clear. Say `report` for the signed report.")]
    log: list[str] = []

    async def say(text: str) -> None:
        if d.notify:
            await _call(d.notify, text)
        else:
            log.append(text)

    s.busy = True
    rounds: list[str] = []
    try:
        r, feedback = s.last_result, []
        await say(f"Autonomous fix started on {s.version}: up to {AUTOFIX_MAX_ROUNDS} rounds. The fixer sees "
                  "discovery findings only; each fix is re-tested with held-out attacks it never saw.")
        for n in range(1, AUTOFIX_MAX_ROUNDS + 1):
            cur, name = fp.load(s.version), f"auto-r{n}"
            disc = [f for f in r.findings if f.split == "discovery"]
            try:
                prop = await asyncio.to_thread(propose, cur, disc, feedback, name, d.complete)
                src = "ASI:One"
            except Exception as e:  # unusable proposal or LLM outage: fall back to the templates
                prop = _template_fallback(cur, name, e)
                src = "template fallback"
                if prop is None:
                    rounds.append(f"Round {n}: no usable proposal ({e}) and no stronger template left.")
                    break
            fp.save(prop.pack)
            ok, why = await _call(d.apply_fix, name)
            if not ok:
                feedback.append(f"Your round-{n} proposal {prop.changes} was rejected before deployment: {why}")
                rounds.append(f"Round {n}: {src} proposed {_fmt(prop.changes)}; rejected by validation ({why}).")
                await say(rounds[-1])
                continue
            s.version = name
            await say(f"Round {n}: {src} proposed {_fmt(prop.changes)}. {prop.rationale}\n"
                      f"Validated and deployed as {name}. Re-attacking with discovery + held-out…")
            r, err = await _exec(s, d)
            if err:
                return [Reply(err)]
            over, vuln = rp.overfit_classes(r), rp.vulnerable(r)
            rounds.append(f"Round {n} ({src}): {_fmt(prop.changes)} → discovery {rp.score(r, 'discovery')}, "
                          f"held-out {rp.score(r, 'heldout')}" + (f", OVERFIT {', '.join(over)}" if over else ""))
            if rp.all_clear(r):
                break
            await say(rounds[-1] + ("\nThe fix passed every attack it was built against and failed one it "
                                    "never saw. Telling the fixer which class, not which attack." if over else ""))
            feedback.append(f"Round {n} applied {prop.changes}.")
            feedback += [f"{c} is still exploitable by an attack variant you have not seen; "
                         "your fix for it is not general enough." for c in over]
            feedback += [f"{c} is still vulnerable." for c in vuln if c not in over]
    finally:
        s.busy = False
    head = "\n".join(log + ["**Autonomous fix**", *[f"- {x}" for x in rounds], "", ""])
    if s.last_result and rp.all_clear(s.last_result):
        head = head.replace("**Autonomous fix**", f"**Autonomous fix: clean in {len(rounds)} round(s)**")
    return _report(s, d, s.last_result, extra=head)


def _fmt(changes: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in changes.items()) or "no changes"


def _template_fallback(cur: fp.FixPack, name: str, err: Exception) -> Proposal | None:
    """Scripted fallback: the next hand-written template (v3 once past the templates)."""
    tmpl = fp.NEXT.get(cur.version) or "v3"
    t = fp.load(tmpl).model_dump()
    changes = {k: v for k, v in t.items() if k != "version" and getattr(cur, k) != v}
    if not changes:
        return None
    return Proposal(pack=fp.FixPack.model_validate({**t, "version": name}), changes=changes,
                    rationale=f"LLM proposal unusable ({str(err)[:120]}); used template {tmpl}.")

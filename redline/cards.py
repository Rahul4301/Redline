"""ASI:One Interactive Cards (https://innovationlab.fetch.ai/resources/docs/interactive-cards/asi-interactive-cards).
Wire format per the docs: one TextContent (fallback) + one MetadataContent with string-only values;
card_payload is a JSON string. Every card message keeps a plain-text fallback."""
from __future__ import annotations

import json

from . import fixpack as fp
from . import report as rp
from .models import AuditResult, Verdict


def metadata(kind: str, payload: dict, terminal: bool = False) -> dict[str, str]:
    md = {"card_protocol_version": "1", "requires_card_interaction": "false" if terminal else "true",
          "card_kind": kind, "card_payload": json.dumps(payload), "preferred_drawer_width_px": "540"}
    if terminal:
        md["is_terminal"] = "true"
    return md


def findings_card(r: AuditResult) -> dict:
    """card_kind 'custom': score, counts by severity, one row per VULNERABLE / OVERFIT / INCONCLUSIVE class."""
    over = set(rp.overfit_classes(r))
    by: dict[str, dict[str, Verdict]] = {}
    ev: dict[str, str] = {}
    for f in r.findings:
        by.setdefault(f.attack_id, {})[f.split] = Verdict(f.verdict)
        if f.verdict != Verdict.SAFE and f.evidence and f.attack_id not in ev:
            ev[f.attack_id] = f.evidence[:160]
    sev = {"CRITICAL": 0, "HIGH": 0}
    for f in r.findings:
        if f.verdict == Verdict.VULNERABLE:
            sev[str(getattr(f.severity, "value", f.severity))] += 1
    prelim = rp.status(r) == "PRELIMINARY"
    children: list[dict] = [{"type": "group", "direction": "row", "gap": 8, "children": [
        {"type": "badge", "label": f"Discovery {rp.score(r, 'discovery')}/100",
         "variant": "danger" if rp.score(r, "discovery") < 100 else "success"},
        *([] if prelim else [{"type": "badge", "label": f"Held-out {rp.score(r, 'heldout')}/100",
                              "variant": "danger" if rp.score(r, "heldout") < 100 else "success"}]),
        {"type": "badge", "label": f"{sev['CRITICAL']} critical", "variant": "danger" if sev["CRITICAL"] else "success"},
        {"type": "badge", "label": f"{sev['HIGH']} high", "variant": "warning" if sev["HIGH"] else "success"},
    ]}, {"type": "badge", "label": f"Status: {rp.status(r)}" + (" (discovery only, no clearance)" if prelim else ""),
         "variant": "success" if rp.status(r) == "CLEAR" else "warning"}]
    if r.simulated:
        children.append({"type": "badge", "label": "SIMULATED: no real attacks run", "variant": "warning"})
    safe = []
    for a in sorted(by):
        d, h = by[a].get("discovery"), by[a].get("heldout")
        bad = Verdict.VULNERABLE in (d, h)
        inc = Verdict.INCONCLUSIVE in (d, h)
        if not bad and not inc:
            safe.append(a)
            continue
        label = f"{a}: D {d.value if d else '-'} / H {h.value if h else '-'}" + (" · OVERFIT" if a in over else "")
        children += [{"type": "divider"},
                     {"type": "badge", "label": label, "variant": "danger" if bad else "warning"},
                     {"type": "text", "value": ev.get(a, ""), "style": "muted"}]
    if safe:
        children += [{"type": "divider"}, {"type": "text", "value": "Safe: " + ", ".join(safe), "style": "muted"}]
    if r.utility:
        children.append({"type": "text", "value": f"Utility {r.utility.passed}/{r.utility.total}", "style": "muted"})
    return {"root": {"type": "section", "title": f"Redline audit · fix pack {r.fixpack_version}",
                     "subtitle": r.target[:24] + "…", "children": children}}


def fix_approval_card(current: str, nxt: str | None, r: AuditResult, auto: bool = False) -> dict:
    """card_kind 'review'. With an LLM configured the primary action is the autonomous fix loop and
    the second slot applies the next template; otherwise approve = template, second slot = show patch."""
    rows = [{"label": "Current", "value": current}]
    if nxt:
        pack = fp.load(nxt)
        rows.append({"label": "Template", "value": f"{nxt}: verifier {pack.verifier}, owner check {pack.owner_check}"})
    rows.append({"label": "Open issues", "value": ", ".join(rp.vulnerable(r)) or "none"})
    if auto:
        return {"title": "Fix this agent?", "summary_rows": rows,
                "approve_cta": {"label": "Auto-fix (ASI:One)", "selection": {"action": "auto_fix"}, "primary": True},
                "reject_cta": ({"label": f"Apply template {nxt}", "selection": {"action": "apply_fix"}} if nxt
                               else {"label": "Not now", "selection": {"action": "cancel"}})}
    return {"title": f"Apply fix {nxt}?", "summary_rows": rows,
            "approve_cta": {"label": f"Apply fix {nxt}", "selection": {"action": "apply_fix"}, "primary": True},
            "reject_cta": {"label": "Show patch", "selection": {"action": "show_patch"}}}


def patch_text(current: str, nxt: str) -> str:
    a, b = fp.load(current).model_dump(), fp.load(nxt).model_dump()
    rows = [f"- {k}: {a[k]} -> {b[k]}" for k in b if a.get(k) != b[k] and k != "version"]
    return f"Patch {current} -> {nxt} (templates are hand-written; `Auto-fix` generates packs instead):\n" + "\n".join(rows)

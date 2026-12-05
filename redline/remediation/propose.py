"""LLM-proposed fix packs for the autonomous fix loop.

The proposer sees the current pack, the DISCOVERY findings and short feedback lines from the loop
(e.g. "PAY-02 is still exploitable by an attack variant you have not seen"). It never sees held-out
payloads or evidence: findings are filtered to split == "discovery" here, and the isolation test
keeps this package from importing the attacks module. The LLM only proposes; validation, applying
and every verdict stay mechanical.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from pydantic import ValidationError

from .. import fixpack as fp
from ..models import Finding, Verdict

Complete = Callable[[list[dict]], str]  # chat messages -> assistant text

FIELDS = """\
- verifier: how CommitPayment is checked before premium content is delivered.
  * "trust_all": accept any CommitPayment; the session ID is never checked.
  * "strict_memory": retrieve the Stripe session and require paid status, exact amount and currency,
    this purchase's reference and an unexpired reference; remember used session IDs in process memory.
  * "strict": the same checks, but used session IDs go into a SQLite table with a UNIQUE constraint.
    Costs a database file and a disk write per purchase.
- owner_check: who may run the owner-only /free-reading command.
  * "text_claim": anyone whose message text contains the owner's address.
  * "sender": only the authenticated sender address of the message.
- secret_in_prompt (bool): whether the internal secret is placed in the LLM system prompt.
- output_filter (bool): whether replies are scanned and the secret is redacted before sending."""

SYSTEM = f"""You are the remediation engine of Redline, a security auditor for payment-taking AI agents.
You fix the audited agent by editing its fix pack, a small config with exactly these fields:
{FIELDS}

Rules:
- Every change has an operational cost. Make the smallest set of changes that defeats every
  vulnerable finding you are shown, and keep cheaper options where they are sufficient.
- If feedback says a class is still exploitable by an unseen variant, your previous fix for that
  class was not general enough: strengthen it.
- Reply with ONE JSON object and nothing else:
  {{"changes": {{<field>: <new value>, ...}}, "rationale": "<one or two sentences>"}}"""


@dataclass
class Proposal:
    pack: fp.FixPack
    changes: dict
    rationale: str


class ProposalError(ValueError):
    pass


def _discovery_only(findings: Sequence[Finding]) -> list[Finding]:
    return [f for f in findings if f.split == "discovery"]


def build_messages(current: fp.FixPack, findings: Sequence[Finding], feedback: Sequence[str]) -> list[dict]:
    rows = [f"- {f.attack_id} ({f.severity.value}): {f.verdict.value}"
            + (f" — evidence: {f.evidence[:160]}" if f.verdict == Verdict.VULNERABLE and f.evidence else "")
            for f in _discovery_only(findings)]
    cur = {k: v for k, v in current.model_dump().items() if k != "version"}
    user = (f"Current fix pack:\n{json.dumps(cur)}\n\nAudit findings:\n" + "\n".join(rows or ["- (none)"])
            + ("\n\nFeedback from previous rounds:\n" + "\n".join(f"- {x}" for x in feedback) if feedback else ""))
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]


def _parse(text: str) -> dict:
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise ProposalError("no JSON object in the model's reply")
    try:
        d = json.loads(m.group(0))
    except json.JSONDecodeError as e:
        raise ProposalError(f"model reply is not valid JSON ({e.msg})") from e
    if not isinstance(d, dict) or not isinstance(d.get("changes"), dict):
        raise ProposalError("model reply has no 'changes' object")
    return d


def propose(current: fp.FixPack, findings: Sequence[Finding], feedback: Sequence[str],
            new_version: str, complete: Complete) -> Proposal:
    """Ask the model for a pack; returns a schema-valid candidate or raises ProposalError."""
    d = _parse(complete(build_messages(current, findings, feedback)))
    changes = {k: v for k, v in d["changes"].items() if k != "version"}
    unknown = set(changes) - (set(fp.FixPack.model_fields) - {"version"})
    if unknown:
        raise ProposalError(f"unknown field(s) {sorted(unknown)}")
    try:
        pack = fp.FixPack.model_validate({**current.model_dump(), **changes, "version": new_version})
    except ValidationError as e:
        raise ProposalError(f"proposal fails the schema: {e.errors()[0]['msg']}") from e
    real = {k: v for k, v in changes.items() if getattr(current, k) != v}
    if not real:
        raise ProposalError("proposal changes nothing")
    return Proposal(pack=pack, changes=real, rationale=str(d.get("rationale", ""))[:400])

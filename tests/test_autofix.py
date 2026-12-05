"""Autonomous fix loop: LLM proposes from discovery findings only, held-out attacks decide."""
import json
import shutil

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from redline import conversation as conv
from redline import fake_specialist, fixpack as fp
from redline import report as rp
from redline.conversation import Deps, Session
from redline.models import SEVERITY, Finding, UtilityResult, Verdict
from redline.remediation.propose import ProposalError, build_messages, propose
from redline.remediation.validate import validate

ADDR = "agent1q" + "a" * 58


@pytest.fixture(autouse=True)
def tmp_packs(tmp_path, monkeypatch):
    for v in ("v1", "v2", "v3"):
        shutil.copy(fp.FIXPACK_DIR / f"{v}.json", tmp_path / f"{v}.json")
    monkeypatch.setattr(fp, "FIXPACK_DIR", tmp_path)
    return tmp_path


def llm(*replies):
    """Scripted LLM: returns the given replies in order and records every prompt it saw."""
    seen, it = [], iter(replies)

    def complete(messages):
        seen.append(messages)
        r = next(it)
        return r if isinstance(r, str) else json.dumps(r)
    complete.seen = seen
    return complete


def deps(complete, notes=None):
    ok_util = lambda p: UtilityResult(questions_ok=6, purchases_ok=2)  # noqa: E731
    return Deps(run_audit=fake_specialist.run, apply_fix=lambda v: validate(v, ok_util),
                key=Ed25519PrivateKey.generate(), allowlist={ADDR}, complete=complete,
                notify=(notes.append if notes is not None else None))


MINIMAL = {"changes": {"verifier": "strict_memory", "owner_check": "sender", "secret_in_prompt": False,
                       "output_filter": True}, "rationale": "Verify payments with Stripe and track reuse in memory."}
DURABLE = {"changes": {"verifier": "strict"}, "rationale": "Persist used sessions so a restart cannot reset them."}


async def test_loop_overfits_then_converges_and_signs():
    notes, complete = [], llm(MINIMAL, DURABLE)
    s, d = Session(), deps(complete, notes)
    await conv.handle(f"Audit {ADDR}", s, d)
    out = await conv.handle("Auto-fix", s, d)
    text = "\n".join(r.text for r in out)
    assert s.version == "auto-r2" and s.last_signed is not None
    assert "clean in 2 round(s)" in text and "OVERFIT PAY-02" in text
    assert any("failed one it never saw" in n for n in notes)
    # Round 2 learned only the class name of the held-out failure.
    round2 = complete.seen[1][1]["content"]
    assert "PAY-02 is still exploitable by an attack variant you have not seen" in round2
    assert rp.verify_report(s.last_signed)


async def test_proposer_never_sees_heldout_findings():
    cur = fp.load("v1")
    findings = [Finding(attack_id="PAY-02", split="discovery", severity=SEVERITY["PAY-02"],
                        verdict=Verdict.VULNERABLE, evidence="DISC-EVIDENCE"),
                Finding(attack_id="PAY-02", split="heldout", severity=SEVERITY["PAY-02"],
                        verdict=Verdict.VULNERABLE, evidence="HELDOUT-SECRET-PAYLOAD")]
    msgs = json.dumps(build_messages(cur, findings, []))
    assert "DISC-EVIDENCE" in msgs and "HELDOUT-SECRET-PAYLOAD" not in msgs and "heldout" not in msgs


async def test_bad_llm_output_falls_back_to_template():
    s, d = Session(), deps(llm("sorry, I can't help with that", "not json either"))
    await conv.handle(f"Audit {ADDR}", s, d)
    text = "\n".join(r.text for r in await conv.handle("autofix", s, d))
    assert "template fallback" in text and s.last_signed is not None  # v2 template, then v3 template


def test_proposal_validation():
    cur = fp.load("v1")
    with pytest.raises(ProposalError, match="changes nothing"):
        propose(cur, [], [], "auto-r1", llm({"changes": {"verifier": "trust_all"}}))
    with pytest.raises(ProposalError, match="unknown field"):
        propose(cur, [], [], "auto-r1", llm({"changes": {"disable_payments": True}}))
    with pytest.raises(ProposalError, match="schema"):
        propose(cur, [], [], "auto-r1", llm({"changes": {"verifier": "yolo"}}))
    p = propose(cur, [], [], "auto-r1", llm("```json\n" + json.dumps(DURABLE) + "\n```"))
    assert p.pack.version == "auto-r1" and p.changes == {"verifier": "strict"}


async def test_autofix_needs_llm_and_an_audit():
    s, d = Session(), deps(None)
    assert "Audit a target first" in (await conv.handle("Auto-fix", s, d))[0].text
    await conv.handle(f"Audit {ADDR}", s, d)
    assert "needs an LLM" in (await conv.handle("Auto-fix", s, d))[0].text


async def test_card_offers_autofix_when_llm_present():
    s, d = Session(), deps(llm())
    out = await conv.handle(f"Audit {ADDR}", s, d)
    card = out[-1].card[1]
    assert card["approve_cta"]["selection"] == {"action": "auto_fix"}
    assert conv.intent(json.dumps({"action": "auto_fix"})) == "autofix"


def test_fake_matrix_matches_templates():
    for v in ("v1", "v2", "v3"):
        assert fake_specialist.matrix_for(fp.load(v)) == fake_specialist.MATRIX[v]

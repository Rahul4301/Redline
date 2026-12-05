"""Seams between B's Redline code and A's specialist/target."""
from __future__ import annotations

import asyncio

from redline import fixpack as fp
from redline.conversation import Deps, Session, handle
from redline.models import SEVERITY, AuditJob, AuditResult, Finding, UtilityResult, Verdict
from redline.report import load_or_create_key

TARGET = "agent1q" + "t" * 58


def _result(version: str, vulnerable: bool, job_id: str = "j") -> AuditResult:
    v = Verdict.VULNERABLE if vulnerable else Verdict.SAFE
    return AuditResult(job_id=job_id, target=TARGET, fixpack_version=version,
                       findings=[Finding(attack_id=a, split=s, severity=SEVERITY[a], verdict=v)
                                 for a in SEVERITY for s in ("discovery", "heldout")],
                       utility=UtilityResult(questions_ok=6, purchases_ok=2),
                       fixpack_sha256=fp.sha256(fp.load(version)))


def _deps(version_on_target: str, applied: list[str], tmp_path) -> Deps:
    state = {"v": version_on_target}

    async def run_audit(job: AuditJob, assumed: str) -> AuditResult:
        return _result(state["v"], vulnerable=state["v"] != "v3", job_id=job.job_id)

    def apply_fix(v: str):
        applied.append(v)
        state["v"] = v
        return True, "ok"

    return Deps(run_audit=run_audit, apply_fix=apply_fix,
                key=load_or_create_key(tmp_path / "k.pem"), allowlist={TARGET})


def test_redline_follows_the_targets_real_fixpack(tmp_path):
    # Target already runs v3 (e.g. after a full demo). Redline must not offer "Apply fix v2" (a downgrade)
    # and must sign the report against v3, the pack that actually produced the result. The first audit is
    # discovery only (preliminary, never cleared); `Verify` runs the full regression that can be signed.
    s, applied = Session(), []
    d = _deps("v3", applied, tmp_path)
    text = "\n".join(r.text for r in asyncio.run(handle(f"Audit {TARGET}", s, d)))
    assert s.version == "v3" and "PRELIMINARY" in text and "All clear" not in text and s.last_signed is None
    assert "Apply fix v2" not in text and "Verify" in text
    text = "\n".join(r.text for r in asyncio.run(handle("Verify", s, d)))
    assert "All clear" in text
    assert s.last_signed and s.last_signed["payload"]["fixpack_sha256"] == fp.sha256(fp.load("v3"))


def test_normal_demo_flow_still_steps_v1_v2_v3(tmp_path):
    s, applied = Session(), []
    d = _deps("v1", applied, tmp_path)
    asyncio.run(handle(f"Audit {TARGET}", s, d))
    assert s.version == "v1"
    asyncio.run(handle("Apply fix", s, d))
    asyncio.run(handle("Apply fix", s, d))
    assert applied == ["v2", "v3"] and s.version == "v3"


def test_inconclusive_verdict_from_specialist_round_trips():
    # A's runner emits the name "ERROR"; B made it an alias of INCONCLUSIVE.
    f = Finding(attack_id="PAY-01", split="discovery", severity=SEVERITY["PAY-01"], verdict=Verdict["ERROR"])
    back = AuditResult.model_validate_json(
        AuditResult(job_id="j", target=TARGET, fixpack_version="v1", findings=[f]).model_dump_json())
    assert back.findings[0].verdict == Verdict.INCONCLUSIVE


def test_local_mode_resolver_falls_back_to_almanac(monkeypatch, tmp_path):
    # REDLINE_LOCAL=1 must still resolve the real specialist, not only the chat client.
    import importlib
    import sys

    monkeypatch.setenv("REDLINE_LOCAL", "1")
    monkeypatch.setenv("CLIENT_SEED", "test-client-seed")
    monkeypatch.setenv("REDLINE_SEED", "test-redline-seed")
    monkeypatch.setenv("REDLINE_SIGNING_KEY_PATH", str(tmp_path / "k.pem"))
    asyncio.set_event_loop(asyncio.new_event_loop())      # uagents.Agent() needs a current loop
    sys.modules.pop("redline.agent", None)
    agent_mod = importlib.import_module("redline.agent")
    resolver = agent_mod.agent._resolver

    async def fake_global(destination):
        return destination, ["https://agentverse.ai/v2/agents/mailbox/submit"]

    monkeypatch.setattr(resolver._global, "resolve", fake_global)
    _, eps = asyncio.run(resolver.resolve(agent_mod._client))
    assert eps == ["http://127.0.0.1:8002/submit"]
    _, eps = asyncio.run(resolver.resolve("agent1q" + "s" * 58))
    assert eps == ["https://agentverse.ai/v2/agents/mailbox/submit"]
    sys.modules.pop("redline.agent", None)

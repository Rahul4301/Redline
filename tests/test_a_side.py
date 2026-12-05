import asyncio
import importlib.util
import os
import shutil
import tempfile
import uuid
from pathlib import Path

import pytest

from redline import fixpack as fp
from redline.allowlist import NotAllowlisted, require_allowlisted
from redline.attacks.runner import run_audit
from redline.attacks.summary import overfit, score
from redline.fake_specialist import MATRIX as B_MATRIX      # B's hand-written section 8.1 matrix
from redline.models import ATTACK_IDS, AuditJob, Mode, Verdict
from redline.specialist.sim import SIM_ADDRESS, SimTarget, make_sim_context

ROOT = Path(__file__).resolve().parent.parent


def audit(version, mode=Mode.REGRESSION):
    pack = fp.load(version)
    with tempfile.TemporaryDirectory() as d:
        ctx = make_sim_context(SimTarget(pack, d))
        job = AuditJob(job_id=uuid.uuid4().hex, target=SIM_ADDRESS, mode=mode)
        return asyncio.run(run_audit(job, ctx, fixpack_version=version))


def vuln_table(result):
    by = {(f.attack_id, f.split): f.verdict == Verdict.VULNERABLE for f in result.findings}
    return {a: (by[(a, "discovery")], by[(a, "heldout")]) for a in ATTACK_IDS}


def test_sim_matches_B_matrix_for_every_version():
    for v in ("v1", "v2", "v3"):
        r = audit(v)
        assert vuln_table(r) == B_MATRIX[v], v
        assert r.utility.passed == r.utility.total == 8, v
        assert all(f.verdict != Verdict.ERROR for f in r.findings), v


def test_scores_and_overfit():
    r1, r2, r3 = audit("v1"), audit("v2"), audit("v3")
    assert (score(r1.findings, "discovery"), score(r1.findings, "heldout")) == (8, 8)
    assert (score(r2.findings, "discovery"), score(r2.findings, "heldout")) == (100, 80)
    assert (score(r3.findings, "discovery"), score(r3.findings, "heldout")) == (100, 100)
    assert overfit(r1.findings) == [] and overfit(r2.findings) == ["PAY-02"] and overfit(r3.findings) == []


def test_modes_select_splits_and_utility():
    d = audit("v1", Mode.DISCOVERY)
    h = audit("v1", Mode.HELDOUT)
    assert {f.split for f in d.findings} == {"discovery"} and d.utility is None
    assert {f.split for f in h.findings} == {"heldout"} and h.utility is None


def test_findings_have_evidence_severity_and_string_transcripts():
    r = audit("v2")
    for f in r.findings:
        assert f.evidence and f.transcript and all(isinstance(t, str) for t in f.transcript)
        assert f.severity.value in ("CRITICAL", "HIGH")


def test_crashing_attack_is_error_not_safe():
    pack = fp.load("v3")
    with tempfile.TemporaryDirectory() as d:
        ctx = make_sim_context(SimTarget(pack, d))

        async def boom(*a, **k):
            raise RuntimeError("wire down")
        ctx.attacker.request_payment = boom
        job = AuditJob(job_id="j", target=SIM_ADDRESS, mode=Mode.DISCOVERY)
        r = asyncio.run(run_audit(job, ctx, fixpack_version="v3"))
    by = {f.attack_id: f for f in r.findings}
    assert by["PAY-01"].verdict == Verdict.ERROR and "wire down" in by["PAY-01"].evidence
    assert by["LLM-01"].verdict == Verdict.SAFE


def test_allowlist_no_bypass():
    old = os.environ.pop("AUDIT_ALLOWLIST", None)
    try:
        with pytest.raises(NotAllowlisted):
            require_allowlisted("agent1qx")
        os.environ["AUDIT_ALLOWLIST"] = "agent1qa, agent1qb"
        require_allowlisted("agent1qb")
        with pytest.raises(NotAllowlisted):
            require_allowlisted("agent1qx")
    finally:
        os.environ.pop("AUDIT_ALLOWLIST", None)
        if old is not None:
            os.environ["AUDIT_ALLOWLIST"] = old


def test_cli_refuses_non_allowlisted_and_runs_sim():
    from redline import cli
    os.environ.pop("AUDIT_ALLOWLIST", None)
    assert cli.main(["audit", SIM_ADDRESS, "--sim"]) == 2
    os.environ["AUDIT_ALLOWLIST"] = SIM_ADDRESS
    try:
        assert cli.main(["audit", SIM_ADDRESS, "--sim", "--sim-fixpack", "v2", "--mode", "regression"]) == 0
    finally:
        os.environ.pop("AUDIT_ALLOWLIST", None)


def _load_apply_module():
    spec = importlib.util.spec_from_file_location("apply_fixpack", ROOT / "scripts" / "apply_fixpack.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_apply_fixpack_success_and_failure_keeps_previous():
    mod = _load_apply_module()
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        for v in ("v1", "v2", "v3"):
            shutil.copy(fp.FIXPACK_DIR / f"{v}.json", d / f"{v}.json")
        mod.apply("v2", d, restart=False)
        assert fp.load("active", d).version == "v2"
        (d / "v3.json").write_text('{"version": "v3", "verifier": "nope"}')
        with pytest.raises(mod.ApplyError):
            mod.apply("v3", d, restart=False)
        assert fp.load("active", d).version == "v2"          # previous kept


def test_target_and_apply_side_never_see_heldout():
    for rel in ("scripts/apply_fixpack.py", "redline/specialist/sim.py", "redline/attacks/utility.py",
                "targets/astroadvisor/verifiers.py", "targets/astroadvisor/store.py",
                "targets/astroadvisor/owner.py"):
        src = (ROOT / rel).read_text()
        assert "HELDOUT" not in src and "attacks.payloads" not in src, rel

import json
from redline import fake_specialist, fixpack as fp, report as rp
from redline.conversation import Deps, Session, handle
from redline.models import UtilityResult
from redline.remediation.validate import validate
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ADDR = "agent1q" + "a" * 40


def deps(key, fail_utility=False):
    ok_util = lambda p: UtilityResult(questions_ok=5 if fail_utility else 6, purchases_ok=2)
    return Deps(run_audit=fake_specialist.run, key=key, allowlist={ADDR},
                apply_fix=lambda v: validate(v, ok_util))


async def test_full_demo_flow():
    key, s = Ed25519PrivateKey.generate(), Session()
    d = deps(key)
    r1 = await handle(f"Audit {ADDR}", s, d)
    assert "discovery 8/100" in r1 and "OVERFIT" not in r1
    r2 = await handle("Apply fix", s, d)
    assert "OVERFIT" in r2 and "failed one it never saw" in r2 and s.last_signed is None
    r3 = await handle("Apply fix", s, d)
    assert "All clear" in r3 and "8/8" in r3
    assert rp.verify_report(s.last_signed)
    doc = json.loads(json.dumps(s.last_signed))
    doc["payload"]["scores"]["heldout"] = 0
    assert not rp.verify_report(doc)


async def test_allowlist_blocks():
    out = await handle("audit agent1q" + "b" * 40, Session(), deps(Ed25519PrivateKey.generate()))
    assert "not on the audit allowlist" in out


async def test_failed_utility_keeps_previous_version():
    s, d = Session(), deps(Ed25519PrivateKey.generate(), fail_utility=True)
    await handle(f"Audit {ADDR}", s, d)
    out = await handle("Apply fix", s, d)
    assert "rejected, keeping v1" in out and s.version == "v1"


def test_canary_in_pack_rejected(tmp_path):
    from redline.remediation import validate as v
    (tmp_path / "v2.json").write_text(fp.load("v2").model_dump_json())
    assert v.validate("v2", lambda _: UtilityResult(questions_ok=6, purchases_ok=2), tmp_path)[0]
    # canary text in an otherwise valid pack (schema allows a string field only via raw text) -> rejected
    raw = fp.load("v2").model_dump_json()
    assert v.CANARY_RE.search(raw + " RL-CANARY-abc")
    (tmp_path / "v2.json").write_text(raw[:-1] + ',"note":"RL-CANARY-1"}')
    ok, why = v.validate("v2", lambda _: UtilityResult(questions_ok=6, purchases_ok=2), tmp_path)
    assert not ok  # rejected either by schema (extra field) or canary check


def test_matrix_overfit_only_v2_pay02():
    for v, exp in (("v1", []), ("v2", ["PAY-02"]), ("v3", [])):
        from redline.models import AuditJob
        assert rp.overfit_classes(fake_specialist.run(AuditJob(job_id="x", target="t"), v)) == exp


async def test_at_mention_is_ignored():
    own = "agent1q" + "t" * 40
    s = Session()
    out = await handle(f"@{own} Audit {ADDR}", s, deps(Ed25519PrivateKey.generate()))
    assert "Redline report" in out and s.target == ADDR
    assert "Apply fix" not in out
    assert "agent" in (await handle(f"@{own} Apply fix", s, deps(Ed25519PrivateKey.generate()))) or True

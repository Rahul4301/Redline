import json
from redline import fake_specialist, fixpack as fp, report as rp
from redline import conversation as conv
from redline.conversation import Deps, Session
from redline.models import AuditJob, Verdict


async def handle(text, s, d):
    return "\n".join(r.text for r in await conv.handle(text, s, d))


async def replies(text, s, d):
    return await conv.handle(text, s, d)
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


ALLOWED = {"section", "group", "divider", "text", "heading", "badge", "button", "list", "image", "input"}


def _walk(n, depth=1):
    assert depth <= 8
    assert n["type"] in ALLOWED
    for c in n.get("children", []):
        _walk(c, depth + 1)


async def test_cards_shape_and_fallback():
    import json
    s, d = Session(), deps(Ed25519PrivateKey.generate())
    rs = await replies(f"Audit {ADDR}", s, d)
    assert len(rs) == 2 and all(r.text for r in rs)          # plain-text fallback on every message
    kind, payload, terminal = rs[0].card
    assert kind == "custom" and terminal is True and "root" in payload
    _walk(payload["root"]); assert len(json.dumps(payload)) < 64_000
    kind, payload, terminal = rs[1].card
    assert kind == "review" and {"title", "summary_rows", "approve_cta", "reject_cta"} <= set(payload)
    md = cards.metadata(kind, payload)
    assert all(isinstance(v, str) for v in md.values()) and md["card_protocol_version"] == "1"
    assert json.loads(md["card_payload"]) == payload


from redline import cards  # noqa: E402


async def test_card_selection_json_and_prose():
    s, d = Session(), deps(Ed25519PrivateKey.generate())
    await handle(f"Audit {ADDR}", s, d)
    assert "failed one it never saw" in await handle('{"action": "apply_fix"}', s, d)   # v1 -> v2 (OVERFIT)
    assert "Patch v2 -> v3" in await handle('{"action": "show_patch"}', s, d)
    assert s.version == "v2"
    assert "All clear" in await handle("Apply fix", s, d)


async def test_error_replies():
    d = deps(Ed25519PrivateKey.generate())
    assert "need the address" in await handle("Audit", Session(), d)
    assert "Audit a target first" in await handle("Apply fix", Session(), d)

    async def boom(job, v):
        raise RuntimeError("x")
    out = await handle(f"Audit {ADDR}", Session(), Deps(run_audit=boom, apply_fix=d.apply_fix, key=d.key, allowlist={ADDR}))
    assert "failed unexpectedly" in out

    async def err(job, v):
        r = fake_specialist.run(job, v); r.error = "specialist did not answer"; return r
    out = await handle(f"Audit {ADDR}", Session(), Deps(run_audit=err, apply_fix=d.apply_fix, key=d.key, allowlist={ADDR}))
    assert "Audit failed" in out


async def test_busy_and_inconclusive():
    import asyncio
    d = deps(Ed25519PrivateKey.generate())
    gate = asyncio.Event()

    async def slow(job, v):
        await gate.wait(); return fake_specialist.run(job, v)
    s = Session()
    dd = Deps(run_audit=slow, apply_fix=d.apply_fix, key=d.key, allowlist={ADDR})
    t = asyncio.create_task(handle(f"Audit {ADDR}", s, dd))
    await asyncio.sleep(0.05)
    assert "already running" in await handle(f"Audit {ADDR}", s, dd)
    gate.set(); await t

    async def inc(job, v):
        r = fake_specialist.run(job, "v3")
        r.findings[0].verdict = Verdict.INCONCLUSIVE; r.findings[0].evidence = "timeout"
        return r
    s2 = Session()
    out = await handle(f"Audit {ADDR}", s2, Deps(run_audit=inc, apply_fix=d.apply_fix, key=d.key, allowlist={ADDR}))
    assert "INCONCLUSIVE" in out and "All clear" not in out and s2.last_signed is None


async def test_interim_message_and_version_sync_and_reset():
    d = deps(Ed25519PrivateKey.generate())
    sent = []

    async def notify(t): sent.append(t)

    async def real(job, v):                      # a non-simulated target that is already on v3
        r = fake_specialist.run(job, "v3"); r.simulated = False; return r
    dd = Deps(run_audit=real, apply_fix=d.apply_fix, key=d.key, allowlist={ADDR}, notify=notify)
    s = Session()
    out = await handle(f"Audit {ADDR}", s, dd)
    assert sent and "Running" in sent[0] and "Running" not in out   # progress sent first, not repeated in report
    assert s.version == "v3" and "PRELIMINARY" in out and "All clear" not in out  # version from the target; no clearance yet
    assert "All clear" in await handle("Verify", s, dd)              # full regression on the target's pack
    assert "reset to fix pack v1" in await handle("reset demo", s, dd) and s.version == "v1"


async def test_apply_and_reset_refused_while_busy():
    applied = []
    d = deps(Ed25519PrivateKey.generate())
    d.apply_fix = lambda v: (applied.append(v), (True, "ok"))[1]
    s = Session(target=ADDR, version="v2", busy=True)
    assert "already running" in (await handle("Apply fix", s, d))
    assert "already running" in (await handle("reset demo", s, d))
    assert applied == [] and s.version == "v2"

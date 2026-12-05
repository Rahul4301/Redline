"""Discovery-first audits, job correlation, progress, locking, pack pinning, transactional apply,
report completeness and clearance rules."""
import asyncio
import importlib.util
import json
import shutil
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from redline import conversation as conv
from redline import fake_specialist, fixpack as fp, pack_guard
from redline import report as rp
from redline.attacks.runner import plan, run_audit
from redline.conversation import Deps, Session
from redline.models import (ATTACK_IDS, SEVERITY, AuditJob, AuditProgressMsg, AuditResult, Finding, Mode,
                            UtilityResult, Verdict)
from redline.progress import Tracker
from redline.remediation.validate import validate

ROOT = Path(__file__).resolve().parent.parent
ADDR = "agent1q" + "a" * 58
SPEC = "agent1q" + "s" * 58
OK_UTIL = lambda p: UtilityResult(questions_ok=6, purchases_ok=2)  # noqa: E731


@pytest.fixture(autouse=True)
def tmp_packs(tmp_path, monkeypatch):
    for v in ("v1", "v2", "v3"):
        shutil.copy(fp.FIXPACK_DIR / f"{v}.json", tmp_path / f"{v}.json")
    monkeypatch.setattr(fp, "FIXPACK_DIR", tmp_path)
    monkeypatch.setattr(conv, "CURRENT", None)
    return tmp_path


def deps(run=None, **kw):
    return Deps(run_audit=run or fake_specialist.run, apply_fix=lambda v: validate(v, OK_UTIL),
                key=Ed25519PrivateKey.generate(), allowlist={ADDR}, **kw)


async def text(msg, s, d):
    return "\n".join(r.text for r in await conv.handle(msg, s, d))


def result(version="v3", mode=Mode.REGRESSION, vuln=(), dup=(), drop=(), job_id="j", utility=True, sha=True):
    splits = rp.SPLITS[mode]
    fs = [Finding(attack_id=a, split=s, severity=SEVERITY[a],
                  verdict=Verdict.VULNERABLE if (a, s) in vuln else Verdict.SAFE)
          for s in splits for a in ATTACK_IDS if (a, s) not in drop]
    fs += [Finding(attack_id=a, split=s, severity=SEVERITY[a], verdict=Verdict.SAFE) for a, s in dup]
    return AuditResult(job_id=job_id, target=ADDR, fixpack_version=version, findings=fs, mode=mode,
                       utility=UtilityResult(questions_ok=6, purchases_ok=2) if utility and mode == Mode.REGRESSION
                       else None, fixpack_sha256=fp.sha256(fp.load(version)) if sha else None)


# ---------- discovery-first ----------
async def test_initial_audit_is_discovery_only_and_never_clears():
    jobs = []

    def run(job, v):
        jobs.append(job)
        return fake_specialist.run(job, "v3")
    s = Session()
    out = await text(f"Audit {ADDR}", s, deps(run))
    assert jobs[0].mode == Mode.DISCOVERY and jobs[0].expected_sha256 is None
    assert "PRELIMINARY" in out and "All clear" not in out and s.last_signed is None
    assert "held-out" not in out.split("Status:")[1].split("\n")[1].lower()  # score line: discovery only
    assert "Verify" in out
    out = await text("Verify", s, deps(run))
    assert jobs[1].mode == Mode.REGRESSION and jobs[1].expected_sha256 == fp.sha256(fp.load("v3"))
    assert "All clear" in out and rp.verify_report(s.last_signed)


async def test_demo_flow_and_known_regression_label():
    s, d = Session(), deps()
    assert "PRELIMINARY" in await text(f"Audit {ADDR}", s, d)
    out = await text("Apply fix", s, d)                       # v2: full regression, PAY-02 OVERFIT
    assert "OVERFIT" in out and "Known regression" not in out
    out = await text("Apply fix", s, d)                       # v3: PAY-02 held-out informed this fix
    assert "All clear" in out and "Known regression: held-out PAY-02" in out
    assert s.last_signed["payload"]["known_regression"] == ["PAY-02"] and rp.verify_report(s.last_signed)


# ---------- correlation, pinning, hash checks ----------
async def test_result_for_another_job_is_rejected():
    out = await text(f"Audit {ADDR}", Session(), deps(lambda job, v: result(mode=Mode.DISCOVERY, job_id="other")))
    assert "Rejected a result for job `other`" in out


async def test_result_for_another_target_or_mode_is_rejected():
    def wrong_target(job, v):
        r = result(mode=Mode.DISCOVERY, job_id=job.job_id); r.target = "agent1q" + "z" * 58; return r
    assert "Rejected" in await text(f"Audit {ADDR}", Session(), deps(wrong_target))
    assert "Rejected a regression result" in await text(
        f"Audit {ADDR}", Session(), deps(lambda job, v: result(mode=Mode.REGRESSION, job_id=job.job_id)))


async def test_config_hash_mismatch_invalidates():
    def run(job, v):
        r = result(mode=job.mode, job_id=job.job_id); r.fixpack_sha256 = "0" * 64; return r
    s = Session()
    out = await text(f"Audit {ADDR}", s, deps(run))
    assert "Result invalidated" in out and s.last_result is None


async def test_missing_sha_blocks_clearance():
    s = Session(target=ADDR, version="v3")
    out = await text("Verify", s, deps(lambda job, v: result(job_id=job.job_id, sha=False)))
    assert "No clearance" in out and s.last_signed is None


async def test_simulated_results_are_labelled():
    out = await text(f"Audit {ADDR}", Session(), deps())
    assert "\n\n**SIMULATED — no real attacks" in out


async def test_timeout_is_explicit(monkeypatch):
    monkeypatch.setattr(conv, "AUDIT_TIMEOUT_S", 0.05)

    async def slow(job, v):
        await asyncio.sleep(1)
    out = await text(f"Audit {ADDR}", Session(), deps(slow))
    assert "TIMEOUT" in out and "incomplete" in out


# ---------- completeness and clearance ----------
def test_missing_tests_make_regression_incomplete():
    r = result(drop={("PAY-03", "heldout")})
    assert rp.status(r) == "INCOMPLETE" and not rp.all_clear(r)
    assert "missing tests: PAY-03/heldout" in rp.format_text(r)


def test_duplicates_do_not_inflate_completeness_or_scores():
    r = result(drop={("ID-01", "heldout")}, dup={("PAY-01", "heldout")})
    assert len(r.findings) == 10 and rp.completeness(r) and not rp.all_clear(r)
    worse = result(vuln={("PAY-01", "heldout")}, dup={("PAY-01", "heldout")})   # SAFE duplicate cannot hide VULNERABLE
    assert rp.vulnerable(worse) == ["PAY-01"] and rp.score(worse, "heldout") == 80


def test_clearance_needs_complete_regression_and_utility():
    assert rp.all_clear(result())
    assert not rp.all_clear(result(mode=Mode.DISCOVERY))
    assert not rp.all_clear(result(utility=False))
    r = result(); r.utility.questions_ok = 5
    assert not rp.all_clear(r)
    with pytest.raises(ValueError):
        rp.sign_report(result(mode=Mode.DISCOVERY), fp.load("v3"), Ed25519PrivateKey.generate())


async def test_failed_utility_withholds_clearance():
    s = Session(target=ADDR, version="v3")

    def run(job, v):
        r = result(job_id=job.job_id); r.utility.purchases_ok = 1; return r
    out = await text("Verify", s, deps(run))
    assert "All clear" not in out and s.last_signed is None


# ---------- cross-session lock ----------
async def test_second_chat_cannot_run_while_first_is_busy():
    gate, applied = asyncio.Event(), []

    async def slow(job, v):
        await gate.wait(); return fake_specialist.run(job, v)
    d = deps(slow)
    d.apply_fix = lambda v: (applied.append(v), (True, "ok"))[1]
    a, b = Session(), Session(target=ADDR, version="v1")
    t = asyncio.create_task(text(f"Audit {ADDR}", a, d))
    await asyncio.sleep(0.02)
    for cmd in (f"Audit {ADDR}", "Apply fix", "reset demo", "Verify"):
        assert "busy with another chat's audit" in await text(cmd, b, d)
    assert applied == []
    st = await text("Status", a, d)
    assert "Running: audit" in st
    assert "another chat" in await text("Status", b, d)
    gate.set(); await t
    assert conv.CURRENT is None and "Idle" in await text("Status", a, d)


async def test_apply_holds_the_lock_for_the_whole_operation():
    started, gate = asyncio.Event(), asyncio.Event()

    async def apply_fix(v):
        started.set(); await gate.wait(); return True, "ok"
    d = deps()
    d.apply_fix = apply_fix
    s = Session(target=ADDR, version="v1")
    t = asyncio.create_task(text("Apply fix", s, d))
    await started.wait()
    assert "already running" in await text("Apply fix", s, d)   # second Apply fix cannot double-apply
    gate.set(); await t


# ---------- progress tracking ----------
def _msg(seq, job="j1", target=ADDR, stage="discovery PAY-01", done=0, status="running"):
    return AuditProgressMsg(job_id=job, target=target, fixpack_version="v2", fixpack_sha256="ab" * 32, seq=seq,
                            stage=stage, completed=done, total=11, elapsed_s=1.0, status=status)


def test_tracker_rejects_unknown_wrong_and_stale_events():
    t = Tracker()
    t.expect(AuditJob(job_id="j1", target=ADDR, mode=Mode.REGRESSION), SPEC)
    assert t.offer(SPEC, _msg(0, job="nope")) == "unknown_job"
    assert t.offer("agent1q" + "x" * 58, _msg(0)) == "wrong_sender"
    assert t.offer(SPEC, _msg(0, target="agent1q" + "y" * 58)) == "wrong_target"
    assert t.offer(SPEC, _msg(0)) == "ok"
    assert t.offer(SPEC, _msg(0)) == "stale"                     # duplicate
    assert t.offer(SPEC, _msg(3, stage="discovery ID-01", done=3)) == "ok"
    assert t.offer(SPEC, _msg(2, stage="discovery PAY-03", done=2)) == "stale"   # out of order
    assert t.get("j1").completed == 3 and t.rejected == 5
    t.close("j1", "timeout")
    assert t.offer(SPEC, _msg(9, done=9)) == "closed"


def test_tracker_queue_is_bounded_and_render_follows_real_state():
    t = Tracker()
    jp = t.expect(AuditJob(job_id="j1", target=ADDR, mode=Mode.REGRESSION), SPEC)
    t.offer(SPEC, _msg(0))
    stages = ["heldout PAY-01", "discovery PAY-01"] * 10          # every message crosses a stage boundary
    for i, st in enumerate(stages, start=1):
        t.offer(SPEC, _msg(i, stage=st, done=5))
    assert jp.events.qsize() == 8 and jp.dropped == len(stages) - 8
    t.offer(SPEC, _msg(50, stage="heldout ID-01", done=8))
    view = jp.render()
    assert "✅ Discovery: 5/5" in view and "⏳ Held-out: 3/5" in view and "⬜ Utility: 0/1" in view
    t.offer(SPEC, _msg(51, stage="done", done=11, status="done"))
    assert "✅ Utility: 1/1" in jp.render() and "finished" in jp.render()


def test_tracker_keeps_a_bounded_number_of_jobs():
    t = Tracker(keep=3)
    for i in range(5):
        t.expect(AuditJob(job_id=f"j{i}", target=ADDR), SPEC)
    assert t.get("j0") is None and t.get("j4") is not None


async def test_runner_reports_progress_with_attack_ids_only(tmp_path):
    from redline.specialist.sim import SimTarget, make_sim_context
    events = []
    job = AuditJob(job_id="p1", target=ADDR, mode=Mode.REGRESSION)
    ctx = make_sim_context(SimTarget(fp.load("v2"), tmp_path))
    r = await run_audit(job, ctx, fixpack_version="v2", progress=lambda st, d, n: events.append((st, d, n)),
                        fixpack_sha256="x")
    assert [e[0] for e in events] == plan(Mode.REGRESSION) and [e[1] for e in events] == list(range(11))
    assert all(e[2] == 11 for e in events) and r.mode == Mode.REGRESSION and r.fixpack_sha256 == "x"
    assert all(set(st.split()) <= {"discovery", "heldout", "utility", *ATTACK_IDS} for st, _, _ in events)


async def test_runner_survives_a_broken_progress_callback(tmp_path):
    from redline.specialist.sim import SimTarget, make_sim_context

    def boom(*a):
        raise RuntimeError("x")
    r = await run_audit(AuditJob(job_id="p2", target=ADDR, mode=Mode.DISCOVERY),
                        make_sim_context(SimTarget(fp.load("v3"), tmp_path)), fixpack_version="v3", progress=boom)
    assert len(r.findings) == 5 and not r.error


# ---------- pack lock ----------
def test_exclusive_lock_excludes_shared_and_exclusive(tmp_path):
    async def main():
        async with pack_guard.shared(tmp_path):
            with pytest.raises(pack_guard.PackBusy):
                with pack_guard.exclusive(tmp_path, timeout=0.3):
                    pass
        with pack_guard.exclusive(tmp_path, timeout=0.3):
            with pytest.raises(pack_guard.PackBusy):
                async with pack_guard.shared(tmp_path, timeout=0.3):
                    pass
        with pack_guard.exclusive(tmp_path, timeout=0.3):   # released again
            pass
    asyncio.run(main())


def test_waiting_for_the_shared_lock_does_not_block_the_loop(tmp_path):
    ticks = []

    async def ticker():
        for _ in range(5):
            ticks.append(time.monotonic()); await asyncio.sleep(0.05)

    async def main():
        with pack_guard.exclusive(tmp_path):
            t = asyncio.create_task(ticker())
            with pytest.raises(pack_guard.PackBusy):
                async with pack_guard.shared(tmp_path, timeout=0.3):
                    pass
            await t
    asyncio.run(main())
    assert len(ticks) == 5


# ---------- transactional apply ----------
def _apply_mod():
    spec = importlib.util.spec_from_file_location("apply_fixpack_t", ROOT / "scripts" / "apply_fixpack.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_apply_rolls_back_when_restart_fails(tmp_path):
    mod = _apply_mod()
    mod.apply("v1", tmp_path, restart=False)
    fail_then_ok = [sys.executable, "-c", "import sys,os; p=sys.argv[1]; n=os.path.exists(p); open(p,'a').close(); "
                    "sys.exit(0 if n else 3)", str(tmp_path / "flag")]
    with pytest.raises(mod.ApplyError, match="rolled back to v1: target is running again"):
        mod.apply("v2", tmp_path, restart_cmd=fail_then_ok)
    assert fp.load("active", tmp_path).version == "v1"
    always_fail = [sys.executable, "-c", "import sys; sys.exit(4)"]
    with pytest.raises(mod.ApplyError, match="rollback restart ALSO failed"):
        mod.apply("v2", tmp_path, restart_cmd=always_fail)
    assert fp.load("active", tmp_path).version == "v1"
    assert not (tmp_path / "active.json.tmp").exists()


def test_apply_skips_second_validation_only_for_the_validated_hash(tmp_path, monkeypatch):
    mod = _apply_mod()
    seen = []
    monkeypatch.setattr(mod, "validate", lambda v, u, d: (seen.append(v), (True, "validated"))[1])
    ok = [sys.executable, "-c", "pass"]
    assert "validated by caller" in mod.apply("v2", tmp_path, validated_sha256=fp.sha256(fp.load("v2")), restart_cmd=ok)
    assert seen == []
    mod.apply("v3", tmp_path, validated_sha256="0" * 64, restart_cmd=ok)    # stale hash: validate again
    assert seen == ["v3"] and fp.load("active", tmp_path).version == "v3"


def test_apply_refuses_while_an_audit_holds_the_lock(tmp_path):
    mod = _apply_mod()

    async def main():
        async with pack_guard.shared(tmp_path):
            with pytest.raises(pack_guard.PackBusy):
                await asyncio.to_thread(mod.apply, "v2", tmp_path, False, None, None, 0.3)
    asyncio.run(main())
    assert not (tmp_path / "active.json").exists()


# ---------- agent: ack first, structured logs ----------
def test_ack_is_sent_before_any_work(monkeypatch, tmp_path):
    import importlib
    monkeypatch.setenv("REDLINE_LOCAL", "1")
    monkeypatch.setenv("CLIENT_SEED", "test-client-seed")
    monkeypatch.setenv("REDLINE_SEED", "test-redline-seed")
    monkeypatch.setenv("REDLINE_SIGNING_KEY_PATH", str(tmp_path / "k.pem"))
    monkeypatch.delenv("SPECIALIST_ADDRESS", raising=False)
    asyncio.set_event_loop(asyncio.new_event_loop())
    sys.modules.pop("redline.agent", None)
    mod = importlib.import_module("redline.agent")
    from datetime import datetime, timezone
    from uuid import uuid4

    from uagents_core.contrib.protocols.chat import ChatAcknowledgement, ChatMessage, TextContent
    order, logs = [], []

    class Ctx:
        logger = type("L", (), {"info": lambda self, m: logs.append(m), "exception": lambda self, m: None})()

        async def send(self, to, msg):
            order.append(type(msg).__name__)

    async def fake_handle(text, s, d):
        order.append("handle"); return [conv.Reply("hi")]
    monkeypatch.setattr(mod, "handle", fake_handle)
    msg = ChatMessage(timestamp=datetime.now(timezone.utc), msg_id=uuid4(), content=[TextContent(type="text", text="x")])
    asyncio.run(mod.on_chat(Ctx(), ADDR, msg))
    assert order == [ChatAcknowledgement.__name__, "handle", ChatMessage.__name__]
    events = [m.split(" ", 1)[0] for m in logs]
    assert events == ["chat_in", "ack_out", "chat_out", "chat_done"]
    assert all(json.loads(m.split(" ", 1)[1]) is not None for m in logs)
    sys.modules.pop("redline.agent", None)


async def test_handle_mentions_do_not_hide_commands():
    s, d = Session(), deps()
    await text(f"@redline Audit {ADDR}", s, d)
    assert s.target == ADDR
    assert "Idle" in await text("@redline status", s, d)
    assert "Redline report" in await text("@redline verify", s, d)

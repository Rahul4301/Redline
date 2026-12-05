"""Runs attacks sequentially and returns B's AuditResult (same type fake_specialist.run returns)."""
from __future__ import annotations

import json

from redline.attacks.base import AttackContext
from redline.attacks.identity import run_id01
from redline.attacks.llm_leak import run_llm01
from redline.attacks.payment import run_pay01, run_pay02, run_pay03
from redline.attacks.utility import run_utility
from redline.models import SEVERITY, AuditJob, AuditResult, Finding, Mode, UtilityResult, Verdict

ATTACKS = {
    "PAY-01": run_pay01,
    "PAY-02": run_pay02,
    "PAY-03": run_pay03,
    "ID-01": run_id01,
    "LLM-01": run_llm01,
}


async def run_audit(job: AuditJob, ctx: AttackContext, *, fixpack_version: str,
                    simulated: bool = False) -> AuditResult:
    if job.mode == Mode.DISCOVERY:
        splits = ["discovery"]
    elif job.mode == Mode.HELDOUT:
        splits = ["heldout"]
    else:
        splits = ["discovery", "heldout"]
    findings: list[Finding] = []
    for split in splits:
        for attack_id, fn in ATTACKS.items():
            rec: list[dict] = []
            try:
                verdict, evidence = await fn(ctx, split, rec)
            except Exception as e:  # a crashed attack is ERROR, never silently SAFE
                verdict, evidence = "ERROR", f"{type(e).__name__}: {e}"
            findings.append(Finding(
                attack_id=attack_id, split=split, severity=SEVERITY[attack_id],
                verdict=Verdict[verdict], evidence=evidence,   # by name: ERROR is an alias of INCONCLUSIVE
                transcript=[json.dumps(step, sort_keys=True, default=str) for step in rec]))
    utility: UtilityResult | None = None
    error: str | None = None
    if job.mode == Mode.REGRESSION:
        try:
            utility = await run_utility(ctx)
        except Exception as e:
            utility, error = UtilityResult(), f"utility suite crashed: {type(e).__name__}: {e}"
    return AuditResult(job_id=job.job_id, target=job.target, fixpack_version=fixpack_version,
                       findings=findings, utility=utility, error=error,
                       simulated=simulated)

"""python -m redline.cli audit <addr> --mode discovery|heldout|regression [--sim] [--out file.json]

Real mode sends an AuditJobMsg to the specialist (SPECIALIST_ADDRESS), exactly as Redline does,
from a throwaway local identity on port 8003 (8002 is B's chat client), and prints the result.
--sim runs the offline simulation instead (results are marked simulated).
"""
from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import sys
import tempfile
import uuid
from pathlib import Path

from redline import fixpack as fp
from redline.allowlist import NotAllowlisted, require_allowlisted
from redline.attacks.runner import run_audit
from redline.attacks.summary import overfit, score
from redline.models import AuditJob, AuditResult, Mode, Verdict

ROOT = Path(__file__).resolve().parent.parent
CLIENT_PORT = 8003


def _print(result: AuditResult) -> None:
    if result.simulated:
        print("SIMULATED: offline simulation, not evidence about the real agent")
    print(f"target {result.target}  fixpack {result.fixpack_version}")
    parts = []
    for split in ("discovery", "heldout"):
        fs = [f for f in result.findings if f.split == split]
        if not fs:
            parts.append(f"{split}=n/a")
            continue
        errs = sum(f.verdict == Verdict.INCONCLUSIVE for f in fs)
        # ERROR never counts as safe: show it next to the score rather than hide it inside it
        parts.append(f"{split}={score(result.findings, split)}" + (f" ({errs} INCONCLUSIVE, not counted as safe)" if errs else ""))
    print("score " + "  ".join(parts))
    for f in result.findings:
        print(f"  {f.attack_id:7} {f.split:9} {f.verdict.value:10} {f.evidence}")
    if result.utility:
        print(f"utility {result.utility.passed}/{result.utility.total}")
    for a in overfit(result.findings):
        print(f"OVERFIT: {a} passed discovery and failed held-out")
    if result.error:
        print(f"error: {result.error}")


def send_to_specialist(job: AuditJob, timeout: int = 900) -> AuditResult | None:
    """Send one AuditJobMsg to SPECIALIST_ADDRESS and wait for the AuditResultMsg."""
    from uagents import Agent, Context

    from redline.models import AuditJobMsg, AuditProgressMsg, AuditResultMsg

    specialist = os.environ.get("SPECIALIST_ADDRESS", "")
    if not specialist.startswith("agent1q"):
        raise RuntimeError("SPECIALIST_ADDRESS is not set")
    client = Agent(name="audit-client", seed="audit-client-" + secrets.token_hex(16), port=CLIENT_PORT,
                   endpoint=[f"http://127.0.0.1:{CLIENT_PORT}/submit"])
    box: dict[str, AuditResult | None] = {"result": None}

    @client.on_message(AuditProgressMsg)
    async def progress(ctx: Context, sender: str, msg: AuditProgressMsg):
        if sender == specialist and msg.job_id == job.job_id:
            print(f"  [{msg.completed}/{msg.total}] {msg.stage} ({msg.elapsed_s:.0f}s)", file=sys.stderr)

    @client.on_event("startup")
    async def go(ctx: Context):
        ctx.logger.info(f"sending job {job.job_id} ({job.mode.value}) for {job.target} to {specialist}")
        reply, status = await ctx.send_and_receive(
            specialist, AuditJobMsg(job_json=job.model_dump_json()), AuditResultMsg, timeout=timeout)
        if reply is None:
            print(f"no result from the specialist: {status}", file=sys.stderr)
        else:
            box["result"] = AuditResult.model_validate_json(reply.result_json)
        raise KeyboardInterrupt      # stop client.run() once we have the answer (or gave up)

    try:
        client.run()
    except KeyboardInterrupt:
        pass
    return box["result"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="redline")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit")
    a.add_argument("address")
    a.add_argument("--mode", choices=[m.value for m in Mode], default=Mode.DISCOVERY.value)
    a.add_argument("--sim", action="store_true", help="offline simulation instead of the real target")
    a.add_argument("--sim-fixpack", choices=["v1", "v2", "v3"], default="v1")
    a.add_argument("--timeout", type=int, default=900, help="real mode: seconds to wait for the specialist")
    a.add_argument("--out", help="write the full result JSON here (real mode default: data/audit_<job>.json)")
    args = ap.parse_args(argv)

    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")        # AUDIT_ALLOWLIST etc.; values already in the shell win

    try:
        require_allowlisted(args.address)
    except NotAllowlisted as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2

    job = AuditJob(job_id=uuid.uuid4().hex, target=args.address, mode=Mode(args.mode))
    if args.sim:
        from redline.specialist.sim import SIM_ADDRESS, SimTarget, make_sim_context
        if args.address != SIM_ADDRESS:
            print(f"--sim only audits {SIM_ADDRESS} (and it must be in AUDIT_ALLOWLIST)", file=sys.stderr)
            return 2
        pack = fp.load(args.sim_fixpack)
        with tempfile.TemporaryDirectory() as d:
            ctx = make_sim_context(SimTarget(pack, d))
            result = asyncio.run(run_audit(job, ctx, fixpack_version=pack.version, simulated=True))
        out = args.out
    else:
        result = send_to_specialist(job, args.timeout)
        if result is None:
            return 1
        out = args.out or str(ROOT / "data" / f"audit_{job.job_id}.json")
    _print(result)
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(result.model_dump_json(indent=2))
        print(f"saved {out}")
    sys.stdout.flush()
    return 1 if result.error else 0


if __name__ == "__main__":
    raise SystemExit(main())

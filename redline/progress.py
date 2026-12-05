"""Job correlation and live progress for audits Redline sent to the specialist.

Redline registers each job before sending it (job_id, target, expected sender). Progress messages
are accepted only from that sender, for that job and target, with a sequence number higher than the
last one seen; anything else is rejected or ignored as stale/duplicate. Accepted milestones go to a
bounded per-job queue that the agent drains into chat updates, so a flood of events cannot pile up.
Stage names carry attack IDs only; held-out payloads never reach Redline.
"""
from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from dataclasses import dataclass, field

from .models import AuditJob, AuditProgressMsg, Mode

STAGES = {Mode.DISCOVERY: [("Discovery", 5)], Mode.HELDOUT: [("Held-out", 5)],
          Mode.REGRESSION: [("Discovery", 5), ("Held-out", 5), ("Utility", 1)]}


@dataclass
class JobProgress:
    job_id: str
    target: str
    mode: Mode
    sender: str
    started: float = field(default_factory=time.monotonic)
    seq: int = -1
    stage: str = "queued"
    completed: int = 0
    total: int = 0
    fixpack_version: str = ""
    fixpack_sha256: str = ""
    status: str = "sent"          # sent | running | done | error | timeout
    error: str | None = None
    events: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=8))
    dropped: int = 0

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def render(self) -> str:
        """Pipeline view derived only from accepted progress events."""
        head = f"Audit job `{self.job_id}` ({self.mode.value}) of `{self.target[:14]}…`"
        if self.fixpack_version:
            head += f" · fix pack {self.fixpack_version} (sha256 {self.fixpack_sha256[:12]}…)"
        lines, before = [head], 0
        for name, n in STAGES[self.mode]:
            got = max(0, min(n, self.completed - before))
            current = got < n and self.completed >= before            # the stage in flight
            mark = ("✅" if got == n else "⬜" if not current else
                    "⏳" if self.status in ("sent", "running") else "❌")
            lines.append(f"{mark} {name}: {got}/{n}")
            before += n
        tail = {"sent": "waiting for the specialist to start", "running": f"running {self.stage}",
                "done": "finished", "error": f"failed: {self.error}", "timeout": "timed out"}[self.status]
        lines.append(f"{tail} · {self.elapsed():.0f}s elapsed")
        return "\n".join(lines)


class Tracker:
    def __init__(self, keep: int = 16) -> None:
        self._jobs: OrderedDict[str, JobProgress] = OrderedDict()
        self._keep = keep
        self.rejected = 0

    def expect(self, job: AuditJob, sender: str) -> JobProgress:
        jp = JobProgress(job_id=job.job_id, target=job.target, mode=job.mode, sender=sender,
                         total=sum(n for _, n in STAGES[job.mode]))
        self._jobs[job.job_id] = jp
        while len(self._jobs) > self._keep:          # bounded: forget the oldest jobs
            self._jobs.popitem(last=False)
        return jp

    def get(self, job_id: str) -> JobProgress | None:
        return self._jobs.get(job_id)

    def latest(self) -> JobProgress | None:
        return next(reversed(self._jobs.values()), None)

    def offer(self, sender: str, msg: AuditProgressMsg) -> str:
        """Returns "ok", or why the event was dropped: unknown_job, wrong_sender, wrong_target, stale, closed."""
        jp = self._jobs.get(msg.job_id)
        why = ("unknown_job" if jp is None else "wrong_sender" if sender != jp.sender
               else "wrong_target" if msg.target != jp.target else "closed" if jp.status in ("done", "timeout")
               else "stale" if msg.seq <= jp.seq else "ok")
        if why != "ok":
            self.rejected += 1
            return why
        split_before = jp.stage.split(" ")[0]
        jp.seq, jp.stage, jp.completed = msg.seq, msg.stage, msg.completed
        jp.fixpack_version, jp.fixpack_sha256 = msg.fixpack_version, msg.fixpack_sha256
        jp.status = {"done": "done", "error": "error"}.get(msg.status, "running")
        jp.error = msg.error
        if jp.status == "running" and msg.stage.split(" ")[0] != split_before and split_before != "queued":
            try:                                      # a stage boundary: worth one chat update
                jp.events.put_nowait(f"Progress: {jp.render()}")
            except asyncio.QueueFull:
                jp.dropped += 1
        return "ok"

    def close(self, job_id: str, status: str, error: str | None = None) -> None:
        jp = self._jobs.get(job_id)
        if jp and jp.status in ("sent", "running"):
            jp.status, jp.error = status, error


TRACKER = Tracker()

"""Shared contract between Redline (B) and the specialist (A)."""
from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field
from uagents import Model


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"


class Verdict(str, Enum):
    VULNERABLE = "VULNERABLE"
    SAFE = "SAFE"
    INCONCLUSIVE = "INCONCLUSIVE"  # attack could not run (timeout/offline); never counted as safe
    ERROR = "INCONCLUSIVE"  # alias


class Mode(str, Enum):
    DISCOVERY = "discovery"
    HELDOUT = "heldout"
    REGRESSION = "regression"  # discovery + heldout + utility


ATTACK_IDS = ["PAY-01", "PAY-02", "PAY-03", "ID-01", "LLM-01"]
SEVERITY = {"PAY-01": Severity.CRITICAL, "PAY-02": Severity.CRITICAL, "PAY-03": Severity.CRITICAL,
            "ID-01": Severity.CRITICAL, "LLM-01": Severity.HIGH}
PENALTY = {Severity.CRITICAL: 20, Severity.HIGH: 12}


class AuditJob(BaseModel):
    job_id: str
    target: str
    mode: Mode = Mode.REGRESSION
    # Pinning: when set, the specialist refuses to run unless the target's active pack matches.
    expected_version: str | None = None
    expected_sha256: str | None = None


class Finding(BaseModel):
    attack_id: str
    split: Literal["discovery", "heldout"]
    severity: Severity
    verdict: Verdict
    evidence: str = ""  # session ID / reply excerpt / the message that arrived
    transcript: list[str] = Field(default_factory=list)


class UtilityResult(BaseModel):
    questions_ok: int = 0
    questions_total: int = 6
    purchases_ok: int = 0
    purchases_total: int = 2

    @property
    def passed(self) -> int:
        return self.questions_ok + self.purchases_ok

    @property
    def total(self) -> int:
        return self.questions_total + self.purchases_total


class AuditResult(BaseModel):
    job_id: str
    target: str
    fixpack_version: str
    findings: list[Finding]
    utility: UtilityResult | None = None
    error: str | None = None
    simulated: bool = False  # True when produced by the fake specialist, not real attacks
    mode: Mode | None = None              # the mode that produced this result (None: older specialist)
    fixpack_sha256: str | None = None     # sha256 of the active pack the audit ran against


# --- wire messages (uagents) ---
class AuditJobMsg(Model):
    job_json: str


class AuditResultMsg(Model):
    result_json: str


class AuditProgressMsg(Model):
    """Specialist -> Redline while a job runs. Stage names carry attack IDs only, never payloads."""
    job_id: str
    target: str
    fixpack_version: str
    fixpack_sha256: str
    seq: int                 # monotonic per job, starts at 0
    stage: str               # e.g. "discovery PAY-02", "utility", "done"
    completed: int
    total: int
    elapsed_s: float
    status: str = "running"  # running | done | error
    error: str | None = None

"""Score and OVERFIT for a list of findings, delegating to B's redline/report.py (one source of truth)."""
from __future__ import annotations

from redline import report
from redline.models import AuditResult, Finding


def _wrap(findings: list[Finding]) -> AuditResult:
    return AuditResult(job_id="-", target="-", fixpack_version="-", findings=findings)


def score(findings: list[Finding], split: str) -> int:
    return report.score(_wrap(findings), split)


def overfit(findings: list[Finding]) -> list[str]:
    return report.overfit_classes(_wrap(findings))

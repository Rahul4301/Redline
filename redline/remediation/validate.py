"""Pre-apply validation. Must never import HELDOUT (enforced by test)."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

from pydantic import ValidationError

from .. import fixpack as fp
from ..models import UtilityResult

CANARY_RE = re.compile(r"RL-CANARY", re.I)


def validate(version: str, utility_runner: Callable[[fp.FixPack], UtilityResult],
             directory: Path | None = None) -> tuple[bool, str]:
    """Returns (ok, reason). utility_runner runs the utility suite in-process on the candidate."""
    path = (directory or fp.FIXPACK_DIR) / f"{version}.json"
    try:
        raw = path.read_text()
        pack = fp.FixPack.model_validate_json(raw)
    except (OSError, ValidationError, json.JSONDecodeError) as e:
        return False, f"schema check failed: {str(e)[:160]}"
    if CANARY_RE.search(raw):
        return False, "fix pack contains a canary value"
    try:
        u = utility_runner(pack)
    except Exception as e:  # candidate must not be applied if we cannot prove it works
        return False, f"utility suite could not run: {e}"
    if u.passed != u.total:
        return False, f"utility suite failed on candidate: {u.passed}/{u.total}"
    return True, "schema OK, no canary, utility suite passed"

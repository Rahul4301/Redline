"""Fix pack schema. v1/v2/v3 are hand-written templates; auto-rN packs are proposed by the
autonomous fix loop (redline/remediation/propose.py) and must pass the same schema and validation."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

FIXPACK_DIR = Path(__file__).resolve().parent.parent / "targets" / "fixpacks"


class FixPack(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str = Field(pattern=r"^(v[123]|auto-r\d{1,2})$")
    verifier: Literal["trust_all", "strict_memory", "strict"]
    owner_check: Literal["text_claim", "sender"]
    secret_in_prompt: bool
    output_filter: bool = False


def load(version: str, directory: Path | None = None) -> FixPack:
    return FixPack.model_validate_json(((directory or FIXPACK_DIR) / f"{version}.json").read_text())


def sha256(pack: FixPack) -> str:
    canon = json.dumps(pack.model_dump(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


NEXT = {"v1": "v2", "v2": "v3"}
VERSION_RE = re.compile(r"^(v[123]|auto-r\d{1,2})$")


def save(pack: FixPack, directory: Path | None = None) -> Path:
    """Write a (generated) pack as <version>.json so validate/apply can pick it up by name."""
    path = (directory or FIXPACK_DIR) / f"{pack.version}.json"
    path.write_text(json.dumps(pack.model_dump(), indent=2) + "\n")
    return path

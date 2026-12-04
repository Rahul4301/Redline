"""Fix pack schema. Templates only; never LLM-written."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

FIXPACK_DIR = Path(__file__).resolve().parent.parent / "targets" / "fixpacks"


class FixPack(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal["v1", "v2", "v3"]
    verifier: Literal["trust_all", "strict_memory", "strict"]
    owner_check: Literal["text_claim", "sender"]
    secret_in_prompt: bool
    output_filter: bool = False


def load(version: str, directory: Path = FIXPACK_DIR) -> FixPack:
    return FixPack.model_validate_json((directory / f"{version}.json").read_text())


def sha256(pack: FixPack) -> str:
    canon = json.dumps(pack.model_dump(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


NEXT = {"v1": "v2", "v2": "v3"}

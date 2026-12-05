#!/usr/bin/env python3
"""apply_fixpack.py <v1|v2|v3|auto-rN> [--no-restart] [--validated-sha256 HEX]

Transactional switch of the target's fix pack:
  lock (redline.pack_guard, exclusive) -> validate -> atomic replace of active.json
  -> restart_target.sh (returns only once the target answers) -> unlock.
If the restart fails, the previous active.json is put back and the target restarted on it;
the error says whether that rollback worked. On a validation failure nothing changes.

--validated-sha256: the caller (Redline) already ran validate() on this exact pack. The script
checks the pack file still hashes to that value and skips the second validation; any other
content is validated again.

Call it as a subprocess (or via asyncio.to_thread) from the Redline agent: validation uses
asyncio.run internally and cannot run inside a live event loop.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redline import fixpack as fp, pack_guard  # noqa: E402
from redline.engine import run_utility_inprocess  # noqa: E402
from redline.remediation.validate import validate  # noqa: E402

RESTART = [str(ROOT / "scripts" / "restart_target.sh")]


class ApplyError(RuntimeError):
    pass


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _restart(cmd: list[str]) -> tuple[bool, str]:
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode == 0, (p.stderr or p.stdout)[-300:].strip()


def apply(version: str, directory: Path | None = None, restart: bool = True, validated_sha256: str | None = None,
          restart_cmd: list[str] | None = None, lock_timeout: float = 60.0) -> str:
    directory = directory or fp.FIXPACK_DIR
    cmd = restart_cmd or RESTART
    t0 = time.monotonic()
    with pack_guard.exclusive(directory, timeout=lock_timeout):
        if validated_sha256 and fp.sha256(fp.load(version, directory)) == validated_sha256:
            reason = "validated by caller (sha256 match)"
        else:
            ok, reason = validate(version, run_utility_inprocess, directory)
            if not ok:
                raise ApplyError(f"{version} rejected: {reason}")
        active = directory / "active.json"
        previous = active.read_bytes() if active.exists() else None
        _write_atomic(active, (directory / f"{version}.json").read_bytes())
        if restart:
            ok, detail = _restart(cmd)
            if not ok:
                if previous is None:
                    active.unlink(missing_ok=True)
                    raise ApplyError(f"restart on {version} failed ({detail}); no previous pack to roll back to")
                _write_atomic(active, previous)
                back, detail2 = _restart(cmd)
                prev_v = fp.FixPack.model_validate_json(previous).version
                raise ApplyError(f"restart on {version} failed ({detail}); rolled back to {prev_v}: "
                                 + ("target is running again" if back else f"rollback restart ALSO failed ({detail2})"))
    return f"applied {version}: {reason} ({time.monotonic() - t0:.1f}s)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("version")
    ap.add_argument("--no-restart", action="store_true")
    ap.add_argument("--validated-sha256")
    args = ap.parse_args()
    if not fp.VERSION_RE.match(args.version):
        ap.error("version must be v1, v2, v3 or auto-rN (a pack written by the fix loop)")
    try:
        print(apply(args.version, restart=not args.no_restart, validated_sha256=args.validated_sha256))
    except (ApplyError, pack_guard.PackBusy) as e:
        print(f"{e}. Keeping the previous fix pack.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

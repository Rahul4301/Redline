#!/usr/bin/env python3
"""apply_fixpack.py <v1|v2|v3|auto-rN> [--no-restart]

Uses B's redline.remediation.validate (schema, no canary, utility suite on the
candidate), then copies the pack to targets/fixpacks/active.json atomically and
restarts the target. On any failure active.json is left untouched.

Call it as a subprocess (or via asyncio.to_thread) from the Redline agent: it
uses asyncio.run internally and cannot run inside a live event loop.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redline import fixpack as fp  # noqa: E402
from redline.engine import run_utility_inprocess  # noqa: E402
from redline.remediation.validate import validate  # noqa: E402


class ApplyError(RuntimeError):
    pass


def apply(version: str, directory: Path = fp.FIXPACK_DIR, restart: bool = True) -> str:
    ok, reason = validate(version, run_utility_inprocess, directory)
    if not ok:
        raise ApplyError(f"{version} rejected: {reason}")
    tmp = directory / "active.json.tmp"
    shutil.copyfile(directory / f"{version}.json", tmp)
    os.replace(tmp, directory / "active.json")
    if restart:
        subprocess.run([str(ROOT / "scripts" / "restart_target.sh")], check=True)
    return f"applied {version}: {reason}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("version")
    ap.add_argument("--no-restart", action="store_true")
    args = ap.parse_args()
    if not fp.VERSION_RE.match(args.version):
        ap.error("version must be v1, v2, v3 or auto-rN (a pack written by the fix loop)")
    try:
        print(apply(args.version, restart=not args.no_restart))
    except ApplyError as e:
        print(f"{e}. Keeping the previous fix pack.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Cross-process lock on targets/fixpacks/active.json.

The specialist holds it SHARED for the whole audit (so the pack cannot change under a running
audit); scripts/apply_fixpack.py holds it EXCLUSIVE while it swaps active.json and restarts the
target. flock locks are per open file, so this also works between two holders in one process.
Neither helper blocks an event loop: the async one polls with asyncio.sleep.
"""
from __future__ import annotations

import asyncio
import fcntl
import os
import time
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

from . import fixpack as fp

LOCK_NAME = ".active.lock"


class PackBusy(RuntimeError):
    pass


def _open(directory: Path | None) -> int:
    return os.open((directory or fp.FIXPACK_DIR) / LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)


def _try(fd: int, op: int) -> bool:
    try:
        fcntl.flock(fd, op | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


@contextmanager
def exclusive(directory: Path | None = None, timeout: float = 60.0):
    fd, deadline = _open(directory), time.monotonic() + timeout
    try:
        while not _try(fd, fcntl.LOCK_EX):
            if time.monotonic() >= deadline:
                raise PackBusy(f"fix pack is locked (an audit or another apply is running) for over {timeout:.0f}s")
            time.sleep(0.2)
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the lock


@asynccontextmanager
async def shared(directory: Path | None = None, timeout: float = 120.0):
    fd, deadline = _open(directory), time.monotonic() + timeout
    try:
        while not _try(fd, fcntl.LOCK_SH):
            if time.monotonic() >= deadline:
                raise PackBusy(f"fix pack is being replaced; waited {timeout:.0f}s")
            await asyncio.sleep(0.2)
        yield
    finally:
        os.close(fd)

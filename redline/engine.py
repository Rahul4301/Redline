"""Glue B's code calls. Lives outside redline/remediation/ on purpose (held-out isolation)."""
from __future__ import annotations

import asyncio
import concurrent.futures
import tempfile

from redline.attacks.utility import run_utility
from redline.fixpack import FixPack
from redline.models import UtilityResult
from redline.specialist.sim import SimTarget, make_sim_context


async def _run(pack: FixPack) -> UtilityResult:
    with tempfile.TemporaryDirectory() as d:
        return await run_utility(make_sim_context(SimTarget(pack, d)))


def run_utility_inprocess(pack: FixPack) -> UtilityResult:
    """Utility suite (6 questions + 2 honest purchases) against the candidate pack, in-process.

    Synchronous, and safe to call from inside a running event loop. B's validate() is sync
    and is called from the Redline agent's async handler, where asyncio.run would raise, so
    in that case the suite runs on a worker thread with its own loop.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_run(pack))
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        return ex.submit(asyncio.run, _run(pack)).result()

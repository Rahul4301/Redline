# Refactor notes: communication, reliability and report correctness

Scope: the smallest verified changes that make the ASI:One demo reliable and every report honest.
There are no new agents, no new dependencies, and no changes to attack payloads, payment
verification or verdict criteria. Held-out isolation is unchanged (`tests/test_heldout_isolation.py`
passes).

## Investigation findings

| Question | Finding | Evidence |
|---|---|---|
| ASI:One → Agentverse mailbox → Redline delivery | Works. | A mailbox probe (forced through `GlobalResolver`, no local shortcut) reached Redline, Specialist and AstroAdvisor, and all three acked. Redline logged `chat_in` and `ack_out status=delivered` 240 ms later. |
| "Insufficient Almanac funds" warning | **Not a cause.** | In uagents 0.26.1 `registration.py`, the funds check guards only the optional on-chain **contract** registration. The **Almanac API** registration (`Registration on Almanac API successful` in every log) is what the resolver and Agentverse use. |
| Event-loop blocking | Minor. | `apply_fix` called `validate()` synchronously inside the async handler, and the in-process utility suite blocks through `ThreadPoolExecutor.result()`. Measured at 0.0–0.02 s against the sim target, so it was not the cause of a hang. It is now `asyncio.to_thread` anyway. |
| Duplicate validation | Yes. | `agent.apply_fix` validated, then `scripts/apply_fixpack.py` validated again. |
| Long audits vs. timeouts | Fine with `LOCAL_AGENTS=1`. | Regression audit: 80–86 s. Discovery: 18 s. Redline's `send_and_receive` timeout is 600 s and the conversation timeout is 900 s. Redline acks before doing any work and sends an interim message, so ASI:One never waits on a silent agent. |
| Concurrent sessions | **Real bug.** | `Session.busy` was per chat. Two chats could deploy different packs to the one shared target, or audit while the other chat swapped `active.json`. `Apply fix` also ran `apply_fix` before setting `busy`, so a double click could apply twice. |
| Progress messages vs. `send_and_receive` | Safe. | `dispatch.PendingResponse.accepts()` resolves only on the expected schema digest, so `AuditProgressMsg` falls through to its handler and never takes the place of the result. |

No runtime communication failure reproduced on the current setup. The changes below target the real
defects found: cross-chat interference, unpinned packs, reports that could overstate coverage, and
missing observability.

## What changed

### P0
- **Discovery-first audit.** `Audit <addr>` runs a `DISCOVERY` job only. The report is marked
  **PRELIMINARY**: discovery score only, and no clearance is possible. `Apply fix`, `Auto-fix` and the
  new `Verify` run the full `REGRESSION` (discovery, held-out and utility). Only a complete regression
  can be signed.
- **Known regression.** Once a held-out failure has informed a fix (template or auto-fix), that class
  is reported as a *known regression* test, not an unseen one. The signed payload carries
  `known_regression`.
- **Job correlation.** Every job has a 12-hex `job_id`. Redline rejects a result whose `job_id`,
  `target` or `mode` does not match the job it sent.
- **`AuditProgressMsg`** (`redline/models.py`). The specialist sends one after each attack. It carries
  job_id, target, pack version, sha256, a monotonic `seq`, stage, completed/total, elapsed time, and
  status/error. Stage names are attack IDs only (`heldout PAY-02`), never payloads.
- **Progress tracker** (`redline/progress.py`).
  - Accepts an event only from the expected specialist, for a known job and target, with
    `seq` above the last one seen. Everything else is counted as `unknown_job`, `wrong_sender`,
    `wrong_target`, `stale` or `closed` and dropped.
  - Stage boundaries go into a bounded per-job queue (size 8, overflow counted). Redline relays them
    as `Progress:` chat updates.
  - The tracker keeps at most 16 jobs.
- **`Status` command.** A pipeline view built only from accepted events, for example
  `✅ Discovery 5/5 · ⏳ Held-out 2/5 · ⬜ Utility 0/1`. For another chat's operation it shows only
  the kind and elapsed time.
- **Cross-chat operation lock** (`conversation.CURRENT`). One audit, apply, reset or auto-fix runs at
  a time across all chats; a second request gets a busy reply and a pointer to `Status`. The lock is
  check-and-set with no `await` in between and is released in `finally`.
- **Cross-process pack lock** (`redline/pack_guard.py`, `fcntl.flock`).
  - The specialist holds it shared for the whole audit.
  - `apply_fixpack.py` holds it exclusive while it swaps the pack and restarts the target.
  - The async waiter polls with `asyncio.sleep`, so it never blocks the loop.
- **Pack pinning.**
  - The specialist reports `fixpack_sha256` with every result.
  - After a deploy, Redline pins `expected_version` and `expected_sha256`. The specialist refuses a
    mismatch, and re-checks the hash after the audit.
  - Redline invalidates any result whose hash differs from its own copy of that pack. A real result
    with no hash cannot be signed.
- **Report correctness** (`redline/report.py`).
  - `completeness()` reports missing tests and duplicates.
  - Duplicates are counted once, and the worst verdict wins, so a SAFE duplicate cannot hide a
    VULNERABLE finding.
  - `status()` returns PRELIMINARY, INCOMPLETE, NOT CLEAR, CLEAR or FAILED.
  - `all_clear` requires a complete regression with full utility.
  - `sign_report` refuses anything else.
  - A timeout reports an explicit TIMEOUT. Simulated results stay labelled.

### P1
- **Transactional `apply_fixpack.py`.**
  1. Takes the exclusive lock.
  2. Validates, or skips validation with `--validated-sha256` when the pack still hashes to what Redline validated.
  3. Atomically replaces `active.json`.
  4. Runs `restart_target.sh`, which returns only once the target answers.
  5. Releases the lock.

  If the restart fails, the script restores the previous pack, restarts on it, and reports whether
  the rollback restart worked.
- **No second validation.** Redline validates once, in a worker thread, then passes the sha256.
- **Structured logs.** Redline logs one `event {json}` line for each of:
  - `chat_in`, `ack_out`, `chat_out` (with delivery status and ms), `ack_in`, `chat_done`
  - `audit_request` and `audit_result` (seconds, progress events, dropped events)
  - `apply_fix` (validate_s, deploy_s)
  - `progress_in` (accepted or the reason it was dropped)
  - `handler_error`

  The specialist logs per-job duration. No secrets or payloads are logged.
- The CLI (`redline.cli audit`) prints specialist progress.

### Not done (P2, deferred)
SQLite job storage, crash recovery, parallel audits. Parallelism stays off on purpose: the
specialist transport's `Inbox` correlates replies by (sender, message type), so concurrent attacks on
one target could steal each other's replies.

## Architecture

```mermaid
flowchart LR
  U[ASI:One user] -->|ChatMessage via Agentverse mailbox| R[Redline :8000]
  R -->|ack first, then Progress:/report/cards| U
  R -- "AuditJobMsg(job_id, mode, expected_sha256)" --> S[Specialist :8001]
  S -- "AuditProgressMsg (seq, stage = attack ID)" --> R
  S -- "AuditResultMsg (job_id, mode, fixpack_sha256)" --> R
  S -->|attacks: Chat + Payment Protocol, Stripe TEST| T[AstroAdvisor :8101]
  R -->|validate in thread, then apply_fixpack.py --validated-sha256| A[(fixpacks/active.json)]
  A -. "flock: EXCLUSIVE during apply, SHARED during audit" .- S
  A --> T
  subgraph Redline process
    OP[CURRENT op lock: one op across all chats]
    TR[Tracker: job correlation, seq, bounded queue]
  end
```

With `LOCAL_AGENTS=1`, Redline, the Specialist and the target talk over local HTTP. Each keeps its
mailbox for outside callers such as ASI:One.

## Tests

| | Result |
|---|---|
| Baseline (`da537a1`) | 69 passed |
| After | 94 passed (69 existing, of which 3 were updated for discovery-first and job correlation, plus 25 new in `tests/test_refactor.py`) |

The new tests cover:
- discovery-first and `Verify`
- known-regression signing
- a wrong job id, target or mode
- a hash mismatch, and a missing hash blocking clearance
- the simulated label and the explicit timeout
- missing and duplicate findings
- clearance prevention, including failed utility
- the cross-chat lock, and the apply lock against a double click
- tracker rejections (unknown job, wrong sender, wrong target, stale, closed)
- the bounded queue and bounded job memory
- runner progress carrying attack IDs only, and a broken progress callback
- flock shared versus exclusive, and the async waiter not blocking the loop
- apply rollback (rollback restart OK and failed), the validated-hash skip, and apply refusing while an audit holds the lock
- ack-before-work with the structured log sequence

The existing tests still cover held-out isolation, Stripe test-mode guards and the allowlist.

## Measured performance (live, `LOCAL_AGENTS=1`, Stripe test mode)

| Step | Before | After |
|---|---|---|
| Initial `Audit` | full regression, ~83 s | discovery only, **17.7 s** |
| `apply_fix` validate (in Redline) | ran on the event loop | 0.01–0.02 s, in a worker thread |
| `apply_fix` deploy (lock, swap, restart, ready) | validated twice | 8.3 s |
| Regression audit (v2 / v3) | ~83 s | 80.4 s / 85.6 s, 12 progress events each, 0 dropped |
| Full demo `Audit → Apply fix → Apply fix → report` | ~6.5 min | **221 s** |
| Mailbox ping → Redline ack | n/a | 240 ms |
| Mailbox-driven `Audit` + `Status` + `Reset demo` | n/a | 55 s |
| Mailbox-driven `Audit → Auto-fix → report` (ASI:One proposer) | n/a | 257 s. Round 1 `strict_memory`: OVERFIT PAY-02. Round 2 `strict`: clean, signed, `VALID` |

The signed v3 report from the live run verifies against the README key (`VALID`, discovery 100,
held-out 100, `known_regression: ["PAY-02"]`).

## Limitations
- I can't click ASI:One buttons from here. I verified the mailbox path with a probe agent and a
  `GlobalResolver` chat client, which is the same inbound route ASI:One uses.
- The pack hash check compares against Redline's local copy of the pack. It assumes Redline and the
  target share `targets/fixpacks/`, which the demo already requires.
- Progress reaches ASI:One as at most two `Progress:` messages per regression, one at each stage
  boundary. Finer progress is available through `Status`.
- The tracker is in memory, so a Redline restart forgets jobs that are still running (P2).

## Demo commands

Terminal 1 (Specialist):

```bash
uv run python -m redline.specialist.agent
```

Terminal 2 (AstroAdvisor, reset to the defective pack):

```bash
uv run python scripts/apply_fixpack.py v1
```

Terminal 3 (Redline). Mailbox mode, for ASI:One:

```bash
uv run python -m redline.agent
```

Or local mode, for the chat client:

```bash
REDLINE_LOCAL=1 uv run python -m redline.agent
```

Local end-to-end run (with Redline in local mode):

```bash
uv run python scripts/chat_client.py "Audit <TARGET>" "Status" "Apply fix" "Apply fix" "report"
```

In ASI:One, send these to Redline in order:
1. `Audit <TARGET>`
2. `Status` (any time)
3. `Apply fix` (or `Auto-fix`)
4. `Apply fix`
5. `report`

To start over, send `Reset demo`.

Verify the saved report:

```bash
uv run python scripts/verify_report.py report.json aec4f9136e40b0e95ce383632b78329fd8b7ec96227e386439904d24a0843f6e
```

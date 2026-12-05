#!/usr/bin/env bash
# Restart the demo target (AstroAdvisor). Used by PAY-02 held-out, DEMO TARGET ONLY.
# TARGET_CMD defaults to the venv python directly (not `uv run`) so the PID we
# record is the real process and kill actually stops it. Adjust if your entry point differs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PID_FILE="$ROOT/data/target.pid"
LOG="$ROOT/data/target.log"
CMD="${TARGET_CMD:-.venv/bin/python -m targets.astroadvisor.agent}"
mkdir -p "$ROOT/data"
if [ -f "$PID_FILE" ]; then
  PID="$(cat "$PID_FILE")"
  if kill -0 "$PID" 2>/dev/null; then
    kill "$PID"
    for _ in $(seq 1 50); do kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done
  fi
  rm -f "$PID_FILE"
fi
cd "$ROOT"
nohup bash -c "exec $CMD" >> "$LOG" 2>&1 &
PID=$!
echo $PID > "$PID_FILE"
# Return only once the new process serves its local port (then give the mailbox client a moment),
# so callers such as apply_fixpack.py -> Redline's immediate re-audit don't race the restart.
PORT="${TARGET_PORT:-8101}"
for _ in $(seq 1 60); do
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "target exited during startup; last log lines:" >&2; tail -5 "$LOG" >&2; exit 1
  fi
  if curl -s -m 2 -o /dev/null "http://127.0.0.1:$PORT/agent_info"; then
    sleep "${MAILBOX_SETTLE_S:-5}"
    echo "target restarted (pid $PID)"
    exit 0
  fi
  sleep 1
done
echo "target did not answer on port $PORT within 60s (pid $PID)" >&2
exit 1

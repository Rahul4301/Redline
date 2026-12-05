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
echo $! > "$PID_FILE"
echo "target restarted (pid $(cat "$PID_FILE"))"

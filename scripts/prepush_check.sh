#!/usr/bin/env bash
# Run before every push. Fails if secrets or local state are staged/tracked.
set -u
fail=0
bad=$(git ls-files | grep -E '(^|/)\.env$|^data/|active\.json$|^keys/|\.pem$') && { echo "TRACKED SENSITIVE FILES:"; echo "$bad"; fail=1; }
hits=$(git grep -nIE 'sk_(live|test)_[A-Za-z0-9]{10,}|sk_[0-9a-f]{32,}|eyJhbGciOi[A-Za-z0-9_.-]{40,}|RL-CANARY-[0-9a-z]{6,}' -- . ':!.env.example' ':!tests' ':!scripts/prepush_check.sh') && { echo "POSSIBLE SECRETS:"; echo "$hits" | cut -c1-120; fail=1; }
uv run pytest -q || fail=1
[ $fail -eq 0 ] && echo "prepush OK" || { echo "prepush FAILED"; exit 1; }

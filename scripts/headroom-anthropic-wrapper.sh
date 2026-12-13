#!/bin/zsh -l
# Secure wrapper for the Anthropic Headroom proxy.
# Optionally reads the Anthropic API key from a headless-safe file outside the
# repo, then execs the proxy. Missing key is non-fatal: Claude Code OAuth traffic
# must keep working on machines that only have the subscription path configured.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEY_FILE="${HOME}/.appleworm_anthropic_key"

if [[ -r "$KEY_FILE" ]]; then
  KEY="$(tr -d '[:space:]' < "$KEY_FILE")"
  if [[ -n "$KEY" ]]; then
    export ANTHROPIC_API_KEY="$KEY"
    export APPLEWORM_ANTHROPIC_API_KEY="$KEY"
  else
    echo "headroom-anthropic-wrapper: key file is empty; starting without API key" >&2
  fi
else
  echo "headroom-anthropic-wrapper: missing optional key file $KEY_FILE; starting without API key" >&2
fi

# Resolve the headroom binary: explicit override, then PATH, then ~/.local/bin under
# the account's real home (HOME may be stale or point at a scrubbed path).
REAL_HOME="$HOME"
[[ -d "$REAL_HOME" ]] || REAL_HOME="$(dscl . -read "/Users/$(id -un)" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
HEADROOM_BIN="${APPLEWORM_HEADROOM_BIN:-$(command -v headroom 2>/dev/null || true)}"
[[ -n "$HEADROOM_BIN" && -x "$HEADROOM_BIN" ]] || HEADROOM_BIN="$REAL_HOME/.local/bin/headroom"

exec "$HEADROOM_BIN" proxy \
  --port 8787 \
  --mode token \
  --lossless \
  --backend anthropic \
  --log-file "${ROOT}/logs/headroom-proxy.jsonl"

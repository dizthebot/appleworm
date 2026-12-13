#!/bin/zsh -l
# Secure wrapper for the Kimi K3 Headroom proxy.
# Reads the Kimi/Moonshot API key from the headless-safe file outside the repo
# and exports it under the names the Moonshot OpenAI-compatible endpoint expects,
# then execs the proxy. Keeping the secret out of the committed plist means the
# key can be rotated without touching repository files.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEY_FILE="${HOME}/.appleworm_k3_key"

if [[ ! -r "$KEY_FILE" ]]; then
  echo "headroom-k3-wrapper: missing key file $KEY_FILE" >&2
  exit 1
fi

KEY="$(tr -d '[:space:]' < "$KEY_FILE")"
if [[ -z "$KEY" ]]; then
  echo "headroom-k3-wrapper: key file is empty" >&2
  exit 1
fi

# Moonshot exposes an OpenAI-compatible chat-completions endpoint.
export OPENAI_API_KEY="$KEY"
export OPENROUTER_API_KEY="$KEY"
export APPLEWORM_K3_API_KEY="$KEY"
export MOONSHOT_API_KEY="$KEY"

# Resolve the headroom binary: explicit override, then PATH, then ~/.local/bin under
# the account's real home (HOME may be stale or point at a scrubbed path).
REAL_HOME="$HOME"
[[ -d "$REAL_HOME" ]] || REAL_HOME="$(dscl . -read "/Users/$(id -un)" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
HEADROOM_BIN="${APPLEWORM_HEADROOM_BIN:-$(command -v headroom 2>/dev/null || true)}"
[[ -n "$HEADROOM_BIN" && -x "$HEADROOM_BIN" ]] || HEADROOM_BIN="$REAL_HOME/.local/bin/headroom"

exec "$HEADROOM_BIN" proxy \
  --port 8789 \
  --mode token \
  --lossless \
  --backend anyllm \
  --anyllm-provider openai \
  --openai-api-url https://api.moonshot.ai/v1 \
  --provider-name Moonshot \
  --log-file "${ROOT}/logs/headroom-proxy-k3.jsonl"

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

exec /Users/example/.local/bin/headroom proxy \
  --port 8789 \
  --mode token \
  --lossless \
  --backend anyllm \
  --anyllm-provider openai \
  --openai-api-url https://api.moonshot.ai/v1 \
  --provider-name Moonshot \
  --log-file "${ROOT}/logs/headroom-proxy-k3.jsonl"

#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '%s' 'file-secret' > "$tmp/.appleworm_venice_key"
chmod 600 "$tmp/.appleworm_venice_key"

env -i HOME="$tmp" PATH="/usr/bin:/bin" /bin/zsh -c '
  set -euo pipefail
  source "$1/scripts/model-provider-env.sh"
  appleworm_load_cloud_model_env
  [[ -z "${APPLEWORM_VENICE_API_KEY:-}" ]]
  [[ "$APPLEWORM_VENICE_LIGHT_MODEL" == "deepseek-v4-1-flash-uncensored" ]]
  [[ "$APPLEWORM_VENICE_HEAVY_MODEL" == "gemma-4-uncensored" ]]
  [[ "$APPLEWORM_VENICE_EXTRA_HEAVY_MODEL" == "qwen-3-8-27b" ]]
  [[ "$APPLEWORM_VENICE_SCRUBBED_CHAIN" == "1" ]]
  [[ -z "${APPLEWORM_PREFER_VENICE:-}" ]]
' _ "$ROOT"

grep -F 'export APPLEWORM_OVERSEER_PRIMARY_BACKEND="${APPLEWORM_OVERSEER_PRIMARY_BACKEND:-venice}"' \
  "$ROOT/scripts/run-overseer.sh" >/dev/null

printf '%s\n' 'ok - shared launcher env enables scrubbed Venice without exposing its secret to hunter children'

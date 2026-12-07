#!/bin/zsh
# APPLEWORM active parser campaign launcher.

set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${APPLEWORM_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
cd "$ROOT" || exit 1

CAMPAIGN_ID=""
EXTRA_ARGS=("$@")
if (( $# > 0 )) && [[ "$1" != --* ]]; then
  CAMPAIGN_ID="$1"
  EXTRA_ARGS=("${@:2}")
fi

if [[ -z "$CAMPAIGN_ID" ]]; then
  CAMPAIGN_ID="$(python3 "$ROOT/scripts/select-active-parser-campaign.py")"
fi

if [[ -z "$CAMPAIGN_ID" || "$CAMPAIGN_ID" == "no-active-parser-campaign" ]]; then
  echo "No active parser campaign; throttling." >&2
  exit 0
fi

SPEC="$ROOT/config/campaigns/${CAMPAIGN_ID}.json"
if [[ ! -f "$SPEC" ]]; then
  echo "Campaign spec missing: $SPEC" >&2
  exit 1
fi

PROP="$(python3 "$ROOT/scripts/campaign-spec-props.py" "$SPEC")"
WORK_DIR="${PROP[(f)1]}"
METHOD="${PROP[(f)2]}"
INSTRUMENTATION="${PROP[(f)3]}"

exec "$ROOT/scripts/run-afl-frida-parser.sh" "$WORK_DIR" \
  --campaign-id "$CAMPAIGN_ID" \
  --method "$METHOD" \
  --instrumentation "$INSTRUMENTATION" "${EXTRA_ARGS[@]}"

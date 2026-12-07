#!/bin/zsh
# APPLEWORM agentd launcher. Runs parity-observer agents in a loop, appending
# agent/domain_observation events to data/hunt_events.jsonl.
set -u
setopt TRAPS_ASYNC
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT" || exit 1

if [[ -f "$ROOT/data/APPLEWORM_LOCAL_DISABLED" ]]; then
  echo "APPLEWORM disabled locally by $ROOT/data/APPLEWORM_LOCAL_DISABLED; agentd not started." >&2
  exit 0
fi

export APPLEWORM_MEM_BIN="${APPLEWORM_MEM_BIN:-$ROOT/bin/appleworm-mem}"
export APPLEWORM_AGENTD_PACKAGE_STEWARD=1
export APPLEWORM_AGENTD_RESOURCE_BROKER=1
export APPLEWORM_AGENTD_ESCALATION_DRIVER=1
export APPLEWORM_AGENTD_COVERAGE_CURATOR=1
export APPLEWORM_AGENTD_ARTIFACT_AUDITOR=1

exec node "$ROOT/runner/agentd.mjs" --mode observe --loop

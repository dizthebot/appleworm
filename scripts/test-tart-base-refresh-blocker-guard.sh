#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/root/scripts" "$TMP/root/work" "$TMP/root/logs" "$TMP/bin"
awk '/^acquire_run_lock \|\| exit/ { exit } { print }' "$ROOT/scripts/tart-base-refresh.sh" >"$TMP/refresh-functions.sh"
cp "$ROOT/scripts/tart-base-refresh.sh" "$TMP/root/scripts/tart-base-refresh.sh"

cat >"$TMP/bin/tart" <<'EOF'
#!/bin/bash
set -euo pipefail
exit 0
EOF
chmod +x "$TMP/bin/tart"
cat >"$TMP/bin/appleworm-mem" <<'EOF'
#!/bin/bash
exit 0
EOF
chmod +x "$TMP/bin/appleworm-mem"

(
  export PATH="$TMP/bin:$PATH" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/locks"
  source "$TMP/refresh-functions.sh"
  current_unix="$(date +%s)"
  python3 - "$TMP/root/work/tart-base-refresh.blocker.json" "$current_unix" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
path.write_text(json.dumps({
    "class": "sipoff-guest-agent-verify-failed",
    "host_version": "26.5.2",
    "host_build": "25F84",
    "unix": int(sys.argv[2]),
}, indent=2) + "\n", encoding="utf-8")
PY
  touch -mt 202607270101 "$TMP/root/scripts/tart-base-refresh.sh"
  sipoff_guest_agent_blocker_current "26.5.2" "25F84"
)

(
  export PATH="$TMP/bin:$PATH" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/locks"
  source "$TMP/refresh-functions.sh"
  python3 - "$TMP/root/work/tart-base-refresh.blocker.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
path.write_text(json.dumps({
    "class": "sipoff-guest-agent-verify-failed",
    "host_version": "26.5.2",
    "host_build": "25F84",
    "unix": 1,
}, indent=2) + "\n", encoding="utf-8")
PY
  touch -mt 202607270201 "$TMP/root/scripts/tart-base-refresh.sh"
  if sipoff_guest_agent_blocker_current "26.5.2" "25F84"; then
    echo "stale blocker should not be treated as current" >&2
    exit 1
  fi
)

(
  export PATH="$TMP/bin:$PATH" APPLEWORM_ROOT="$TMP/root" APPLEWORM_MEM_BIN="$TMP/bin/appleworm-mem"
  export APPLEWORM_TART_LOCK_ROOT="$TMP/locks"
  source "$TMP/refresh-functions.sh"
  python3 - "$TMP/root/work/tart-base-refresh.blocker.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
path.write_text(json.dumps({
    "class": "host-exact-guest-agent-source-verify-failed",
    "host_version": "27.0",
    "host_build": "26A5421a",
    "registry_source": "ghcr.io/cirruslabs/macos-tahoe-base:latest",
}, indent=2) + "\n", encoding="utf-8")
PY
  blocked_registry_source_matches "27.0" "26A5421a" "ghcr.io/cirruslabs/macos-tahoe-base:latest"
  if blocked_registry_source_matches "27.0" "26A5421a" "ghcr.io/cirruslabs/macos-tahoe-base:27.0-26A5421a"; then
    echo "a different registry source must remain eligible" >&2
    exit 1
  fi
)

echo "tart base refresh blocker guard tests passed"

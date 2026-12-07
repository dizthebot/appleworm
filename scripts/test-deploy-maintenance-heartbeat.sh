#!/bin/bash
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
DEPLOY="$ROOT/scripts/deploy-m2.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

extract_function() {
  local name="$1"
  awk -v signature="${name}() {" '
    index($0, signature) == 1 { inside=1 }
    inside { print }
    inside && /^}$/ { exit }
  ' "$DEPLOY"
}

for name in refresh_maintenance_restart_marker start_deploy_maintenance_heartbeat stop_deploy_maintenance_heartbeat; do
  body="$(extract_function "$name")"
  [ -n "$body" ] || {
    echo "deploy maintenance heartbeat function missing: $name" >&2
    exit 1
  }
  printf '%s\n' "$body" >> "$TMP/functions.zsh"
done

cat > "$TMP/probe.zsh" <<EOF_ZSH
#!/bin/zsh
set -euo pipefail
ROOT="$TMP/runtime"
DEPLOY_MAINTENANCE_HEARTBEAT_PID=""
APPLEWORM_DEPLOY_MAINTENANCE_HEARTBEAT_SEC=1
mkdir -p "\$ROOT/data"
source "$TMP/functions.zsh"

start_deploy_maintenance_heartbeat
python3 - "\$ROOT/data/APPLEWORM_MAINTENANCE_RESTART" <<'PY'
import os, sys, time
stale = time.time() - 601
os.utime(sys.argv[1], (stale, stale))
PY
sleep 2
python3 - "\$ROOT/data/APPLEWORM_MAINTENANCE_RESTART" <<'PY'
import os, sys, time
age = time.time() - os.stat(sys.argv[1]).st_mtime
assert age < 3, f"active deploy heartbeat left maintenance marker stale: {age:.1f}s"
PY

stop_deploy_maintenance_heartbeat
python3 - "\$ROOT/data/APPLEWORM_MAINTENANCE_RESTART" <<'PY'
import os, sys, time
stale = time.time() - 601
os.utime(sys.argv[1], (stale, stale))
PY
sleep 2
python3 - "\$ROOT/data/APPLEWORM_MAINTENANCE_RESTART" <<'PY'
import os, sys, time
age = time.time() - os.stat(sys.argv[1]).st_mtime
assert age > 600, f"maintenance heartbeat survived deploy ownership: {age:.1f}s"
PY
EOF_ZSH
chmod +x "$TMP/probe.zsh"
/bin/zsh "$TMP/probe.zsh"

line_of_call() {
  local call="$1"
  grep -nFx "$call" "$DEPLOY" | tail -1 | cut -d: -f1
}
start_line="$(line_of_call start_deploy_maintenance_heartbeat)"
stop_overseer_line="$(line_of_call 'stop_overseer_launchd_for_deploy_tests "pre-test"')"
remote_gate_line="$(line_of_call 'run_health_gate "remote-verify"')"
stop_line="$(line_of_call stop_deploy_maintenance_heartbeat)"
restart_line="$(line_of_call mark_maintenance_restart)"
post_gate_line="$(line_of_call 'run_health_gate "post-restart"')"

[ "$start_line" -lt "$stop_overseer_line" ] || {
  echo 'maintenance heartbeat must start before deploy stops the overseer' >&2
  exit 1
}
[ "$remote_gate_line" -lt "$stop_line" ] && [ "$stop_line" -lt "$restart_line" ] && [ "$restart_line" -lt "$post_gate_line" ] || {
  echo 'pre-restart maintenance heartbeat must stop before the normal restart/post-restart gate' >&2
  exit 1
}

echo 'PASS scripts/test-deploy-maintenance-heartbeat.sh'

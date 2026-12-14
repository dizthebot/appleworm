#!/bin/zsh -l
# Canary restart the lean APPLEWORM live loops.
#
# Keeps a last-known-good .prev copy of live artifacts, optionally rebuilds
# appleworm-mem from source, checks every runner entrypoint, restarts the hunter and
# overseer loops, then verifies both survive their crash-loop windows. On
# failure it restores .prev artifacts, restarts the loops, Slacks an alert, and
# exits non-zero.
#
# Usage:
#   canary-restart.sh          # syntax+smoke check current artifacts, restart, verify
#   canary-restart.sh --build  # also rebuild bin/appleworm-mem from ./cmd/appleworm-mem first
# Set APPLEWORM_CANARY_ALLOW_DIRTY_BUILD=1 only for an explicit emergency dirty build.
set -u

export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SOURCE_ROOT="${APPLEWORM_SOURCE_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
ROOT="${APPLEWORM_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
cd "$ROOT" || exit 2

MEM="$ROOT/bin/appleworm-mem"
MJS="$ROOT/runner/hunt-orchestrator.mjs"
OVERSEER_MJS="$ROOT/runner/overseer.mjs"
RUNNER_CHECKS=(
  "$MJS"
  "$OVERSEER_MJS"
  "$ROOT/runner/hunt-codex.mjs"
  "$ROOT/runner/hunt-k3.mjs"
  "$ROOT/runner/llm-scout.mjs"
  "$ROOT/runner/k3-agent.mjs"
  "$ROOT/runner/hunt.mjs"
)
SHELL_CHECKS=(
  "$ROOT/scripts/canary-restart.sh"
  "$ROOT/scripts/run-autonomous.sh"
  "$ROOT/scripts/run-overseer.sh"
  "$ROOT/scripts/run-afl-frida-parser.sh"
)
PYTHON_CHECKS=(
  "$ROOT/scripts/self_audit.py"
  "$ROOT/scripts/jackalope_watchdog.py"
  "$ROOT/scripts/host_reaper.py"
  "$ROOT/scripts/wedge_watchdog.py"
  "$ROOT/scripts/mem_watchdog.py"
)
PLIST_CHECKS=(
  "$ROOT/scripts/com.appleworm.hunt.plist"
  "$ROOT/scripts/com.appleworm.overseer.plist"
  "$ROOT/scripts/com.appleworm.selfaudit.plist"
  "$ROOT/scripts/com.appleworm.host-reaper.plist"
  "$ROOT/scripts/com.appleworm.wedge-watchdog.plist"
)
ROLLBACK_ARTIFACTS=(
  "$MEM"
  "$MJS"
  "$OVERSEER_MJS"
  "$ROOT/runner/hunt-codex.mjs"
  "$ROOT/runner/llm-scout.mjs"
  "$ROOT/runner/hunt.mjs"
  "$ROOT/scripts/canary-restart.sh"
  "$ROOT/scripts/run-autonomous.sh"
  "$ROOT/scripts/run-overseer.sh"
  "$ROOT/scripts/run-afl-frida-parser.sh"
  "$ROOT/scripts/self_audit.py"
  "$ROOT/scripts/com.appleworm.selfaudit.plist"
)
. "$(dirname "${BASH_SOURCE[0]}")/slack-webhook-lib.sh"
WEBHOOK="${APPLEWORM_SLACK_WEBHOOK:-$(appleworm_slack_webhook_from config/runtime.yaml)}"

slack() {
  [[ -n "$WEBHOOK" ]] || return 0
  local payload
  payload="$(node -e 'process.stdout.write(JSON.stringify({text: process.argv[1]}))' "$1" 2>/dev/null)" || \
    payload='{"text":"APPLEWORM canary failed; see host logs"}'
  curl -sS -m 10 -X POST -H 'content-type: application/json' --data "$payload" "$WEBHOOK" >/dev/null 2>&1
}

mark_maintenance_restart() {
  local reason="${1:-canary runtime restart}"
  mkdir -p "$ROOT/data"
  printf '%s %s\n' "$reason" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$ROOT/data/APPLEWORM_MAINTENANCE_RESTART"
}

clear_maintenance_restart() {
  rm -f "$ROOT/data/APPLEWORM_MAINTENANCE_RESTART" 2>/dev/null || true
}

backup_if_missing() {
  local artifact="$1"
  [[ -f "$artifact" && ! -f "$artifact.prev" ]] && cp -f "$artifact" "$artifact.prev" 2>/dev/null
}

restore_prev_artifact() {
  local artifact="$1"
  [[ -f "$artifact.prev" ]] && cp -f "$artifact.prev" "$artifact"
}

mark_canary_good() {
 local artifact="$1"
 [[ -f "$artifact" ]] && cp -f "$artifact" "$artifact.prev" 2>/dev/null
}

launchd_loaded() {
 launchctl print "system/$1" >/dev/null 2>&1
}

hunter_pids() {
 pgrep -f 'runner/hunt-(orchestrator|claude)\.mjs' 2>/dev/null || true
}

hunter_pid() {
 hunter_pids | head -1
}

start_hunter_if_missing() {
 local pid
 pid="$(hunter_pid)"
 [[ -n "$pid" ]] && return 0
 launchd_loaded "com.appleworm.hunt" && return 0
 nohup "$ROOT/scripts/run-autonomous.sh" >> "$ROOT/hunt.log" 2>&1 </dev/null &
}

overseer_lock_held() {
 local out
 out="$(lockf -t 0 "$ROOT/logs/overseer.lock" /usr/bin/true 2>&1)" || true
 [[ "$out" == *"already locked"* ]]
}

overseer_pids() {
 # The persistent overseer is the run-overseer.sh launcher (the zsh child, not the
 # lockf parent). node runner/overseer.mjs is an ephemeral hourly pass inside it,
 # so liveness checks target the launcher.
 ps -axo pid=,command= | awk '$0 ~ /scripts\/run-overseer\.sh/ && $0 !~ /lockf/ {print $1}'
}

overseer_pid() {
 overseer_pids | head -1
}

start_overseer_if_missing() {
 local pid
 pid="$(overseer_pid)"
 [[ -n "$pid" ]] && return 0
 launchd_loaded "com.appleworm.overseer" && return 0
 overseer_lock_held && return 0
 mkdir -p "$ROOT/logs"
 nohup "$ROOT/scripts/run-overseer.sh" >> "$ROOT/logs/overseer.out" 2>> "$ROOT/logs/overseer.err" </dev/null &
}

reap_extra_pids() {
 local label="$1"
 local keep="$2"
 shift 2
 local pid
 local -a extras
 extras=()
 for pid in "$@"; do
  [[ -n "$pid" && "$pid" != "$keep" ]] && extras+=("$pid")
 done
 (( ${#extras[@]} == 0 )) && return 0
 echo "[canary] reaping extra $label pid(s): ${extras[*]} (keeping $keep)"
 for pid in "${extras[@]}"; do kill "$pid" 2>/dev/null; done
 sleep 2
 for pid in "${extras[@]}"; do kill -KILL "$pid" 2>/dev/null; done
}

assert_singleton() {
 local label="$1"
 local keep="$2"
 shift 2
 local -a pids
 pids=("$@")
 if (( ${#pids[@]} != 1 )) || [[ "${pids[1]:-}" != "$keep" ]]; then
  rollback "$label singleton check failed (keep=$keep pids=${pids[*]:-none})"
 fi
}

restart_live_loops() {
  mark_maintenance_restart "canary rollback restart"
  pkill -f 'hunt-(orchestrator|claude)\.mjs' 2>/dev/null
  pkill -f overseer.mjs 2>/dev/null
  pkill -f scripts/run-overseer.sh 2>/dev/null
 sleep 2
 start_hunter_if_missing
 start_overseer_if_missing
}

rollback() {
  echo "CANARY FAIL: $1 -> rolling back"
  rm -f "$MEM.new" 2>/dev/null
  for artifact in "${ROLLBACK_ARTIFACTS[@]}"; do
    restore_prev_artifact "$artifact"
  done
  restart_live_loops
  slack ":rotating_light: APPLEWORM canary FAILED ($1) - rolled back previous appleworm-mem/.mjs artifacts and restarted the loops."
  exit 1
}

refuse_dirty_build_source() {
  [[ "${1:-}" == "--build" ]] || return 0
  if ! git rev-parse --show-toplevel >/dev/null 2>&1; then
    echo "CANARY FAIL: NOT_GIT_REPO_REFUSED - --build needs a clean committed Git tree so appleworm-mem gets stable VCS provenance" >&2
    exit 2
	fi
	local dirty
	if ! dirty="$(git status --porcelain --untracked-files=all 2>/dev/null | (cd "$SOURCE_ROOT" && go run ./cmd/appleworm-mem runtime-dirty-filter) 2>&1)"; then
		echo "CANARY FAIL: RUNTIME_DIRTY_FILTER_FAILED - shared source/runtime path contract did not run; refusing to build" >&2
		printf '%s\n' "$dirty" | sed -n '1,40p' >&2
		exit 2
	fi
	if [[ -z "$dirty" ]]; then
		return 0
	fi
  if [[ "${APPLEWORM_CANARY_ALLOW_DIRTY_BUILD:-0}" == "1" ]]; then
    echo "CANARY WARN: dirty source override enabled; rebuilt appleworm-mem may report vcs.modified=true" >&2
    printf '%s\n' "$dirty" | sed -n '1,40p' >&2
    return 0
  fi
  echo "CANARY FAIL: DIRTY_SOURCE_REFUSED - commit or clean source before canary --build, or set APPLEWORM_CANARY_ALLOW_DIRTY_BUILD=1 for an explicit emergency dirty binary" >&2
  printf '%s\n' "$dirty" | sed -n '1,40p' >&2
  exit 2
}

refuse_dirty_build_source "${1:-}"

# Ensure a fallback exists, but do not overwrite last-known-good with just-deployed code.
for artifact in "${ROLLBACK_ARTIFACTS[@]}"; do
  backup_if_missing "$artifact"
done

# Rebuild and validate before touching running loops.
if [[ "${1:-}" == "--build" ]]; then
  go build -o "$MEM.new" ./cmd/appleworm-mem || rollback "go build appleworm-mem"
  mv -f "$MEM.new" "$MEM"
fi

for runner in "${RUNNER_CHECKS[@]}"; do
 node --check "$runner" || rollback "mjs syntax check ${runner#$ROOT/}"
done
for script in "${SHELL_CHECKS[@]}"; do
 zsh -n "$script" || rollback "shell syntax check ${script#$ROOT/}"
done
for py in "${PYTHON_CHECKS[@]}"; do
 python3 -m py_compile "$py" || rollback "python syntax check ${py#$ROOT/}"
done
for plist in "${PLIST_CHECKS[@]}"; do
 plutil -lint "$plist" >/dev/null || rollback "plist syntax check ${plist#$ROOT/}"
done
"$MEM" recall >/dev/null 2>&1 || rollback "appleworm-mem smoke test"
mkdir -p "$ROOT/logs"
APPLEWORM_ROOT="$ROOT" python3 "$ROOT/scripts/self_audit.py" >> "$ROOT/logs/self-audit.out" 2>> "$ROOT/logs/self-audit.err" || rollback "self-audit smoke test"

# Restart hunter, reaping the old cycle's detached process-groups so they do not orphan.
mark_maintenance_restart "canary verified restart"
LP="$(pgrep -f 'hunt-(orchestrator|claude)\.mjs' | head -1)"
KIDS=""
if [[ -n "$LP" ]]; then
  KIDS="$(pgrep -P "$LP" 2>/dev/null)"
fi
pkill -f 'hunt-(orchestrator|claude)\.mjs' 2>/dev/null
for k in ${=KIDS}; do kill -KILL -"$k" 2>/dev/null; done

p1=""
for i in $(seq 1 15); do
 sleep 3
 p1="$(hunter_pid)"
 [[ -n "$p1" ]] && break
done
if [[ -z "$p1" ]]; then
 if launchd_loaded "com.appleworm.hunt"; then
  for i in $(seq 1 100); do
   sleep 3
   p1="$(hunter_pid)"
   [[ -n "$p1" ]] && break
  done
 else
  start_hunter_if_missing
  for i in $(seq 1 10); do
   sleep 3
   p1="$(hunter_pid)"
   [[ -n "$p1" ]] && break
  done
 fi
fi
[[ -n "$p1" ]] || rollback "loop did not respawn"

sleep 45
p2="$(hunter_pid)"
[[ -n "$p2" && "$p2" == "$p1" ]] || rollback "loop crash-looped (respawn pid $p1 -> now $p2)"
hunter_after=("${(@f)$(hunter_pids)}")
reap_extra_pids "hunter" "$p2" "${hunter_after[@]}"
hunter_after=("${(@f)$(hunter_pids)}")
assert_singleton "hunter" "$p2" "${hunter_after[@]}"

# Restart overseer too; otherwise verified overseer.mjs changes stay on disk but not live.
pkill -f overseer.mjs 2>/dev/null
o1=""
for i in $(seq 1 8); do
 sleep 2
 o1="$(overseer_pid)"
 [[ -n "$o1" ]] && break
done
if [[ -z "$o1" ]]; then
 if launchd_loaded "com.appleworm.overseer"; then
  for i in $(seq 1 150); do
   sleep 2
   o1="$(overseer_pid)"
   [[ -n "$o1" ]] && break
  done
 else
  start_overseer_if_missing
  for i in $(seq 1 12); do
   sleep 2
   o1="$(overseer_pid)"
   [[ -n "$o1" ]] && break
  done
 fi
fi
[[ -n "$o1" ]] || rollback "overseer did not respawn"

sleep 15
o2="$(overseer_pid)"
[[ -n "$o2" && "$o2" == "$o1" ]] || rollback "overseer crash-looped (respawn pid $o1 -> now $o2)"
overseer_after=("${(@f)$(overseer_pids)}")
reap_extra_pids "overseer" "$o2" "${overseer_after[@]}"
overseer_after=("${(@f)$(overseer_pids)}")
assert_singleton "overseer" "$o2" "${overseer_after[@]}"

for artifact in "${ROLLBACK_ARTIFACTS[@]}"; do
  mark_canary_good "$artifact"
done

clear_maintenance_restart
echo "CANARY OK: hunter pid=$p2 and overseer pid=$o2 survived restart windows"
exit 0

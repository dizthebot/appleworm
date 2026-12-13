#!/bin/zsh -l
# Sync current APPLEWORM source tree to the M2 runtime root, rebuild, and verify.
# By default this also restarts live launchd jobs; set APPLEWORM_DEPLOY_RESTART=0 for
# CLI-only changes that should take effect on the next appleworm-mem invocation
# without interrupting the current hunter/overseer process.
#
# Usage:
#   scripts/deploy-m2.sh
#   APPLEWORM_DEPLOY_REMOTE=m2 APPLEWORM_DEPLOY_REMOTE_ROOT=<runtime-root> scripts/deploy-m2.sh
#
# Source deploy is reproducible by default: local source must be committed, the
# commit object is relayed to the M2 repo, and the M2 index is reset to that
# commit after file sync. Runtime memory/log/work/submission dirs are excluded.
# Set APPLEWORM_DEPLOY_ALLOW_DIRTY=1 only for explicit emergency dirty deploys.

# Interpreter guard. This script uses zsh-only expansions (for example "${(@f)var}")
# that bash rejects at runtime with "bad substitution" — bash -n does NOT catch them, so
# an invocation like "bash scripts/deploy-m2.sh" died mid-deploy and was misread as an APPLEWORM
# source defect (feedback lead overseer-deploy-bash-array, failure_class=invalid-command).
# Re-exec under the declared interpreter so any invocation shell reaches the same code path.
if [ -z "${ZSH_VERSION:-}" ]; then
  if [ -x /bin/zsh ]; then
    exec /bin/zsh -l "$0" "$@"
  fi
  echo "deploy-m2: requires zsh; /bin/zsh re-exec unavailable" >&2
  exit 127
fi

set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOCAL_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REMOTE="${APPLEWORM_DEPLOY_REMOTE:-m2-ts}"
REMOTE_ROOT="${APPLEWORM_DEPLOY_REMOTE_ROOT:-}"
if [[ -z "$REMOTE_ROOT" ]]; then
  echo "deploy-m2: set APPLEWORM_DEPLOY_REMOTE_ROOT to the runtime checkout path on the remote host" >&2
  exit 2
fi
SSH_IDENTITY="${APPLEWORM_DEPLOY_SSH_KEY:-$HOME/.ssh/appleworm_verify}"
DEPLOY_RESTART="${APPLEWORM_DEPLOY_RESTART:-1}"
DEPLOY_VERIFY_MODE="${APPLEWORM_DEPLOY_VERIFY_MODE:-auto}"
DEPLOY_DOCTOR_RETRIES="${APPLEWORM_DEPLOY_DOCTOR_RETRIES:-}"
DEPLOY_SELF_AUDIT_RETRIES="${APPLEWORM_DEPLOY_SELF_AUDIT_RETRIES:-}"
DEPLOY_HEALTH_RETRY_SLEEP="${APPLEWORM_DEPLOY_HEALTH_RETRY_SLEEP:-}"
DEPLOY_DOCTOR_LOCK_WAIT_SECS="${APPLEWORM_DEPLOY_DOCTOR_LOCK_WAIT_SECS:-}"
DEPLOY_HARNESS_DEADLINE_SECONDS="${APPLEWORM_DEPLOY_HARNESS_DEADLINE_SECONDS:-180}"
DEPLOY_ARG_UNSET="__APPLEWORM_DEPLOY_ARG_UNSET__"

SSH_OPTS=(
  -o BatchMode=yes
  -o PubkeyAuthentication=yes
  -o PreferredAuthentications=publickey
)
if [[ -f "$SSH_IDENTITY" ]]; then
  SSH_OPTS+=(
    -o IdentityAgent=none
    -o IdentitiesOnly=yes
    -i "$SSH_IDENTITY"
  )
fi

SELF_HOST_DEPLOY=0
SELF_HOST_OVERSEER_DEPLOY=0
REMOTE_HOST="${REMOTE##*@}"
REMOTE_HOST="${REMOTE_HOST%%:*}"
LOCAL_HOST="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)"

process_ancestry_matches() {
  local pattern="$1"
  local pid="$$"
  local command parent
  local depth=0

  while (( pid > 1 && depth < 32 )); do
    command="$(ps -p "$pid" -o command= 2>/dev/null || true)"
    if printf '%s\n' "$command" | grep -Eq -- "$pattern"; then
      return 0
    fi
    parent="$(ps -p "$pid" -o ppid= 2>/dev/null | tr -d '[:space:]')"
    case "$parent" in
      ''|*[!0-9]*) break ;;
    esac
    [[ "$parent" == "$pid" ]] && break
    pid="$parent"
    (( depth += 1 ))
  done
  return 1
}

runtime_host_alias() {
  case "$1" in
    192.0.2.10|192.0.2.10|m2|m2-ts|m2-appleworm|m2-appleworm-tailscale|runtime-host|runtime-host.example|runtime-host|runtime-host.example|localhost|127.0.0.1|::1) return 0 ;;
  esac
  return 1
}

# Prints 1 when local_root is a linked git worktree of the runtime checkout remote_root and this IS the runtime host, else 0.
# The overseer works in owned worktrees of the runtime checkout (.overseer-*, work/overseer-*). Same host and same object store
# mean the deploy source already lives in the runtime repo: SSHing to it fails (the alias is dead on the host; 58 recorded
# "192.0.2.10:22 timed out") and tar-copying files over it would clobber the runtime's uncommitted bytes. The only correct
# move is to fast-forward the runtime checkout to the worktree's committed HEAD (runner/overseer-landing.mjs).
self_host_worktree_of_runtime() {
  local local_root="$1" remote_root="$2" local_host="$3" remote_host="$4" common runtime_common toplevel gitdir local_real
  case "$local_host" in
    runtime-host|runtime-host|runtime-host.example) ;;
    *) print 0; return 0 ;;
  esac
  runtime_host_alias "$remote_host" || { print 0; return 0; }
  [[ "$local_root" != "$remote_root" && -d "$remote_root/.git" ]] || { print 0; return 0; }
  local_real="$(cd "$local_root" 2>/dev/null && pwd -P)" || { print 0; return 0; }
  # git walks UP from a plain subdirectory to the enclosing repo, so the directory itself must be a worktree top level ...
  toplevel="$(git -C "$local_root" rev-parse --show-toplevel 2>/dev/null)" || { print 0; return 0; }
  toplevel="$(cd "$toplevel" 2>/dev/null && pwd -P)" || { print 0; return 0; }
  [[ "$toplevel" == "$local_real" ]] || { print 0; return 0; }
  common="$(git -C "$local_root" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || { print 0; return 0; }
  common="$(cd "$common" 2>/dev/null && pwd -P)" || { print 0; return 0; }
  # ... and a LINKED one: its private git dir (<common>/worktrees/<name>) differs from the shared one. The main worktree's do not.
  gitdir="$(git -C "$local_root" rev-parse --path-format=absolute --git-dir 2>/dev/null)" || { print 0; return 0; }
  gitdir="$(cd "$gitdir" 2>/dev/null && pwd -P)" || { print 0; return 0; }
  [[ "$gitdir" != "$common" ]] || { print 0; return 0; }
  runtime_common="$(cd "$remote_root/.git" 2>/dev/null && pwd -P)" || { print 0; return 0; }
  [[ -n "$common" && "$common" == "$runtime_common" ]] && print 1 || print 0
}

SELF_HOST_WORKTREE_DEPLOY=0
if [[ "$LOCAL_ROOT" == "$REMOTE_ROOT" ]]; then
  case "$LOCAL_HOST" in
    runtime-host|runtime-host|runtime-host.example)
      if runtime_host_alias "$REMOTE_HOST"; then
        SELF_HOST_DEPLOY=1
      fi
      ;;
  esac
elif [[ "$(self_host_worktree_of_runtime "$LOCAL_ROOT" "$REMOTE_ROOT" "$LOCAL_HOST" "$REMOTE_HOST")" == "1" ]]; then
  SELF_HOST_DEPLOY=1
  SELF_HOST_WORKTREE_DEPLOY=1
fi
if [[ "$SELF_HOST_DEPLOY" == "1" ]] && {
  [[ "${XPC_SERVICE_NAME:-}" == "com.appleworm.overseer" ]] ||
    process_ancestry_matches 'runner/overseer\.mjs|scripts/run-overseer\.sh'
}; then
  SELF_HOST_OVERSEER_DEPLOY=1
fi

runtime_zsh() {
  if [[ "$SELF_HOST_DEPLOY" == "1" ]]; then
    /bin/zsh -l -s -- "$@"
  else
    ssh "${SSH_OPTS[@]}" "$REMOTE" /bin/zsh -l -s -- "$@"
  fi
}

runtime_shell() {
  if [[ "$SELF_HOST_DEPLOY" == "1" ]]; then
    /bin/zsh -lc "$1"
  else
    ssh "${SSH_OPTS[@]}" "$REMOTE" "$1"
  fi
}

deploy_arg_or_unset() {
  if [[ -n "$1" ]]; then
    printf '%s' "$1"
  else
    printf '%s' "$DEPLOY_ARG_UNSET"
  fi
}

cd "$LOCAL_ROOT"

tmp_list="$(mktemp /tmp/appleworm-deploy-m2-files.XXXXXX)"
tmp_dirty="$(mktemp /tmp/appleworm-deploy-m2-dirty.XXXXXX)"
existing_list=""
REMOTE_MAINTENANCE_SET=0
REMOTE_DRAIN_SET=0
REMOTE_RESTART_VERIFIED=0

remote_mark_maintenance_restart() {
  local deploy_mode="restart"
  if [[ "$DEPLOY_RESTART" == "0" || "$DEPLOY_RESTART" == "false" || "$DEPLOY_RESTART" == "no" ]]; then
    deploy_mode="no-restart"
  fi
  runtime_zsh "$REMOTE_ROOT" "$deploy_mode" <<'EOF'
set -euo pipefail
ROOT="$1"
MODE="$2"
mkdir -p "$ROOT/data"
printf 'deploy-m2 runtime restart %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$ROOT/data/APPLEWORM_MAINTENANCE_RESTART"
# Pre-sync self-audit baseline: the deploy gate (APPLEWORM_DEPLOY_GATE_BASELINE) exempts queue/data-state WARN keys that
# already existed before this deploy touched source. Removed first so a failed copy can never leave a stale baseline.
rm -f "$ROOT/data/self_audit_summary.pre-deploy.json" 2>/dev/null || true
cp -p "$ROOT/data/self_audit_summary.json" "$ROOT/data/self_audit_summary.pre-deploy.json" 2>/dev/null || true
if [[ "$MODE" == "no-restart" ]]; then
  printf 'deploy-m2 no-restart sync %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$ROOT/data/APPLEWORM_NO_RESTART_DEPLOY"
else
  rm -f "$ROOT/data/APPLEWORM_NO_RESTART_DEPLOY" 2>/dev/null || true
fi
EOF
  REMOTE_MAINTENANCE_SET=1
}

remote_refuse_active_hunter_child() {
  if [[ "${APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER:-0}" == "1" ]]; then
    echo "deploy-m2: WARN APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER=1; interrupting active hunter child process groups before source sync" >&2
    remote_interrupt_active_hunter_children
    return 0
  fi
  local active
  active="$(remote_hunter_child_processes)"

  # The hunter runs several children CONTINUOUSLY, so "refuse whenever any child is live" made this
  # an effectively permanent block: observed 2026-07-31 with 4 children at staggered ages, where two
  # consecutive deploys of a committed, fully-tested fix were refused and the fix simply never
  # shipped. Refuse-or-interrupt is a false binary; children do exit (max-turns is bounded), so the
  # missing option is to WAIT for a natural gap. Default is a single probe (unchanged behaviour);
  # set APPLEWORM_DEPLOY_WAIT_SECS to poll for a quiescent moment instead.
  local wait_secs="${APPLEWORM_DEPLOY_WAIT_SECS:-0}"
  if [[ -n "$active" && "$wait_secs" -gt 0 ]]; then
    echo "deploy-m2: hunter children live; waiting up to ${wait_secs}s for a cycle boundary (APPLEWORM_DEPLOY_WAIT_SECS)" >&2
    local waited=0 interval=15
    while [[ -n "$active" && "$waited" -lt "$wait_secs" ]]; do
      sleep "$interval"
      waited=$((waited + interval))
      active="$(remote_hunter_child_processes)"
      if [[ -z "$active" ]]; then
        echo "deploy-m2: hunter quiesced after ${waited}s; proceeding" >&2
      fi
    done
  fi

  if [[ -n "$active" ]]; then
    echo "deploy-m2: ACTIVE_HUNTER_CHILD_REFUSED — M2 has live model child process(es); set APPLEWORM_DEPLOY_WAIT_SECS=<n> to wait for a cycle boundary, or APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER=1 for an explicit interrupt" >&2
    echo "$active" >&2
    exit 3
  fi
}

remote_interrupt_active_hunter_children() {
  local pids
  pids="$(remote_hunter_child_pids || true)"
  [[ -n "$pids" ]] || return 0
  echo "deploy-m2: interrupting hunter child pgid(s): $(echo "$pids" | tr '\n' ' ')" >&2
  local -a pid_args
  pid_args=("${(@f)pids}")
  runtime_zsh "${pid_args[@]}" <<'EOF' || true
set -u
for pid in "$@"; do
  case "$pid" in ''|*[!0-9]*) continue ;; esac
  kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
done
sleep 5
for pid in "$@"; do
  case "$pid" in ''|*[!0-9]*) continue ;; esac
  kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
done
EOF
}

remote_hunter_child_pids() {
  runtime_zsh <<'EOF'
ps -axo pid,ppid,pgid,stat,etime,command | /usr/bin/awk '
NR == 1 { next }
{
  pid = $1 + 0
  parent[pid] = $2 + 0
  cmd = $0
  sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/, "", cmd)
  if (cmd ~ /(^|[\/ ])awk([[:space:]]|$)/ || cmd ~ /\/usr\/bin\/awk/) {
    next
  }
  if (cmd ~ /runner\/hunt-(orchestrator|claude)\.mjs/) {
    hunter[pid] = 1
  }
  if (cmd ~ /codex --ask-for-approval/ || (cmd ~ /(^|[\/ ])claude([[:space:]]|$)/ && cmd !~ /hunt-(orchestrator|claude)\.mjs/)) {
    model[pid] = 1
  }
}
END {
  for (pid in model) {
    cur = pid
    for (depth = 0; depth < 64; depth++) {
      parent_pid = parent[cur]
      if (parent_pid == "" || parent_pid == 0 || parent_pid == cur) {
        break
      }
      if (hunter[parent_pid]) {
        print pid
        break
      }
      cur = parent_pid
    }
  }
}'
EOF
}

remote_hunter_child_processes() {
  runtime_zsh <<'EOF'
ps -axo pid,ppid,pgid,stat,etime,command | /usr/bin/awk '
NR == 1 { next }
{
  pid = $1 + 0
  parent[pid] = $2 + 0
  line[pid] = $0
  cmd = $0
  sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/, "", cmd)
  if (cmd ~ /(^|[\/ ])awk([[:space:]]|$)/ || cmd ~ /\/usr\/bin\/awk/) {
    next
  }
  if (cmd ~ /runner\/hunt-(orchestrator|claude)\.mjs/) {
    hunter[pid] = 1
  }
  if (cmd ~ /codex --ask-for-approval/ || (cmd ~ /(^|[\/ ])claude([[:space:]]|$)/ && cmd !~ /hunt-(orchestrator|claude)\.mjs/)) {
    model[pid] = 1
  }
}
END {
  # Only report model children whose ancestor tree includes runner/hunt-orchestrator.mjs.
  # Overseer-owned Codex/Claude work must not block a hunter-drain source deploy.
  for (pid in model) {
    cur = pid
    for (depth = 0; depth < 64; depth++) {
      parent_pid = parent[cur]
      if (parent_pid == "" || parent_pid == 0 || parent_pid == cur) {
        break
      }
      if (hunter[parent_pid]) {
        print line[pid]
        break
      }
      cur = parent_pid
    }
  }
}'
EOF
}

remote_request_deploy_drain() {
  [[ "${APPLEWORM_DEPLOY_DRAIN:-0}" == "1" || "${APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER:-0}" == "1" ]] || return 0
  local timeout deadline active
  timeout="${APPLEWORM_DEPLOY_DRAIN_TIMEOUT_SEC:-5400}"
  deadline=$(( $(date +%s) + timeout ))
  echo "deploy-m2: requesting hunter drain before source sync"
  runtime_zsh "$REMOTE_ROOT" <<'EOF'
set -euo pipefail
ROOT="$1"
mkdir -p "$ROOT/data"
printf 'deploy-m2 drain requested %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$ROOT/data/APPLEWORM_DEPLOY_DRAIN"
EOF
  REMOTE_DRAIN_SET=1
  if [[ "${APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER:-0}" == "1" ]]; then
    echo "deploy-m2: active-hunter interrupt override set; skipping passive drain wait" >&2
    return 0
  fi
  while true; do
    runtime_shell "touch \"$REMOTE_ROOT/data/APPLEWORM_DEPLOY_DRAIN\""
    active="$(remote_hunter_child_processes || true)"
    if [[ -z "$active" ]]; then
      echo "deploy-m2: hunter child drain complete"
      return 0
    fi
    if (( $(date +%s) >= deadline )); then
      echo "deploy-m2: ACTIVE_HUNTER_CHILD_DRAIN_TIMEOUT after ${timeout}s" >&2
      echo "$active" >&2
      exit 3
    fi
    echo "deploy-m2: waiting for hunter child drain" >&2
    echo "$active" >&2
    sleep 10
  done
}

remote_clear_deploy_drain() {
  [[ "$REMOTE_DRAIN_SET" == "1" ]] || return 0
  runtime_zsh "$REMOTE_ROOT" <<'EOF' || true
ROOT="$1"
rm -f "$ROOT/data/APPLEWORM_DEPLOY_DRAIN" 2>/dev/null || true
EOF
  REMOTE_DRAIN_SET=0
}

remote_clear_maintenance_restart() {
  [[ "$REMOTE_MAINTENANCE_SET" == "1" ]] || return 0
  if [[ "$DEPLOY_RESTART" == "0" || "$DEPLOY_RESTART" == "false" || "$DEPLOY_RESTART" == "no" ]]; then
    runtime_zsh "$REMOTE_ROOT" <<'EOF' || true
ROOT="$1"
rm -f "$ROOT/data/APPLEWORM_MAINTENANCE_RESTART" 2>/dev/null || true
EOF
  else
    # Leave the marker in place. doctor/self_audit expire it by mtime, and launchd
    # can remain in `spawn scheduled` after the deploy shell exits.
    :
  fi
  REMOTE_MAINTENANCE_SET=0
}

remote_recover_hunter_on_failed_restart() {
  [[ "$REMOTE_MAINTENANCE_SET" == "1" ]] || return 0
  [[ "$REMOTE_RESTART_VERIFIED" == "0" ]] || return 0
  if [[ "$DEPLOY_RESTART" == "0" || "$DEPLOY_RESTART" == "false" || "$DEPLOY_RESTART" == "no" ]]; then
    return 0
  fi
  echo "deploy-m2: restart transaction incomplete; recovering M2 hunter/overseer" >&2
  runtime_zsh "$REMOTE_ROOT" <<'EOF' || true
set -u
ROOT="$1"
uid="$(id -u)"
plist="/Library/LaunchAgents/com.appleworm.hunt.plist"
overseer_plist="/Library/LaunchDaemons/com.appleworm.overseer.plist"
appleworm_bootstrapped_agent_domain() {
  # Pick a launchd domain that actually EXISTS on this host. The hunt loop is a
  # LaunchAgent and gui/<uid> is the only domain that keeps in-session KeepAlive
  # semantics, but a HEADLESS runtime host (sitting at the login window, no Aqua
  # session: ConsoleUser=root, kCGSessionLoginDoneKey=FALSE) rejects
  # `launchctl bootstrap gui/<uid>` with EIO, so the job lands NOWHERE and the
  # deploy strands the host with no hunter and no overseer. Fall through
  # gui -> user -> system so a headless host still recovers; user/<uid> is the
  # correct headless home for a UserName=user agent.
  local uid="$1" d
  for d in "gui/$uid" "user/$uid" system; do
    if launchctl print "$d" >/dev/null 2>&1; then
      printf '%s' "$d"
      return 0
    fi
  done
  printf 'user/%s' "$uid"
}
appleworm_proc_alive() {
  # macOS pgrep hides the calling process AND all of its ancestors, so a deploy or
  # recovery step launched BY the overseer can never see runner/overseer.mjs with
  # pgrep and would declare the live control plane dead. ps lists ancestors; snapshot
  # it first so the matcher can never match its own command line.
  local snapshot
  snapshot="$(ps -axo pid=,command= 2>/dev/null)" || return 1
  [[ -n "$snapshot" ]] || return 1
  grep -Eq -- "$1" <<< "$snapshot"
}
if ! appleworm_proc_alive 'scripts/run-overseer\.sh'; then
  if sudo -n true 2>/dev/null; then
    sudo -n launchctl bootout system/com.appleworm.overseer 2>/dev/null || true
    sudo -n launchctl bootstrap system "$overseer_plist" 2>/dev/null || true
    sudo -n launchctl enable system/com.appleworm.overseer 2>/dev/null || true
    sudo -n launchctl kickstart -k system/com.appleworm.overseer 2>/dev/null || true
  else
    launchctl bootout system/com.appleworm.overseer 2>/dev/null || true
    launchctl bootstrap system "$overseer_plist" 2>/dev/null || true
    launchctl enable system/com.appleworm.overseer 2>/dev/null || true
    launchctl kickstart -k system/com.appleworm.overseer 2>/dev/null || true
  fi
fi
if ! appleworm_proc_alive 'runner/hunt-(orchestrator|claude)\.mjs'; then
  hunt_domain="$(appleworm_bootstrapped_agent_domain "$uid")"
  # sudo is only needed to touch the system domain; the user/gui domains are owned
  # by uid. An empty array expands to nothing, so this stays a no-op for agents.
  lc_prefix=()
  if [[ "$hunt_domain" == system ]] && sudo -n true 2>/dev/null; then
    lc_prefix=(sudo -n)
  fi
  # Bootout a stale copy in EVERY candidate domain first, so a host that already
  # owns the job in one domain cannot end up with two hunters after recovery.
  for _d in "gui/$uid" "user/$uid" system; do
    "${lc_prefix[@]}" launchctl bootout "$_d/com.appleworm.hunt" 2>/dev/null || true
  done
  "${lc_prefix[@]}" launchctl bootstrap "$hunt_domain" "$plist" 2>/dev/null || "${lc_prefix[@]}" launchctl load -w "$plist" 2>/dev/null || true
  "${lc_prefix[@]}" launchctl enable "$hunt_domain/com.appleworm.hunt" 2>/dev/null || true
  "${lc_prefix[@]}" launchctl kickstart -k "$hunt_domain/com.appleworm.hunt" 2>/dev/null || true
fi
for _ in $(seq 1 45); do
  if appleworm_proc_alive 'runner/hunt-(orchestrator|claude)\.mjs' && appleworm_proc_alive 'scripts/run-overseer\.sh'; then
    rm -f "$ROOT/data/APPLEWORM_MAINTENANCE_RESTART" 2>/dev/null || true
    echo "deploy-m2: recovered M2 hunter/overseer after incomplete restart" >&2
    exit 0
  fi
  sleep 1
done
echo "deploy-m2: FAILED to recover M2 hunter/overseer after incomplete restart" >&2
exit 1
EOF
  REMOTE_MAINTENANCE_SET=0
}

cleanup() {
  rm -f "$tmp_list" "$tmp_dirty"
  [[ -n "${existing_list:-}" ]] && rm -f "$existing_list"
  remote_clear_deploy_drain
  remote_recover_hunter_on_failed_restart
  remote_clear_maintenance_restart
}
trap cleanup EXIT

# Overseer-originated self-host deploys (run from the runtime checkout or one of its linked worktrees, under the overseer) take a
# typed path instead of the heavy one. The heavy path refuses with ACTIVE_HUNTER_CHILD_REFUSED whenever a hunter child is live,
# which is nearly always, so overseer fixes never shipped. What a source change needs does not require stopping a hunter:
#   cmd/, internal/ only   bin/appleworm-mem is rebuilt atomically (temp file + rename); running hunters are never touched
#                          -> SELF_HOST_RESULT=cli-rebuilt
#   runner/, scripts/, prompts/ hunter-executed source changed: reuse the existing graceful drain. APPLEWORM_DEPLOY_DRAIN=1 makes the
#                          hunter stop launching cycles and the deploy wait (bounded) for live children before the normal
#                          verify/restart flow below; no reload mechanism of its own
#                          -> SELF_HOST_RESULT=reload-scheduled, then the heavy path
#   anything refused       -> SELF_HOST_RESULT=refused-<reason> and exit 3 (maintenance, dirty-overlap, foreign-author, ...)
# From a worktree the same call first fast-forwards the runtime checkout to this worktree's committed HEAD under the landing
# guards (never a file copy, never SSH). A worktree deploy ALWAYS takes this path, overseer or not: the heavy flow below skips the
# file sync on a self-host, so from a worktree it would "succeed" without deploying anything. Callers that are not the overseer
# set APPLEWORM_DEPLOY_TRUST_OPERATOR=1 (identity/scope checks waived; dirty-overlap and verification still apply).
# APPLEWORM_DEPLOY_FULL=1 forces the heavy path for an operator running from the runtime root itself.
if [[ "$SELF_HOST_DEPLOY" == "1" && ( "$SELF_HOST_OVERSEER_DEPLOY" == "1" || "$SELF_HOST_WORKTREE_DEPLOY" == "1" ) && ( "${APPLEWORM_DEPLOY_FULL:-0}" != "1" || "$SELF_HOST_WORKTREE_DEPLOY" == "1" ) ]]; then
  landing_module="$REMOTE_ROOT/runner/overseer-landing.mjs"
  [[ -f "$landing_module" ]] || landing_module="$LOCAL_ROOT/runner/overseer-landing.mjs"
  landing_args=(--self-host-deploy --root "$REMOTE_ROOT")
  if [[ "$SELF_HOST_WORKTREE_DEPLOY" == "1" ]]; then
    landing_args+=(--tip "$(git rev-parse HEAD)" --source-root "$LOCAL_ROOT")
    [[ "${APPLEWORM_DEPLOY_TRUST_OPERATOR:-0}" == "1" ]] && landing_args+=(--operator-invoked)
  fi
  landing_out="$(node "$landing_module" "${landing_args[@]}" 2>&1)" || landing_rc=$?
  echo "$landing_out"
  landing_result="$(printf '%s\n' "$landing_out" | sed -n 's/^SELF_HOST_RESULT=\([A-Za-z0-9._-]*\).*/\1/p' | tail -1)"
  case "$landing_result" in
    current|cli-rebuilt)
      echo "deploy-m2: complete (self-host, ${landing_result}; hunters untouched)"
      exit 0
      ;;
    reload-scheduled)
      # Hunter drains are rate-limited (operator directive 2026-10-20: improvement work must not keep interrupting hunting).
      # 31 hunt cycles were skipped by deploy drains in the 21 h before this guard, in bursts of 4-5 restarts per hour. The
      # landing above already fast-forwarded the runtime checkout, and the hunter reloads hunter-executed runner source at
      # its own next cycle boundary, so a deferred drain loses no fix; it only skips the forced drain/restart. The pending
      # stamp tells the next self-host deploy outside the window to run the drain. APPLEWORM_DEPLOY_FORCE_DRAIN=1 overrides.
      drain_stamp="$REMOTE_ROOT/data/learning/self_host_drain_deploy.unix"
      drain_pending="$REMOTE_ROOT/data/learning/self_host_drain_pending.unix"
      drain_min_interval="${APPLEWORM_SELF_HOST_DRAIN_MIN_INTERVAL_SEC:-10800}"
      now_unix="$(date +%s)"
      last_drain="$(tr -cd '0-9' < "$drain_stamp" 2>/dev/null || true)"
      if [[ "${APPLEWORM_DEPLOY_FORCE_DRAIN:-0}" != "1" && -n "$last_drain" ]] && (( now_unix - last_drain < drain_min_interval )); then
        mkdir -p "${drain_pending:h}" && print -r -- "$now_unix" > "$drain_pending"
        echo "SELF_HOST_RESULT=drain-deferred"
        echo "deploy-m2: complete (self-host, landed; hunter drain deferred: last drain $(( now_unix - last_drain ))s ago < ${drain_min_interval}s; hunters reload hunter-executed source at their next cycle boundary; pending stamp $drain_pending)"
        exit 0
      fi
      mkdir -p "${drain_stamp:h}" && print -r -- "$now_unix" > "$drain_stamp"
      rm -f "$drain_pending"
      export APPLEWORM_DEPLOY_DRAIN="${APPLEWORM_DEPLOY_DRAIN:-1}"
      export APPLEWORM_DEPLOY_DRAIN_TIMEOUT_SEC="${APPLEWORM_DEPLOY_DRAIN_TIMEOUT_SEC:-600}"
      # The overseer's own deploy must never fall into the full suite: it ran for tens of minutes, produced no result inside the
      # model's progress window, and was interrupted (2026-10-17), so the fix never shipped. `focused` is the existing scoped mode
      # (changed harnesses + a fixed Go package set); the change-scoped Go/node verification already ran during landing. An explicit
      # APPLEWORM_DEPLOY_VERIFY_MODE=full from an operator is still honoured.
      if [[ "$DEPLOY_VERIFY_MODE" == "auto" || -z "$DEPLOY_VERIFY_MODE" ]]; then DEPLOY_VERIFY_MODE="focused"; fi
      echo "deploy-m2: hunter-executed source changed; draining hunters (APPLEWORM_DEPLOY_DRAIN=${APPLEWORM_DEPLOY_DRAIN}, timeout ${APPLEWORM_DEPLOY_DRAIN_TIMEOUT_SEC}s, verify=${DEPLOY_VERIFY_MODE}) before the verify/restart flow"
      ;;
    refused-*)
      echo "deploy-m2: SELF_HOST_REFUSED ${landing_result}" >&2
      exit 3
      ;;
    *)
      echo "deploy-m2: SELF_HOST_RESULT missing or unknown (rc=${landing_rc:-0}); refusing to continue" >&2
      exit 3
      ;;
  esac
fi

# Apple research-intel JSON is tracked for bootstrap/history, but the live M2
# copy is runtime-generated from the M2 CVE DB plus manual intel. Do not let a
# deploy tarball overwrite fresher M2 intel with a stale local checkout.
SOURCE_EXCLUDE_RE='^(bin/|data/APPLEWORM_LOCAL_DISABLED$|data/learning/|logs/|work/|submissions/|\.cache/|\.gocache/|\.gocache-overseer/|node_modules/|cmd/appleworm-mem/data/|internal/leadindex/data/|internal/slackbot/data/|\.tmp-package-block-[^/]+/|data/intel/apple_research_intel\.json$|data/intel/apple_research_refresh_ledger\.json$)'

# The overseer prompt requires tracked methodology under docs/. Agentd offline
# checks require fixtures/. A sparse runtime checkout can otherwise keep those
# files at skip-worktree, and the existence filter below silently omits them
# from every deployment.
if [[ "$(git config --bool core.sparseCheckout 2>/dev/null || true)" == "true" ]]; then
  git sparse-checkout add docs campaigns fixtures
fi

git ls-files -c -m -o --exclude-standard \
  | grep -Ev "$SOURCE_EXCLUDE_RE" \
  > "$tmp_list"

# Structured package metadata lives inside submissions/ for locality, but
# submissions/ is otherwise excluded as a runtime artifact tree. Add back the
# small decision-bearing files (metadata, status, redteam checklist, report)
# so retackle routing and package-readiness scans are versioned and deployed
# like source code. Runtime artifacts (ZIPs, evidence, logs) stay excluded.
for pattern in 'submissions/*/APPLEWORM_PACKAGE.json' 'submissions/*/PACKAGE_STATUS.json' 'submissions/*/REDTEAM_CHECKLIST.txt' 'submissions/*/apple/REPORT.md'; do
  git ls-files -c -m -o --exclude-standard "$pattern" >> "$tmp_list" 2>/dev/null || true
done

# Sparse checkouts may list skip-worktree files that are not materialized on
# disk. tar -T fails on those absent paths, so keep only files that actually
# exist. Deletion-aware git clean below handles files removed in the commit.
existing_list="$(mktemp /tmp/appleworm-deploy-m2-existing.XXXXXX)"
while IFS= read -r f; do
  if [[ -e "$f" ]]; then
    printf '%s\n' "$f"
  fi
done < "$tmp_list" > "$existing_list"
mv "$existing_list" "$tmp_list"

if [[ ! -s "$tmp_list" ]]; then
  echo "deploy-m2: no source files selected"
  exit 2
fi

# Runtime-vs-source classification is owned by ONE contract
# (runtimeGeneratedStatusPath in cmd/appleworm-mem/main.go), exposed here as
# `appleworm-mem runtime-dirty-filter`. This script used to carry its own regex, which
# drifted from the doctor gate: it excluded all of data/learning/, silently
# dropping the CLAUDE.md ledger-hygiene gate on the curated suppress.json, while
# doctor gated on the hunter's own bandit projections and pinned a permanent
# "runtime source dirty" WARN. Do not re-add a private path list here.
# `go run` (not ./bin/appleworm-mem) on purpose: the binary is rebuilt later in this
# script, so at this point it can be stale.
if ! git status --porcelain --untracked-files=all \
  | go run ./cmd/appleworm-mem runtime-dirty-filter > "$tmp_dirty"; then
  echo "deploy-m2: RUNTIME_DIRTY_FILTER_FAILED — shared source/runtime path contract did not run; refusing to deploy" >&2
  exit 2
fi

HEAD_HASH="$(git rev-parse HEAD)"
HEAD_SHORT="$(git rev-parse --short=12 HEAD)"
REMOTE_GIT_URL="ssh://${REMOTE}${REMOTE_ROOT}"
SSH_CMD="ssh ${SSH_OPTS[*]}"
DRAIN_DEPLOY=0
if [[ "${APPLEWORM_DEPLOY_DRAIN:-0}" == "1" || "${APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER:-0}" == "1" ]]; then
  DRAIN_DEPLOY=1
fi

if [[ -s "$tmp_dirty" && "${APPLEWORM_DEPLOY_ALLOW_DIRTY:-0}" != "1" ]]; then
  echo "deploy-m2: DIRTY_SOURCE_REFUSED — commit source changes before deploying, or set APPLEWORM_DEPLOY_ALLOW_DIRTY=1 for an explicit emergency dirty deploy" >&2
  sed -n '1,40p' "$tmp_dirty" >&2
  exit 2
fi

# Launchd self-audit can tick while files or rebuilt binaries are briefly
# inconsistent. Mark maintenance before source sync; deploy's direct doctor and
# post-restart gates remain authoritative for real failures.
remote_request_deploy_drain
remote_refuse_active_hunter_child
remote_mark_maintenance_restart

if [[ "$SELF_HOST_DEPLOY" == "1" ]]; then
  echo "deploy-m2: self-host runtime checkout detected at $LOCAL_ROOT; skipping SSH source sync"
else
  if [[ -s "$tmp_dirty" ]]; then
    echo "deploy-m2: WARN dirty source override enabled; M2 runtime may report runtime source dirty until committed"
  else
    reconcile_attempts=0
    while true; do
      echo "deploy-m2: relaying git commit $HEAD_SHORT to M2"
      git -c core.sshCommand="$SSH_CMD" push "$REMOTE_GIT_URL" "HEAD:refs/appleworm-deploy/$HEAD_SHORT"
      # Before any file sync: refuse to rewind runtime HEAD past autonomous runtime
      # commits the deploying checkout does not contain (see deploy-rewind-guard.sh).
      guard_rc=0
      ssh "${SSH_OPTS[@]}" "$REMOTE" "APPLEWORM_DEPLOY_ALLOW_REWIND=${APPLEWORM_DEPLOY_ALLOW_REWIND:-0} /bin/sh -s -- '$REMOTE_ROOT' '$HEAD_HASH'" \
        < "$SCRIPT_DIR/deploy-rewind-guard.sh" || guard_rc=$?
      (( guard_rc == 0 )) && break
      # The runtime commits on its own, usually inside the drain window this deploy just waited through. Merge those
      # commits in and retry instead of throwing the drained window away; a conflict, tracked dirt, or a third
      # divergence still refuses (deploy-reconcile-runtime.sh).
      if (( guard_rc != 3 || reconcile_attempts >= 2 )); then
        exit "$guard_rc"
      fi
      reconcile_attempts=$((reconcile_attempts + 1))
      reconciled="$(/bin/sh "$SCRIPT_DIR/deploy-reconcile-runtime.sh" "$REMOTE_GIT_URL" "$SSH_CMD")" || exit 3
      HEAD_HASH="$(printf '%s\n' "$reconciled" | sed -n 's/^RECONCILED_HEAD=//p' | tail -1)"
      [[ -n "$HEAD_HASH" ]] || exit 3
      HEAD_SHORT="$(git rev-parse --short=12 "$HEAD_HASH")"
      # The merge may delete paths the pre-merge file list still names; tar -T fails on absent paths.
      existing_list="$(mktemp /tmp/appleworm-deploy-m2-existing.XXXXXX)"
      while IFS= read -r f; do
        if [[ -e "$f" ]]; then
          printf '%s\n' "$f"
        fi
      done < "$tmp_list" > "$existing_list"
      mv "$existing_list" "$tmp_list"
    done
  fi

  echo "deploy-m2: syncing $(wc -l < "$tmp_list" | tr -d ' ') file(s) $REMOTE:$REMOTE_ROOT"
  tar -cf - -T "$tmp_list" \
    | ssh "${SSH_OPTS[@]}" "$REMOTE" "mkdir -p '$REMOTE_ROOT' && cd '$REMOTE_ROOT' && tar -xf -"

  if [[ ! -s "$tmp_dirty" ]]; then
    echo "deploy-m2: syncing M2 git index to $HEAD_SHORT"
    ssh "${SSH_OPTS[@]}" "$REMOTE" /bin/zsh -l -s -- "$REMOTE_ROOT" "$HEAD_HASH" <<'EOF'
set -euo pipefail
ROOT="$1"
HEAD_HASH="$2"
cd "$ROOT"
previous_deploy_head="$(git rev-parse --verify HEAD 2>/dev/null || true)"
mkdir -p data
printf '%s\n' "$previous_deploy_head" > data/APPLEWORM_DEPLOY_PREVIOUS_HEAD
# data/APPLEWORM_LOCAL_DISABLED is a host-local guard for non-M2 staging checkouts.
# The M2 is the live runtime host, so a deploy must remove any stale copy before
# launch wrappers or health gates inspect it.
rm -f data/APPLEWORM_LOCAL_DISABLED 2>/dev/null || true
git rm -r --cached --ignore-unmatch work >/dev/null 2>&1 || true
# Move the runtime branch to the deployed commit without touching runtime
# ledgers. A pathspec reset alone updates source index entries but leaves HEAD
# behind, which makes doctor report binary/source parity against stale history.
git update-ref HEAD "$HEAD_HASH"
# The deploy source pathspec: every tracked top-level entry whose index the deploy
# resets to HEAD, whose untracked build dirt it prunes, and whose orphaned index
# entries it re-materializes. Defined ONCE and reused by all three sites because
# three hand-copied lists had already drifted: reports/ and research_notes/ (added
# 2026-10-28) were absent from all three, so they arrived on the runtime as STAGED
# DELETIONS (reset dropped their index entries) plus untracked dirt, and only a
# later autonomous relay commit papered it over.
# Derived from the deployed tree (default-OPEN) so a NEW top-level source dir is
# covered automatically; only data/ (runtime ledgers; data/intel is the curated
# exception) and submissions/ (runtime packages, excluded from the tarball) are
# deliberately omitted.
# Files count too, not just trees: with `ls-tree -d` the 2026-10-29 AGENTS.md/CLAUDE.md
# change kept its OLD index entries on the runtime (staged reversion, MM), one plain
# `git commit` away from reverting the deployed rulebook.
source_pathspec=( ${(f)"$(git ls-tree HEAD --name-only | grep -vE '^(data|submissions)$')"} data/intel )
git reset --mixed --quiet "$HEAD_HASH" -- "${source_pathspec[@]}"
# Keep the runtime sparse-checkout spec stable, but force source fixtures used by
# deploy verification into the worktree. A sparse index can track fixtures while
# leaving them absent on disk, which makes offline agentd CVE replay brittle.
fixture_paths="$(mktemp "${TMPDIR:-/tmp}/appleworm-deploy-fixtures.XXXXXX")"
git ls-files -z -- fixtures > "$fixture_paths"
if [[ -s "$fixture_paths" ]]; then
  xargs -0 git update-index --no-skip-worktree -- < "$fixture_paths"
  xargs -0 git checkout-index -f -- < "$fixture_paths"
fi
rm -f "$fixture_paths"
audit_branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)"
audit_branch="$(printf '%s' "$audit_branch" | sed 's#[^A-Za-z0-9._/-]#_#g')"
git update-ref "refs/remotes/appleworm-audit/$audit_branch" "$HEAD_HASH"
# Deletion-aware sync: tar only ADDS files, so a source file removed in this commit would linger on
# disk as an untracked file on the M2 and still be compiled/imported. Prune untracked files WITHIN the
# source dirs so the M2 working tree matches HEAD exactly. Scoped to source paths so runtime/ignored
# trees (data/, logs/, work/, submissions/, bin/, .gocache/, .gocache-overseer/)
# are never touched.
git clean -dff -- "${source_pathspec[@]}" >/dev/null 2>&1 || true
git clean -dffX -- desktop-archive/apple-security-research/build desktop-archive/apple-security-research/__pycache__ >/dev/null 2>&1 || true
# Re-materialize tracked files the index prune above orphaned.
# SOURCE_EXCLUDE_RE deliberately keeps the two research-intel JSONs OUT of the deploy
# tarball (the M2 copy is fresher than the checkout, so the tarball must not overwrite
# it). But `git reset --mixed` also drops the index entry for any path that commit does
# not hold, and the `git clean -dff` below then reads such a file as untracked build
# dirt and DELETES it from disk -- while the tarball that would have restored it
# excludes it by design, so nothing brings it back.
# 2026-10-27: that silently wiped data/intel/apple_research_intel.json + its ledger. The
# next feed cycle hit os.ErrNotExist, started from EmptyResearchIntelManifest, and
# re-created a manifest holding only the apple-cve-matrix generator output: 259 curated
# cues and 188 sources gone, while Validate() and `research-intel verify` still PASSED
# (a curated-free manifest is valid), so it stayed invisible for hours.
# The test is exactly "tracked in HEAD, missing from the index", so no second copy of the
# exclude list is kept here; the pathspec is the same prune set as the line above. A file
# still on disk is re-added from the worktree instead of being overwritten, so a fresher
# runtime copy is never clobbered from the checkout.
prune_pathspec=("${source_pathspec[@]}")
prune_tracked="$(mktemp "${TMPDIR:-/tmp}/appleworm-deploy-prune-tracked.XXXXXX")"
prune_indexed="$(mktemp "${TMPDIR:-/tmp}/appleworm-deploy-prune-indexed.XXXXXX")"
prune_orphans="$(mktemp "${TMPDIR:-/tmp}/appleworm-deploy-prune-orphans.XXXXXX")"
git ls-tree -r --name-only HEAD -- "${prune_pathspec[@]}" | sort > "$prune_tracked"
git ls-files -- "${prune_pathspec[@]}" | sort > "$prune_indexed"
comm -23 "$prune_tracked" "$prune_indexed" > "$prune_orphans"
pruned=0
rematerialized=0
while IFS= read -r prune_path; do
  [ -n "$prune_path" ] || continue
  if [ -e "$prune_path" ]; then
    git add -f -- "$prune_path" 2>/dev/null || true
    pruned=$((pruned + 1))
    continue
  fi
  prune_mode="$(git ls-tree HEAD -- "$prune_path" | awk '{print $1; exit}')"
  mkdir -p "$(dirname "$prune_path")"
  git cat-file -p "HEAD:$prune_path" > "$prune_path"
  [ "$prune_mode" = "100755" ] && chmod +x "$prune_path"
  # -f because several of these paths are gitignored: on disk they survive `git clean`
  # (which skips ignored files) while their index entry is gone, so a plain `git add`
  # would silently skip them. Only HEAD-tracked paths are ever passed here.
  git add -f -- "$prune_path" 2>/dev/null || true
  rematerialized=$((rematerialized + 1))
done < "$prune_orphans"
rm -f "$prune_tracked" "$prune_indexed" "$prune_orphans"
if [ "$pruned" -gt 0 ] || [ "$rematerialized" -gt 0 ]; then
  echo "deploy-m2: index-prune repair: $rematerialized file(s) re-materialized, $pruned index entry(ies) re-added"
fi
# Install the tart-guard shim as the PATH-first `tart` for the runtime loop (run-autonomous.sh puts
# ~/.local/bin first). It serializes store-mutating tart ops behind a global lock and refuses
# destructive ops on protected base VMs, preventing the 2026-07-10 ~/.tart self-wipe (concurrent
# tart clone/run race). Reinstalled each deploy so it survives; read/long-lived ops pass through.
mkdir -p "$HOME/.local/bin"
if [ -f scripts/tart-guard.sh ]; then install -m 0755 scripts/tart-guard.sh "$HOME/.local/bin/tart"; fi
GITHUB_SSH_REMOTE="git@github.com:hazcod/appleworm.git"
if [[ "$(git remote get-url origin 2>/dev/null || true)" != "$GITHUB_SSH_REMOTE" ]]; then
  git remote set-url origin "$GITHUB_SSH_REMOTE"
fi
# Auto-relay: (re)install the post-commit hook so M2 autonomous commits push to origin
# instead of sitting unpushed and forking (the self-audit "Git push health" WARN).
sh "$ROOT/scripts/install-autopush-hook.sh" "$ROOT" >/dev/null 2>&1 || true
# A deploy resets M2 to this HEAD via git (which does NOT fire the post-commit hook),
# so relay the deployed HEAD to origin here too — a deploy must never leave an unpushed
# commit on M2. Shared relay handles detached HEAD and non-fast-forward origin
# without force-push/rebase; failure is printed loudly instead of swallowed.
if ! "$ROOT/scripts/appleworm-git-push-relay.sh" "$ROOT" >/dev/null 2>&1; then
  echo "deploy-m2: WARN git push relay failed; self-audit will keep push health WARN until auth/divergence is reconciled" >&2
fi
EOF
  fi
fi

echo "deploy-m2: remote verify"
set +e
runtime_zsh "$REMOTE_ROOT" "$DEPLOY_RESTART" "$DRAIN_DEPLOY" "${APPLEWORM_DEPLOY_ALLOW_DIRTY:-0}" "$SELF_HOST_DEPLOY" "$SELF_HOST_OVERSEER_DEPLOY" "$DEPLOY_VERIFY_MODE" "$(deploy_arg_or_unset "$DEPLOY_DOCTOR_RETRIES")" "$(deploy_arg_or_unset "$DEPLOY_SELF_AUDIT_RETRIES")" "$(deploy_arg_or_unset "$DEPLOY_HEALTH_RETRY_SLEEP")" "$(deploy_arg_or_unset "$DEPLOY_DOCTOR_LOCK_WAIT_SECS")" "$DEPLOY_ARG_UNSET" "$DEPLOY_HARNESS_DEADLINE_SECONDS" <<'EOF'
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
ROOT="$1"
DEPLOY_RESTART="$2"
DRAIN_DEPLOY="$3"
APPLEWORM_DEPLOY_ALLOW_DIRTY="$4"
SELF_HOST_DEPLOY="$5"
SELF_HOST_OVERSEER_DEPLOY="$6"
DEPLOY_VERIFY_MODE="$7"
DEPLOY_DOCTOR_RETRIES="${8:-}"
DEPLOY_SELF_AUDIT_RETRIES="${9:-}"
DEPLOY_HEALTH_RETRY_SLEEP="${10:-}"
DEPLOY_DOCTOR_LOCK_WAIT_SECS="${11:-}"
DEPLOY_ARG_UNSET="${12:-__APPLEWORM_DEPLOY_ARG_UNSET__}"
DEPLOY_HARNESS_DEADLINE_SECONDS="${13:-180}"
[[ "$DEPLOY_DOCTOR_RETRIES" == "$DEPLOY_ARG_UNSET" ]] && DEPLOY_DOCTOR_RETRIES=""
[[ "$DEPLOY_SELF_AUDIT_RETRIES" == "$DEPLOY_ARG_UNSET" ]] && DEPLOY_SELF_AUDIT_RETRIES=""
[[ "$DEPLOY_HEALTH_RETRY_SLEEP" == "$DEPLOY_ARG_UNSET" ]] && DEPLOY_HEALTH_RETRY_SLEEP=""
[[ "$DEPLOY_DOCTOR_LOCK_WAIT_SECS" == "$DEPLOY_ARG_UNSET" ]] && DEPLOY_DOCTOR_LOCK_WAIT_SECS=""
case "$DEPLOY_HARNESS_DEADLINE_SECONDS" in
  ''|0|*[!0-9]*)
    echo "deploy-m2: invalid APPLEWORM_DEPLOY_HARNESS_DEADLINE_SECONDS=$DEPLOY_HARNESS_DEADLINE_SECONDS" >&2
    exit 64
    ;;
esac
cd "$ROOT"
if [[ ! -x scripts/runtime-state-preflight.sh ]]; then
  echo "deploy-m2: required runtime-state preflight is missing or not executable" >&2
  exit 1
fi
scripts/runtime-state-preflight.sh --root "$ROOT"
appleworm_proc_alive() {
  # macOS pgrep hides the calling process AND all of its ancestors, so a deploy or
  # recovery step launched BY the overseer can never see runner/overseer.mjs with
  # pgrep and would declare the live control plane dead. ps lists ancestors; snapshot
  # it first so the matcher can never match its own command line.
  local snapshot
  snapshot="$(ps -axo pid=,command= 2>/dev/null)" || return 1
  [[ -n "$snapshot" ]] || return 1
  grep -Eq -- "$1" <<< "$snapshot"
}
rm -f data/APPLEWORM_LOCAL_DISABLED 2>/dev/null || true

if [[ "$DEPLOY_RESTART" == "0" || "$DEPLOY_RESTART" == "false" || "$DEPLOY_RESTART" == "no" ]]; then
  mkdir -p data
  printf 'deploy-m2 no-restart sync %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > data/APPLEWORM_NO_RESTART_DEPLOY
fi

run_logged() {
  local log="$1"
  local rc
  shift
  mkdir -p "$(dirname "$log")"
  "$@" 2>&1 | tee "$log"
  rc="${pipestatus[1]}"
  return "$rc"
}

run_logged_timed() {
  local label="$1"
  local log="$2"
  local start end rc
  shift 2
  start="$(date +%s)"
  run_logged "$log" "$@"
  rc="$?"
  end="$(date +%s)"
  echo "deploy-m2: timing ${label}: $((end - start))s rc=${rc}"
  return "$rc"
}

doctor_retryable_exit() {
  [[ "$1" == "75" ]]
}

doctor_lock_pid_from_log() {
  local log="$1"
  sed -n 's/.*doctor lock held by process \([0-9][0-9]*\).*/\1/p' "$log" 2>/dev/null | tail -1
}

wait_for_doctor_lock_release() {
  local log="$1"
  local pid waited
  pid="$(doctor_lock_pid_from_log "$log")"
  if [[ -z "$pid" ]]; then
    sleep "$DEPLOY_HEALTH_RETRY_SLEEP"
    return 0
  fi
  waited=0
  while ps -p "$pid" >/dev/null 2>&1; do
    if (( waited >= DEPLOY_DOCTOR_LOCK_WAIT_SECS )); then
      echo "deploy-m2: WARN doctor lock holder pid=${pid} still live after ${waited}s" >&2
      return 1
    fi
    echo "deploy-m2: doctor lock holder pid=${pid} live; waiting ${DEPLOY_HEALTH_RETRY_SLEEP}s (${waited}/${DEPLOY_DOCTOR_LOCK_WAIT_SECS})" >&2
    sleep "$DEPLOY_HEALTH_RETRY_SLEEP"
    waited=$((waited + DEPLOY_HEALTH_RETRY_SLEEP))
  done
  echo "deploy-m2: doctor lock holder pid=${pid} cleared after ${waited}s" >&2
  return 0
}

wait_for_self_audit_lock_release() {
  local lock_path="$ROOT/data/self_audit_state.lock"
  local waited=0
  while true; do
    if python3 - "$lock_path" <<'PY'
import fcntl
import os
import sys

path = sys.argv[1]
os.makedirs(os.path.dirname(path), exist_ok=True)
with open(path, "a+") as fh:
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit(1)
    raise SystemExit(0)
PY
    then
      if (( waited > 0 )); then
        echo "deploy-m2: self-audit lock cleared after ${waited}s" >&2
      fi
      return 0
    fi
    if (( waited >= DEPLOY_DOCTOR_LOCK_WAIT_SECS )); then
      echo "deploy-m2: WARN self-audit lock still held after ${waited}s" >&2
      return 1
    fi
    echo "deploy-m2: self-audit lock held; waiting ${DEPLOY_HEALTH_RETRY_SLEEP}s (${waited}/${DEPLOY_DOCTOR_LOCK_WAIT_SECS})" >&2
    sleep "$DEPLOY_HEALTH_RETRY_SLEEP"
    waited=$((waited + DEPLOY_HEALTH_RETRY_SLEEP))
  done
}

project_agentd_status_projection() {
  local phase="$1"
  local status_log="$ROOT/logs/deploy-m2-${phase}-agent-status.log"
  echo "deploy-m2: ${phase}: project agentd status"
  if ! run_logged_timed "${phase}:agent_status" "$status_log" ./bin/appleworm-mem hunt-log project -name agent_status -log data/hunt_events.jsonl -out data/agent_status.json -lock-timeout 20s -reuse-existing-max-age 2m; then
    echo "deploy-m2: FAIL ${phase}: agent_status projection failed" >&2
    echo "deploy-m2: agent_status projection log tail ($status_log)" >&2
    tail -80 "$status_log" >&2 || true
    return 1
  fi
  python3 - <<'PY'
import json
import sys

path = "data/agent_status.json"
with open(path, "r", encoding="utf-8") as fh:
    status = json.load(fh)

errors = []
if status.get("schema") != "appleworm.agent_status/v1":
    errors.append("schema")
ui = status.get("ui") or {}
if ui.get("readonly") is not True:
    errors.append("ui.readonly")
if "/agent_status.json" not in (ui.get("allowed_routes") or []):
    errors.append("ui.allowed_routes")
if ui.get("mutation_routes") not in ([], None):
    errors.append("ui.mutation_routes")

if errors:
    print(f"agent_status projection invalid: {','.join(errors)}", file=sys.stderr)
    sys.exit(1)
PY
}

print_self_audit_summary() {
  if [[ -f data/self_audit_summary.json ]]; then
    echo "deploy-m2: self-audit summary blockers/context"
    python3 scripts/print-self-audit-summary.py "$PWD" 40
  else
    echo "deploy-m2: self-audit summary missing: data/self_audit_summary.json"
  fi
}

relay_runtime_source_improvements() {
  local phase="$1"
  local relay_log="$ROOT/logs/deploy-m2-${phase}-source-relay.log"
  local rc
  [[ -f scripts/appleworm-source-relay.sh ]] || return 0
  echo "deploy-m2: ${phase}: relay runtime source improvements before self-audit"
  set +e
  run_logged "$relay_log" bash scripts/appleworm-source-relay.sh
  rc="$?"
  set -e
  if [[ "$rc" != "0" ]]; then
    echo "deploy-m2: FAIL ${phase}: source relay exited $rc" >&2
    echo "deploy-m2: source relay log tail ($relay_log)" >&2
    tail -80 "$relay_log" >&2 || true
    return "$rc"
  fi
}

self_audit_blocker_signature() {
  python3 - <<'PY'
import hashlib
import json

try:
    with open("data/self_audit_summary.json", encoding="utf-8") as fh:
        summary = json.load(fh)
except Exception as exc:
    print("unreadable:%s" % type(exc).__name__)
    raise SystemExit(0)

findings = []
for row in summary.get("findings") or []:
    if not isinstance(row, dict):
        continue
    level = str(row.get("level") or "").upper().strip()
    if not level or level == "OK":
        continue
    findings.append({
        "level": level,
        "key": str(row.get("key") or "").strip(),
        "detail": str(row.get("detail") or "").strip(),
    })

actions = [
    str(action).strip()
    for action in (summary.get("actions") or [])
    if str(action).strip()
]
payload = json.dumps({
    "health": str(summary.get("health") or "").upper().strip(),
    "findings": sorted(findings, key=lambda item: (item["level"], item["key"], item["detail"])),
    "actions": sorted(actions),
}, sort_keys=True, separators=(",", ":"))
print(hashlib.sha256(payload.encode("utf-8")).hexdigest())
PY
}

deploy_restart_enabled() {
  [[ "$DEPLOY_RESTART" != "0" && "$DEPLOY_RESTART" != "false" && "$DEPLOY_RESTART" != "no" ]]
}

deploy_prefers_focused_verify() {
  [[ "$DRAIN_DEPLOY" == "1" ]] || ! deploy_restart_enabled
}

positive_int_or_default() {
  local value="$1"
  local fallback="$2"
  case "$value" in
    ''|*[!0-9]*) echo "$fallback" ;;
    *) if (( value < 1 )); then echo "$fallback"; else echo "$value"; fi ;;
  esac
}

configure_deploy_latency() {
  case "$DEPLOY_VERIFY_MODE" in
    ''|auto)
      if deploy_prefers_focused_verify; then
        DEPLOY_VERIFY_MODE="focused"
      else
        DEPLOY_VERIFY_MODE="full"
      fi
      ;;
    full|focused) ;;
    *)
      echo "deploy-m2: FAIL unknown APPLEWORM_DEPLOY_VERIFY_MODE=$DEPLOY_VERIFY_MODE (expected auto|full|focused)" >&2
      return 2
      ;;
  esac
  if [[ -z "$DEPLOY_DOCTOR_RETRIES" ]]; then
    if [[ "$DEPLOY_VERIFY_MODE" == "full" ]]; then DEPLOY_DOCTOR_RETRIES=6; else DEPLOY_DOCTOR_RETRIES=2; fi
  fi
  if [[ -z "$DEPLOY_SELF_AUDIT_RETRIES" ]]; then
    if [[ "$DEPLOY_VERIFY_MODE" == "full" ]]; then DEPLOY_SELF_AUDIT_RETRIES=6; else DEPLOY_SELF_AUDIT_RETRIES=2; fi
  fi
  if [[ -z "$DEPLOY_HEALTH_RETRY_SLEEP" ]]; then
    if [[ "$DEPLOY_VERIFY_MODE" == "full" ]]; then DEPLOY_HEALTH_RETRY_SLEEP=15; else DEPLOY_HEALTH_RETRY_SLEEP=5; fi
  fi
  if [[ -z "$DEPLOY_DOCTOR_LOCK_WAIT_SECS" ]]; then
    if [[ "$DEPLOY_VERIFY_MODE" == "full" ]]; then DEPLOY_DOCTOR_LOCK_WAIT_SECS=180; else DEPLOY_DOCTOR_LOCK_WAIT_SECS=600; fi
  fi
  DEPLOY_DOCTOR_RETRIES="$(positive_int_or_default "$DEPLOY_DOCTOR_RETRIES" 2)"
  DEPLOY_SELF_AUDIT_RETRIES="$(positive_int_or_default "$DEPLOY_SELF_AUDIT_RETRIES" 2)"
  DEPLOY_HEALTH_RETRY_SLEEP="$(positive_int_or_default "$DEPLOY_HEALTH_RETRY_SLEEP" 15)"
  DEPLOY_DOCTOR_LOCK_WAIT_SECS="$(positive_int_or_default "$DEPLOY_DOCTOR_LOCK_WAIT_SECS" 120)"
  echo "deploy-m2: verify mode=$DEPLOY_VERIFY_MODE doctor_retries=$DEPLOY_DOCTOR_RETRIES self_audit_retries=$DEPLOY_SELF_AUDIT_RETRIES retry_sleep=${DEPLOY_HEALTH_RETRY_SLEEP}s doctor_lock_wait=${DEPLOY_DOCTOR_LOCK_WAIT_SECS}s"
}

should_stage_campaign_during_health_gate() {
  [[ "$DEPLOY_VERIFY_MODE" == "full" ]]
}

refresh_maintenance_restart_marker() {
  # Drain, sync, and preflight can outlast self-audit's maintenance grace.
  # Refresh at the exact destructive boundary so an active deploy cannot be
  # misclassified as a dead overseer while launchd is intentionally stopped.
  mkdir -p "$ROOT/data"
  printf 'deploy-m2 runtime restart %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$ROOT/data/APPLEWORM_MAINTENANCE_RESTART"
}

launchctl_cmd() {
  if sudo -n true 2>/dev/null; then
    sudo -n launchctl "$@"
  else
    launchctl "$@"
  fi
}

recover_overseer_launchd() {
  local phase="${1:-restart}"
  # Always do a clean reload: a plain kickstart -k can leave the lockf wrapper or
  # its zsh child alive, so the doctor singleton check ends up with multiple
  # wrappers. This must also run before the pre-restart doctor gate; otherwise a
  # stale wrapper prevents deploy from reaching the cleanup that would remove it.
  echo "deploy-m2: reloading overseer LaunchDaemon cleanly (${phase})"
  if sudo -n true 2>/dev/null; then
    sudo -n launchctl bootout system/com.appleworm.overseer 2>/dev/null || true
  else
    launchctl bootout system/com.appleworm.overseer 2>/dev/null || true
  fi
  pkill -TERM -f 'scripts/run-overseer\.sh' 2>/dev/null || true
  pkill -TERM -f 'runner/overseer\.mjs' 2>/dev/null || true
  sleep 2
  pkill -KILL -f 'scripts/run-overseer\.sh' 2>/dev/null || true
  pkill -KILL -f 'runner/overseer\.mjs' 2>/dev/null || true
  sleep 1
  if sudo -n true 2>/dev/null; then
    sudo -n launchctl bootstrap system /Library/LaunchDaemons/com.appleworm.overseer.plist 2>/dev/null || true
    sudo -n launchctl enable system/com.appleworm.overseer 2>/dev/null || true
    sudo -n launchctl kickstart -k system/com.appleworm.overseer 2>/dev/null || true
  else
    launchctl bootstrap system /Library/LaunchDaemons/com.appleworm.overseer.plist 2>/dev/null || true
    launchctl enable system/com.appleworm.overseer 2>/dev/null || true
    launchctl kickstart -k system/com.appleworm.overseer 2>/dev/null || true
  fi
  for _ in $(seq 1 30); do
    if launchctl_cmd print system/com.appleworm.overseer >/dev/null 2>&1 && appleworm_proc_alive 'scripts/run-overseer\.sh'; then
      return 0
    fi
    sleep 1
  done
  echo "deploy-m2: overseer LaunchDaemon failed to recover (${phase})" >&2
  launchctl_cmd print system/com.appleworm.overseer >&2 || true
  ps -axo pid=,command= 2>/dev/null | grep -E 'runner/overseer\.mjs|scripts/run-overseer\.sh' >&2 || true
  return 1
}

stop_overseer_launchd_for_deploy_tests() {
  local phase="${1:-pre-test}"
  # The overseer is allowed to edit APPLEWORM source. Keep it stopped while deploy's
  # source/build/test gate is proving a specific synced commit; it is restarted
  # by recover_overseer_launchd before doctor/self-audit and by outer cleanup if
  # tests fail before that point.
  echo "deploy-m2: stopping overseer during source verification (${phase})"
  if [[ "$SELF_HOST_DEPLOY" == "1" ]]; then
    # The deploy launched by the overseer is in the overseer process tree. Killing
    # runner/overseer.mjs here can abort the deploy before recover_overseer_launchd
    # gets a chance to bootstrap the LaunchDaemon again.
    echo "deploy-m2: self-host deploy preserving overseer parent during source verification (${phase})"
    return 0
  fi
  OVERSEER_STOPPED_FOR_DEPLOY_TESTS=1
  if sudo -n true 2>/dev/null; then
    sudo -n launchctl bootout system/com.appleworm.overseer 2>/dev/null || true
  else
    launchctl bootout system/com.appleworm.overseer 2>/dev/null || true
  fi
  pkill -TERM -f 'scripts/run-overseer\.sh' 2>/dev/null || true
  pkill -TERM -f 'runner/overseer\.mjs' 2>/dev/null || true
  sleep 2
  pkill -KILL -f 'scripts/run-overseer\.sh' 2>/dev/null || true
  pkill -KILL -f 'runner/overseer\.mjs' 2>/dev/null || true
  sleep 1
}

run_health_gate() {
  local phase="$1"
  local doctor_log="$ROOT/logs/deploy-m2-${phase}-doctor.log"
  local audit_log="$ROOT/logs/deploy-m2-${phase}-self-audit.log"
 local rc
 local -a doctor_cmd
 doctor_cmd=(./bin/appleworm-mem doctor)
 if [[ "$phase" == "post-restart" ]]; then
   doctor_cmd=(env APPLEWORM_DOCTOR_DEPLOY_STRICT=1 "${doctor_cmd[@]}")
 fi

echo "deploy-m2: ${phase}: appleworm-mem doctor"
for attempt in $(seq 1 "$DEPLOY_DOCTOR_RETRIES"); do
set +e
run_logged_timed "${phase}:doctor" "$doctor_log" "${doctor_cmd[@]}"
rc="$?"
set -e
if [[ "$rc" == "0" ]]; then
  break
fi
if (( attempt >= DEPLOY_DOCTOR_RETRIES )); then
  break
fi
doctor_retryable_exit "$rc" || break
echo "deploy-m2: WARN ${phase}: appleworm-mem doctor exited $rc during launchd restart windows; retrying (${attempt}/${DEPLOY_DOCTOR_RETRIES})" >&2
tail -40 "$doctor_log" >&2 || true
wait_for_doctor_lock_release "$doctor_log" || break
done
if [[ "$rc" != "0" ]]; then
 echo "deploy-m2: FAIL ${phase}: appleworm-mem doctor exited $rc" >&2
 echo "deploy-m2: doctor log tail ($doctor_log)" >&2
 tail -80 "$doctor_log" >&2 || true
 return "$rc"
 fi
 project_agentd_status_projection "$phase"

 if should_stage_campaign_during_health_gate && [[ -f scripts/stage-campaign.py && -f scripts/self_audit.py ]]; then
 local campaign_id stage_log
 campaign_id="$(python3 - <<'PY' 2>/dev/null || true
import importlib.util
spec = importlib.util.spec_from_file_location("self_audit_under_deploy", "scripts/self_audit.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
print(getattr(mod, "JACKALOPE_CAMPAIGN_ID", ""))
PY
)"
 if [[ -n "$campaign_id" && -f "config/campaigns/${campaign_id}.json" ]]; then
 stage_log="$ROOT/logs/deploy-m2-${phase}-campaign-stage.log"
 echo "deploy-m2: ${phase}: stage managed campaign ${campaign_id}"
 set +e
 run_logged_timed "${phase}:campaign-stage" "$stage_log" python3 scripts/stage-campaign.py "$campaign_id" --tier smoke --reuse --json
 rc="$?"
 set -e
 if [[ "$rc" != "0" ]]; then
 echo "deploy-m2: FAIL ${phase}: managed campaign ${campaign_id} staging exited $rc" >&2
 echo "deploy-m2: campaign stage log tail ($stage_log)" >&2
 tail -80 "$stage_log" >&2 || true
 return "$rc"
 fi
 fi
  fi

  echo "deploy-m2: ${phase}: self-audit deploy gate"
  relay_runtime_source_improvements "$phase" || return "$?"
  local last_self_audit_signature
  last_self_audit_signature="$(self_audit_blocker_signature || true)"
  local self_audit_signature=""
  for attempt in $(seq 1 "$DEPLOY_SELF_AUDIT_RETRIES"); do
    set +e
    run_logged_timed "${phase}:self-audit" "$audit_log" env APPLEWORM_SELF_AUDIT_SLACK=0 APPLEWORM_JACKALOPE_AUTOFIX=0 APPLEWORM_DEPLOY_ALLOW_DIRTY="${APPLEWORM_DEPLOY_ALLOW_DIRTY:-0}" APPLEWORM_DEPLOY_GATE_BASELINE="${APPLEWORM_DEPLOY_GATE_BASELINE:-data/self_audit_summary.pre-deploy.json}" python3 scripts/self_audit.py --deploy-gate
    rc="$?"
    set -e
    if [[ "$rc" == "0" ]]; then
      break
    fi
    if (( attempt >= DEPLOY_SELF_AUDIT_RETRIES )); then
      break
    fi
    if [[ "$rc" == "75" ]]; then
      echo "deploy-m2: WARN ${phase}: self-audit lock busy; waiting for holder before retry (${attempt}/${DEPLOY_SELF_AUDIT_RETRIES})" >&2
      wait_for_self_audit_lock_release || break
      continue
    fi
    self_audit_signature="$(self_audit_blocker_signature || true)"
    if [[ -n "$self_audit_signature" && "$self_audit_signature" == "$last_self_audit_signature" ]]; then
      echo "deploy-m2: WARN ${phase}: self-audit blockers unchanged after ${attempt} failed attempt(s); stopping retry loop" >&2
      print_self_audit_summary >&2
      echo "deploy-m2: self-audit gate log tail ($audit_log)" >&2
      tail -40 "$audit_log" >&2 || true
      break
    fi
    last_self_audit_signature="$self_audit_signature"
    echo "deploy-m2: WARN ${phase}: self-audit deploy gate exited $rc during launchd restart windows; retrying (${attempt}/${DEPLOY_SELF_AUDIT_RETRIES})" >&2
    print_self_audit_summary >&2
    echo "deploy-m2: self-audit gate log tail ($audit_log)" >&2
    tail -40 "$audit_log" >&2 || true
    sleep "$DEPLOY_HEALTH_RETRY_SLEEP"
  done
if [[ "$rc" != "0" ]]; then
echo "deploy-m2: FAIL ${phase}: self-audit deploy gate exited $rc" >&2
print_self_audit_summary >&2
echo "deploy-m2: doctor log tail ($doctor_log)" >&2
tail -80 "$doctor_log" >&2 || true
echo "deploy-m2: self-audit gate log tail ($audit_log)" >&2
tail -80 "$audit_log" >&2 || true
return "$rc"
fi
}

deploy_previous_head() {
  local previous_head_file="data/APPLEWORM_DEPLOY_PREVIOUS_HEAD"
  local previous_head
  [[ -f "$previous_head_file" ]] || return 1
  previous_head="$(head -1 "$previous_head_file" 2>/dev/null || true)"
  [[ -n "$previous_head" ]] || return 1
  git cat-file -e "${previous_head}^{commit}" 2>/dev/null || return 1
  printf '%s\n' "$previous_head"
}

focused_go_verify_needed() {
  local previous_head
  previous_head="$(deploy_previous_head 2>/dev/null || true)"
  [[ -n "$previous_head" ]] || return 0
  if git diff --quiet "$previous_head" HEAD -- ':(glob)**/*.go' go.mod go.sum; then
    echo "deploy-m2: focused Go tests skipped; no Go package changes since ${previous_head:0:12}"
    return 1
  fi
  return 0
}

run_go_verify() {
  case "$DEPLOY_VERIFY_MODE" in
    full)
      GOCACHE="$deploy_go_cache" go test ./cmd/... ./internal/... -count=1
      ;;
    focused)
      if focused_go_verify_needed; then
        GOCACHE="$deploy_go_cache" go test ./cmd/appleworm-mem ./internal/runners/huntlog ./internal/huntstrategy/learning -count=1
      fi
      ;;
  esac
}

should_run_harness() {
  local harness="$1"
  case "$DEPLOY_VERIFY_MODE" in
    full)
      return 0
      ;;
    focused)
      case "$harness" in
        runner/test-agentd-*.mjs|runner/test-deploy-runner-syntax-gate.mjs|runner/test-overseer-advisory-autosync.mjs|scripts/test-control-plane-glue.sh|scripts/test-deploy-*.sh|scripts/test_enforce_submitted_surface_recording.py|scripts/test_self_audit.py)
          return 0
          ;;
        *)
          return 1
          ;;
      esac
      ;;
  esac
  return 1
}

harness_interpreter() {
  local harness="$1"
  case "$harness" in
    *.py) echo python3 ;;
    *.mjs|*.js) echo node ;;
    *)
      case "$(head -1 "$harness")" in
        *zsh) echo zsh ;;
        *) echo bash ;;
      esac
      ;;
  esac
}

run_deploy_harness() {
  local harness="$1"
  local force="${2:-0}"
  local harness_interp start end rc
  # Sparse checkouts and autonomous self-changes may leave tracked harnesses absent on disk.
  [[ -f "$harness" ]] || return 0
  if [[ "$force" != "1" ]]; then
    should_run_harness "$harness" || return 0
  fi
  harness_interp="$(harness_interpreter "$harness")"
  start="$(date +%s)"
  echo "== harness $harness ($harness_interp)"
  set +e
  "$ROOT/scripts/bounded-command.sh" --deadline "$DEPLOY_HARNESS_DEADLINE_SECONDS" -- "$harness_interp" "$harness"
  rc="$?"
  set -e
  end="$(date +%s)"
  if [[ "$rc" != "0" ]]; then
    echo "deploy-m2: FAIL harness $harness ($harness_interp) after $((end - start))s rc=$rc" >&2
    return "$rc"
  fi
  echo "deploy-m2: PASS harness $harness ($harness_interp) $((end - start))s"
  return 0
}

run_changed_deploy_harnesses() {
  local previous_head harness
  previous_head="$(deploy_previous_head 2>/dev/null || true)"
  [[ -n "$previous_head" ]] || return 0
  echo "deploy-m2: changed harness preflight since ${previous_head:0:12}"
  while IFS= read -r -d '' harness; do
    [[ -n "$harness" ]] || continue
    seen_deploy_harnesses[$harness]=1
    run_deploy_harness "$harness" 1
  done < <(git diff --name-only -z "$previous_head" HEAD -- 'runner/test-*.mjs' 'runner/*.test.mjs' 'scripts/test-*.mjs' 'scripts/test-*.sh' 'scripts/test_*.py')
}

deploy_go_cache="$(mktemp -d "${TMPDIR:-/tmp}/appleworm-deploy-gocache.XXXXXX")"
OVERSEER_STOPPED_FOR_DEPLOY_TESTS=0
DEPLOY_DRAIN_HEARTBEAT_PID=""
DEPLOY_MAINTENANCE_HEARTBEAT_PID=""
cleanup_deploy_go_cache() {
  rm -rf "$deploy_go_cache" 2>/dev/null || true
}
start_deploy_drain_heartbeat() {
  [[ "$DRAIN_DEPLOY" == "1" ]] || return 0
  local owner_pid="$$"
  mkdir -p "$ROOT/data"
  touch "$ROOT/data/APPLEWORM_DEPLOY_DRAIN"
  (
    while kill -0 "$owner_pid" 2>/dev/null; do
      touch "$ROOT/data/APPLEWORM_DEPLOY_DRAIN"
      sleep 30
    done
  ) &
  DEPLOY_DRAIN_HEARTBEAT_PID="$!"
}
start_deploy_maintenance_heartbeat() {
  local owner_pid="$$"
  local heartbeat_sec="${APPLEWORM_DEPLOY_MAINTENANCE_HEARTBEAT_SEC:-30}"
  case "$heartbeat_sec" in
    ''|*[!0-9]*|0) heartbeat_sec=30 ;;
  esac
  refresh_maintenance_restart_marker
  (
    while kill -0 "$owner_pid" 2>/dev/null; do
      touch "$ROOT/data/APPLEWORM_MAINTENANCE_RESTART"
      sleep "$heartbeat_sec"
    done
  ) &
  DEPLOY_MAINTENANCE_HEARTBEAT_PID="$!"
}
stop_deploy_maintenance_heartbeat() {
  if [[ -n "$DEPLOY_MAINTENANCE_HEARTBEAT_PID" ]]; then
    kill "$DEPLOY_MAINTENANCE_HEARTBEAT_PID" 2>/dev/null || true
    wait "$DEPLOY_MAINTENANCE_HEARTBEAT_PID" 2>/dev/null || true
    DEPLOY_MAINTENANCE_HEARTBEAT_PID=""
  fi
}
runtime_verification_cleanup() {
  local rc="$?"
  stop_deploy_maintenance_heartbeat
  if [[ -n "$DEPLOY_DRAIN_HEARTBEAT_PID" ]]; then
    kill "$DEPLOY_DRAIN_HEARTBEAT_PID" 2>/dev/null || true
    wait "$DEPLOY_DRAIN_HEARTBEAT_PID" 2>/dev/null || true
  fi
  if [[ "$DRAIN_DEPLOY" == "1" ]]; then
    rm -f "$ROOT/data/APPLEWORM_DEPLOY_DRAIN" 2>/dev/null || true
  fi
  cleanup_deploy_go_cache
  if [[ "${OVERSEER_STOPPED_FOR_DEPLOY_TESTS:-0}" == "1" ]]; then
    recover_overseer_launchd "pre-test-cleanup" || true
  fi
  return "$rc"
}
trap runtime_verification_cleanup EXIT
configure_deploy_latency
start_deploy_drain_heartbeat
start_deploy_maintenance_heartbeat
refresh_maintenance_restart_marker
stop_overseer_launchd_for_deploy_tests "pre-test"
# `./...` walks generated repro/evidence directories under work/, which are
# intentionally runtime artifacts rather than source packages. Keep deploy's Go
# gate scoped to repository source packages.
run_go_verify
GOCACHE="$deploy_go_cache" go run ./cmd/appleworm-mem skill-index

while IFS= read -r -d '' runner_source; do
  # Sparse checkouts and autonomous self-changes may leave tracked runner sources
  # absent on disk; syntax-check only what is actually materialized.
  [[ -f "$runner_source" ]] || continue
  node --check "$runner_source"
done < <(git ls-files -z -- 'runner/*.mjs' 'runner/*.js')
# Regression harnesses are DISCOVERED from the tracked tree, never hand-enumerated. The
# enumerated list this replaces silently excluded 77 of the repository's own harnesses: 23 of
# 27 scripts/test-*.sh, 48 runner test modules, and 6 scripts/test_*.py. Among the excluded
# were every scripts/test-tart-base-refresh-*.sh paired-adversarial harness guarding the Tart
# SIP base provisioning ladder, which is the exact surface whose precondition deadlock parked
# 101 sip-on-tart / verify-vm-tart capability rows on 2026-08-25. A harness no gate runs is
# not a regression test, and this drift is silent by construction: writing a new test file is
# precisely the moment an author is least likely to also remember to edit a deploy script.
#
# Interpreter is taken from the shebang, so a zsh-only harness is never run under bash
# (scripts/test-cynthion-preflight.sh and scripts/test-ipsw-bounded-disass.sh both use zsh
# builtins and fail under bash for reasons that have nothing to do with the code under test).
# scripts/test-deploy-harness-discovery.sh asserts every tracked harness stays reachable from
# these patterns and that no hand-enumerated invocation creeps back in.
typeset -A seen_deploy_harnesses
run_changed_deploy_harnesses
while IFS= read -r -d '' harness; do
  [[ -n "${seen_deploy_harnesses[$harness]:-}" ]] && continue
  run_deploy_harness "$harness"
done < <(git ls-files -z -- 'runner/test-*.mjs' 'runner/*.test.mjs' 'scripts/test-*.mjs' 'scripts/test-*.sh' 'scripts/test_*.py')

# Build to a temp target then rename(2) into place. `go build -o bin/appleworm-mem` truncates the live
# target the instant the compiler starts, so an interrupted build (usage cap, wedge-watchdog, disk
# pause) left bin/appleworm-mem 0 BYTES on 2026-10-27; the launcher's `-x` gate waved the empty file
# through and the hunter crash-looped on `spawnSync ... ENOEXEC`. A concurrent exec sees the old or
# the new binary, never a partial one. Mirrors runner/overseer-landing.mjs rebuildCliAtomically.
GOCACHE="$deploy_go_cache" go build -o bin/appleworm-mem.deploy-new ./cmd/appleworm-mem && chmod 755 bin/appleworm-mem.deploy-new && mv -f bin/appleworm-mem.deploy-new bin/appleworm-mem
GOCACHE="$deploy_go_cache" go build -o bin/appleworm-slackbot ./cmd/slackbot
cleanup_deploy_go_cache
if [[ "${OVERSEER_STOPPED_FOR_DEPLOY_TESTS:-0}" == "1" ]]; then
 recover_overseer_launchd "pre-verify"
 OVERSEER_STOPPED_FOR_DEPLOY_TESTS=0
elif [[ "$SELF_HOST_OVERSEER_DEPLOY" == "1" ]]; then
 echo "deploy-m2: self-host deploy preserving overseer parent during pre-verify recovery"
elif deploy_restart_enabled; then
 recover_overseer_launchd "pre-verify"
fi
run_health_gate "remote-verify"
stop_deploy_maintenance_heartbeat

if [[ "$DEPLOY_RESTART" == "0" || "$DEPLOY_RESTART" == "false" || "$DEPLOY_RESTART" == "no" ]]; then
  echo "deploy-m2: restart disabled; hunter/overseer left running"
  if [[ "$DRAIN_DEPLOY" == "1" ]]; then
    rm -f data/APPLEWORM_DEPLOY_DRAIN data/APPLEWORM_NO_RESTART_DEPLOY 2>/dev/null || true
    echo "deploy-m2: drain released; hunter may reload current source"
  fi
  exit 0
fi

kickstart_job() {
  local label="$1"
  local pid i
  if [[ "$label" == gui/* ]]; then
    launchctl kickstart -k "$label" &
  else
    launchctl_cmd kickstart -k "$label" &
  fi
  pid=$!
  for i in {1..20}; do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || true
      return 0
    fi
    sleep 1
  done
  echo "deploy-m2: WARN kickstart timed out: $label"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

appleworm_bootstrapped_agent_domain() {
  # See remote_recover_hunter_on_failed_restart: a HEADLESS runtime host has no
  # gui/<uid> domain, so bootstrap must fall through gui -> user -> system.
  local uid="$1" d
  for d in "gui/$uid" "user/$uid" system; do
    if launchctl print "$d" >/dev/null 2>&1; then
      printf '%s' "$d"
      return 0
    fi
  done
  printf 'user/%s' "$uid"
}
recover_hunter_launchd() {
  local uid plist domain lc_prefix
  uid="$(id -u)"
  plist="/Library/LaunchAgents/com.appleworm.hunt.plist"
  domain="$(appleworm_bootstrapped_agent_domain "$uid")"
  echo "deploy-m2: reloading hunt LaunchAgent in $domain so source edits are live"
  lc_prefix=()
  if [[ "$domain" == system ]] && sudo -n true 2>/dev/null; then
    lc_prefix=(sudo -n)
  fi
  for _d in "gui/$uid" "user/$uid" system; do
    "${lc_prefix[@]}" launchctl bootout "$_d/com.appleworm.hunt" 2>/dev/null || true
  done
  ps -axo pid=,command= | awk '/node runner\/hunt-(orchestrator|claude)\.mjs|scripts\/run-autonomous\.sh/ && !/awk/ {print $1}' | while read -r pid; do
    [[ -n "$pid" ]] && kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 2
  ps -axo pid=,command= | awk '/node runner\/hunt-(orchestrator|claude)\.mjs|scripts\/run-autonomous\.sh/ && !/awk/ {print $1}' | while read -r pid; do
    [[ -n "$pid" ]] && kill -KILL "$pid" 2>/dev/null || true
  done
  "${lc_prefix[@]}" launchctl bootstrap "$domain" "$plist" 2>/dev/null || true
  "${lc_prefix[@]}" launchctl enable "$domain/com.appleworm.hunt" 2>/dev/null || true
  "${lc_prefix[@]}" launchctl kickstart -k "$domain/com.appleworm.hunt" 2>/dev/null || true
}

ensure_single_selfaudit() {
  local uid plist
  uid="$(id -u)"
  plist="/Library/LaunchDaemons/com.appleworm.selfaudit.plist"
  # Authoritative self-audit is the LaunchDaemon plist with UserName=user.
  # Remove stale GUI/user copies so Slack alerts are not duplicated.
  launchctl bootout "gui/$uid/com.appleworm.selfaudit" 2>/dev/null || true
  if sudo -n true 2>/dev/null; then
    sudo -n launchctl bootout "gui/$uid/com.appleworm.selfaudit" 2>/dev/null || true
    sudo -n launchctl bootstrap system "$plist" 2>/dev/null || true
    sudo -n launchctl enable system/com.appleworm.selfaudit 2>/dev/null || true
    sudo -n launchctl kickstart -k system/com.appleworm.selfaudit 2>/dev/null || true
  else
    launchctl bootstrap system "$plist" 2>/dev/null || true
    launchctl enable system/com.appleworm.selfaudit 2>/dev/null || true
    launchctl kickstart -k system/com.appleworm.selfaudit 2>/dev/null || true
  fi
}

mark_maintenance_restart() {
  mkdir -p "$ROOT/data"
  printf 'deploy-m2 runtime restart %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$ROOT/data/APPLEWORM_MAINTENANCE_RESTART"
}

clear_maintenance_restart() {
  # Leave the marker in place for the launchd settle window; health checks expire
  # it by mtime. Removing it here races self-audit Slack against launchd throttle.
  :
}

mark_maintenance_restart
trap clear_maintenance_restart EXIT
if [[ -f scripts/deploy-launchd.sh ]]; then
echo "deploy-m2: installing launchd plists"
if [[ "$SELF_HOST_OVERSEER_DEPLOY" == "1" ]]; then
  APPLEWORM_DEPLOY_LAUNCHD_SKIP_OVERSEER=1 scripts/deploy-launchd.sh "$ROOT"
else
  scripts/deploy-launchd.sh "$ROOT"
fi
fi

recover_hunter_launchd
if [[ "$SELF_HOST_OVERSEER_DEPLOY" == "1" ]]; then
  echo "deploy-m2: self-host deploy preserving overseer parent during final launchd reload"
else
  recover_overseer_launchd
fi
if launchctl print "gui/$(id -u)/com.appleworm.slackbot" >/dev/null 2>&1; then
  kickstart_job "gui/$(id -u)/com.appleworm.slackbot"
fi
ensure_single_selfaudit
# Post-restart survival check: the hunter runs continuously (KeepAlive), so it MUST come up on the new
# code. This preflight is advisory; post-restart doctor below is authoritative and already retries
# through launchd settle windows before failing the deploy.
hunter_up=0
for _ in $(seq 1 45); do
  if appleworm_proc_alive 'runner/hunt-(orchestrator|claude)\.mjs'; then hunter_up=1; break; fi
  sleep 1
done
if [[ "$hunter_up" == "1" ]]; then
  echo "deploy-m2: hunter is running on the new code"
else
  echo "deploy-m2: WARN hunter absent after 45s; deferring to post-restart doctor retry gate" >&2
fi
run_health_gate "post-restart"
clear_maintenance_restart
trap - EXIT
EOF
remote_verify_rc="$?"
set -e
remote_clear_deploy_drain
if [[ "$remote_verify_rc" != "0" ]]; then
  exit "$remote_verify_rc"
fi
REMOTE_RESTART_VERIFIED=1

# A self-host deploy that answered reload-scheduled is only complete now that the drain/verify/restart flow succeeded: record the
# deployed head so the next self-host deploy classifies just what changed since (runner/overseer-landing.mjs --self-host-deploy).
if [[ "${landing_result:-}" == "reload-scheduled" && -n "${landing_module:-}" ]]; then
  node "$landing_module" --record-deployed-head --root "$REMOTE_ROOT" || echo "deploy-m2: WARN could not record the self-host deployed head" >&2
fi

echo "deploy-m2: complete"

#!/bin/bash
# Robust commit/push monitor for variant-autostage output.
#
# The overseer-launched autostage is deterministic but long-running. This monitor
# waits for it to finish, then commits any tracked APPLEWORM-managed changes (excluding
# built binaries) and pushes them to origin. If origin has moved, it fetches and
# merges non-destructively before pushing; on a merge conflict it aborts and logs
# a manual-reconcile alert.
#
# Usage:
#   scripts/variant-autostage-monitor.sh [AUTOSTAGE_PID]
#
# The optional PID is the autostage process to wait for; if omitted, the monitor
# waits for the autostage lockdir to be released.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

LOG="${APPLEWORM_AUTOSTAGE_MONITOR_LOG:-$ROOT/logs/variant-autostage-monitor.log}"
LOCK="/tmp/appleworm-autostage-monitor.lock"
LOCKDIR="$ROOT/work/variant-autostage.lock"
PID="${1:-}"

mkdir -p "$ROOT/logs"

log() {
  echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"
}

# Wait for the given PID to exit.
wait_for_pid() {
  local p="$1"
  log "waiting for autostage pid=$p"
  while kill -0 "$p" 2>/dev/null; do
    sleep 10
  done
  log "autostage pid=$p finished"
}

# Wait for the autostage lockdir to be released.
wait_for_lockdir() {
  log "waiting for autostage lockdir=$LOCKDIR"
  while [ -d "$LOCKDIR" ]; do
    sleep 10
  done
  log "autostage lockdir released"
}

# Commit tracked APPLEWORM-managed changes, excluding built binaries under bin/.
commit_changes() {
  local changes
  changes="$(git status --short --untracked-files=no | grep -v '^\s*D\?\s\+bin/' | awk '{print $2}')"
  if [ -z "$changes" ]; then
    log "no tracked APPLEWORM-managed changes to commit"
    return 0
  fi

  local msg
  msg="variant-autostage: cycle output $(date -u +%FT%TZ)

Auto-committed results from variant-autostage:
$(printf '%s\n' "$changes")
"
  # Stage only the files we intend to commit.
  printf '%s\n' "$changes" | while IFS= read -r f; do
    [ -n "$f" ] && git add -- "$f"
  done
  git commit -m "$msg" >> "$LOG" 2>&1 || {
    log "WARN: commit failed (possibly empty or already committed)"
    return 0
  }
  log "committed changes"
}

# Push with fetch+merge fallback; never rebase or force.
safe_push() {
  local branch
  branch="$(git branch --show-current 2>/dev/null || true)"
  if [ -z "$branch" ]; then
    log "WARN: not on a branch; skipping push"
    return 1
  fi
  log "pushing origin $branch"
  if GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=15" git push origin "$branch" >> "$LOG" 2>&1; then
    log "push OK"
    return 0
  fi
  log "push rejected or failed; fetching origin and merging non-destructively"
  if GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=15" git fetch origin >> "$LOG" 2>&1; then
    if git merge --no-edit "origin/$branch" >> "$LOG" 2>&1; then
      if GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=15" git push origin "$branch" >> "$LOG" 2>&1; then
        log "push OK after merge"
        return 0
      fi
    fi
  fi
  git merge --abort 2>/dev/null || true
  log "ERROR: safe push failed; manual reconcile required (do NOT rebase or force-push)"
  return 1
}

# Single-instance guard.
if ! mkdir "$LOCK" 2>/dev/null; then
  log "another monitor holds $LOCK; exiting"
  exit 0
fi
trap 'rmdir "$LOCK" 2>/dev/null' EXIT

if [ -n "$PID" ]; then
  wait_for_pid "$PID"
else
  wait_for_lockdir
fi
# Give any trailing file writes a moment to settle.
sleep 5

commit_changes && safe_push

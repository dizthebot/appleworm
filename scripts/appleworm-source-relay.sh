#!/bin/bash
# Relay bounded autonomous APPLEWORM ledger/generated-data improvements to origin.
#
# Runtime-generated APPLEWORM control data is tracked when downstream checks depend
# on exact bytes. Relay only the bounded tracked set below; ignored runtime state
# under logs/, work/, submissions/, data/learning/variantdiff/, etc. stays local.
#
# It only touches files that are already tracked and under APPLEWORM-managed paths;
# it never commits build products, binaries, protected source/control-plane code,
# or untrusted local edits.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

LOG="$ROOT/logs/appleworm-source-relay.log"
LOCK="/tmp/appleworm-source-relay.lock"
GIT_RELAY_LOCK="${APPLEWORM_GIT_RELAY_LOCK:-/tmp/appleworm-git-relay.lock}"
GIT_RELAY_LOCK_OWNER_FILE="owner.pid"
GIT_RELAY_LOCK_STALE_SECONDS=1800
GIT_LOCK_HELD=0

mkdir -p "$ROOT/logs"

log() {
  echo "[$(date '+%Y-%m-%dT%H:%M:%S')] $*" | tee -a "$LOG"
}

cleanup() {
  rmdir "$LOCK" 2>/dev/null || true
  if [ "$GIT_LOCK_HELD" = 1 ]; then
    rm -f "$GIT_RELAY_LOCK/$GIT_RELAY_LOCK_OWNER_FILE" 2>/dev/null || true
    rmdir "$GIT_RELAY_LOCK" 2>/dev/null || true
  fi
}

clear_stale_git_relay_lock() {
  [ -d "$GIT_RELAY_LOCK" ] || return 1
  local owner="$GIT_RELAY_LOCK/$GIT_RELAY_LOCK_OWNER_FILE"
  local pid=""
  if [ -r "$owner" ]; then
    pid="$(cat "$owner" 2>/dev/null || true)"
    case "$pid" in
      ""|*[!0-9]*) ;;
      *)
        if kill -0 "$pid" 2>/dev/null; then
          return 1
        fi
        ;;
    esac
    rm -f "$owner" 2>/dev/null || return 1
    rmdir "$GIT_RELAY_LOCK" 2>/dev/null
    return $?
  fi

  local mtime now
  mtime="$(stat -f %m "$GIT_RELAY_LOCK" 2>/dev/null || echo 0)"
  now="$(date +%s)"
  if [ $((now - mtime)) -lt "$GIT_RELAY_LOCK_STALE_SECONDS" ]; then
    return 1
  fi
  rmdir "$GIT_RELAY_LOCK" 2>/dev/null
}

acquire_git_relay_lock() {
  local waited=0
  while ! mkdir "$GIT_RELAY_LOCK" 2>/dev/null; do
    if clear_stale_git_relay_lock; then
      log "cleared stale shared git relay lock $GIT_RELAY_LOCK"
      continue
    fi
    if [ "$waited" -ge 300 ]; then
      log "WARN: timed out waiting for shared git relay lock $GIT_RELAY_LOCK"
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  if ! printf '%s\n' "$$" > "$GIT_RELAY_LOCK/$GIT_RELAY_LOCK_OWNER_FILE"; then
    rmdir "$GIT_RELAY_LOCK" 2>/dev/null || true
    return 1
  fi
  GIT_LOCK_HELD=1
}

worktree_dirty_for_merge() {
  local dirty
  if ! dirty="$(git status --porcelain --untracked-files=no | ./bin/appleworm-mem runtime-dirty-filter 2>/dev/null)"; then
    dirty="$(git status --porcelain --untracked-files=no)"
  fi
  [ -n "$dirty" ]
}

# Single-instance guard.
if ! mkdir "$LOCK" 2>/dev/null; then
  log "another relay holds $LOCK; exiting"
  exit 0
fi
trap cleanup EXIT

# Only relay tracked changes in APPLEWORM-managed durable data/control files.
allowed_paths=(
  "data/skill_index.json"
)
allowed_prefixes=(
  "data/intel/"
)

# Build the list of dirty tracked files that match an allowed prefix.
relay_files=()
while IFS= read -r line; do
  f="$(echo "$line" | awk '{print $2}')"
  [ -n "$f" ] || continue
  for allowed in "${allowed_paths[@]+"${allowed_paths[@]}"}"; do
    if [[ "$f" == "$allowed" ]]; then
      relay_files+=("$f")
      continue 2
    fi
  done
  for prefix in "${allowed_prefixes[@]+"${allowed_prefixes[@]}"}"; do
    if [[ "$f" == "$prefix"* && "$f" == *.json ]]; then
      relay_files+=("$f")
      break
    fi
  done
done < <(git status --short --untracked-files=no)

if [ "${#relay_files[@]}" -eq 0 ]; then
  log "no relayable source improvements to commit"
  exit 0
fi

log "relayable files: ${relay_files[*]}"

if printf '%s\n' "${relay_files[@]}" | grep -qx 'data/skill_index.json'; then
  if ! ./bin/appleworm-mem skill-index >> "$LOG" 2>&1; then
    log "ERROR: skill index validation failed"
    exit 1
  fi
fi

if printf '%s\n' "${relay_files[@]}" | grep -q '^data/intel/'; then
  if ! ./bin/appleworm-mem research-intel verify >> "$LOG" 2>&1; then
    log "ERROR: research-intel validation failed"
    exit 1
  fi
fi

# Stage only the relayable files.
git add -- "${relay_files[@]}"

if ! git diff --cached --quiet; then
  msg="data: relay APPLEWORM autonomous generated control files

Auto-relayed tracked improvements:
$(printf '%s\n' "${relay_files[@]}")"
  # Commit only the bounded relay set. Another worker/operator may already have
  # staged unrelated work; plain `git commit` would silently absorb it.
  if git commit --only -m "$msg" -- "${relay_files[@]}" >> "$LOG" 2>&1; then
    log "committed"
  else
    log "ERROR: commit failed"
    exit 1
  fi
else
  log "nothing staged after filtering; exiting"
  exit 0
fi

# Push with fetch+merge fallback; never rebase or force. Shared with self-audit
# and deploy so detached M2 runtime HEADs and non-fast-forward remote moves are
# handled by one bounded actuator.
if "$ROOT/scripts/appleworm-git-push-relay.sh" "$ROOT" >> "$LOG" 2>&1; then
  log "push relay OK"
  exit 0
fi
log "ERROR: safe push relay failed; manual reconcile required (do NOT rebase or force-push)"
exit 1

#!/bin/bash
# Safely relay the current APPLEWORM runtime HEAD to GitHub.
#
# This is intentionally conservative: no force-push and no rebase. If the
# remote moved, fetch and merge only when the tracked worktree is clean or only
# generated learning checkpoints are dirty. Generated checkpoints are stashed
# around the merge and restored before exit.
set -u

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
REMOTE="${APPLEWORM_GIT_PUSH_REMOTE:-origin}"
BRANCH="${APPLEWORM_GIT_PUSH_BRANCH:-main}"
if [ -z "$BRANCH" ] || [ "$BRANCH" = "HEAD" ]; then
  BRANCH="main"
fi

LOG="${APPLEWORM_GIT_PUSH_RELAY_LOG:-$ROOT/logs/appleworm-git-push-relay.log}"
LOCK="${APPLEWORM_GIT_RELAY_LOCK:-/tmp/appleworm-git-relay.lock}"
OWNER_FILE="owner.pid"
LOCK_STALE_SECONDS="${APPLEWORM_GIT_RELAY_LOCK_STALE_SECONDS:-1800}"
SSH_COMMAND="${GIT_SSH_COMMAND:-ssh -o BatchMode=yes -o ConnectTimeout=15}"
CHECKPOINT_PATHS=(
  "data/learning/coverage.json"
  "data/learning/knowledge.json"
  "data/learning/strategy.json"
)

GIT_LOCK_HELD=0
STASH_REF=""

mkdir -p "$(dirname "$LOG")"

log() {
  printf '[%s] %s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$*" | tee -a "$LOG"
}

clear_stale_lock() {
  [ -d "$LOCK" ] || return 1
  local owner="$LOCK/$OWNER_FILE"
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
    rmdir "$LOCK" 2>/dev/null
    return $?
  fi

  local mtime now
  mtime="$(stat -f %m "$LOCK" 2>/dev/null || echo 0)"
  now="$(date +%s)"
  if [ $((now - mtime)) -lt "$LOCK_STALE_SECONDS" ]; then
    return 1
  fi
  rmdir "$LOCK" 2>/dev/null
}

acquire_lock() {
  local waited=0
  while ! mkdir "$LOCK" 2>/dev/null; do
    if clear_stale_lock; then
      log "cleared stale git relay lock $LOCK"
      continue
    fi
    if [ "$waited" -ge 300 ]; then
      log "ERROR: timed out waiting for git relay lock $LOCK"
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  if ! printf '%s\n' "$$" > "$LOCK/$OWNER_FILE"; then
    rmdir "$LOCK" 2>/dev/null || true
    return 1
  fi
  GIT_LOCK_HELD=1
}

release_lock() {
  if [ "$GIT_LOCK_HELD" = 1 ]; then
    rm -f "$LOCK/$OWNER_FILE" 2>/dev/null || true
    rmdir "$LOCK" 2>/dev/null || true
  fi
}

restore_stash() {
  if [ -n "$STASH_REF" ]; then
    if git stash pop -q "$STASH_REF" >>"$LOG" 2>&1; then
      log "restored generated learning checkpoints"
      STASH_REF=""
    else
      # A remote commit may advance generated JSON ledgers while this runtime
      # writes new rows. Git's text merge cannot combine one-line checkpoint
      # objects, so delegate the typed keyed-row merge to appleworm-mem.
      local conflicted=() p
      while IFS= read -r p; do
        [ -z "$p" ] && continue
        if ! is_checkpoint_path "$p"; then
          log "ERROR: non-checkpoint stash conflict $p; manual reconcile required"
          return 1
        fi
        conflicted+=("$p")
      done < <(git diff --name-only --diff-filter=U)
      if [ "${#conflicted[@]}" -eq 0 ]; then
        log "ERROR: failed to restore $STASH_REF without checkpoint conflicts"
        return 1
      fi
      log "checkpoint-merge via appleworm-mem: ${conflicted[*]}"
      if ! ./bin/appleworm-mem checkpoint-merge "${conflicted[@]}" >>"$LOG" 2>&1; then
        log "ERROR: checkpoint conflict cannot be reconciled; stash retained"
        return 1
      fi
      git add -- "${conflicted[@]}" || return 1
      git reset -q HEAD -- "${conflicted[@]}" || return 1
      git stash drop -q "$STASH_REF" || return 1
      log "reconciled generated learning checkpoints after merge"
      STASH_REF=""
    fi
  fi
  return 0
}

cleanup() {
  restore_stash || true
  release_lock
}
trap cleanup EXIT INT TERM

dirty_paths() {
  git status --porcelain --untracked-files=no | awk '
    {
      p = substr($0, 4)
      gsub(/^"|"$/, "", p)
      if (p ~ / -> /) {
        split(p, a, " -> ")
        p = a[2]
      }
      if (p != "") print p
    }
  '
}

is_checkpoint_path() {
  local p="$1"
  local allowed
  for allowed in "${CHECKPOINT_PATHS[@]}"; do
    [ "$p" = "$allowed" ] && return 0
  done
  return 1
}

dirty_is_only_checkpoints() {
  local any=0
  local p
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    any=1
    if ! is_checkpoint_path "$p"; then
      return 1
    fi
  done < <(dirty_paths)
  [ "$any" = 1 ]
}

worktree_has_dirty() {
  [ -n "$(git status --porcelain --untracked-files=no)" ]
}

stash_checkpoint_dirty() {
  dirty_is_only_checkpoints || return 1
  local stash_paths=()
  local p
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    if is_checkpoint_path "$p" && [ -e "$p" ]; then
      stash_paths+=("$p")
    fi
  done < <(dirty_paths)
  [ "${#stash_paths[@]}" -gt 0 ] || return 0
  local before after
  before="$(git rev-parse -q --verify refs/stash 2>/dev/null || true)"
  if git stash push -q -m "appleworm-git-push-relay generated checkpoints" -- "${stash_paths[@]}" >>"$LOG" 2>&1; then
    after="$(git rev-parse -q --verify refs/stash 2>/dev/null || true)"
    if [ -n "$after" ] && [ "$after" != "$before" ]; then
      STASH_REF="stash@{0}"
      log "stashed generated learning checkpoints before merge"
    fi
    return 0
  fi
  return 1
}

git_push_head() {
  env GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND="$SSH_COMMAND" \
    git push "$REMOTE" "HEAD:$BRANCH" >>"$LOG" 2>&1
}

cd "$ROOT" || exit 1

if ! acquire_lock; then
  exit 1
fi

# A plain push of HEAD never reads the index, so staged work from a concurrent
# committer must not block it. The staged-index guard protects only the merge
# fallback below, which is the step that could sweep unrelated work in.
if git_push_head; then
  log "push OK HEAD:$BRANCH"
  restore_stash || exit 1
  exit 0
fi

# Generated learning checkpoints may be staged by the runtime checkpointer.
# They are stashed (index + worktree) below, so only staged NON-checkpoint
# paths represent concurrent work that a merge could sweep in.
staged_has_non_checkpoint() {
  local p
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    is_checkpoint_path "$p" || return 0
  done < <(git diff --cached --name-only)
  return 1
}

if ! git diff --cached --quiet && staged_has_non_checkpoint; then
  log "ERROR: push rejected and staged changes present; refusing merge so unrelated work is not swept in"
  exit 1
fi

if worktree_has_dirty; then
  if dirty_is_only_checkpoints; then
    if ! stash_checkpoint_dirty; then
      log "ERROR: failed to stash generated checkpoint dirt before merge"
      exit 1
    fi
  else
    log "ERROR: push rejected and worktree has non-checkpoint dirt; manual reconcile required"
    dirty_paths | sed 's/^/dirty: /' >>"$LOG"
    exit 1
  fi
fi

log "push rejected; fetching and merging $REMOTE/$BRANCH without rebase or force"
if ! env GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND="$SSH_COMMAND" git fetch "$REMOTE" "$BRANCH" >>"$LOG" 2>&1; then
  log "ERROR: fetch failed for $REMOTE/$BRANCH"
  exit 1
fi

if ! git merge --no-edit FETCH_HEAD >>"$LOG" 2>&1; then
  git merge --abort >>"$LOG" 2>&1 || true
  log "ERROR: merge failed; manual reconcile required"
  exit 1
fi

if git_push_head; then
  log "push OK after safe merge HEAD:$BRANCH"
  restore_stash || exit 1
  exit 0
fi

log "ERROR: push still failed after safe merge; manual reconcile required"
exit 1

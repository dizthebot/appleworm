#!/bin/sh
# Install a git post-commit hook that auto-relays new `main` commits to origin.
#
# The overseer / self-improvement agent commits to M2's local `main` via its own
# tool calls, but nothing pushed them, so commits sat unpushed and the self-audit
# "Git push health" WARN fired until a human/deploy relayed them (detection without
# remediation, and a real fork risk). Now that M2's github SSH uses the m2_github
# deploy key, this hook pushes each new main commit to origin in the background.
#
# Safe by construction: bounded in post-commit, shared relay-lock guarded
# (no concurrent pushes), fast-forward first, and skipped mid-rebase/merge so it never
# relays intermediate state. On a diverged origin it auto-reconciles NON-DESTRUCTIVELY via
# `git merge origin/main` (never rebase/force — those drop committed work; that ate Phase-1
# commits three times on 2026-07-16) then re-pushes; on a merge conflict it aborts and logs a
# MANUAL-reconcile alert. Idempotent: re-running overwrites the hook.
set -e
ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
HOOKS="$ROOT/.git/hooks"
mkdir -p "$HOOKS"
cat > "$HOOKS/post-commit" <<'HOOK'
#!/bin/sh
# APPLEWORM auto-relay: push new main commits to origin after each commit (best-effort).
gd=$(git rev-parse --git-dir 2>/dev/null) || exit 0
if [ -d "$gd/rebase-merge" ] || [ -d "$gd/rebase-apply" ] || [ -f "$gd/MERGE_HEAD" ]; then exit 0; fi
[ "$(git symbolic-ref --short HEAD 2>/dev/null)" = "main" ] || exit 0
top=$(git rev-parse --show-toplevel 2>/dev/null) || exit 0
relay_lock="${APPLEWORM_GIT_RELAY_LOCK:-/tmp/appleworm-git-relay.lock}"
(
  cd "$top" || exit 0
  relay_lock="${APPLEWORM_GIT_RELAY_LOCK:-/tmp/appleworm-git-relay.lock}"
  relay_lock_owner_file="owner.pid"
  relay_lock_stale_seconds=1800
  git_lock_held=0
  cleanup_git_relay_lock() {
    if [ "$git_lock_held" = 1 ]; then
      rm -f "$relay_lock/$relay_lock_owner_file" 2>/dev/null || true
      rmdir "$relay_lock" 2>/dev/null || true
    fi
  }
  clear_stale_git_relay_lock() {
    [ -d "$relay_lock" ] || return 1
    owner="$relay_lock/$relay_lock_owner_file"
    pid_value=""
    if [ -r "$owner" ]; then
      pid_value="$(cat "$owner" 2>/dev/null || true)"
      case "$pid_value" in
        ""|*[!0-9]*) ;;
        *)
          if kill -0 "$pid_value" 2>/dev/null; then
            return 1
          fi
          ;;
      esac
      rm -f "$owner" 2>/dev/null || return 1
      rmdir "$relay_lock" 2>/dev/null
      return $?
    fi
    mtime_value="$(stat -f %m "$relay_lock" 2>/dev/null || echo 0)"
    now_value="$(date +%s)"
    if [ $((now_value - mtime_value)) -lt "$relay_lock_stale_seconds" ]; then
      return 1
    fi
    rmdir "$relay_lock" 2>/dev/null
  }
  trap cleanup_git_relay_lock EXIT
  waited=0
  while ! mkdir "$relay_lock" 2>/dev/null; do
    if clear_stale_git_relay_lock; then
      echo "$(date -u +%FT%TZ) cleared stale shared git relay lock $relay_lock"
      continue
    fi
    if [ "$waited" -ge 300 ]; then
      echo "$(date -u +%FT%TZ) WARN: timed out waiting for shared git relay lock $relay_lock"
      exit 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  if ! printf "%s\n" "$$" > "$relay_lock/$relay_lock_owner_file"; then
    rmdir "$relay_lock" 2>/dev/null || true
    exit 1
  fi
  git_lock_held=1
  echo "$(date -u +%FT%TZ) auto-push start $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
worktree_dirty_for_merge() {
dirty="$(git status --porcelain --untracked-files=no | "$top/bin/appleworm-mem" runtime-dirty-filter 2>/dev/null)" || dirty="$(git status --porcelain --untracked-files=no)"
test -n "$dirty"
}
  if GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=15" git push origin HEAD:main; then
    exit 0
  fi
  if worktree_dirty_for_merge; then
    echo "$(date -u +%FT%TZ) push rejected; dirty worktree; leaving HEAD for manual reconcile"
    exit 1
  fi
  for attempt in 1 2 3; do
    echo "$(date -u +%FT%TZ) push rejected (diverged); auto-reconciling via merge (attempt $attempt/3, never rebase)"
    if GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=15" git fetch origin && git merge --no-edit origin/main && GIT_SSH_COMMAND="ssh -o BatchMode=yes -o ConnectTimeout=15" git push origin HEAD:main; then
      exit 0
    fi
    if worktree_dirty_for_merge; then
      echo "$(date -u +%FT%TZ) push rejected; dirty worktree; leaving HEAD for manual reconcile"
      exit 1
    fi
    sleep 2
  done
  git merge --abort 2>/dev/null
  echo "$(date -u +%FT%TZ) FORK CONFLICT: auto-merge origin/main failed; MANUAL reconcile needed (do NOT rebase)"
) >> "$top/logs/auto-push.log" 2>&1
exit 0
HOOK
chmod +x "$HOOKS/post-commit"
echo "installed auto-relay post-commit hook at $HOOKS/post-commit"

# Pre-commit exec-bit guard: a staged shell script that declares a `#!` shebang must be
# committed as mode 100755. Without this, new producers repeatedly landed as 100644 and any
# actor invoking them by path got exit 126 (self-audit `script-exec-bit` stayed WARN for days).
# The rule is derived per staged file from its own first line; files without a shebang are
# left alone. Repair, not reject: the guard flips the index mode so the commit proceeds.
if [ -e "$HOOKS/pre-commit" ] && ! grep -q "APPLEWORM exec-bit guard" "$HOOKS/pre-commit" 2>/dev/null; then
  echo "existing non-APPLEWORM pre-commit hook at $HOOKS/pre-commit; leaving it untouched" >&2
else
cat > "$HOOKS/pre-commit" <<'HOOK'
#!/bin/sh
# APPLEWORM exec-bit guard: stage shebang shell scripts as 100755 (installed by scripts/install-autopush-hook.sh).
git diff --cached --name-only --diff-filter=ACMR -- '*.sh' '*.zsh' '*.bash' |
while IFS= read -r f; do
  mode=$(git ls-files -s -- "$f" | awk '{print $1}')
  [ "$mode" = "100644" ] || continue
  first=$(git show ":$f" 2>/dev/null | head -c 2)
  [ "$first" = "#!" ] || continue
  git update-index --chmod=+x -- "$f" && chmod +x "$f" 2>/dev/null
  echo "pre-commit: staged $f as 100755 (declares a shebang)" >&2
done
exit 0
HOOK
chmod +x "$HOOKS/pre-commit"
echo "installed exec-bit pre-commit hook at $HOOKS/pre-commit"
fi

# Overseer pass trailer: every commit made inside an overseer pass (merges and amends included) gets
# `Appleworm-Pass-Id: <APPLEWORM_OVERSEER_PASS_ID>`, so runner/overseer-landing.mjs can tell overseer work from operator, relay and
# hunter commits by a typed trailer plus the injected overseer identity. Stamped here rather than asked of the model, which
# writes its own commit messages. Hooks live in the common git dir, so linked overseer worktrees are covered too.
if [ -e "$HOOKS/prepare-commit-msg" ] && ! grep -q "APPLEWORM overseer pass trailer" "$HOOKS/prepare-commit-msg" 2>/dev/null; then
  echo "existing non-APPLEWORM prepare-commit-msg hook at $HOOKS/prepare-commit-msg; leaving it untouched" >&2
else
cat > "$HOOKS/prepare-commit-msg" <<'HOOK'
#!/bin/sh
# APPLEWORM overseer pass trailer (installed by scripts/install-autopush-hook.sh).
[ -n "${APPLEWORM_OVERSEER_PASS_ID:-}" ] || exit 0
git interpret-trailers --in-place --if-exists doNothing --trailer "Appleworm-Pass-Id: ${APPLEWORM_OVERSEER_PASS_ID}" "$1" 2>/dev/null
exit 0
HOOK
chmod +x "$HOOKS/prepare-commit-msg"
echo "installed overseer pass-trailer prepare-commit-msg hook at $HOOKS/prepare-commit-msg"
fi

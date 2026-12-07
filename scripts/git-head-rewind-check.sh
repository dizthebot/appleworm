#!/bin/sh
# Refuse a deploy that would REWIND the runtime host's git HEAD.
#
# Observed failure this guard exists to prevent (2026-07-31): `deploy-m2.sh` ran
# `git reset --mixed "$HEAD_HASH"` on the M2 unconditionally. When the deploying
# checkout's HEAD was BEHIND the M2's own autonomous commits, that reset moved
# the runtime HEAD backward and orphaned every verified overseer/hunter commit
# made since — then left the file contents as unstaged modifications, which the
# hunter blast-radius guard promptly reverted. Two verified overseer fixes
# (`recurring-errors: dedup by typed failure_subtype` 484641a8/3517fb3d and
# `runner/overseer-source-lease.mjs` 6b8b088b/845a9266) were destroyed this way
# and silently re-attempted for cycles, which is why the same intervention kept
# being re-proposed and never landed.
#
# Contract: exit 0 when resetting <repo> to <deploy_head> is a fast-forward (or
# a no-op); exit 4 and print the commits that would be orphaned otherwise.
# Unknown/unusable state exits 0 so this never becomes a new deploy blocker.
#
# Usage: git-head-rewind-check.sh <repo_root> <deploy_head_sha>
# Designed to be run locally in a test, or streamed over ssh:
#   ssh host /bin/sh -s -- "$REMOTE_ROOT" "$HEAD_HASH" < scripts/git-head-rewind-check.sh
set -u

ROOT="${1:-}"
DEPLOY_HEAD="${2:-}"

[ -n "$ROOT" ] || exit 0
[ -n "$DEPLOY_HEAD" ] || exit 0
cd "$ROOT" 2>/dev/null || exit 0
git rev-parse --git-dir >/dev/null 2>&1 || exit 0

remote_head="$(git rev-parse HEAD 2>/dev/null || true)"
[ -n "$remote_head" ] || exit 0

# The deploy commit must already be present locally (deploy-m2.sh pushes it to
# refs/appleworm-deploy/<short> first). If it is not, we cannot judge containment and
# must not guess.
git cat-file -e "${DEPLOY_HEAD}^{commit}" 2>/dev/null || exit 0

# Fast-forward (or identical): the deploy head already contains everything the
# runtime host has. Safe to reset.
if git merge-base --is-ancestor "$remote_head" "$DEPLOY_HEAD" 2>/dev/null; then
  exit 0
fi

printf 'runtime_head=%s\n' "$remote_head"
printf 'deploy_head=%s\n' "$DEPLOY_HEAD"
printf 'orphaned_commits:\n'
git --no-pager log --oneline "${DEPLOY_HEAD}..${remote_head}" 2>/dev/null | head -40
exit 4

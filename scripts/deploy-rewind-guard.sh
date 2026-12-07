#!/bin/sh
# Refuse a deploy that would move a runtime checkout's HEAD to a commit that does
# not contain the current runtime HEAD. Runtime hosts commit autonomously (lab
# registrations, overseer fixes); `git update-ref HEAD <deploy>` from a stale
# operator checkout silently dropped 8 such commits on 2026-10-09 (08:02 deploy of
# 72d87a30 lost 1d95fb1e..c1e2acd4, re-reddening doctor Tart VM health).
#
# Usage: deploy-rewind-guard.sh <runtime-root> <target-commit>
# Runs on the runtime host (deploy-m2.sh pipes it over ssh stdin) AFTER the target
# commit object has been relayed there, and BEFORE any file sync.
# Exit 0: target contains runtime HEAD (fast-forward / no-op / fresh repo).
# Exit 3: REWIND_REFUSED; the dropped commits are printed. Merge origin/main into
#         the deploying checkout and redeploy. APPLEWORM_DEPLOY_ALLOW_REWIND=1 overrides.
# Exit 4: target commit object missing on the runtime host.
set -eu
root="$1"
target="$2"
cd "$root"
current="$(git rev-parse --verify -q HEAD 2>/dev/null || true)"
[ -n "$current" ] || exit 0
if ! git cat-file -e "${target}^{commit}" 2>/dev/null; then
  echo "deploy-m2: REWIND_GUARD_TARGET_MISSING — $target not present on runtime host" >&2
  exit 4
fi
if git merge-base --is-ancestor "$current" "$target"; then
  exit 0
fi
dropped="$(git rev-list --count "$target..$current")"
if [ "${APPLEWORM_DEPLOY_ALLOW_REWIND:-0}" = "1" ]; then
  echo "deploy-m2: WARN APPLEWORM_DEPLOY_ALLOW_REWIND=1; dropping $dropped runtime commit(s) not in $target" >&2
  exit 0
fi
echo "deploy-m2: REWIND_REFUSED — runtime HEAD $current has $dropped commit(s) not contained in deploy target $target:" >&2
git log --oneline -n 20 "$target..$current" >&2
echo "deploy-m2: merge origin/main (runtime commits are relayed there) into the deploying checkout and redeploy; APPLEWORM_DEPLOY_ALLOW_REWIND=1 overrides" >&2
exit 3

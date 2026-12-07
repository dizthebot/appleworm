#!/bin/sh
# Merge autonomous runtime commits into the deploying checkout after deploy-rewind-guard.sh refuses.
# The M2 overseer commits on its own (overseer passes with Appleworm-Pass-Id trailers, relay data commits), usually inside
# the 15-25 min hunter drain an operator deploy waits through, so drained deploys died at REWIND_REFUSED and the
# drained window was thrown away (2026-10-17: 1f51a8a8 and 7403c9a7 each sank a deploy). This automates the guard's
# documented remediation: fetch runtime main and merge it. Never rebase (operator commits are not rewritten), never
# force. A dirty checkout, fetch failure or merge conflict refuses exactly as the guard did.
#
# Usage: deploy-reconcile-runtime.sh <runtime-git-url> [<ssh-command>]   (run inside the deploying checkout)
# Exit 0: merged or already contained; prints RECONCILED_HEAD=<sha> on stdout.
# Exit 3: refused (APPLEWORM_DEPLOY_AUTO_RECONCILE=0, tracked changes, fetch failure, merge conflict).
set -eu
url="$1"
ssh_cmd="${2:-ssh}"
if [ "${APPLEWORM_DEPLOY_AUTO_RECONCILE:-1}" = "0" ]; then
  echo "deploy-m2: RECONCILE_DISABLED (APPLEWORM_DEPLOY_AUTO_RECONCILE=0)" >&2
  exit 3
fi
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "deploy-m2: RECONCILE_REFUSED — deploying checkout has tracked changes; commit them first" >&2
  exit 3
fi
if ! git -c core.sshCommand="$ssh_cmd" fetch -q "$url" main; then
  echo "deploy-m2: RECONCILE_REFUSED — could not fetch runtime main from $url" >&2
  exit 3
fi
runtime="$(git rev-parse FETCH_HEAD)"
if git merge-base --is-ancestor "$runtime" HEAD; then
  echo "RECONCILED_HEAD=$(git rev-parse HEAD)"
  exit 0
fi
short="$(git rev-parse --short=12 "$runtime")"
if ! git merge -q --no-edit -m "Merge runtime main $short into deploy (runtime committed during the drain)" "$runtime" >&2; then
  git merge --abort >/dev/null 2>&1 || true
  echo "deploy-m2: RECONCILE_CONFLICT — runtime commits since the last fetch conflict with this deploy; merge by hand" >&2
  exit 3
fi
echo "deploy-m2: RECONCILED deploying checkout onto runtime HEAD $short" >&2
echo "RECONCILED_HEAD=$(git rev-parse HEAD)"

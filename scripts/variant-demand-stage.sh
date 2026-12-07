#!/bin/bash
# Thin launcher kept for existing autostage/job wiring. Policy lives in Go so
# admission, negative caching, source classification, and status output share the
# same typed APPLEWORM control plane as the overseer.
set -u

export PATH="$HOME/.local/bin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"
cd "$(dirname "$0")/.." || exit 1
ROOT="$(pwd)"

# Shared readiness predicate (exec-usability, not bare -x): a poisoned vnode passes -x
# yet the exec SIGKILLs, so a bare -x gate would exec a dead binary.
. "$ROOT/scripts/appleworm-mem-bin-lib.sh"
if ! appleworm_mem_bin_ready "$ROOT/bin/appleworm-mem"; then
  echo "variant-demand-stage: missing/unusable $ROOT/bin/appleworm-mem" >&2
  exit 1
fi

exec "$ROOT/bin/appleworm-mem" variant-demand-stage "$@"

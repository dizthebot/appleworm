#!/bin/zsh -l
# Deploy APPLEWORM launchd artifacts when a remote is configured, then verify health.
#
# Usage:
#   scripts/deploy-verify.sh /path/to/root
#   scripts/deploy-verify.sh /path/to/root user@host
#
# If APPLEWORM_DEPLOY_REMOTE_ROOT is set, it is used as the remote checkout root
# for the post-deploy strict health check. Otherwise the local root is reused.

set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LOCAL_ROOT="${1:-${APPLEWORM_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}}"
REMOTE="${2:-${APPLEWORM_DEPLOY_REMOTE:-}}"
REMOTE_ROOT="${APPLEWORM_DEPLOY_REMOTE_ROOT:-$LOCAL_ROOT}"

show_summary() {
  local root="$1"

  python3 "$root/scripts/print-self-audit-summary.py" "$root" 12 2>/dev/null || true
}

run_local_health() {
  local root="$1"

  (
    set +e
    APPLEWORM_ROOT="$root" "$root/scripts/self_audit.py" --strict
    rc=$?
    show_summary "$root"
    exit "$rc"
  )
}

run_remote_health() {
  local remote="$1"
  local remote_root="$2"

  ssh "$remote" /bin/zsh -s -- "$remote_root" <<'EOF'
set -euo pipefail
cd "$1"
set +e
APPLEWORM_ROOT="$1" "$1/scripts/self_audit.py" --strict
rc=$?
  python3 scripts/print-self-audit-summary.py "$1" 12 2>/dev/null || true
  exit "$rc"
EOF
}

if [[ -n "$REMOTE" ]]; then
  "$SCRIPT_DIR/deploy-launchd.sh" "$LOCAL_ROOT" "$REMOTE"
  run_remote_health "$REMOTE" "$REMOTE_ROOT"
else
  run_local_health "$LOCAL_ROOT"
fi

#!/bin/bash
# Guarded one-package sync for ignored submissions/ runtime state.
set -euo pipefail

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

REMOTE="${APPLEWORM_PACKAGE_SYNC_REMOTE:-${APPLEWORM_DEPLOY_REMOTE:-m2-appleworm}}"
REMOTE_ROOT="${APPLEWORM_PACKAGE_SYNC_REMOTE_ROOT:-${APPLEWORM_DEPLOY_REMOTE_ROOT:-}}"
if [ -z "$REMOTE_ROOT" ]; then
  echo "sync-submission-package: set APPLEWORM_PACKAGE_SYNC_REMOTE_ROOT (or APPLEWORM_DEPLOY_REMOTE_ROOT) to the runtime checkout path on the remote" >&2
  exit 2
fi
EXECUTE=0

. "$ROOT/scripts/appleworm-mem-bin-lib.sh"

usage() {
  cat >&2 <<'EOF'
usage: scripts/sync-submission-package.sh [--execute] submissions/<package-dir>

Dry-runs by default. With --execute, backs up the remote package under
work/package-sync-backups/<timestamp>/ before syncing the selected package.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --execute)
      EXECUTE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --*)
      echo "sync-submission-package: unknown option $1" >&2
      usage
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

if [[ $# -ne 1 ]]; then
  usage
  exit 2
fi

PKG="${1%/}"
case "$PKG" in
  submissions/*) ;;
  *)
    echo "sync-submission-package: package must be under submissions/: $PKG" >&2
    exit 2
    ;;
esac

if [[ "$PKG" == *"/../"* || "$PKG" == "../"* || "$PKG" == *"/.." || "$PKG" == submissions/quarantine/* ]]; then
  echo "sync-submission-package: refusing unsafe or quarantined package path: $PKG" >&2
  exit 2
fi

BASE="$(basename "$PKG")"
if [[ ! "$BASE" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "sync-submission-package: unsafe package basename: $BASE" >&2
  exit 2
fi

LOCAL_DIR="$ROOT/$PKG"
if [[ ! -d "$LOCAL_DIR" ]]; then
  echo "sync-submission-package: local package missing: $PKG" >&2
  exit 1
fi
if [[ ! -f "$LOCAL_DIR/apple/REPORT.md" ]]; then
  echo "sync-submission-package: local package missing apple/REPORT.md: $PKG" >&2
  exit 1
fi

run_mem() {
  # Shared readiness predicate (exec-usability, not bare -x): a poisoned vnode or a
  # 0-byte binary satisfies -x but the exec dies, so a bare -x guard would exec a dead
  # binary instead of falling back to `go run`.
  if appleworm_mem_bin_ready "$ROOT/bin/appleworm-mem"; then
    "$ROOT/bin/appleworm-mem" "$@"
  else
    go run ./cmd/appleworm-mem "$@"
  fi
}

echo "sync-submission-package: local package-lint $PKG"
run_mem package-lint -dir "$PKG"

remote_status="$(ssh "$REMOTE" "cd '$REMOTE_ROOT' && git status --short --untracked-files=all")"
if [[ -n "$remote_status" ]]; then
  echo "sync-submission-package: remote source dirty; refusing package sync until inspected" >&2
  printf '%s\n' "$remote_status" >&2
  exit 1
fi

echo "sync-submission-package: rsync preview $PKG -> $REMOTE:$REMOTE_ROOT/$PKG"
rsync -navi --delete --exclude='.appleworm-legacy-payload/' "$LOCAL_DIR/" "$REMOTE:$REMOTE_ROOT/$PKG/"

if [[ "$EXECUTE" != "1" ]]; then
  echo "sync-submission-package: dry run only; pass --execute to apply"
  exit 0
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_REL="work/package-sync-backups/$STAMP"
BACKUP_TGZ="$BACKUP_REL/$BASE.tar.gz"

echo "sync-submission-package: backing up remote package to $BACKUP_TGZ"
ssh "$REMOTE" "cd '$REMOTE_ROOT' && mkdir -p '$BACKUP_REL' && if [ -d '$PKG' ]; then tar -czf '$BACKUP_TGZ' -C submissions '$BASE'; fi"

echo "sync-submission-package: applying rsync"
rsync -ai --delete --exclude='.appleworm-legacy-payload/' "$LOCAL_DIR/" "$REMOTE:$REMOTE_ROOT/$PKG/"

echo "sync-submission-package: remote package-lint $PKG"
if ! ssh "$REMOTE" "cd '$REMOTE_ROOT' && ./bin/appleworm-mem package-lint -dir '$PKG'"; then
  echo "sync-submission-package: remote package-lint failed; restoring backup $BACKUP_TGZ" >&2
  ssh "$REMOTE" "cd '$REMOTE_ROOT' && mv '$PKG' '$PKG.failed-sync-$STAMP' && tar -xzf '$BACKUP_TGZ' -C submissions"
  exit 1
fi

echo "sync-submission-package: complete $PKG backup=$BACKUP_TGZ"

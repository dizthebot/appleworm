#!/bin/zsh
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/venv/bin"
print '#!/bin/zsh\necho "nohup: cannot detach from console" >&2\nexit 1' > "$TMP/bin/nohup"
print '#!/bin/zsh\n[[ -f "$APPLEWORM_MLX_TEST_MARKER" ]]' > "$TMP/bin/curl"
print '#!/bin/zsh\ntouch "$APPLEWORM_MLX_TEST_MARKER"\nsleep 1' > "$TMP/venv/bin/python"
chmod +x "$TMP/bin/nohup" "$TMP/bin/curl" "$TMP/venv/bin/python"
PATH="$TMP/bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_TEST_MARKER="$TMP/started" \
APPLEWORM_MLX_FORCE_START=1 APPLEWORM_MLX_START_WAIT_ITERS=5 APPLEWORM_LOCAL_LLM_PORT=18899 zsh "$ROOT/scripts/mlx-server.sh" ensure >"$TMP/out" 2>"$TMP/err"
grep -q 'mlx-server: up on :18899' "$TMP/out"
test -f "$TMP/started"
PATH="$TMP/bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_LOCAL_LLM_PORT=18899 \
  zsh "$ROOT/scripts/mlx-server.sh" stop >"$TMP/stop" 2>"$TMP/stoperr" || true

# Opposite edge: a working nohup path remains the preferred launcher.
print '#!/bin/zsh\nexec "$@"' > "$TMP/bin/nohup"
chmod +x "$TMP/bin/nohup"
rm -f "$TMP/started"
PATH="$TMP/bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_TEST_MARKER="$TMP/started" \
APPLEWORM_MLX_FORCE_START=1 APPLEWORM_MLX_START_WAIT_ITERS=5 APPLEWORM_LOCAL_LLM_PORT=18900 zsh "$ROOT/scripts/mlx-server.sh" ensure >"$TMP/out2" 2>"$TMP/err2"
grep -q 'mlx-server: up on :18900' "$TMP/out2"
test -f "$TMP/started"
PATH="$TMP/bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_LOCAL_LLM_PORT=18900 \
  zsh "$ROOT/scripts/mlx-server.sh" stop >"$TMP/stop2" 2>"$TMP/stoperr2" || true

# Status must parse the resident Python server, not the awk matcher used inside
# actual_model(). The old pattern matched its own awk command first and rendered
# `up model=` blank in status-digest even while the server was healthy.
mkdir -p "$TMP/status-bin"
print '#!/bin/zsh
[[ "$1" == "-axo" && "$2" == "args=" ]] || exit 0
print "awk -v pat=mlx_lm.server .*--port 19001"
print "/opt/homebrew/bin/python -m mlx_lm server --model mlx-community/Qwen2.5-14B-Instruct-4bit --port 19001"
' > "$TMP/status-bin/ps"
print '#!/bin/zsh
exit 0
' > "$TMP/status-bin/curl"
chmod +x "$TMP/status-bin/ps" "$TMP/status-bin/curl"
PATH="$TMP/status-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" APPLEWORM_LOCAL_LLM_PORT=19001 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/status" 2>"$TMP/statuserr"
grep -q 'up model=mlx-community/Qwen2.5-14B-Instruct-4bit profile=fast port=19001 paused=0' "$TMP/status"

# A variant-refresh pause is owned by its recorded PID and lock. Once both are
# gone, the server must recover instead of waiting forever on an orphan marker.
mkdir -p "$TMP/pause-bin"
print '#!/bin/zsh
exit 1
' > "$TMP/pause-bin/curl"
print '#!/bin/zsh
exec /bin/ps "$@"
' > "$TMP/pause-bin/ps"
chmod +x "$TMP/pause-bin/curl" "$TMP/pause-bin/ps"
print 'variant-refresh 2026-10-27T06:09:35Z pid=999999' > "$TMP/pause"
PATH="$TMP/pause-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/dead-owner-status" 2>"$TMP/dead-owner-err"
grep -q 'paused=0' "$TMP/dead-owner-status"
test ! -f "$TMP/pause"

# Opposite edges: a live owner, active refresh lock, or opaque/manual pause
# remains authoritative and must never be auto-cleared.
print "variant-refresh 2026-11-22T00:00:00Z pid=$$" > "$TMP/pause"
PATH="$TMP/pause-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/live-owner-status"
grep -q 'paused=1' "$TMP/live-owner-status"
test -f "$TMP/pause"

print 'variant-refresh 2026-10-27T06:09:35Z pid=999999' > "$TMP/pause"
PATH="$TMP/pause-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_MLX_FORCE_START=1 APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/force-status"
grep -q 'paused=0' "$TMP/force-status"
test -f "$TMP/pause"

print 'variant-refresh 2026-10-27T06:09:35Z pid=999999' > "$TMP/pause"
mkdir "$TMP/refresh.lock"
PATH="$TMP/pause-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/active-lock-status"
grep -q 'paused=1' "$TMP/active-lock-status"
test -f "$TMP/pause"
rmdir "$TMP/refresh.lock"

# Orphan cleanup and refresh startup share one atomic pause guard. While a
# refresh owns that guard, status must leave even a dead-owner marker intact.
print 'variant-refresh 2026-10-27T06:09:35Z pid=999999' > "$TMP/pause"
/usr/bin/shlock -f "$TMP/pause.guard" -p "$$"
PATH="$TMP/pause-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_MLX_PAUSE_LOCK_FILE="$TMP/pause.guard" APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/guarded-status"
grep -q 'paused=1' "$TMP/guarded-status"
test -f "$TMP/pause"
rm -f "$TMP/pause.guard"

# Failed process inspection is unknown, not evidence that the recorded owner is
# dead. The marker must remain until ps positively reports absence or zombie.
mkdir -p "$TMP/unknown-bin"
print '#!/bin/zsh
exit 2
' > "$TMP/unknown-bin/ps"
print '#!/bin/zsh
exit 1
' > "$TMP/unknown-bin/curl"
chmod +x "$TMP/unknown-bin/ps" "$TMP/unknown-bin/curl"
print 'variant-refresh 2026-10-27T06:09:35Z pid=999999' > "$TMP/pause"
PATH="$TMP/unknown-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_MLX_PAUSE_LOCK_FILE="$TMP/pause.guard" APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/unknown-owner-status"
grep -q 'paused=1' "$TMP/unknown-owner-status"
test -f "$TMP/pause"

# A ps implementation can return status 1 because inspection itself failed.
# The independent existence probe must keep a live owner indeterminate instead
# of clearing its pause marker.
mkdir -p "$TMP/ps-one-bin"
print '#!/bin/zsh
exit 1
' > "$TMP/ps-one-bin/ps"
print '#!/bin/zsh
exit 1
' > "$TMP/ps-one-bin/curl"
chmod +x "$TMP/ps-one-bin/ps" "$TMP/ps-one-bin/curl"
print "variant-refresh 2026-11-22T00:00:00Z pid=$$" > "$TMP/pause"
PATH="$TMP/ps-one-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_MLX_PAUSE_LOCK_FILE="$TMP/pause.guard" APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/ps-one-owner-status"
grep -q 'paused=1' "$TMP/ps-one-owner-status"
test -f "$TMP/pause"

# Hermetic EPERM edge: the exact existence probe reports indeterminate even
# though both ps and shell-style kill -0 would be nonzero. Cleanup must preserve
# the marker rather than treating permission denial as absence.
print '#!/bin/zsh
print unknown
' > "$TMP/ps-one-bin/pid-probe"
chmod +x "$TMP/ps-one-bin/pid-probe"
print 'variant-refresh 2026-11-22T00:00:00Z pid=424242' > "$TMP/pause"
PATH="$TMP/ps-one-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_PID_PROBE_BIN="$TMP/ps-one-bin/pid-probe" APPLEWORM_MLX_PAUSE_LOCK_FILE="$TMP/pause.guard" \
  APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/permission-owner-status"
grep -q 'paused=1' "$TMP/permission-owner-status"
test -f "$TMP/pause"

grep -q 'mlx-pause-lock-lib.sh' "$ROOT/scripts/variant-refresh.sh"
grep -q 'appleworm_mlx_variant_pause_claim' "$ROOT/scripts/variant-refresh.sh"

print 'operator maintenance' > "$TMP/pause"
PATH="$TMP/pause-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  zsh "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/manual-pause-status"
grep -q 'paused=1' "$TMP/manual-pause-status"
test -f "$TMP/pause"

# Production status collectors invoke this control script explicitly through
# bash. Keep the startup path parseable there as well as under its zsh shebang.
PATH="$TMP/pause-bin:/usr/bin:/bin" APPLEWORM_MLX_VENV="$TMP/venv" APPLEWORM_MLX_PAUSE_FILE="$TMP/pause" \
  APPLEWORM_VARIANT_REFRESH_LOCK_DIR="$TMP/refresh.lock" APPLEWORM_LOCAL_LLM_PORT=19002 \
  bash "$ROOT/scripts/mlx-server.sh" status-detail >"$TMP/bash-status" 2>"$TMP/bash-status-err"
grep -q 'paused=1' "$TMP/bash-status"
test ! -s "$TMP/bash-status-err"
echo 'mlx-server managed-console fallback: PASS'

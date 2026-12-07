#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

. "$ROOT/scripts/mlx-pause-lock-lib.sh"

mkdir -p "$TMP/bin"
cat > "$TMP/bin/ps" <<'SH'
#!/bin/sh
case "${APPLEWORM_TEST_PS_MODE:-}" in
  live)
    printf 'S\n'
    exit 0
    ;;
  unknown)
    exit 2
    ;;
  fail-one)
    exit 1
    ;;
  *)
    exec /bin/ps "$@"
    ;;
esac
SH
chmod +x "$TMP/bin/ps"
cat > "$TMP/bin/pid-probe" <<'SH'
#!/bin/sh
case "${APPLEWORM_TEST_PID_PROBE_MODE:-}" in
  exists)
    printf 'exists\n'
    ;;
  absent)
    printf 'absent\n'
    ;;
  permission-denied|*)
    printf 'unknown\n'
    ;;
esac
SH
chmod +x "$TMP/bin/pid-probe"

PAUSE="$TMP/APPLEWORM_MLX_PAUSED"
GUARD="$TMP/APPLEWORM_MLX_PAUSED.lock"
NEW_MARKER="variant-refresh 2026-11-22T12:00:00Z pid=$$"

claim_expect_preserved() {
  local name="$1" old_marker="$2" expected_result="$3"
  printf '%s\n' "$old_marker" > "$PAUSE"
  if appleworm_mlx_variant_pause_claim "$PAUSE" "$GUARD" "$NEW_MARKER" 0; then
    echo "FAIL: $name unexpectedly claimed the existing marker" >&2
    exit 1
  fi
  test "$(cat "$PAUSE")" = "$old_marker"
  test "${APPLEWORM_MLX_PAUSE_CLAIM_RESULT:-}" = "$expected_result"
  test ! -e "$GUARD"
}

# A refresh that can positively see the recorded owner must preserve it.
APPLEWORM_PS_BIN="$TMP/bin/ps" APPLEWORM_TEST_PS_MODE=live
export APPLEWORM_PS_BIN APPLEWORM_TEST_PS_MODE
claim_expect_preserved \
  live-owner \
  "variant-refresh 2026-11-22T11:00:00Z pid=424242" \
  preserved-live-owner

# An inspection error leaves ownership indeterminate and must preserve it.
APPLEWORM_TEST_PS_MODE=unknown
export APPLEWORM_TEST_PS_MODE
claim_expect_preserved \
  unknown-owner \
  "variant-refresh 2026-11-22T11:00:00Z pid=424242" \
  preserved-unknown-owner

# ps(1) status 1 by itself is not verified absence. A live PID independently
# observable through kill -0 must remain indeterminate and retain its marker.
APPLEWORM_TEST_PS_MODE=fail-one
APPLEWORM_PID_PROBE_BIN="$TMP/bin/pid-probe"
APPLEWORM_TEST_PID_PROBE_MODE=exists
export APPLEWORM_TEST_PS_MODE APPLEWORM_PID_PROBE_BIN APPLEWORM_TEST_PID_PROBE_MODE
claim_expect_preserved \
  ps-one-live-owner \
  "variant-refresh 2026-11-22T11:00:00Z pid=$$" \
  preserved-unknown-owner

# A failed kill(2) probe can mean EPERM rather than ESRCH. Model that errno
# result hermetically: permission denial must preserve the marker as unknown.
APPLEWORM_TEST_PID_PROBE_MODE=permission-denied
export APPLEWORM_TEST_PID_PROBE_MODE
claim_expect_preserved \
  permission-denied-owner \
  "variant-refresh 2026-11-22T11:00:00Z pid=424242" \
  preserved-unknown-owner

# Only a negative ps result plus an independent failed existence probe permits
# takeover. Use a PID outside the platform's process-id range.
APPLEWORM_TEST_PID_PROBE_MODE=absent
export APPLEWORM_TEST_PID_PROBE_MODE
printf 'variant-refresh 2026-11-22T11:00:00Z pid=99999999\n' > "$PAUSE"
if ! appleworm_mlx_variant_pause_claim "$PAUSE" "$GUARD" "$NEW_MARKER" 0; then
  echo "FAIL: verified-dead owner was not taken over (${APPLEWORM_MLX_PAUSE_CLAIM_RESULT:-unset})" >&2
  exit 1
fi
test "$(cat "$PAUSE")" = "$NEW_MARKER"
test "$APPLEWORM_MLX_PAUSE_CLAIM_RESULT" = claimed-dead-owner
test ! -e "$GUARD"

# Opaque/operator markers stay authoritative.
claim_expect_preserved \
  foreign-owner \
  'operator maintenance' \
  preserved-foreign

# Exercise the real variant-refresh startup path too. It must no-op before
# parsing targets or touching MLX when an earlier refresh owner is live or
# indeterminate.
FIXTURE="$TMP/fixture"
mkdir -p "$FIXTURE/scripts" "$FIXTURE/data/intel" "$FIXTURE/bin"
cp "$ROOT/scripts/variant-refresh.sh" "$FIXTURE/scripts/"
cp "$ROOT/scripts/dyld-cache-lib.sh" "$FIXTURE/scripts/"
cp "$ROOT/scripts/mlx-pause-lock-lib.sh" "$FIXTURE/scripts/"
printf '{}\n' > "$FIXTURE/data/intel/macos_variant_targets.json"
cat > "$FIXTURE/bin/df" <<'SH'
#!/bin/sh
printf 'Filesystem 1G-blocks Used Available Capacity Mounted on\n'
printf '/dev/test 1000 100 900 10%% /System/Volumes/Data\n'
SH
cat > "$FIXTURE/bin/sysctl" <<'SH'
#!/bin/sh
printf 'Mac14,5\n'
SH
chmod +x "$FIXTURE/bin/df" "$FIXTURE/bin/sysctl"

variant_startup_expect_preserved() {
  local mode="$1" owner="$2" expected_result="$3" probe_mode="${4:-exists}"
  local marker output
  marker="variant-refresh 2026-11-22T11:00:00Z pid=$owner"
  output="$TMP/variant-startup-$mode.out"
  printf '%s\n' "$marker" > "$FIXTURE/data/APPLEWORM_MLX_PAUSED"
  APPLEWORM_PS_BIN="$TMP/bin/ps" APPLEWORM_TEST_PS_MODE="$mode" \
    APPLEWORM_PID_PROBE_BIN="$TMP/bin/pid-probe" APPLEWORM_TEST_PID_PROBE_MODE="$probe_mode" \
    PATH="$FIXTURE/bin:/usr/bin:/bin" \
    APPLEWORM_MLX_PAUSE_FILE="$FIXTURE/data/APPLEWORM_MLX_PAUSED" \
    APPLEWORM_MLX_PAUSE_LOCK_FILE="$FIXTURE/data/APPLEWORM_MLX_PAUSED.lock" \
    bash "$FIXTURE/scripts/variant-refresh.sh" --platform macos > "$output" 2>&1
  test "$(cat "$FIXTURE/data/APPLEWORM_MLX_PAUSED")" = "$marker"
  grep -q "another variant-refresh owns or may own .* ($expected_result); no-op" "$output"
  test ! -e "$FIXTURE/data/APPLEWORM_MLX_PAUSED.lock"
  test ! -d "$FIXTURE/work/variant-refresh.lock"
}

variant_startup_expect_preserved live 424242 preserved-live-owner
variant_startup_expect_preserved unknown 424242 preserved-unknown-owner
variant_startup_expect_preserved fail-one $$ preserved-unknown-owner
variant_startup_expect_preserved fail-one 424242 preserved-unknown-owner permission-denied

echo 'mlx pause ownership tests: PASS'

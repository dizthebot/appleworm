#!/bin/sh
# Shared atomic guard for APPLEWORM_MLX_PAUSED ownership changes. macOS shlock
# creates the lock atomically and reclaims it only after its recorded PID dies.

appleworm_mlx_pause_lock_acquire() {
  local lock_file wait_seconds shlock_bin started now
  lock_file="$1"
  wait_seconds="${2:-0}"
  shlock_bin="${APPLEWORM_SHLOCK_BIN:-/usr/bin/shlock}"
  [ -x "$shlock_bin" ] || return 2
  mkdir -p "$(dirname "$lock_file")" || return 2
  started="$(date +%s)"
  while ! "$shlock_bin" -f "$lock_file" -p "$$" >/dev/null 2>&1; do
    now="$(date +%s)"
    [ $((now - started)) -lt "$wait_seconds" ] || return 1
    sleep 1
  done
  APPLEWORM_MLX_PAUSE_LOCK_HELD="$lock_file"
  return 0
}

appleworm_mlx_pause_lock_release() {
  local lock_file owner
  lock_file="$1"
  [ "${APPLEWORM_MLX_PAUSE_LOCK_HELD:-}" = "$lock_file" ] || return 0
  owner="$(tr -cd '0-9' < "$lock_file" 2>/dev/null || true)"
  if [ "$owner" = "$$" ]; then
    rm -f "$lock_file"
  fi
  APPLEWORM_MLX_PAUSE_LOCK_HELD=""
}

# Print exists, absent, or unknown using exact kill(2) errno semantics. Shell
# kill -0 collapses ESRCH and EPERM into the same nonzero status, so it cannot
# prove absence. Python is already a control-plane dependency; if it is missing
# or the probe itself fails, preserve ownership as unknown.
appleworm_pid_existence_state() {
  local pid probe_bin python_bin result rc
  pid="$1"
  probe_bin="${APPLEWORM_PID_PROBE_BIN:-}"
  if [ -n "$probe_bin" ]; then
    result="$("$probe_bin" "$pid" 2>/dev/null)" && rc=0 || rc=$?
    if [ "$rc" -eq 0 ]; then
      case "$result" in
        exists|absent|unknown) echo "$result" ;;
        *) echo unknown ;;
      esac
    else
      echo unknown
    fi
    return 0
  fi

  python_bin="${APPLEWORM_PYTHON_BIN:-python3}"
  if ! command -v "$python_bin" >/dev/null 2>&1; then
    echo unknown
    return 0
  fi
  result="$("$python_bin" - "$pid" 2>/dev/null <<'PY'
import errno
import os
import sys

try:
    os.kill(int(sys.argv[1]), 0)
except ProcessLookupError:
    print("absent")
except PermissionError:
    print("unknown")
except OSError as exc:
    print("absent" if exc.errno == errno.ESRCH else "unknown")
else:
    print("exists")
PY
  )" && rc=0 || rc=$?
  if [ "$rc" -eq 0 ]; then
    case "$result" in
      exists|absent|unknown) echo "$result" ;;
      *) echo unknown ;;
    esac
  else
    echo unknown
  fi
}

# Print alive, dead, or unknown for a PID. ps status 1 is not sufficient proof
# of absence: an implementation can use it for an inspection failure too. Only
# an independent probe that positively reports ESRCH permits a dead result.
appleworm_process_state() {
  local pid ps_bin raw stat rc existence
  pid="$1"
  case "$pid" in
    ''|*[!0-9]*)
      echo unknown
      return 0
      ;;
  esac
  ps_bin="${APPLEWORM_PS_BIN:-ps}"
  raw="$("$ps_bin" -p "$pid" -o stat= 2>/dev/null)" && rc=0 || rc=$?
  stat="$(printf '%s\n' "$raw" | awk '{print $1; exit}')"
  if [ "$rc" -eq 0 ]; then
    if [ -z "$stat" ]; then
      echo unknown
    else
      case "$stat" in
        Z*) echo dead ;;
        *) echo alive ;;
      esac
    fi
  elif [ "$rc" -eq 1 ]; then
    existence="$(appleworm_pid_existence_state "$pid")"
    [ "$existence" = "absent" ] && echo dead || echo unknown
  else
    echo unknown
  fi
}

# Atomically claim a variant-refresh pause marker. A pre-existing refresh marker
# is replaceable only when its recorded owner is verified dead while the shared
# pause guard is held. The result string lets callers distinguish an operator
# pause from another live/indeterminate refresh owner.
appleworm_mlx_variant_pause_claim() {
  local pause_file lock_file new_marker wait_seconds existing owner_pid owner_state rc
  pause_file="$1"
  lock_file="$2"
  new_marker="$3"
  wait_seconds="${4:-0}"
  APPLEWORM_MLX_PAUSE_CLAIM_RESULT="guard-error"
  appleworm_mlx_pause_lock_acquire "$lock_file" "$wait_seconds" || return 2

  if [ ! -f "$pause_file" ]; then
    if printf '%s\n' "$new_marker" > "$pause_file"; then
      APPLEWORM_MLX_PAUSE_CLAIM_RESULT="claimed-new"
      rc=0
    else
      APPLEWORM_MLX_PAUSE_CLAIM_RESULT="write-error"
      rc=2
    fi
  else
    existing="$(cat "$pause_file" 2>/dev/null || true)"
    case "$existing" in
      'variant-refresh '*)
        owner_pid="$(printf '%s\n' "$existing" | awk '{ for (i=1; i<=NF; i++) if ($i ~ /^pid=[0-9]+$/) { sub(/^pid=/, "", $i); print $i; exit } }')"
        owner_state="$(appleworm_process_state "$owner_pid")"
        case "$owner_state" in
          dead)
            if printf '%s\n' "$new_marker" > "$pause_file"; then
              APPLEWORM_MLX_PAUSE_CLAIM_RESULT="claimed-dead-owner"
              rc=0
            else
              APPLEWORM_MLX_PAUSE_CLAIM_RESULT="write-error"
              rc=2
            fi
            ;;
          alive)
            APPLEWORM_MLX_PAUSE_CLAIM_RESULT="preserved-live-owner"
            rc=1
            ;;
          *)
            APPLEWORM_MLX_PAUSE_CLAIM_RESULT="preserved-unknown-owner"
            rc=1
            ;;
        esac
        ;;
      *)
        APPLEWORM_MLX_PAUSE_CLAIM_RESULT="preserved-foreign"
        rc=1
        ;;
    esac
  fi

  appleworm_mlx_pause_lock_release "$lock_file"
  return "$rc"
}

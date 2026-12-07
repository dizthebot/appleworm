#!/bin/bash
set -euo pipefail

usage() {
  echo "usage: $0 --deadline SECONDS --observer-ready-file PATH --observer CMD... --baseline CMD... --trigger CMD..." >&2
  exit 64
}

deadline=""
ready_file=""
section=""
observer=()
baseline=()
trigger=()
while (($#)); do
  case "$1" in
    --deadline) (($# >= 2)) || usage; deadline="$2"; shift 2 ;;
    --observer-ready-file) (($# >= 2)) || usage; ready_file="$2"; shift 2 ;;
    --observer|--baseline|--trigger) section="${1#--}"; shift ;;
    --*)
      [[ -n "$section" ]] || usage
      case "$section" in
        observer) observer+=("$1") ;;
        baseline) baseline+=("$1") ;;
        trigger) trigger+=("$1") ;;
      esac
      shift
      ;;
    *)
      case "$section" in
        observer) observer+=("$1") ;;
        baseline) baseline+=("$1") ;;
        trigger) trigger+=("$1") ;;
        *) usage ;;
      esac
      shift
      ;;
  esac
done

[[ "$deadline" =~ ^[1-9][0-9]*$ ]] || usage
[[ -n "$ready_file" ]] || usage
((${#observer[@]} > 0 && ${#baseline[@]} > 0 && ${#trigger[@]} > 0)) || usage

observer_pid=""
deadline_command_pid=""
deadline_watchdog_pid=""
deadline_marker=""
cleanup() {
  local cleanup_rc=0
  rm -f "$ready_file"
  if [[ -n "$deadline_watchdog_pid" ]] && kill -0 "$deadline_watchdog_pid" 2>/dev/null; then kill "$deadline_watchdog_pid" 2>/dev/null || cleanup_rc=1; wait "$deadline_watchdog_pid" 2>/dev/null || true; fi
  if [[ -n "$deadline_command_pid" ]] && kill -0 "$deadline_command_pid" 2>/dev/null; then
    pkill -TERM -P "$deadline_command_pid" 2>/dev/null || true
    kill "$deadline_command_pid" 2>/dev/null || cleanup_rc=1
    wait "$deadline_command_pid" 2>/dev/null || true
  fi
  [[ -z "$deadline_marker" ]] || rm -f "$deadline_marker"
  if [[ -n "$observer_pid" ]] && kill -0 "$observer_pid" 2>/dev/null; then
    kill "$observer_pid" 2>/dev/null || cleanup_rc=1
    wait "$observer_pid" 2>/dev/null || true
  fi
  echo "CLEANUP_COMPLETE=$((cleanup_rc == 0 ? 1 : 0))"
}
trap cleanup EXIT INT TERM

run_bounded() {
  deadline_marker="$(mktemp "${TMPDIR:-/tmp}/appleworm-bounded-command.XXXXXX")"
  rm -f "$deadline_marker"
  "$@" &
  deadline_command_pid=$!
  (
    sleep "$deadline"
    if kill -0 "$deadline_command_pid" 2>/dev/null; then
      touch "$deadline_marker"
      pkill -TERM -P "$deadline_command_pid" 2>/dev/null || true
      kill "$deadline_command_pid" 2>/dev/null || true
      sleep 1
      pkill -KILL -P "$deadline_command_pid" 2>/dev/null || true
      kill -9 "$deadline_command_pid" 2>/dev/null || true
    fi
  ) &
  deadline_watchdog_pid=$!
  local command_rc=0
  wait "$deadline_command_pid" || command_rc=$?
  kill "$deadline_watchdog_pid" 2>/dev/null || true
  wait "$deadline_watchdog_pid" 2>/dev/null || true
  deadline_command_pid=""
  deadline_watchdog_pid=""
  [[ ! -e "$deadline_marker" ]] || command_rc=124
  rm -f "$deadline_marker"
  deadline_marker=""
  return "$command_rc"
}

"${observer[@]}" &
observer_pid=$!
sleep 0.2
if ! kill -0 "$observer_pid" 2>/dev/null; then
  echo "OBSERVER_READY=0"
  echo "TARGET_TRIGGER_SENT=0"
  exit 70
fi
touch "$ready_file"
echo "OBSERVER_READY=1"

set +e
run_bounded "${baseline[@]}"
baseline_rc=$?
set -e
if ((baseline_rc != 0)); then
  echo "BASELINE_COMPLETE=0 rc=$baseline_rc"
  echo "TARGET_TRIGGER_SENT=0"
  exit "$baseline_rc"
fi
echo "BASELINE_COMPLETE=1"

echo "TARGET_TRIGGER_SENT=1"
run_bounded "${trigger[@]}"

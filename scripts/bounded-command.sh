#!/bin/bash
set -euo pipefail

usage() {
  echo "usage: $0 --deadline SECONDS [--idle-seconds N --progress-file FILE] [--stall-log FILE --stall-seconds N [--stall-ignore REGEX]] [--stall-probe CMD [--stall-probe-interval N]] -- COMMAND [ARG...]" >&2
  echo "  --stall-log FILE      kill COMMAND when FILE gains no line that does not match REGEX for N seconds" >&2
  echo "                        (measured from the last such line, or from start); exit 123 + STALL_EXCEEDED=1" >&2
  echo "  --stall-ignore REGEX  ERE of lines that are NOT progress (default: none, every line is progress)" >&2
  echo "  --stall-probe CMD     run CMD (bash -c) every --stall-probe-interval seconds (default 30); exit 0 means" >&2
  echo "                        stalled: kill COMMAND, exit 123 + STALL_EXCEEDED=1 ... stall_probe=1" >&2
  exit 64
}

[[ "${1:-}" == "--deadline" && -n "${2:-}" ]] || usage
deadline="$2"
shift 2
idle_seconds=0
progress_file=""
if [[ "${1:-}" == "--idle-seconds" ]]; then
  idle_seconds="${2:-}"
  [[ "${3:-}" == "--progress-file" && -n "${4:-}" ]] || usage
  progress_file="$4"
  shift 4
fi
stall_seconds=0
stall_log=""
stall_ignore=""
stall_probe=""
stall_probe_interval=30
while [[ "${1:-}" == --stall-* ]]; do
  [[ -n "${2:-}" ]] || usage
  case "$1" in
    --stall-seconds) stall_seconds="$2" ;;
    --stall-log) stall_log="$2" ;;
    --stall-ignore) stall_ignore="$2" ;;
    --stall-probe) stall_probe="$2" ;;
    --stall-probe-interval) stall_probe_interval="$2" ;;
    *) usage ;;
  esac
  shift 2
done
[[ "$stall_seconds" =~ ^[0-9]+$ ]] || usage
[[ "$stall_probe_interval" =~ ^[1-9][0-9]*$ ]] || usage
if (( stall_seconds > 0 )) && [[ -z "$stall_log" ]]; then usage; fi
[[ "${1:-}" == "--" ]] || usage
shift
[[ "$deadline" =~ ^[1-9][0-9]*$ && $# -gt 0 ]] || usage
[[ "$idle_seconds" =~ ^[0-9]+$ ]] || usage

# ipsw's a2s lookup dereferences a nil image table when -i names a dyld
# subcache. Require the primary cache so a bad input cannot become a Go panic
# that the hunter mistakes for target evidence.
if [[ "${1:-}" == "ipsw" && "${2:-}" == "dyld" && "${3:-}" == "a2s" ]]; then
  args=("$@")
  for ((i=3; i<${#args[@]}-1; i++)); do
    if [[ "${args[i]}" == "-i" || "${args[i]}" == "--input" ]]; then
      cache="${args[i+1]}"
      if [[ "${cache##*/}" =~ \.([0-9][0-9])(\.|$) ]]; then
        echo "INVALID_DYLD_CACHE_INPUT: a2s requires the primary cache, not subcache: $cache" >&2
        exit 64
      fi
    fi
  done
fi

# A basename can match several cache images. ipsw then opens an interactive
# picker, which consumes the entire deadline in a headless hunt cycle.
if [[ "${1:-}" == "ipsw" && "${2:-}" == "dyld" ]]; then
  args=("$@")
  if [[ "${3:-}" == "image" ]]; then
    image="${args[${#args[@]}-1]}"
    if [[ "$image" != /* ]]; then
      echo "INVALID_DYLD_IMAGE_INPUT: use a full install name, got: $image" >&2
      exit 64
    fi
  fi
  for ((i=3; i<${#args[@]}-1; i++)); do
    if [[ "${args[i]}" == "--image" ]]; then
      image="${args[i+1]}"
      if [[ "$image" != /* ]]; then
        echo "INVALID_DYLD_IMAGE_INPUT: use a full install name, got: $image" >&2
        exit 64
      fi
    fi
  done
fi

command_pid=""
watchdog_pid=""
xref_stderr=""
xref_stdout=""
if [[ "${1:-}" == "ipsw" && "${2:-}" == "dyld" && "${3:-}" == "xref" ]]; then
  xref_stderr="$(mktemp "${TMPDIR:-/tmp}/appleworm-xref-stderr.XXXXXX")"
  xref_stdout="$(mktemp "${TMPDIR:-/tmp}/appleworm-xref-stdout.XXXXXX")"
fi
deadline_marker="$(mktemp "${TMPDIR:-/tmp}/appleworm-bounded-command.XXXXXX")"
rm -f "$deadline_marker"
idle_marker="$(mktemp "${TMPDIR:-/tmp}/appleworm-bounded-idle.XXXXXX")"
rm -f "$idle_marker"
stall_marker="$(mktemp "${TMPDIR:-/tmp}/appleworm-bounded-stall.XXXXXX")"
rm -f "$stall_marker"
deadline_epoch=$(($(date +%s) + deadline))

descendants() {
  local parent="$1"
  local child
  while IFS= read -r child; do
    [[ -n "$child" ]] || continue
    descendants "$child"
    echo "$child"
  done < <(/usr/bin/pgrep -P "$parent" 2>/dev/null || true)
}

# Count log lines that are real progress (do not match the ignore regex).
stall_progress_count() {
  local n
  if [[ -n "$stall_ignore" ]]; then
    n=$(grep -Evc -e "$stall_ignore" "$stall_log" 2>/dev/null || true)
  else
    n=$(grep -c '' "$stall_log" 2>/dev/null || true)
  fi
  echo "${n:-0}"
}

terminate_tree() {
  local signal="$1"
  local pid
  while IFS= read -r pid; do
    kill "-$signal" "$pid" 2>/dev/null || true
  done < <(descendants "$command_pid")
  kill "-$signal" "$command_pid" 2>/dev/null || true
}

terminate_watchdog() {
  local pid
  if [[ -z "$watchdog_pid" ]]; then
    return
  fi
  if kill -0 "$watchdog_pid" 2>/dev/null; then
    while IFS= read -r pid; do
      kill -TERM "$pid" 2>/dev/null || true
    done < <(descendants "$watchdog_pid")
    kill -TERM "$watchdog_pid" 2>/dev/null || true
    sleep 0.1
    if kill -0 "$watchdog_pid" 2>/dev/null; then
      while IFS= read -r pid; do
        kill -KILL "$pid" 2>/dev/null || true
      done < <(descendants "$watchdog_pid")
      kill -KILL "$watchdog_pid" 2>/dev/null || true
    fi
  fi
  wait "$watchdog_pid" 2>/dev/null || true
  watchdog_pid=""
}

cleanup() {
  terminate_watchdog
  if [[ -n "$command_pid" ]] && kill -0 "$command_pid" 2>/dev/null; then
    terminate_tree TERM
    sleep 1
    terminate_tree KILL
    wait "$command_pid" 2>/dev/null || true
  fi
  rm -f "$deadline_marker"
  rm -f "$idle_marker"
  rm -f "$stall_marker"
  if [[ -n "$xref_stderr" ]]; then rm -f "$xref_stderr"; fi
  if [[ -n "$xref_stdout" ]]; then rm -f "$xref_stdout"; fi
}
trap cleanup EXIT INT TERM

if [[ -n "$xref_stderr" ]]; then
  "$@" >"$xref_stdout" 2>"$xref_stderr" &
else
  "$@" &
fi
command_pid=$!
(
  last_progress_epoch=$(date +%s)
  last_progress_bytes=0
  last_stall_epoch=$last_progress_epoch
  last_stall_count=0
  if (( stall_seconds > 0 )); then last_stall_count=$(stall_progress_count); fi
  last_probe_epoch=$last_progress_epoch
  while kill -0 "$command_pid" 2>/dev/null; do
    now_epoch=$(date +%s)
    if (( idle_seconds > 0 )); then
      progress_bytes=$(wc -c < "$progress_file" 2>/dev/null || echo 0)
      if (( progress_bytes != last_progress_bytes )); then
        last_progress_bytes=$progress_bytes
        last_progress_epoch=$now_epoch
      elif (( now_epoch - last_progress_epoch >= idle_seconds )); then
        touch "$idle_marker"
        terminate_tree TERM
        sleep 1
        terminate_tree KILL
        exit 0
      fi
    fi
    if (( stall_seconds > 0 )); then
      stall_count=$(stall_progress_count)
      if (( stall_count != last_stall_count )); then
        last_stall_count=$stall_count
        last_stall_epoch=$now_epoch
      elif (( now_epoch - last_stall_epoch >= stall_seconds )); then
        touch "$stall_marker"
        terminate_tree TERM
        sleep 1
        terminate_tree KILL
        exit 0
      fi
    fi
    if [[ -n "$stall_probe" ]] && (( now_epoch - last_probe_epoch >= stall_probe_interval )); then
      last_probe_epoch=$now_epoch
      # The probe judges progress the log-line count cannot (e.g. one screen re-observed forever).
      if /bin/bash -c "$stall_probe" </dev/null >/dev/null 2>&1; then
        printf 'probe\n' >"$stall_marker"
        terminate_tree TERM
        sleep 1
        terminate_tree KILL
        exit 0
      fi
    fi
    if (( now_epoch >= deadline_epoch )); then
      touch "$deadline_marker"
      terminate_tree TERM
      sleep 1
      terminate_tree KILL
      exit 0
    fi
    remaining=$((deadline_epoch - now_epoch))
    if (( (idle_seconds > 0 || stall_seconds > 0 || ${#stall_probe} > 0) && remaining > 1 )); then
      remaining=1
    fi
    if (( remaining > 5 )); then
      sleep 5
    elif (( remaining > 0 )); then
      sleep "$remaining"
    fi
  done
) &
watchdog_pid=$!

command_rc=0
wait "$command_pid" || command_rc=$?
terminate_watchdog
command_pid=""

if [[ -n "$xref_stderr" ]]; then
  cat "$xref_stdout"
  cat "$xref_stderr" >&2
  if grep -Eiq 'failed to parse objc data|ObjC relative method selectors require the shared cache' "$xref_stderr"; then
    echo 'XREF_ORACLE_FAILED=1' >&2
    exit 65
  fi
fi

if [[ -e "$deadline_marker" ]]; then
  echo "DEADLINE_EXCEEDED=1"
  exit 124
fi
if [[ -e "$stall_marker" ]]; then
  stall_suffix=""
  [[ "$(cat "$stall_marker" 2>/dev/null)" == probe ]] && stall_suffix=" stall_probe=1"
  echo "STALL_EXCEEDED=1 stall_seconds=$stall_seconds log=$stall_log$stall_suffix"
  exit 123
fi
if [[ -e "$idle_marker" ]]; then
  echo "NO_PROGRESS=1 progress_file=$progress_file" >&2
  exit 125
fi
if [[ -n "$xref_stdout" && "$command_rc" -eq 0 ]] && ! grep -Eq '0x[[:xdigit:]]{6,}' "$xref_stdout"; then
  echo 'XREF_NO_MATCH=1: ipsw dyld xref exited successfully without an address row' >&2
  for xref_arg in "$@"; do
    if [[ "$xref_arg" == "--image" || "$xref_arg" == --image=* ]]; then
      echo 'XREF_CROSS_IMAGE_STUBS_NOT_COVERED=1: --image xref does not follow stub islands (j__<sym>); NO_MATCH is not negative reachability without a passing positive control' >&2
      break
    fi
  done
fi
exit "$command_rc"

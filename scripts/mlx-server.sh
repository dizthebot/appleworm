#!/bin/zsh
# APPLEWORM local model (mlx-lm) server control: one resident model at a time.
# Usage: scripts/mlx-server.sh {ensure|start|stop|status|status-detail|model|restart}
#
# Profiles:
#   fast    -> default resident model for always-on advisory work (Qwen2.5-14B-Instruct-4bit, ~8.5GB).
#             NOTE: this model does NOT reliably emit OpenAI tool_calls through mlx_lm.server
#             (it returns finish_reason=tool_calls with an empty message). Use it for summaries,
#             ranking, and recon only, NOT for autonomous hunt tool loops.
#   quality -> tool-calling model for autonomous hunt fallback and bounded burst work
#             (Qwen3-Coder-30B-A3B-Instruct-3bit, ~12-14GB weight files; runtime + MLX cache
#             overhead is higher, so unload after use on the 32GB M2).
#
# Config:
#   APPLEWORM_MLX_PROFILE={fast|quality}
#   APPLEWORM_LOCAL_LLM_MODEL=explicit override
#   APPLEWORM_LOCAL_LLM_FAST_MODEL / APPLEWORM_LOCAL_LLM_QUALITY_MODEL
#   APPLEWORM_LOCAL_LLM_PORT (default 8899)
#   APPLEWORM_MLX_VENV (default ~/.appleworm-mlx)
#
# Host stability: 30B on the 32GB M2 caused IOGPU memory pressure/panic on 2026-07-06.
# Do not keep quality resident on the hunt host; use it only as a gated, unload-after burst.
# The autonomous hunter (runner/hunt-mlx.mjs) defaults to quality when all frontier
# providers are capped, then unloads the model when frontier comes back.
set -u

VENV="${APPLEWORM_MLX_VENV:-$HOME/.appleworm-mlx}"
FAST_MODEL="${APPLEWORM_LOCAL_LLM_FAST_MODEL:-mlx-community/Qwen2.5-14B-Instruct-4bit}"
QUALITY_MODEL="${APPLEWORM_LOCAL_LLM_QUALITY_MODEL:-mlx-community/Qwen3-Coder-30B-A3B-Instruct-3bit}"
PROFILE="${APPLEWORM_MLX_PROFILE:-fast}"
if [[ -n "${APPLEWORM_LOCAL_LLM_MODEL:-}" ]]; then
  MODEL="$APPLEWORM_LOCAL_LLM_MODEL"
elif [[ "$PROFILE" == "quality" ]]; then
  MODEL="$QUALITY_MODEL"
else
  MODEL="$FAST_MODEL"
fi
PORT="${APPLEWORM_LOCAL_LLM_PORT:-8899}"
LOG="$VENV/server.log"
PIDF="$VENV/server.pid"
STATEF="$VENV/server.state"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
. "$ROOT/scripts/mlx-pause-lock-lib.sh"
PAUSEF="${APPLEWORM_MLX_PAUSE_FILE:-$ROOT/data/APPLEWORM_MLX_PAUSED}"
PAUSE_LOCKF="${APPLEWORM_MLX_PAUSE_LOCK_FILE:-${PAUSEF}.lock}"
VARIANT_REFRESH_LOCK_DIR="${APPLEWORM_VARIANT_REFRESH_LOCK_DIR:-$ROOT/work/variant-refresh.lock}"
FORCE_START="${APPLEWORM_MLX_FORCE_START:-${APPLEWORM_MLX_FORCE:-}}"
START_WAIT_ITERS="${APPLEWORM_MLX_START_WAIT_ITERS:-60}"

clear_orphaned_variant_refresh_pause() {
  [[ -f "$PAUSEF" ]] || return 0
  [[ "$FORCE_START" != "1" ]] || return 0
  local marker owner_pid current owner_state
  marker="$(cat "$PAUSEF" 2>/dev/null || true)"
  [[ "$marker" == variant-refresh\ * ]] || return 0
  owner_pid="$(printf '%s\n' "$marker" | awk '{ for (i=1; i<=NF; i++) if ($i ~ /^pid=[0-9]+$/) { sub(/^pid=/, "", $i); print $i; exit } }')"
  case "$owner_pid" in
    ''|*[!0-9]*) return 0 ;;
  esac
  owner_state="$(process_state "$owner_pid")"
  [[ "$owner_state" == dead ]] || return 0
  appleworm_mlx_pause_lock_acquire "$PAUSE_LOCKF" 0 || return 0
  current="$(cat "$PAUSEF" 2>/dev/null || true)"
  owner_state="$(process_state "$owner_pid")"
  if [[ "$current" == "$marker" && "$owner_state" == dead && ! -d "$VARIANT_REFRESH_LOCK_DIR" ]]; then
    rm -f "$PAUSEF"
    echo "mlx-server: cleared orphaned variant-refresh pause (dead pid=$owner_pid, no lock at $VARIANT_REFRESH_LOCK_DIR)" >&2
  fi
  appleworm_mlx_pause_lock_release "$PAUSE_LOCKF"
}

is_paused() {
  clear_orphaned_variant_refresh_pause
  [[ -f "$PAUSEF" && "$FORCE_START" != "1" ]]
}

is_up() {
  curl -s -m 3 "http://127.0.0.1:${PORT}/v1/models" >/dev/null 2>&1
}

process_state() {
  appleworm_process_state "$1"
}

process_alive_non_zombie() {
  [[ "$(process_state "$1")" == alive ]]
}

nohup_failed_log() {
  [[ -s "$LOG" ]] && grep -Eqi 'nohup:|cannot detach|inappropriate ioctl' "$LOG"
}

state_model() {
  [[ -f "$STATEF" ]] && awk -F= '/^model=/{print $2; exit}' "$STATEF"
}

state_profile() {
  [[ -f "$STATEF" ]] && awk -F= '/^profile=/{print $2; exit}' "$STATEF"
}

# The resident mlx_lm.server process is the ground truth; STATEF can be stale if a
# previous start crashed, was killed, or was started outside this script.
actual_model() {
  local args
  args="$(ps -axo args= | awk -v port="$PORT" '
    (($0 ~ /(^|[[:space:]])-m[[:space:]]+mlx_lm[[:space:]]+server([[:space:]]|$)/) ||
     ($0 ~ /(^|[[:space:]])mlx_lm[.]server([[:space:]]|$)/)) &&
    $0 ~ ("--port[[:space:]]+" port "([[:space:]]|$)") {
      print
      exit
    }')"
  [[ -n "$args" ]] && awk -v args="$args" 'BEGIN { n=split(args, a, " "); for (i=1;i<=n;i++) { if (a[i]=="--model" && i<n) { print a[i+1]; exit } if (a[i] ~ /^--model=/) { sub(/^--model=/, "", a[i]); print a[i]; exit } } }'
}

actual_profile() {
  local m
  m="$(actual_model)"
  if [[ "$m" == "$QUALITY_MODEL" ]]; then
    echo "quality"
  elif [[ "$m" == "$FAST_MODEL" ]]; then
    echo "fast"
  else
    echo ""
  fi
}

write_state() {
  mkdir -p "$VENV"
  printf "model=%s\nprofile=%s\nport=%s\nstarted=%s\n" "$MODEL" "$PROFILE" "$PORT" "$(date -u +%FT%TZ)" > "$STATEF"
}

start() {
  if is_paused; then
    echo "mlx-server: paused by $PAUSEF; not starting"
    return 0
  fi

  if is_up; then
    local cur
    cur="$(actual_model)"
    if [[ -z "$cur" ]]; then
      # Process is up but we could not parse its model; fall back to state and force restart
      # to guarantee the desired model is resident.
      echo "mlx-server: up but actual model unreadable; restarting for $MODEL" >&2
      stop
      sleep 1
    elif [[ "$cur" == "$MODEL" ]]; then
      # Reconcile STATEF with ground truth in case it was stale.
      [[ "$(state_model)" != "$MODEL" ]] && write_state
      echo "mlx-server: already up on :${PORT} (model=$cur profile=$(actual_profile))"
      return 0
    else
      echo "mlx-server: model change ${cur} -> $MODEL; restarting" >&2
      stop
      sleep 1
    fi
  fi
  if [[ ! -x "$VENV/bin/python" ]]; then
    echo "mlx-server: venv missing at $VENV" >&2
    return 1
  fi
  nohup "$VENV/bin/python" -m mlx_lm server --model "$MODEL" --port "$PORT" >"$LOG" 2>&1 &
  local server_pid=$!
  local nohup_failed=0
  for ((probe = 1; probe <= 5; probe++)); do
    sleep 0.2
    if nohup_failed_log || ! process_alive_non_zombie "$server_pid"; then
      kill "$server_pid" 2>/dev/null || true
      wait "$server_pid" 2>/dev/null || true
      nohup_failed=1
      break
    fi
  done
  if (( nohup_failed )); then
    # macOS nohup can fail before exec in managed PTYs (ENOTTY). The server is
    # already backgrounded with explicit redirected stdio, so retry without
    # nohup; launchd/ondemand remains the lifecycle owner.
    "$VENV/bin/python" -m mlx_lm server --model "$MODEL" --port "$PORT" </dev/null >"$LOG" 2>&1 &
    server_pid=$!
  fi
  echo "$server_pid" > "$PIDF"
  for ((i = 1; i <= START_WAIT_ITERS; i++)); do
    if is_up; then
      write_state
      echo "mlx-server: up on :${PORT} (model=$MODEL profile=$PROFILE)"
      return 0
    fi
    sleep 2
  done
  echo "mlx-server: start timed out (see $LOG)" >&2
  return 1
}

stop() {
  [[ -f "$PIDF" ]] && kill "$(cat "$PIDF")" 2>/dev/null
  pkill -f "mlx_lm.server .*--port ${PORT}" 2>/dev/null
  rm -f "$PIDF" "$STATEF"
  echo "mlx-server: stopped"
}

case "${1:-status}" in
  ensure|start) start ;;
  restart) stop; sleep 1; start ;;
  stop) stop ;;
  status) is_up && echo "up" || echo "down" ;;
  model) actual_model ;;
  status-detail)
    paused=0
    is_paused && paused=1
    if is_up; then
      echo "up model=$(actual_model) profile=$(actual_profile) port=$PORT paused=$paused"
    else
      echo "down model= profile=$PROFILE port=$PORT paused=$paused"
    fi
    ;;
  *) echo "usage: $0 {ensure|start|stop|status|status-detail|model|restart}" >&2; exit 2 ;;
esac

#!/bin/zsh
# APPLEWORM MLX on-demand controller launcher (com.appleworm.mlx-ondemand LaunchAgent, RunAtLoad + KeepAlive).
# Durable, isolated manager for the local 30B server lifecycle + Phase-2 recon. No-op unless
# APPLEWORM_LOCAL_LLM=1. Isolated from the hunter: if it dies, launchd restarts it and the hunt is unaffected.
set -u
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT" || exit 1

if [[ -f "$ROOT/data/APPLEWORM_LOCAL_DISABLED" ]]; then
  echo "APPLEWORM disabled locally by $ROOT/data/APPLEWORM_LOCAL_DISABLED; mlx-ondemand not started." >&2
  exit 0
fi

PAUSEF="${APPLEWORM_MLX_PAUSE_FILE:-$ROOT/data/APPLEWORM_MLX_PAUSED}"
if [[ -f "$PAUSEF" ]]; then
  echo "APPLEWORM MLX paused by $PAUSEF; mlx-ondemand waiting." >&2
  while [[ -f "$PAUSEF" ]]; do
    sleep "${APPLEWORM_MLX_PAUSE_POLL_SECS:-60}"
  done
fi

if [[ "${APPLEWORM_RUN_MLX_ONDEMAND_LOCKED:-}" != "1" ]] && command -v lockf >/dev/null 2>&1; then
	mkdir -p "$ROOT/logs"
	export APPLEWORM_RUN_MLX_ONDEMAND_LOCKED=1
	exec lockf -s -k -t 0 "$ROOT/logs/mlx-ondemand.lock" /bin/zsh "$ROOT/scripts/run-mlx-ondemand.sh" "$@"
fi

export APPLEWORM_LOCAL_LLM="${APPLEWORM_LOCAL_LLM:-1}"
export APPLEWORM_MEM_BIN="${APPLEWORM_MEM_BIN:-$ROOT/bin/appleworm-mem}"
# Recon defaults to the fast model so quality does not permanently starve the hunt fallback
# of RAM. Override with APPLEWORM_MLX_RECON_PROFILE=quality when the fleet is paused and you have
# one Tart VM worth of headroom (~18GB free) for the 30B model.
export APPLEWORM_MLX_RECON_PROFILE="${APPLEWORM_MLX_RECON_PROFILE:-fast}"
# Quality model is Qwen3-Coder-30B-A3B-Instruct-3bit (~12-14GB weight files, plus MLX/cache
# overhead). The ensure step stops the resident fast model before loading quality, which frees
# ~8-9GB. Allow quality recon when capped/idle with enough net headroom for one 4GB Tart VM.
export APPLEWORM_MLX_QUALITY_START_FREE_GB="${APPLEWORM_MLX_QUALITY_START_FREE_GB:-14}"

exec node runner/mlx-ondemand.mjs

#!/bin/zsh
# APPLEWORM Overseer launcher. The com.appleworm.overseer LaunchDaemon runs this; this launcher starts a
# fresh one-pass Node process at APPLEWORM_OVERSEER_INTERVAL_MS so model/SDK heaps cannot accumulate
# across hourly passes. It does NOT hunt. Each pass: evolve the hunter from
# outcomes (meta-evolve), audit/quarantine shipped evidence, check loop health, refresh the CVE
# intel store + post the CVE + usage-health Slack digests. This REPLACES the old Temporal
# improver_loop.sh (com.appleworm.improver), which booted an embedded Temporal server.
# Headless-safe: auth from the file-based OAuth token (~/claude.txt), not the keychain.
set -u
setopt TRAPS_ASYNC
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT" || exit 1
mkdir -p "$ROOT/logs/claude-debug"
if [[ -z "${CLAUDE_CODE_DEBUG_LOGS_DIR:-}" || -d "${CLAUDE_CODE_DEBUG_LOGS_DIR:-}" ]]; then
  export CLAUDE_CODE_DEBUG_LOGS_DIR="$ROOT/logs/claude-debug/overseer-$$.txt"
fi

if [[ -f "$ROOT/data/APPLEWORM_LOCAL_DISABLED" ]]; then
  echo "APPLEWORM disabled locally by $ROOT/data/APPLEWORM_LOCAL_DISABLED; overseer not started." >&2
  exit 0
fi

# Structural guard: the Node runtime cannot start without its declared dependencies.
# Auto-install once if node_modules is missing/empty so a fresh clone or wiped runner
# does not silently fail with ERR_MODULE_NOT_FOUND.
if [[ ! -d "$ROOT/runner/node_modules/@anthropic-ai/claude-agent-sdk" ]]; then
  if command -v npm >/dev/null 2>&1; then
    (cd "$ROOT/runner" && npm install --no-audit --no-fund --prefer-offline) >&2 || true
  fi
fi

if [[ "${APPLEWORM_RUN_OVERSEER_LOCKED:-}" != "1" ]] && command -v lockf >/dev/null 2>&1; then
	mkdir -p "$ROOT/logs"
	export APPLEWORM_RUN_OVERSEER_LOCKED=1
	exec lockf -s -k -t 0 "$ROOT/logs/overseer.lock" /bin/zsh "$ROOT/scripts/run-overseer.sh" "$@"
fi

# The inner shell is the long-lived launchd child. Ensure a TERM/INT to this wrapper
# also tears down its current child (usually a `sleep` or a Node pass) so launchd
# kickstart -k does not leave orphaned wrappers behind.
cleanup_overseer_children() {
  # Kill direct children of this shell (Node passes, sleep). Node/model children
  # die with their parent; macOS pgrep -P is available on all target hosts.
  pkill -TERM -P $$ 2>/dev/null || true
  sleep 0.5
  pkill -KILL -P $$ 2>/dev/null || true
}
terminate_overseer() {
  trap - EXIT
  cleanup_overseer_children
  exit 0
}
trap cleanup_overseer_children EXIT
trap terminate_overseer TERM INT

# Max-subscription OAuth token (file-based, works headless) — never the rate-limited API key.
# Preserve an inherited token when launchd/alternate wrappers provide one.
if [[ -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" && -r "$HOME/claude.txt" ]]; then
  export CLAUDE_CODE_OAUTH_TOKEN="$(tr -d '[:space:]' < "$HOME/claude.txt")"
fi
# Kimi K3 API key (file-based, headless-safe). Kept out of the repo and launchd env.
source "$ROOT/scripts/model-provider-env.sh"
appleworm_load_cloud_model_env
# Prefer K3 when Claude/Codex are rate-limited (billing restored 2026-10-06).
export APPLEWORM_PREFER_CODEX_OVER_K3=0
export APPLEWORM_K3_REPROBE_SEC=120
unset ANTHROPIC_API_KEY
[[ -z "${APPLEWORM_CODEX_BIN:-}" && -x "$HOME/.local/bin/codex" ]] && export APPLEWORM_CODEX_BIN="$HOME/.local/bin/codex"
# Headroom token-compression proxies (launchd singletons). Mirrors run-autonomous.sh.
export APPLEWORM_HEADROOM="${APPLEWORM_HEADROOM:-1}"
export APPLEWORM_HEADROOM_URL="${APPLEWORM_HEADROOM_URL:-http://127.0.0.1:8787}"
export APPLEWORM_HEADROOM_K3_URL="${APPLEWORM_HEADROOM_K3_URL:-http://127.0.0.1:8789}"
# Slack webhook from env, or the legacy M2 config if present (CVE + usage digests post here).
if [[ -z "${APPLEWORM_SLACK_WEBHOOK:-}" ]]; then
  . "$ROOT/scripts/slack-webhook-lib.sh"
  export APPLEWORM_SLACK_WEBHOOK="$(appleworm_slack_webhook_from "$ROOT/config/runtime.yaml")"
fi
# Self-audit is now a sensor; overseer/status-digest owns operator Slack for its findings.
export APPLEWORM_STATUS_DIGEST_SLACK="${APPLEWORM_STATUS_DIGEST_SLACK:-1}"

export APPLEWORM_OVERSEER_INTERVAL_MS="${APPLEWORM_OVERSEER_INTERVAL_MS:-3600000}" # 1 hour; deterministic sensing + signal-gated model repair
# Resolve-loop continuation (runner/overseer-continuation.mjs, operator directive 2026-10-20): a pass that lands
# progress and declares remaining work exits 76 and the next pass starts after APPLEWORM_OVERSEER_CONTINUE_PAUSE_SEC
# instead of the full interval, at most APPLEWORM_OVERSEER_MAX_CONTINUATIONS times in a row. The pause keeps chained
# passes from churning the host and the hunter; deploy drains are separately rate-limited in deploy-m2.sh.
export APPLEWORM_OVERSEER_MAX_CONTINUATIONS="${APPLEWORM_OVERSEER_MAX_CONTINUATIONS:-6}"
export APPLEWORM_OVERSEER_CONTINUE_PAUSE_SEC="${APPLEWORM_OVERSEER_CONTINUE_PAUSE_SEC:-300}"
# Overseer model: Venice first, with the existing Codex/K3/Claude fallbacks retained by
# runner/overseer.mjs. Operators can still select another primary explicitly.
export APPLEWORM_OVERSEER_PRIMARY_BACKEND="${APPLEWORM_OVERSEER_PRIMARY_BACKEND:-venice}"
# The per-role variable outranks the hunter-wide APPLEWORM_CODEX_REASONING_EFFORT=low from
# run-autonomous.sh whenever a pass falls back to Codex.
export APPLEWORM_CODEX_OVERSEER_REASONING_EFFORT="${APPLEWORM_CODEX_OVERSEER_REASONING_EFFORT:-high}"
export APPLEWORM_OVERSEER_MODEL="${APPLEWORM_OVERSEER_MODEL:-claude-sonnet-5-5}"
# Local-first MLX offload: the overseer's Slack change-summary is polished by the local model when it
# is up (presentational only; deterministic fallback). Server: scripts/mlx-server.sh ensure.
export APPLEWORM_LOCAL_LLM="${APPLEWORM_LOCAL_LLM:-1}"
export APPLEWORM_MEM_BIN="${APPLEWORM_MEM_BIN:-$ROOT/bin/appleworm-mem}"
# Git identity for commits made inside an overseer pass. runner/overseer.mjs injects it as GIT_AUTHOR_*/GIT_COMMITTER_* into every
# child, and runner/overseer-landing.mjs fast-forwards the runtime checkout only onto commits that carry it plus an Appleworm-Pass-Id trailer.
export APPLEWORM_OVERSEER_GIT_EMAIL="${APPLEWORM_OVERSEER_GIT_EMAIL:-overseer@appleworm.invalid}"
export APPLEWORM_OVERSEER_GIT_NAME="${APPLEWORM_OVERSEER_GIT_NAME:-APPLEWORM Overseer}"
export APPLEWORM_LAB_RESOURCES_CONFIG="${APPLEWORM_LAB_RESOURCES_CONFIG:-$ROOT/config/lab-resources.yaml}"

NODE_BIN="${APPLEWORM_NODE_BIN:-node}"
if (( APPLEWORM_OVERSEER_INTERVAL_MS <= 0 )); then
	export APPLEWORM_OVERSEER_INTERVAL_MS=0
	exec "$NODE_BIN" runner/overseer.mjs
fi

# Keep launchd's singleton as this tiny shell while each pass gets a fresh Node heap. The bounded
# pass count is test-only; production leaves it at zero and loops forever.
launcher_pass=0
launcher_max_passes="${APPLEWORM_OVERSEER_LAUNCHER_MAX_PASSES:-0}"
launcher_reloads=0
launcher_continuations=0
while true; do
	APPLEWORM_OVERSEER_INTERVAL_MS=0 "$NODE_BIN" runner/overseer.mjs &
	overseer_child=$!
	wait "$overseer_child"
	child_status=$?
	launcher_pass=$((launcher_pass + 1))
	if (( launcher_max_passes > 0 && launcher_pass >= launcher_max_passes )); then
		exit 0
	fi
	# Exit 75 is the overseer's "my source changed under me" signal (currentSourceReloadNeeded, or a landing that brought in new
	# runner/ bytes). The next Node child already loads the new code, so start it now instead of sleeping a whole interval on
	# stale behavior. Bounded: a child that keeps answering 75 falls through to the normal sleep after three restarts.
	if (( child_status == 75 && launcher_reloads < 3 )); then
		launcher_reloads=$((launcher_reloads + 1))
		continue
	fi
	launcher_reloads=0
	# Exit 76 is the overseer's typed continuation request: progress landed and actionable work remains. Start the next
	# pass after the short pause; the bound here mirrors the overseer's own chain counter.
	if (( child_status == 76 && launcher_continuations < APPLEWORM_OVERSEER_MAX_CONTINUATIONS )); then
		launcher_continuations=$((launcher_continuations + 1))
		sleep "$APPLEWORM_OVERSEER_CONTINUE_PAUSE_SEC"
		continue
	fi
	launcher_continuations=0
	sleep_seconds=$(( (APPLEWORM_OVERSEER_INTERVAL_MS + 999) / 1000 ))
	sleep "$sleep_seconds"
done

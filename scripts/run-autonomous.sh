#!/bin/zsh
# APPLEWORM lean hunter launcher. Runs the Node hunt loop FOREVER on the Max subscription and
# reports each cycle to Slack. Invoked by the com.appleworm.hunt LaunchAgent (RunAtLoad + KeepAlive)
# so it starts at boot/login and is restarted if it ever exits. Headless-safe: auth comes from
# the file-based OAuth token (~/claude.txt), not the keychain.
set -u
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT" || exit 1
mkdir -p "$ROOT/logs/claude-debug"
if [[ -z "${CLAUDE_CODE_DEBUG_LOGS_DIR:-}" || -d "${CLAUDE_CODE_DEBUG_LOGS_DIR:-}" ]]; then
  export CLAUDE_CODE_DEBUG_LOGS_DIR="$ROOT/logs/claude-debug/hunt-$$.txt"
fi

if [[ -f "$ROOT/data/APPLEWORM_LOCAL_DISABLED" ]]; then
  echo "APPLEWORM disabled locally by $ROOT/data/APPLEWORM_LOCAL_DISABLED; hunter not started." >&2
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

if [[ "${APPLEWORM_RUN_AUTONOMOUS_LOCKED:-}" != "1" ]] && command -v lockf >/dev/null 2>&1; then
	mkdir -p "$ROOT/logs"
	export APPLEWORM_RUN_AUTONOMOUS_LOCKED=1
	exec lockf -s -k -t 0 "$ROOT/logs/hunt.lock" /bin/zsh "$ROOT/scripts/run-autonomous.sh" "$@"
fi

# Shared readiness predicate (exec-usability, not bare -x): a 0-byte bin/appleworm-mem satisfies
# -x but fails exec ENOEXEC (2026-10-27), and a POISONED vnode passes even -s yet is SIGKILLed
# on exec by AMFI (2026-10-28). Sourced so every call site reaches one judgement instead of a
# hand-copied `-x`.
. "$ROOT/scripts/appleworm-mem-bin-lib.sh"
if ! appleworm_mem_bin_ready "$ROOT/bin/appleworm-mem"; then
	# Last-resort self-heal: launchd keeps respawning this launcher, so an unusable binary must
	# be repaired HERE rather than crash-looped forever. Best-effort and bounded; deploy-m2.sh
	# installs the authoritative binary. Build to a temp then rename, so a kill mid-build cannot
	# re-truncate the live file. Then re-sign ad-hoc: a poisoned vnode (AMFI `load code signature
	# error 2`) is healed by a fresh signature, and a fresh rename install is already a new vnode.
	if command -v go >/dev/null 2>&1; then
		echo "run-autonomous: bin/appleworm-mem not exec-usable; rebuilding (best-effort)" >&2
		if go build -o "$ROOT/bin/appleworm-mem.launch-new" "$ROOT/cmd/appleworm-mem" >&2 && mv -f "$ROOT/bin/appleworm-mem.launch-new" "$ROOT/bin/appleworm-mem"; then
			chmod 755 "$ROOT/bin/appleworm-mem" 2>/dev/null || true
			codesign --force --sign - "$ROOT/bin/appleworm-mem" >/dev/null 2>&1 || true
		fi
	fi
fi
if appleworm_mem_bin_ready "$ROOT/bin/appleworm-mem"; then
	"$ROOT/bin/appleworm-mem" release-prefix -prefix 'yield:' >/dev/null 2>&1 || true
fi

# Max-subscription OAuth token (file-based works headless); preserve an
# inherited token when running manually or under an alternate launcher.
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
# Slack webhook from env, or from the legacy M2 config if present.
if [[ -z "${APPLEWORM_SLACK_WEBHOOK:-}" ]]; then
  . "$ROOT/scripts/slack-webhook-lib.sh"
  export APPLEWORM_SLACK_WEBHOOK="$(appleworm_slack_webhook_from "$ROOT/config/runtime.yaml")"
fi

export APPLEWORM_CYCLES="${APPLEWORM_CYCLES:-0}"               # 0 = forever
export APPLEWORM_MODEL="${APPLEWORM_MODEL:-claude-opus-5-5}"   # opus for reasoning; override for cost
export APPLEWORM_PACE_SEC="${APPLEWORM_PACE_SEC:-120}"         # pace cycles to stretch the Max quota
export APPLEWORM_MAX_WORKERS="${APPLEWORM_MAX_WORKERS:-}"     # adaptive pool ceiling; governor scales down by live cpu/mem/disk. If unset the runner derives a dynamic ceiling from total RAM and cores (capped at 8). Set this only to pin the ceiling lower/higher.
# Keep the live prompt budget bounded by default. These are conservative caps:
# enough context for Gate-0/Target-Flag work, but smaller than the raw runner
# defaults so capped fallback cycles recycle faster and spend fewer tokens.
export APPLEWORM_PROMPT_TOTAL_MAX="${APPLEWORM_PROMPT_TOTAL_MAX:-52000}"
export APPLEWORM_PROMPT_MEM_MAX="${APPLEWORM_PROMPT_MEM_MAX:-14000}"
export APPLEWORM_PROMPT_AUDIT_MAX="${APPLEWORM_PROMPT_AUDIT_MAX:-5000}"
export APPLEWORM_PROMPT_HOT_MAX="${APPLEWORM_PROMPT_HOT_MAX:-4000}"
export APPLEWORM_PROMPT_CVE_MAX="${APPLEWORM_PROMPT_CVE_MAX:-4000}"
export APPLEWORM_PROMPT_RESEARCH_MAX="${APPLEWORM_PROMPT_RESEARCH_MAX:-5500}"
export APPLEWORM_PROMPT_BOUNTY_MAX="${APPLEWORM_PROMPT_BOUNTY_MAX:-5000}"
export APPLEWORM_PROMPT_YIELD_MAX="${APPLEWORM_PROMPT_YIELD_MAX:-4000}"
export APPLEWORM_PROMPT_CHAIN_MAX="${APPLEWORM_PROMPT_CHAIN_MAX:-4000}"
export APPLEWORM_PROMPT_RECALL_WINDOW="${APPLEWORM_PROMPT_RECALL_WINDOW:-40}"
export APPLEWORM_PROMPT_HOT_N="${APPLEWORM_PROMPT_HOT_N:-8}"
export APPLEWORM_PROMPT_COVERAGE_N="${APPLEWORM_PROMPT_COVERAGE_N:-16}"
export APPLEWORM_PROMPT_CVE_N="${APPLEWORM_PROMPT_CVE_N:-8}"
export APPLEWORM_PROMPT_RESEARCH_N="${APPLEWORM_PROMPT_RESEARCH_N:-6}"
export APPLEWORM_PROMPT_BOUNTY_N="${APPLEWORM_PROMPT_BOUNTY_N:-6}"
export APPLEWORM_PROMPT_YIELD_N="${APPLEWORM_PROMPT_YIELD_N:-6}"
export APPLEWORM_PROMPT_CHAIN_N="${APPLEWORM_PROMPT_CHAIN_N:-6}"

# Codex is a fallback backend, so give it a more compact context and faster
# stall recycling while preserving the Sol model and low reasoning effort.
export APPLEWORM_CODEX_REASONING_EFFORT="${APPLEWORM_CODEX_REASONING_EFFORT:-low}"
export APPLEWORM_CODEX_PROMPT_TOTAL_MAX="${APPLEWORM_CODEX_PROMPT_TOTAL_MAX:-36000}"
export APPLEWORM_CODEX_PROMPT_MEM_MAX="${APPLEWORM_CODEX_PROMPT_MEM_MAX:-5000}"
export APPLEWORM_CODEX_PROMPT_AUDIT_MAX="${APPLEWORM_CODEX_PROMPT_AUDIT_MAX:-2200}"
export APPLEWORM_CODEX_PROMPT_HOT_MAX="${APPLEWORM_CODEX_PROMPT_HOT_MAX:-2200}"
export APPLEWORM_CODEX_PROMPT_CVE_MAX="${APPLEWORM_CODEX_PROMPT_CVE_MAX:-2200}"
export APPLEWORM_CODEX_PROMPT_RESEARCH_MAX="${APPLEWORM_CODEX_PROMPT_RESEARCH_MAX:-2800}"
export APPLEWORM_CODEX_PROMPT_BOUNTY_MAX="${APPLEWORM_CODEX_PROMPT_BOUNTY_MAX:-2800}"
export APPLEWORM_CODEX_PROMPT_YIELD_MAX="${APPLEWORM_CODEX_PROMPT_YIELD_MAX:-2200}"
export APPLEWORM_CODEX_PROMPT_CHAIN_MAX="${APPLEWORM_CODEX_PROMPT_CHAIN_MAX:-2200}"
export APPLEWORM_CODEX_PROMPT_COVERAGE_MAX="${APPLEWORM_CODEX_PROMPT_COVERAGE_MAX:-2800}"
export APPLEWORM_CODEX_PROMPT_RECALL_WINDOW="${APPLEWORM_CODEX_PROMPT_RECALL_WINDOW:-18}"
export APPLEWORM_CODEX_PROMPT_HOT_N="${APPLEWORM_CODEX_PROMPT_HOT_N:-4}"
export APPLEWORM_CODEX_PROMPT_COVERAGE_N="${APPLEWORM_CODEX_PROMPT_COVERAGE_N:-6}"
export APPLEWORM_CODEX_PROMPT_CVE_N="${APPLEWORM_CODEX_PROMPT_CVE_N:-5}"
export APPLEWORM_CODEX_PROMPT_RESEARCH_N="${APPLEWORM_CODEX_PROMPT_RESEARCH_N:-3}"
export APPLEWORM_CODEX_PROMPT_BOUNTY_N="${APPLEWORM_CODEX_PROMPT_BOUNTY_N:-3}"
export APPLEWORM_CODEX_PROMPT_YIELD_N="${APPLEWORM_CODEX_PROMPT_YIELD_N:-3}"
export APPLEWORM_CODEX_PROMPT_CHAIN_N="${APPLEWORM_CODEX_PROMPT_CHAIN_N:-3}"
export APPLEWORM_CODEX_CYCLE_TIMEOUT_MS="${APPLEWORM_CODEX_CYCLE_TIMEOUT_MS:-5400000}"
export APPLEWORM_CODEX_CYCLE_STALL_MS="${APPLEWORM_CODEX_CYCLE_STALL_MS:-1800000}"
export APPLEWORM_CODEX_MAX_WORKERS="${APPLEWORM_CODEX_MAX_WORKERS:-1}"
# Local-first MLX offload (mlx_lm.server on :8899). Best-effort: the runner falls back
# to frontier if the server is down. Manage the server with scripts/mlx-server.sh {ensure|stop}.
# Fast profile loads Qwen2.5-14B-Instruct-4bit (~8.5GB). Quality profile loads
# Qwen3-Coder-30B-A3B-Instruct-3bit (~12-14GB weight files; runtime+cache overhead is higher),
# so the governor scales the hunt pool down and quality is unloaded after use.
export APPLEWORM_LOCAL_LLM="${APPLEWORM_LOCAL_LLM:-1}"
export APPLEWORM_MEM_BIN="${APPLEWORM_MEM_BIN:-$ROOT/bin/appleworm-mem}"
export APPLEWORM_LAB_RESOURCES_CONFIG="${APPLEWORM_LAB_RESOURCES_CONFIG:-$ROOT/config/lab-resources.yaml}"
export APPLEWORM_HEADROOM="${APPLEWORM_HEADROOM:-1}"
export APPLEWORM_HEADROOM_URL="${APPLEWORM_HEADROOM_URL:-http://127.0.0.1:8787}"
export APPLEWORM_HEADROOM_K3_URL="${APPLEWORM_HEADROOM_K3_URL:-http://127.0.0.1:8789}"
export APPLEWORM_HEADROOM_MODE="${APPLEWORM_HEADROOM_MODE:-cache}"

exec node runner/hunt-orchestrator.mjs

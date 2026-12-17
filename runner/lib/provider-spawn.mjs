// Pure helpers for spawning the Claude CLI and for the per-provider environment-failure circuit breaker.
// Kept side-effect free (no hunt-orchestrator import) so they are unit-testable.

// claude + optional RTK proxy. Returns { missing: true } when claude cannot be resolved (caller must NOT
// spawn); falls back to a direct claude spawn when the RTK proxy is enabled but rtk cannot be resolved.
export function buildClaudeCommand({ args, claudeBin, rtkBin, rtkProxy }) {
  if (!claudeBin) return { missing: true, command: "", args, rtkProxy: false, rtkFallback: false };
  if (!rtkProxy) return { command: claudeBin, args, rtkProxy: false, rtkFallback: false };
  if (!rtkBin) return { command: claudeBin, args, rtkProxy: false, rtkFallback: true };
  return { command: rtkBin, args: ["proxy", claudeBin, ...args], rtkProxy: true, rtkFallback: false };
}

// Headless `claude -p` work orders are scheduled by the orchestrator, never by the model. Tools that let the CLI
// outlive its work order (self-armed wakeups, session crons, remote triggers) keep the process alive after the
// cycle finished: the worker slot idles, the cycle-boundary source reload blocks, and the model is re-invoked for
// unleased self-directed ticks (observed 2026-12-13: hunter cycles armed ScheduleWakeup up to 1500s with the
// autonomous-loop sentinel). Single source of truth for every multi-turn headless claude spawn.
export const HEADLESS_CLAUDE_DISALLOWED_TOOLS = Object.freeze(["ScheduleWakeup", "CronCreate", "RemoteTrigger"]);
// Place before another --option (or last): --disallowedTools is variadic and would swallow following positionals.
export function headlessClaudeGuardArgs() {
  return ["--disallowedTools", HEADLESS_CLAUDE_DISALLOWED_TOOLS.join(",")];
}

const ENV_EXIT_CODES = new Set([126, 127]);
const ENV_SPAWN_ERRORS = new Set(["ENOENT", "EACCES"]);

// Deterministic environment failure: retrying cannot help until the operator/environment changes.
// claude CLI error block when the gateway/upstream is down (e.g. headroom proxy stale DNS): 5xx + typed error.
export const CLAUDE_UPSTREAM_UNAVAILABLE_RE = /\bAPI Error:?\s*5\d\d\b[\s\S]{0,200}"type":\s*"(?:connection_error|api_error|overloaded_error)"/;

export function isEnvironmentFailure({ failureClass, exitCode, spawnErrorCode } = {}) {
  return failureClass === "binary-missing"
    || failureClass === "upstream-unavailable"
    || ENV_EXIT_CODES.has(Number(exitCode))
    || ENV_SPAWN_ERRORS.has(String(spawnErrorCode || ""));
}

// Consecutive-environment-failure breaker. Failures are counted per provider keyed by
// (failureClass, exitCode); a different key or a non-environment failure restarts the count, a success
// closes the breaker. After `threshold` consecutive identical failures it opens for `cooldownMs`; when the
// cooldown lapses it is half-open (one more identical failure re-opens it immediately).
export function createProviderBreaker({ threshold = 5, cooldownMs = 15 * 60 * 1000, now = Date.now } = {}) {
  const state = new Map(); // provider -> { key, consecutive, openUntil }
  const get = (p) => { if (!state.has(p)) state.set(p, { key: "", consecutive: 0, openUntil: 0 }); return state.get(p); };
  return {
    isOpen(provider) { return now() < get(provider).openUntil; },
    openUntil(provider) { return get(provider).openUntil; },
    snapshot(provider) { return { ...get(provider) }; },
    // Returns { opened, consecutive, key } — opened is true only on the call that opens the breaker.
    record(provider, { ok = false, failureClass = "", exitCode = null, spawnErrorCode = "" } = {}) {
      const s = get(provider);
      if (ok) { s.key = ""; s.consecutive = 0; s.openUntil = 0; return { opened: false, consecutive: 0, key: "" }; }
      if (!isEnvironmentFailure({ failureClass, exitCode, spawnErrorCode })) {
        s.key = ""; s.consecutive = 0;
        return { opened: false, consecutive: 0, key: "" };
      }
      const key = `${failureClass}|${exitCode ?? spawnErrorCode ?? ""}`;
      s.consecutive = key === s.key ? s.consecutive + 1 : 1;
      s.key = key;
      let opened = false;
      if (s.consecutive >= threshold && now() >= s.openUntil) {
        s.openUntil = now() + cooldownMs;
        s.consecutive = threshold - 1; // half-open after cooldown: one more failure re-opens
        opened = true;
      }
      return { opened, consecutive: opened ? threshold : s.consecutive, key };
    },
  };
}

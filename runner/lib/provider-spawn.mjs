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

const ENV_EXIT_CODES = new Set([126, 127]);
const ENV_SPAWN_ERRORS = new Set(["ENOENT", "EACCES"]);

// Deterministic environment failure: retrying cannot help until the operator/environment changes.
export function isEnvironmentFailure({ failureClass, exitCode, spawnErrorCode } = {}) {
  return failureClass === "binary-missing"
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

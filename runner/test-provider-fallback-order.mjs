import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

import { chooseFallbackBackend, fallbackWorkerCapForState, claudeCredentialEnv, isClaudeApiFailure } from "./provider-fallback-order.mjs";

const healthy = {
  claudeCapped: true,
  codexAuthDead: false,
  codexCapped: false,
  codexCapFresh: false,
  k3Usable: true,
  veniceUsable: false,
  preferVenice: false,
  mlxUsable: true,
  mlxEnabled: true,
};

assert.equal(chooseFallbackBackend({ ...healthy, claudeCapped: false, preferVenice: true, veniceUsable: true }), "venice",
  "a healthy preferred Venice provider must be eligible for ordinary hunt cycles");
assert.equal(chooseFallbackBackend({ ...healthy, claudeCapped: false, preferVenice: false, veniceUsable: true }), "claude",
  "operators can keep Claude primary while leaving Venice available as a fallback");
assert.equal(
  fallbackWorkerCapForState({
    ...healthy,
    preferVenice: true,
    veniceUsable: true,
    maxWorkers: 8,
    codexMaxWorkers: 3,
    k3MaxWorkers: 4,
    veniceMaxWorkers: 2,
  }),
  2,
  "Venice routing must honor its own concurrency cap",
);

assert.equal(chooseFallbackBackend({ ...healthy, claudeApiUsable: true }), "claude-api");
assert.equal(chooseFallbackBackend({ ...healthy, claudeCapped: false, claudeApiUsable: true }), "claude");
assert.equal(chooseFallbackBackend({ ...healthy, claudeApiUsable: false }), "k3");
// Mixed pool: the single serial API worker keeps first pick, and the remaining
// slots go to the next free fallback (Codex/K3 cap-safe lanes) instead of idling.
assert.equal(chooseFallbackBackend({ ...healthy, claudeApiUsable: true, claudeApiBusy: true }), "k3",
  "a busy API slot must fall through to the next fallback, never a second API worker");
assert.equal(chooseFallbackBackend({ ...healthy, claudeApiUsable: true, claudeApiBusy: true, preferCodexOverK3: true }), "codex");
assert.equal(chooseFallbackBackend({ ...healthy, claudeApiUsable: true, claudeApiBusy: false, preferCodexOverK3: true }), "claude-api",
  "an idle API slot keeps first pick ahead of Codex/K3");
assert.equal(fallbackWorkerCapForState({ ...healthy, claudeApiUsable: true, preferCodexOverK3: true, maxWorkers: 8, codexMaxWorkers: 3, k3MaxWorkers: 4 }), 4,
  "pool = one API worker + the Codex cap");
assert.equal(fallbackWorkerCapForState({ ...healthy, claudeApiUsable: true, maxWorkers: 8, codexMaxWorkers: 3, k3MaxWorkers: 4 }), 5,
  "pool = one API worker + the K3 cap when K3 is preferred");
assert.equal(fallbackWorkerCapForState({ ...healthy, claudeApiUsable: true, preferCodexOverK3: true, maxWorkers: 2, codexMaxWorkers: 3, k3MaxWorkers: 4 }), 2,
  "mixed pool never exceeds maxWorkers");
assert.equal(fallbackWorkerCapForState({ ...healthy, claudeApiUsable: true, codexAuthDead: true, k3Usable: false, mlxEnabled: false, maxWorkers: 8, codexMaxWorkers: 3, k3MaxWorkers: 4 }), 1,
  "with every other fallback down the pool is the single API worker");
assert.equal(fallbackWorkerCapForState({ ...healthy, claudeApiUsable: true, codexAuthDead: true, k3Usable: false, maxWorkers: 8, codexMaxWorkers: 3, k3MaxWorkers: 4 }), 2,
  "API worker + one MLX worker when MLX hunt is the only other fallback");
const huntSource = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
assert.match(huntSource, /claudeApiBusy: activeClaudeApiCycles\.size > 0/,
  "cycle routing must pass the live API-slot occupancy so concurrent cycles cannot double-book the API worker");
assert.match(huntSource, /if \(onClaudeApi\) activeClaudeApiCycles\.add\(i\);/,
  "the API slot must be claimed synchronously right after routing (no await between check and claim)");
assert.match(huntSource, /activeClaudeApiCycles\.delete\(i\);/,
  "every cycle exit must release the API slot");
const inheritedCredentials = {
  ANTHROPIC_API_KEY: "inherited-key",
  ANTHROPIC_AUTH_TOKEN: "inherited-auth",
  CLAUDE_CODE_OAUTH_TOKEN: "subscription-token",
  CLAUDE_CODE_OAUTH_REFRESH_TOKEN: "refresh-token",
  ANTHROPIC_BASE_URL: "http://127.0.0.1:8787",
  APPLEWORM_VENICE_API_KEY: "venice-secret-must-not-reach-model-workers",
};
const apiEnv = claudeCredentialEnv(inheritedCredentials, "billing-key");
assert.equal(apiEnv.ANTHROPIC_API_KEY, "billing-key");
assert.equal(apiEnv.CLAUDE_CODE_OAUTH_TOKEN, undefined);
assert.equal(apiEnv.CLAUDE_CODE_OAUTH_REFRESH_TOKEN, undefined);
assert.equal(apiEnv.ANTHROPIC_AUTH_TOKEN, undefined);
assert.equal(apiEnv.APPLEWORM_VENICE_API_KEY, undefined);
assert.equal(apiEnv.ANTHROPIC_BASE_URL, inheritedCredentials.ANTHROPIC_BASE_URL);
const subscriptionEnv = claudeCredentialEnv(inheritedCredentials);
assert.equal(subscriptionEnv.ANTHROPIC_API_KEY, undefined);
assert.equal(subscriptionEnv.ANTHROPIC_AUTH_TOKEN, undefined);
assert.equal(subscriptionEnv.APPLEWORM_VENICE_API_KEY, undefined);
assert.equal(subscriptionEnv.CLAUDE_CODE_OAUTH_TOKEN, "subscription-token");
assert.equal(inheritedCredentials.ANTHROPIC_API_KEY, "inherited-key");
// Genuine backend/account failures (structured CLI/API error shapes + account phrases
// + the per-cycle budget cap) must cool down the API fallback.
for (const output of [
  "API Error: 429", "API Error: 401", "API Error: 529",
  'API Error: 400 {"type":"error","error":{"type":"authentication_error"}}',
  '{"type":"rate_limit_error","message":"..."}',
  '{"type":"overloaded_error"}',
  "credit balance is too low", "Invalid API key", "invalid x-api-key",
  "Exceeded USD budget", "Error: Reached max budget", "error_max_budget_usd",
]) {
  assert.equal(isClaudeApiFailure(output, 0), true, output);
}
// Empty/near-empty output with a non-zero exit = the request never ran (connectivity,
// auth, or a CLI crash) → cool down.
assert.equal(isClaudeApiFailure("connection failed", 1), true);
assert.equal(isClaudeApiFailure("", 1), true);
assert.equal(isClaudeApiFailure("completed", 0), false);

// Regression: a productive cycle whose summary discusses security-research vocabulary
// (authentication, unauthorized, rate limit, billing, overloaded) is NOT a backend
// failure. auth-bypass / mie-bypass are live focus classes, so these words appear in
// normal transcripts; a bare-word scan would false-cool-down the whole API fallback.
const authProse = "Audited the authentication boundary: the daemon accepts an unauthorized caller and the rate limit never engages. The billing entitlement check is absent and the service looked overloaded under contention. Required artifact satisfied, lease released.";
assert.ok(authProse.length > 200);
assert.equal(isClaudeApiFailure(authProse, 0), false, "auth-bypass prose on a clean exit must not cool down the API");
// A non-zero exit AFTER a substantial transcript is a benign cycle end (max-turns, a
// last-turn tool error, or the per-cycle budget stopping an otherwise-complete cycle);
// the backend is healthy, so it must not be cooled down.
assert.equal(isClaudeApiFailure(authProse, 143), false, "a full transcript + non-zero exit is a benign cycle end, not a backend outage");
assert.equal(isClaudeApiFailure(authProse, 1), false);

const hunterSource = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
const routingFunctions = ["claudeApiUsable", "allProvidersDown"].map((name) => {
  const declaration = hunterSource.match(new RegExp(`function ${name}\\([^]*?\\n\\}`));
  assert.ok(declaration, name);
  return declaration[0];
}).join("\n");
const routingState = vm.createContext({
  CLAUDE_API_KEY: "billing-key",
  claudeCapped: true,
  claudeApiCooldownUntilMs: 0,
  claudeProviderRejected: () => false,
  claudeUnavailableForRouting: () => true,
  codexAuthDead: true,
  codexCapped: true,
  codexCapFresh: () => true,
  codexContentFlagFresh: () => false,
  veniceUsable: () => false,
  k3Usable: () => false,
  mlxUsable: false,
});
vm.runInContext(routingFunctions, routingState);
assert.equal(vm.runInContext("claudeApiUsable()", routingState), true);
assert.equal(vm.runInContext("allProvidersDown()", routingState), false);
routingState.claudeApiCooldownUntilMs = Date.now() + 60000;
assert.equal(vm.runInContext("claudeApiUsable()", routingState), false);
assert.equal(vm.runInContext("allProvidersDown()", routingState), true);
routingState.veniceUsable = () => true;
assert.equal(vm.runInContext("allProvidersDown()", routingState), false,
  "a healthy Venice provider must keep the circuit breaker open");
routingState.veniceUsable = () => false;
routingState.claudeApiCooldownUntilMs = 0;
routingState.claudeCapped = false;
assert.equal(vm.runInContext("claudeApiUsable()", routingState), false);
routingState.claudeCapped = true;
routingState.claudeProviderRejected = () => true;
assert.equal(vm.runInContext("claudeApiUsable()", routingState), false);
routingState.claudeProviderRejected = () => false;
routingState.CLAUDE_API_KEY = "";
assert.equal(vm.runInContext("claudeApiUsable()", routingState), false);
assert.match(hunterSource, /if \(onClaudeApi\) args\.push\("--max-budget-usd", "5"\)/);
assert.match(hunterSource, /const probeEnv = claudeCredentialEnv\(process\.env\)/);
assert.match(hunterSource, /writeJsonLockedAtomicSync\(CLAUDE_API_CAP_STATE_FILE/);

assert.equal(chooseFallbackBackend({ ...healthy, preferCodexOverK3: true }), "codex");
assert.equal(
  fallbackWorkerCapForState({ ...healthy, preferCodexOverK3: true, maxWorkers: 8, codexMaxWorkers: 1, k3MaxWorkers: 8 }),
  1,
);

assert.equal(
  chooseFallbackBackend({ ...healthy, preferCodexOverK3: true, codexCapped: true, codexCapFresh: true }),
  "k3",
);
assert.equal(
  chooseFallbackBackend({ ...healthy, preferCodexOverK3: true, codexContentFlagFresh: true }),
  "k3",
);
assert.equal(
  fallbackWorkerCapForState({
    ...healthy,
    preferCodexOverK3: true,
    codexContentFlagFresh: true,
    maxWorkers: 8,
    codexMaxWorkers: 1,
    k3MaxWorkers: 6,
  }),
  6,
);
assert.equal(chooseFallbackBackend({ ...healthy, preferCodexOverK3: false }), "k3");

assert.equal(chooseFallbackBackend({ ...healthy, claudeCapped: false }), "claude");

// Codex capped WITHIN the reprobe window is treated as down (timer gate).
assert.equal(
  chooseFallbackBackend({ ...healthy, preferCodexOverK3: true, codexCapped: true, codexCapFresh: true }),
  "k3",
);

// Codex capped with an EXPIRED window is selectable by the pure function; the caller (hunt-orchestrator.mjs)
// MUST run probeCodexHealth() before leasing a lead. This test pins the contract.
assert.equal(
  chooseFallbackBackend({ ...healthy, preferCodexOverK3: true, codexCapped: true, codexCapFresh: false }),
  "codex",
);

// MLX is the backend of last resort when Claude, Codex, and K3 are all down AND MLX hunt is enabled.
assert.equal(
  chooseFallbackBackend({
    claudeCapped: true,
    preferCodexOverK3: true,
    codexAuthDead: true,
    codexCapped: false,
    codexCapFresh: false,
    k3Usable: false,
    mlxUsable: true,
    mlxEnabled: true,
  }),
  "mlx",
);
assert.equal(
  fallbackWorkerCapForState({
    claudeCapped: true,
    preferCodexOverK3: true,
    codexAuthDead: true,
    codexCapped: false,
    codexCapFresh: false,
    k3Usable: false,
    mlxUsable: true,
    mlxEnabled: true,
    maxWorkers: 8,
    codexMaxWorkers: 1,
    k3MaxWorkers: 8,
  }),
  1,
);

// MLX is NOT chosen for hunt work when MLX hunt is disabled, even if the local model is healthy.
assert.equal(
  chooseFallbackBackend({
    claudeCapped: true,
    preferCodexOverK3: true,
    codexAuthDead: true,
    codexCapped: false,
    codexCapFresh: false,
    k3Usable: false,
    mlxUsable: true,
    mlxEnabled: false,
  }),
  "none",
);

// MLX is not chosen when it is not usable, even if all frontier providers are down.
assert.equal(
  chooseFallbackBackend({
    claudeCapped: true,
    preferCodexOverK3: true,
    codexAuthDead: true,
    codexCapped: false,
    codexCapFresh: false,
    k3Usable: false,
    mlxUsable: false,
  }),
  "none",
);

console.log("provider fallback order tests: PASS");

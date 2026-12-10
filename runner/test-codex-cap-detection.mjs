#!/usr/bin/env node
// Regression: the codex usage cap must be detected even when the cap notice is far from the end of
// an attempt. Observed on M2 2026-07-31: codex was capped until Aug 5, Claude was capped too, yet
// the breaker never tripped and the loop burned ~155 empty cycles/hour (cycles 224 -> 379) with the
// queue frozen at open=503/walled=80. Cause: isCodexUsageCapOutput() was only tested against
// currentAttemptOut.slice(-4000), but a codex attempt echoes an 18KB+ prompt AFTER the stderr cap
// notice, so the notice fell outside the tail and codexCapped was cleared every cycle.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

function constFromSource(name) {
  const line = source.split("\n").find((l) => l.startsWith(`const ${name} = /`));
  assert.ok(line, `could not locate ${name} in hunt-orchestrator.mjs`);
  return new Function(`${line}\nreturn ${name};`)();
}

const USAGE_CAP_RE = constFromSource("USAGE_CAP_RE");
const CODEX_HARD_CAP_RE = constFromSource("CODEX_HARD_CAP_RE");

// The exact stderr line observed in hunt.log.
const REAL_CAP_LINE =
  "[stderr] ERROR: You've hit your usage limit. Visit https://chatgpt.com/codex/settings/usage " +
  "to purchase more credits or try again at Aug 5th, 2026 6:09 AM.";

// A codex attempt: cap notice first, then a large echoed prompt that pushes it out of the tail.
const echoedPrompt = "user\nAUTHORIZED LOCAL SECURITY RESEARCH CONTEXT\n" + "x".repeat(18000);
const cappedAttempt = `${REAL_CAP_LINE}\nOpenAI Codex v0.144.1\n${echoedPrompt}`;

assert.ok(
  cappedAttempt.length > 4000,
  "fixture must exceed the tail window or it does not reproduce the bug",
);
assert.equal(
  USAGE_CAP_RE.test(cappedAttempt.slice(-4000)),
  false,
  "fixture precondition: tail-only detection must MISS this cap (that is the bug)",
);
assert.equal(
  CODEX_HARD_CAP_RE.test(cappedAttempt),
  true,
  "whole-attempt strict scan must catch the cap the tail window missed",
);

// Both real-world spellings.
assert.equal(CODEX_HARD_CAP_RE.test("You've hit your usage limit."), true);
assert.equal(CODEX_HARD_CAP_RE.test("see https://chatgpt.com/codex/settings/usage"), true);

// Must NOT false-fire on an agent's own prose. This is why the broad USAGE_CAP_RE stays tail-only:
// the strict pattern is what makes a whole-attempt scan safe.
const agentProse = [
  "The target enforces a weekly limit on token refresh and resets at 3pm daily.",
  "I checked the plan limit logic in the parser and found no overflow.",
  "The monthly limit counter wraps at 0xFFFF; upgrade to continue was not reachable.",
  "Rate limit handling in the daemon looked correct; 429 responses are retried.",
].join("\n");
assert.equal(
  USAGE_CAP_RE.test(agentProse),
  true,
  "precondition: the broad pattern DOES false-fire on prose, hence tail-only",
);
assert.equal(
  CODEX_HARD_CAP_RE.test(agentProse),
  false,
  "strict codex pattern must not false-fire on agent prose",
);

console.log("ok - codex cap detection survives the tail window and rejects agent prose");

// codexCapped must NOT be cleared eagerly. The codex CLI exits 0 while printing its usage-cap
// error, so an exit-code-based clear still fired every cycle; release is owned by the reprobe
// window in allProvidersDown() instead.
const capBlockStart = source.indexOf("// Codex's OWN usage cap");
assert.ok(capBlockStart >= 0, "could not locate the codex cap-marking comment");
// allProvidersDown() is defined ~300 lines EARLIER in the file, so it cannot be the end anchor.
const capBlock = source.slice(capBlockStart, capBlockStart + 2000);
assert.ok(capBlock.length > 0, "could not locate the codex cap-marking block");
const capBlockCode = capBlock
  .split("\n")
  .filter((l) => !l.trim().startsWith("//"))
  .join("\n");
assert.doesNotMatch(
  capBlockCode,
  /codexCapped = false/,
  "codexCapped must not be cleared eagerly; the reprobe window releases it",
);
assert.match(
  source,
  /function codexCapFresh\(\) \{\s*return Date\.now\(\) - lastCodexCapMs < CLAUDE_REPROBE_MS;\s*\}/,
  "codexCapFresh must own the codex cap reprobe window",
);
assert.match(
  source,
  /const codexDown = codexAuthDead \|\| \(codexCapped && codexCapFresh\(\)\)/,
  "provider breaker must use codexCapFresh instead of clearing codexCapped eagerly",
);
assert.match(
  source,
  /if \(codexCapped && !codexCapFresh\(\)\) \{\s*await probeCodexHealth\(env, "re-admission"\);/,
  "expired codex cap window must trigger an explicit re-admission probe",
);
console.log("ok - codexCapped is released by the reprobe window, not an eager clear");

// Auth-dead: hardware-key re-auth failure must match the single shared regex (8.8k silent child-exit cycles, 2026-12).
const CODEX_AUTH_DEAD_RE = constFromSource("CODEX_AUTH_DEAD_RE");
assert.equal(CODEX_AUTH_DEAD_RE.test("ERROR: You're approved for Daybreak Blue, but this response cannot be shown as this session was not authenticated with one of your authorized hardware keys. Please re-authenticate with your hardware key and try your request again."), true);
assert.equal(CODEX_AUTH_DEAD_RE.test("401 Unauthorized"), true);
assert.equal(CODEX_AUTH_DEAD_RE.test(REAL_CAP_LINE), false);
assert.equal((source.match(/please log out and sign in/g) || []).length, 1, "auth-dead regex must be defined once");
console.log("auth-dead detection ok");

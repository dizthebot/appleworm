#!/usr/bin/env node
// Regression: the dual-outage circuit breaker must LATCH.
//
// Observed on M2 2026-07-31: Claude and codex both usage-capped, K3 probe failing, so
// allProvidersDown() should have been true — yet the loop never paused. It spun ~3.7 cycles/min
// producing zero hunt records while the escalation queue stayed frozen at open=503/walled=80 for
// three hours. Instrumented over 22 cycles, claudeCapped was set on only 5 of them: it oscillated.
//
// Cause: providerGuard() called forceClaudeProbe() while down, and forceClaudeProbe zeroes
// lastClaudeProbeMs. That turned the documented "probe Claude every 30m" contract into a probe
// every loop round, and any probe that succeeded on the cheap TRIAGE_MODEL called clearClaudeCap(),
// re-opening the breaker before it could latch.
//
// A first attempt gated the force-probe on !providerTripped. That does NOT work, and this test pins
// why: providerTripped is only set once allProvidersDown() returns true, which the probe itself
// prevents, so the gate is always open and behaviour is unchanged.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

const start = source.indexOf("function providerGuard(");
assert.ok(start >= 0, "could not locate providerGuard() in hunt-orchestrator.mjs");
const end = source.indexOf("\n  return { pause: true };", start);
assert.ok(end > start, "could not locate the end of providerGuard()");
const body = source.slice(start, end);

// The guard must go through the rate-limited probe whenever the subscription is marked capped.
// 2026-10-17: the probe was gated on allProvidersDown(), so while codex or the Claude API served
// cycles nothing re-checked the subscription; a reset session window sat idle for 90 minutes while
// cycles were billed to the API. Pin the CONTRACT (capped flag routes to the interval-limited probe),
// not the argument list.
const CONTRACT = /if \(claudeCapped\) maybeProbeClaudeReturn\(env, model\);/;
assert.match(body, CONTRACT, "providerGuard must re-probe a capped subscription on the interval");
assert.doesNotMatch(
  body,
  /if \(allProvidersDown\([^)]*\)\) maybeProbeClaudeReturn\(/,
  "the probe must not be gated on every provider being down (codex-up never reclaims Claude)",
);
// Adversarial edge: the pattern must still reject a guard that swaps in a different probe entry point.
assert.doesNotMatch(
  "if (claudeCapped) probeClaudeNow(env, model);",
  CONTRACT,
  "the contract pattern must still reject a guard that bypasses maybeProbeClaudeReturn",
);
// maybeProbeClaudeReturn must keep owning the interval check (the latch depends on it).
const probeStart = source.indexOf("function maybeProbeClaudeReturn(");
const probeBody = source.slice(probeStart, source.indexOf("\n}\n", probeStart));
assert.match(probeBody, /if \(now - lastClaudeProbeMs < intervalMs\) return;/, "probe must honor its interval");
// A restart after a session-window reset must not stay capped: the startup probe clears a restored cap.
const startupStart = source.indexOf("function probeClaudeStartupCap(");
const startupBody = source.slice(startupStart, source.indexOf("\n}\n", startupStart));
assert.match(startupBody, /clearClaudeCap\(\)/, "a successful startup probe must clear the persisted cap");
// Strip comments first: the body deliberately *describes* forceClaudeProbe in prose.
const bodyCode = body
  .split("\n")
  .filter((l) => !l.trim().startsWith("//"))
  .join("\n");
assert.doesNotMatch(
  bodyCode,
  /forceClaudeProbe\(/,
  "providerGuard must not call the clock-zeroing probe — that is what defeats the latch",
);

// Model the interaction that actually matters: a probe that clears the cap prevents the trip,
// which keeps providerTripped false, which re-opens any gate keyed on providerTripped.
function simulate({ mode, rounds = 10, codexUp = false, subscriptionReset = false }) {
  let claudeCapped = true;
  let providerTripped = false;
  let clockBypassingProbes = 0;
  let paused = 0;
  const codexDown = !codexUp;
  const k3Unusable = true;
  let lastProbeRound = -Infinity;
  const REPROBE_ROUNDS = 6; // stand-in for the 30m interval

  for (let round = 0; round < rounds; round++) {
    const down = () => claudeCapped && codexDown && k3Unusable;

    // "down-check-only" is the 2026-10-17 bug: the interval probe only ran when every provider was down.
    const probeEligible = mode === "capped-interval" ? claudeCapped : down();
    if (probeEligible) {
      const forceProbe =
        mode === "always-force" || (mode === "gated-on-tripped" && !providerTripped);
      if (forceProbe) {
        clockBypassingProbes++;
        claudeCapped = false; // a cheap-model probe "succeeds" and clears the cap
        lastProbeRound = round;
      } else if (round - lastProbeRound >= REPROBE_ROUNDS) {
        lastProbeRound = round;
        claudeCapped = false;
      }
    }

    if (down()) {
      providerTripped = true;
      paused++;
    } else {
      providerTripped = false;
      if (!subscriptionReset) claudeCapped = true; // the next real cycle rediscovers the cap
    }
  }
  return { clockBypassingProbes, paused, providerTripped, claudeCapped };
}

const always = simulate({ mode: "always-force" });
assert.equal(always.paused, 0, "precondition: the original path never paused (that is the bug)");
assert.equal(always.clockBypassingProbes, 10, "the original path bypassed the clock every round");

// The rejected first attempt behaves identically — this is the trap the comment warns about.
const gated = simulate({ mode: "gated-on-tripped" });
assert.equal(
  gated.paused,
  0,
  "gating the force-probe on !providerTripped must NOT be treated as a fix: it never pauses either",
);

const fixed = simulate({ mode: "interval-only" });
assert.equal(fixed.clockBypassingProbes, 0, "the fixed path must never bypass the reprobe clock");
assert.ok(fixed.paused > 0, "the fixed path must actually latch and pause");

const fixedLatch = simulate({ mode: "capped-interval" });
assert.equal(fixedLatch.clockBypassingProbes, 0, "the capped-interval probe must never bypass the reprobe clock");
assert.ok(fixedLatch.paused > 0, "the capped-interval probe must still latch on dual outage");

// 2026-10-17 regression: subscription window reset while codex serves cycles.
const stuck = simulate({ mode: "down-check-only", codexUp: true, subscriptionReset: true, rounds: 20 });
assert.equal(stuck.claudeCapped, true, "precondition: probing only when all providers are down never reclaims Claude");
const reclaimed = simulate({ mode: "capped-interval", codexUp: true, subscriptionReset: true, rounds: 20 });
assert.equal(reclaimed.claudeCapped, false, "a capped subscription must be re-probed and reclaimed while codex serves");

console.log("ok - provider-guard honors the reprobe interval, latches on dual outage, and reclaims a reset subscription");

// Codex recovery: providerGuard must reprobe a latched codexAuthDead/expired codexCapped on a bounded interval,
// even while Claude is healthy (the fallback-branch probe never ran then).
assert.match(source, /maybeProbeCodexRecovery\(env\);/, "providerGuard must call maybeProbeCodexRecovery");
assert.match(source, /function maybeProbeCodexRecovery\([\s\S]*?CLAUDE_REPROBE_MS[\s\S]*?probeCodexHealth\(env, "guard-recovery"\)/, "codex recovery probe must be interval-bounded and use probeCodexHealth");
console.log("codex recovery reprobe contract ok");

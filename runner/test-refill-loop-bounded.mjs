#!/usr/bin/env node
// Regression: the inner refill loop must be bounded so the outer loop — and with it the provider
// circuit breaker — keeps running.
//
// Observed on M2 2026-07-31: with Claude capped, codex capped until Aug 5 and K3 on cooldown, every
// cycle fast-failed in seconds. active.size therefore never reached `want`, so
//
//   while (active.size < want && launched < n) { ...launch...; await sleep(1500); }
//
// never exited. Control never returned to the top of the outer loop, so providerGuard() ran exactly
// once at startup: 222 cycles were launched in one hour with 6 [provider-state] lines total (all
// from the first two minutes) and 0 "PAUSING new cycles" events ever recorded. The queue stayed
// frozen at open=503/captured=0/walled=80 for four hours.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

assert.match(
  source,
  /while \(active\.size < want && launched < n && launchedThisPass < want\)/,
  "the refill loop must be bounded by launchedThisPass",
);
assert.match(source, /let launchedThisPass = 0;/, "launchedThisPass must be reset each outer pass");

// Model the pathological case: every launched cycle completes immediately, so active.size stays 0.
function refill({ bounded, want, n, maxIterations = 10000 }) {
  let launched = 0;
  let iterations = 0;
  let launchedThisPass = 0;
  const activeSize = () => 0; // cycles fast-fail: they are never in flight when we re-check

  while (
    activeSize() < want &&
    launched < n &&
    (!bounded || launchedThisPass < want) &&
    iterations < maxIterations
  ) {
    iterations++;
    launched++;
    launchedThisPass++;
  }
  return { launched, iterations, exited: iterations < maxIterations };
}

const WANT = 4;
const N = 10000;

const unbounded = refill({ bounded: false, want: WANT, n: N });
assert.equal(
  unbounded.launched,
  10000,
  "precondition: unbounded refill keeps launching until the cycle budget is gone — it never yields " +
    "back to the outer loop, which is the bug",
);

const bounded = refill({ bounded: true, want: WANT, n: N });
assert.equal(bounded.launched, WANT, "bounded refill must launch at most `want` cycles per pass");
assert.ok(bounded.exited, "bounded refill must exit so the outer loop re-runs providerGuard()");

// The bound must not starve a healthy pool: when cycles stay in flight, the original
// active.size < want condition is what stops the loop, and it must still stop at `want`.
function refillHealthy({ want, n }) {
  let launched = 0;
  let inFlight = 0;
  let launchedThisPass = 0;
  while (inFlight < want && launched < n && launchedThisPass < want) {
    launched++;
    launchedThisPass++;
    inFlight++; // healthy cycles stay active
  }
  return { launched, inFlight };
}
const healthy = refillHealthy({ want: WANT, n: N });
assert.equal(healthy.launched, WANT, "a healthy pool must still fill to `want`");
assert.equal(healthy.inFlight, WANT, "the bound must not reduce achievable concurrency");

console.log("ok - refill loop is bounded per pass so the circuit breaker keeps being evaluated");

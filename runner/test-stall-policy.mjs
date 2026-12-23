#!/usr/bin/env node
import assert from "node:assert/strict";
import { stallDecision, timingKillSuffix } from "./stall-policy.mjs";

const start = 1_000_000;

assert.equal(stallDecision({
  nowMs: start + 4 * 60_000,
  cycleStartedMs: start,
  lastProgressMs: start,
  stallMs: 5 * 60_000,
  minRuntimeMs: 30 * 60_000,
}).action, "wait");

{
  const d = stallDecision({
    nowMs: start + 10 * 60_000,
    cycleStartedMs: start,
    lastProgressMs: start,
    stallMs: 5 * 60_000,
    minRuntimeMs: 30 * 60_000,
    currentCpuSeconds: 20,
    lastCpuSeconds: 10,
  });
  assert.equal(d.action, "defer");
  assert.equal(d.reason, "cpu-progress");
  assert.equal(d.resetProgressClock, true);
}

{
  const d = stallDecision({
    nowMs: start + 10 * 60_000,
    cycleStartedMs: start,
    lastProgressMs: start,
    stallMs: 5 * 60_000,
    minRuntimeMs: 30 * 60_000,
    currentCpuSeconds: 10,
    lastCpuSeconds: 10,
  });
  assert.equal(d.action, "defer");
  assert.equal(d.reason, "min-runtime");
  assert.equal(d.early, true);
}

{
  const d = stallDecision({
    nowMs: start + 40 * 60_000,
    cycleStartedMs: start,
    lastProgressMs: start + 34 * 60_000,
    stallMs: 5 * 60_000,
    minRuntimeMs: 30 * 60_000,
    currentCpuSeconds: 10,
    lastCpuSeconds: 10,
  });
  assert.equal(d.action, "kill");
  assert.equal(d.reason, "stall");
  assert.equal(d.runtimeMs, 40 * 60_000);
  assert.equal(d.idleMs, 6 * 60_000);
}

// Fast hung-child reap: output-idle past hungStallMs with a flat, measurable CPU trace and past
// min-runtime is a dead child (claude/codex CLI hung at startup) — kill it instead of waiting the
// full stallMs window. Reported as a normal "stall" kill with hung:true and early:false.
{
  const d = stallDecision({
    nowMs: start + 35 * 60_000,
    cycleStartedMs: start,
    lastProgressMs: start,           // idle == runtime == 35m (hung from launch)
    stallMs: 90 * 60_000,
    hungStallMs: 20 * 60_000,
    minRuntimeMs: 30 * 60_000,
    currentCpuSeconds: 0.1,
    lastCpuSeconds: 0,
  });
  assert.equal(d.action, "kill");
  assert.equal(d.reason, "stall");
  assert.equal(d.hung, true);
  assert.equal(d.early, false);
  assert.equal(d.idleMs, 35 * 60_000);
}

// A CPU-burning but output-silent cycle (VM verify / fuzzer) is NOT reaped early by the hung path.
{
  const d = stallDecision({
    nowMs: start + 35 * 60_000,
    cycleStartedMs: start,
    lastProgressMs: start,
    stallMs: 90 * 60_000,
    hungStallMs: 20 * 60_000,
    minRuntimeMs: 30 * 60_000,
    currentCpuSeconds: 400,
    lastCpuSeconds: 10,
  });
  assert.equal(d.action, "wait");
}

// The hung path respects the min-runtime floor: no too-soon reap before minRuntimeMs.
{
  const d = stallDecision({
    nowMs: start + 22 * 60_000,
    cycleStartedMs: start,
    lastProgressMs: start,
    stallMs: 90 * 60_000,
    hungStallMs: 20 * 60_000,
    minRuntimeMs: 30 * 60_000,
    currentCpuSeconds: 0.1,
    lastCpuSeconds: 0,
  });
  assert.equal(d.action, "wait");
}

// The hung path never fires when CPU is unmeasurable (conservative — unknown != hung).
{
  const d = stallDecision({
    nowMs: start + 35 * 60_000,
    cycleStartedMs: start,
    lastProgressMs: start,
    stallMs: 90 * 60_000,
    hungStallMs: 20 * 60_000,
    minRuntimeMs: 30 * 60_000,
  });
  assert.equal(d.action, "wait");
}

// hungStallMs is a no-op when it is not shorter than stallMs (nothing to reap early).
{
  const d = stallDecision({
    nowMs: start + 35 * 60_000,
    cycleStartedMs: start,
    lastProgressMs: start,
    stallMs: 30 * 60_000,
    hungStallMs: 30 * 60_000,
    minRuntimeMs: 30 * 60_000,
    currentCpuSeconds: 0.1,
    lastCpuSeconds: 0,
  });
  // idle 35m >= stallMs 30m, cpu flat, past min-runtime -> normal stall kill (not the hung path)
  assert.equal(d.action, "kill");
  assert.equal(d.reason, "stall");
  assert.notEqual(d.hung, true);
}

assert.equal(
  timingKillSuffix({ runtimeMs: 1234, idleMs: 567, deferrals: 2, early: true, cpuSeconds: 1.24 }),
  " (runtime=1234ms idle=567ms deferrals=2 early=1 cpu=1.2s)",
);

assert.equal(
  timingKillSuffix({ runtimeMs: 2100000, idleMs: 2100000, hung: true, cpuSeconds: 0.1 }),
  " (runtime=2100000ms idle=2100000ms hung=1 cpu=0.1s)",
);

console.log("stall-policy tests passed");

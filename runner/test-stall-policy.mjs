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

assert.equal(
  timingKillSuffix({ runtimeMs: 1234, idleMs: 567, deferrals: 2, early: true, cpuSeconds: 1.24 }),
  " (runtime=1234ms idle=567ms deferrals=2 early=1 cpu=1.2s)",
);

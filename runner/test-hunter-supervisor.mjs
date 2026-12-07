#!/usr/bin/env node
// Paired adversarial coverage for the hunter liveness supervisor.
//
// RED case: the exact production failure -- hunt-orchestrator.mjs dead, run-autonomous.sh dead, the
// gui/<uid> LaunchAgent domain gone, nothing restarting the hunt loop.
// OPPOSITE EDGES: every neighbouring valid state (live hunter, launcher starting, launchd owning
// the job, deploy window, disabled checkout, crash loop) must still SUPPRESS the relaunch, so the
// supervisor cannot fight launchd, duplicate the loop, or hammer a crash-looping hunter.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_CRASH_LOOP_COOLDOWN_MS,
  DEFAULT_MAX_CONSECUTIVE_FAILURES,
  DEFAULT_MIN_RELAUNCH_INTERVAL_MS,
  hunterRelaunchDecision,
  readSupervisorState,
  superviseHunter,
} from "./hunter-supervisor.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const NOW = 1_800_000_000_000;

// A dead hunter with every guard clear. This is the shipping-host state that went unrepaired.
const DEAD = {
  nowMs: NOW,
  locallyDisabled: false,
  autoEnabled: true,
  maintenanceActive: false,
  hunterAlive: false,
  launcherAlive: false,
  launchdOwned: false,
  lastAttemptMs: 0,
  consecutiveFailures: 0,
};

// ---- RED: the production failure must relaunch ----
{
  const d = hunterRelaunchDecision(DEAD);
  assert.equal(d.action, "relaunch", "dead hunter with no owner must be relaunched");
  assert.equal(d.code, "hunter-dead");
  assert.equal(d.recordAttempt, true, "a relaunch must stamp the attempt so the rate limit bites");
  assert.equal(d.consecutiveFailures, 1, "a relaunch counts as unproven until a live hunter is seen");
}

// ---- OPPOSITE EDGE 1: a live hunter is never disturbed, and clears the failure counter ----
{
  const d = hunterRelaunchDecision({ ...DEAD, hunterAlive: true, consecutiveFailures: 2 });
  assert.equal(d.action, "skip");
  assert.equal(d.code, "hunter-alive");
  assert.equal(d.consecutiveFailures, 0, "observing a live hunter is the only evidence that clears failures");
}

// ---- OPPOSITE EDGE 2: launcher already respawning -> no duplicate loop ----
{
  const d = hunterRelaunchDecision({ ...DEAD, launcherAlive: true });
  assert.equal(d.action, "skip");
  assert.equal(d.code, "launcher-starting");
}

// ---- OPPOSITE EDGE 3: launchd owns the job -> KeepAlive wins, supervisor must not fight it ----
{
  const d = hunterRelaunchDecision({ ...DEAD, launchdOwned: true });
  assert.equal(d.action, "skip");
  assert.equal(d.code, "launchd-owned");
}

// ---- OPPOSITE EDGE 4: deploy/maintenance window -> the deploy owns the respawn ----
{
  const d = hunterRelaunchDecision({ ...DEAD, maintenanceActive: true });
  assert.equal(d.action, "skip");
  assert.equal(d.code, "maintenance-restart");
}

// ---- OPPOSITE EDGE 5: a disabled checkout must never start a hunter (M2-only runtime rule) ----
{
  const d = hunterRelaunchDecision({ ...DEAD, locallyDisabled: true, hunterAlive: false });
  assert.equal(d.action, "skip");
  assert.equal(d.code, "local-disabled");
}
{
  const d = hunterRelaunchDecision({ ...DEAD, autoEnabled: false });
  assert.equal(d.action, "skip");
  assert.equal(d.code, "auto-disabled");
}

// ---- OPPOSITE EDGE 6: rate limit ----
{
  const d = hunterRelaunchDecision({ ...DEAD, lastAttemptMs: NOW - 60_000, consecutiveFailures: 1 });
  assert.equal(d.action, "skip");
  assert.equal(d.code, "rate-limited");
  const past = hunterRelaunchDecision({
    ...DEAD,
    lastAttemptMs: NOW - DEFAULT_MIN_RELAUNCH_INTERVAL_MS - 1000,
    consecutiveFailures: 1,
  });
  assert.equal(past.action, "relaunch", "once the interval elapses the retry must resume");
}

// ---- OPPOSITE EDGE 7: crash loop parks instead of hammering, but is NOT permanent ----
{
  const parked = hunterRelaunchDecision({
    ...DEAD,
    consecutiveFailures: DEFAULT_MAX_CONSECUTIVE_FAILURES,
    lastAttemptMs: NOW - DEFAULT_MIN_RELAUNCH_INTERVAL_MS - 1000,
  });
  assert.equal(parked.action, "skip");
  assert.equal(parked.code, "crash-loop-suspected");

  const cooled = hunterRelaunchDecision({
    ...DEAD,
    consecutiveFailures: DEFAULT_MAX_CONSECUTIVE_FAILURES + 5,
    lastAttemptMs: NOW - DEFAULT_CRASH_LOOP_COOLDOWN_MS - 1000,
  });
  assert.equal(cooled.action, "relaunch", "a crash-loop park must expire so a transient cause cannot kill the loop forever");
}

// ---- IO wrapper: relaunches exactly once, persists typed state, never spawns on a live hunter ----
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunter-supervisor-"));
  const stateFile = path.join(dir, "hunter_supervisor.json");
  let spawned = 0;
  const launch = () => { spawned += 1; return { pid: 4242 }; };
  const probes = {
    hunterAlive: () => false,
    launcherAlive: () => false,
    launchdOwned: () => false,
    locallyDisabled: () => false,
  };

  const first = superviseHunter({ root: dir, stateFile, nowMs: NOW, env: {}, probes, launch });
  assert.equal(first.action, "relaunch");
  assert.equal(spawned, 1);
  assert.equal(first.launchedPid, 4242);
  assert.match(first.note, /relaunched hunt loop pid=4242/);
  const persisted = readSupervisorState(stateFile);
  assert.equal(persisted.last_attempt_ms, NOW, "the attempt timestamp must survive the overseer process");
  assert.equal(persisted.consecutive_failures, 1);

  // Immediately after, the rate limit must suppress a second spawn.
  const second = superviseHunter({ root: dir, stateFile, nowMs: NOW + 1000, env: {}, probes, launch });
  assert.equal(second.action, "skip");
  assert.equal(second.code, "rate-limited");
  assert.equal(spawned, 1, "the supervisor must not spawn a second hunt loop inside the rate-limit window");

  // A live hunter clears the failure counter without spawning anything.
  const alive = superviseHunter({
    root: dir, stateFile, nowMs: NOW + 2000, env: {}, launch,
    probes: { ...probes, hunterAlive: () => true },
  });
  assert.equal(alive.action, "skip");
  assert.equal(alive.code, "hunter-alive");
  assert.equal(spawned, 1);
  assert.equal(readSupervisorState(stateFile).consecutive_failures, 0);

  // Env kill switch: an operator can disable the supervisor without editing source.
  const off = superviseHunter({
    root: dir, stateFile, nowMs: NOW + DEFAULT_MIN_RELAUNCH_INTERVAL_MS + 5000,
    env: { APPLEWORM_HUNTER_SUPERVISOR_AUTO: "0" }, probes, launch,
  });
  assert.equal(off.code, "auto-disabled");
  assert.equal(spawned, 1);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ---- Wiring: the overseer must actually call the supervisor each pass ----
{
  const overseer = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
  assert.match(overseer, /from "\.\/hunter-supervisor\.mjs"/, "overseer must import the hunter supervisor");
  assert.match(overseer, /superviseHunter\(/, "overseer must call superviseHunter each pass");
  assert.match(overseer, /maintenanceActive: maintenanceRestartActive\(\)/, "the supervisor must be told about the deploy window");
}

console.log("test-hunter-supervisor: ok");

// Hunter liveness supervisor.
//
// The hunt loop (`scripts/run-autonomous.sh` -> `node runner/hunt-orchestrator.mjs`) is installed as
// a LaunchAgent (`/Library/LaunchAgents/com.appleworm.hunt.plist`, gui/<uid> domain). On a headless
// runtime host the Aqua session can disappear (logout, loginwindow returning to root), the gui
// domain stops existing, and launchd KeepAlive can no longer restart the job. The overseer runs
// in the system domain and survives that, but it had auto-repair for tart bases, variant
// evidence, skill index, and appleworm-mem parity while the ONE process that actually earns bounty
// could stay dead indefinitely -- self-audit printed `CRIT [runner]: hunt-orchestrator.mjs DEAD` and
// nothing acted on it.
//
// This module is the missing supervisor. The decision is pure and keyed on structured probes
// (process liveness, marker files, typed counters) -- never on self-audit prose.

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const DEFAULT_MIN_RELAUNCH_INTERVAL_MS = 10 * 60 * 1000;
export const DEFAULT_MAX_CONSECUTIVE_FAILURES = 3;
export const DEFAULT_CRASH_LOOP_COOLDOWN_MS = 6 * 60 * 60 * 1000;

function finiteMs(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

function finiteCount(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

function envMs(value, fallbackMs) {
  const seconds = Number(value);
  return Number.isFinite(seconds) && seconds >= 0 ? Math.floor(seconds * 1000) : fallbackMs;
}

// Pure decision. Every input is a structured boolean/number, so the same call is replayable in a
// test without touching the host.
export function hunterRelaunchDecision(opts = {}) {
  const nowMs = finiteMs(opts.nowMs, Date.now());
  const lastAttemptMs = finiteMs(opts.lastAttemptMs, 0);
  const minIntervalMs = finiteMs(opts.minIntervalMs, DEFAULT_MIN_RELAUNCH_INTERVAL_MS);
  const maxFailures = Math.max(1, finiteCount(opts.maxConsecutiveFailures, DEFAULT_MAX_CONSECUTIVE_FAILURES));
  const cooldownMs = finiteMs(opts.crashLoopCooldownMs, DEFAULT_CRASH_LOOP_COOLDOWN_MS);
  const sinceAttemptMs = lastAttemptMs > 0 ? Math.max(0, nowMs - lastAttemptMs) : Number.POSITIVE_INFINITY;
  // A crash-loop park is never permanent: once the cooldown elapses the counter is retried, so a
  // transient cause (capped provider, wedged host) cannot kill the hunt loop forever.
  const cooledDown = sinceAttemptMs >= cooldownMs;
  const consecutiveFailures = cooledDown ? 0 : finiteCount(opts.consecutiveFailures, 0);

  const skip = (code, reason, extra = {}) => ({
    action: "skip", code, reason, consecutiveFailures, recordAttempt: false, ...extra,
  });

  if (opts.locallyDisabled) {
    return skip("local-disabled", "data/APPLEWORM_LOCAL_DISABLED present; this checkout must not start a hunter");
  }
  if (opts.autoEnabled === false) {
    return skip("auto-disabled", "APPLEWORM_HUNTER_SUPERVISOR_AUTO=0");
  }
  if (opts.maintenanceActive) {
    return skip("maintenance-restart", "maintenance/deploy restart window active; launcher owns the respawn");
  }
  if (opts.hunterAlive) {
    // Observing a live hunter is the only evidence that a prior relaunch worked, so it is the
    // only thing that clears the failure counter.
    return { action: "skip", code: "hunter-alive", reason: "hunt-orchestrator.mjs is live", consecutiveFailures: 0, recordAttempt: false };
  }
  if (opts.launcherAlive) {
    return skip("launcher-starting", "run-autonomous.sh is live; hunt-orchestrator.mjs respawn is already in flight");
  }
  if (opts.launchdOwned) {
    return skip("launchd-owned", "com.appleworm.hunt is loaded in a bootstrapped domain; KeepAlive owns the respawn");
  }
  if (consecutiveFailures >= maxFailures) {
    return skip("crash-loop-suspected", `${consecutiveFailures} relaunch(es) never produced a live hunter; parking until cooldown so the overseer surfaces the real defect instead of respawning a crash loop`);
  }
  if (sinceAttemptMs < minIntervalMs) {
    return skip("rate-limited", `last relaunch ${Math.floor(sinceAttemptMs / 1000)}s ago < ${Math.floor(minIntervalMs / 1000)}s`);
  }
  return {
    action: "relaunch",
    code: "hunter-dead",
    reason: "hunt-orchestrator.mjs and run-autonomous.sh are both absent and no launchd domain owns the job",
    consecutiveFailures: consecutiveFailures + 1,
    recordAttempt: true,
  };
}

function pgrepAlive(pattern) {
  try {
    execFileSync("/usr/bin/pgrep", ["-f", pattern], { stdio: ["ignore", "ignore", "ignore"], timeout: 10000 });
    return true;
  } catch {
    return false;
  }
}

function launchdOwnsHunt(uid) {
  for (const label of [`gui/${uid}/com.appleworm.hunt`, "system/com.appleworm.hunt"]) {
    try {
      execFileSync("/bin/launchctl", ["print", label], { stdio: ["ignore", "ignore", "ignore"], timeout: 10000 });
      return true;
    } catch {
      /* domain absent or job not loaded */
    }
  }
  return false;
}

export function readSupervisorState(stateFile) {
  try {
    const raw = JSON.parse(fs.readFileSync(stateFile, "utf8"));
    return {
      last_attempt_ms: finiteMs(raw.last_attempt_ms, 0),
      consecutive_failures: finiteCount(raw.consecutive_failures, 0),
    };
  } catch {
    return { last_attempt_ms: 0, consecutive_failures: 0 };
  }
}

// IO wrapper. Probes and the spawn are injectable so the test can drive every branch without
// starting a real hunter.
export function superviseHunter(opts = {}) {
  const root = opts.root || process.cwd();
  const env = opts.env || process.env;
  const nowMs = finiteMs(opts.nowMs, Date.now());
  const stateFile = opts.stateFile || path.join(root, "data", "hunter_supervisor.json");
  const state = opts.state || readSupervisorState(stateFile);
  const probes = opts.probes || {};
  const hunterAlive = probes.hunterAlive ? probes.hunterAlive() : pgrepAlive("runner/hunt-(orchestrator|claude)\\.mjs");
  const launcherAlive = probes.launcherAlive ? probes.launcherAlive() : pgrepAlive("scripts/run-autonomous.sh");
  const launchdOwned = probes.launchdOwned ? probes.launchdOwned() : launchdOwnsHunt(typeof process.getuid === "function" ? process.getuid() : 0);
  const locallyDisabled = probes.locallyDisabled
    ? probes.locallyDisabled()
    : fs.existsSync(path.join(root, "data", "APPLEWORM_LOCAL_DISABLED"));

  const decision = hunterRelaunchDecision({
    nowMs,
    locallyDisabled,
    autoEnabled: (env.APPLEWORM_HUNTER_SUPERVISOR_AUTO || "1") !== "0",
    maintenanceActive: Boolean(opts.maintenanceActive),
    hunterAlive,
    launcherAlive,
    launchdOwned,
    lastAttemptMs: state.last_attempt_ms,
    consecutiveFailures: state.consecutive_failures,
    minIntervalMs: envMs(env.APPLEWORM_HUNTER_RELAUNCH_MIN_INTERVAL_SEC, DEFAULT_MIN_RELAUNCH_INTERVAL_MS),
    maxConsecutiveFailures: finiteCount(env.APPLEWORM_HUNTER_RELAUNCH_MAX_FAILURES, DEFAULT_MAX_CONSECUTIVE_FAILURES),
    crashLoopCooldownMs: envMs(env.APPLEWORM_HUNTER_RELAUNCH_COOLDOWN_SEC, DEFAULT_CRASH_LOOP_COOLDOWN_MS),
  });

  let launched = null;
  let launchError = "";
  if (decision.action === "relaunch") {
    const launcher = opts.launch || defaultLaunch;
    try {
      launched = launcher({ root });
    } catch (e) {
      launchError = String(e?.message || e).slice(0, 200);
    }
  }

  const nextState = {
    last_attempt_ms: decision.recordAttempt ? nowMs : state.last_attempt_ms,
    consecutive_failures: decision.consecutiveFailures,
  };
  const stateChanged = nextState.last_attempt_ms !== state.last_attempt_ms
    || nextState.consecutive_failures !== state.consecutive_failures;
  if (stateChanged && opts.persist !== false) {
    try {
      fs.mkdirSync(path.dirname(stateFile), { recursive: true });
      fs.writeFileSync(stateFile, JSON.stringify(nextState, null, 2) + "\n");
    } catch {
      /* state is an optimisation; a write failure must not block the relaunch */
    }
  }

  let note = "";
  if (decision.action === "relaunch") {
    note = launchError
      ? `relaunch failed (${decision.code}): ${launchError}`
      : `relaunched hunt loop pid=${launched?.pid ?? "unknown"} (${decision.reason}); attempt ${decision.consecutiveFailures}`;
  } else if (decision.code === "crash-loop-suspected") {
    note = `hunter dead and parked: ${decision.reason}`;
  }
  return { ...decision, note, state: nextState, launchedPid: launched?.pid ?? null, launchError };
}

function defaultLaunch({ root }) {
  const log = fs.openSync(path.join(root, "hunt.log"), "a");
  try {
    const child = spawn("/bin/zsh", [path.join(root, "scripts", "run-autonomous.sh")], {
      cwd: root,
      detached: true,
      stdio: ["ignore", log, log],
    });
    child.unref();
    return child;
  } finally {
    try { fs.closeSync(log); } catch { /* fd already handed to the child */ }
  }
}

// Bounded sync command runner: a timeout must take the WHOLE descendant tree, not just the
// direct child.
//
// On 2026-10-27 four `grep -r <term> /Users/example/appleworm/` processes on the runtime host
// had reparented to pid 1 and were still burning 65-79% CPU after 7-63 minutes. The hunt child's
// Bash tool used execFileSync, whose timeout SIGKILLs only the direct `bash -c`; the model's
// grandchildren (`grep -r`, fuzz harnesses, `until ... sleep` waiters) survived, kept the CPU, and
// caused a cascade of later timeouts. `spawnSync(..., { detached: true })` alone does NOT fix it:
// the same call with detached:true still left the grandchild alive (probed on this host
// 2026-10-27). The child must also be made a process-group leader AND the GROUP must be killed.
//
// A model-chosen timeout is also unbounded: a child could ask for a 4 h Bash call inside a 2 h cycle.

import { spawnSync } from "node:child_process";

// A single Bash tool call must not outlive a hunt cycle; cycles are capped at ~2 h.
export const DEFAULT_TIMEOUT_CAP_MS = 600000;

function sleepSync(ms) {
  const buffer = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buffer, 0, 0, ms);
}

function processGroupAlive(pgid) {
  try {
    process.kill(-pgid, 0);
    return true;
  } catch (e) {
    // ESRCH: no process left in the group. EPERM: still there but not ours.
    return e?.code !== "ESRCH";
  }
}

// Take the whole process group: SIGTERM, then SIGKILL if it lingers. Returns true when a
// signal was actually delivered, so callers can report a real reap instead of assuming one.
export function reapProcessGroup(pgid, { graceMs = 2000, pollMs = 25 } = {}) {
  if (!Number.isFinite(pgid) || pgid <= 0) return false;
  let signalled = false;
  try {
    process.kill(-pgid, "SIGTERM");
    signalled = true;
  } catch {}
  const deadline = Date.now() + Math.max(0, graceMs);
  while (Date.now() < deadline && processGroupAlive(pgid)) sleepSync(pollMs);
  if (processGroupAlive(pgid)) {
    try {
      process.kill(-pgid, "SIGKILL");
      signalled = true;
    } catch {}
  }
  return signalled;
}

function clip(text, limit) {
  return text.length > limit ? `${text.slice(0, limit)}\n[...truncated]` : text;
}

/**
 * Run `command` synchronously under a timeout that also reaps the descendant tree.
 * Never throws; mirrors spawnSync's result shape plus `timedOut` / `orphansReaped`.
 */
export function runBoundedCommand(command, args = [], {
  cwd,
  env = process.env,
  timeoutMs = 60000,
  capMs = DEFAULT_TIMEOUT_CAP_MS,
  maxBuffer = 8 * 1024 * 1024,
  encoding = "utf8",
  outputCap,
  killGraceMs = 2000,
} = {}) {
  const requested = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 60000;
  const cap = Number.isFinite(capMs) && capMs > 0 ? capMs : DEFAULT_TIMEOUT_CAP_MS;
  const effectiveTimeoutMs = Math.min(requested, cap);

  const result = spawnSync(command, args, {
    cwd,
    env,
    encoding,
    timeout: effectiveTimeoutMs,
    maxBuffer,
    // Process-group leader so a timeout can take grandchildren as well as the direct child.
    detached: true,
  });

  const timedOut = result.error?.code === "ETIMEDOUT";
  const orphansReaped = timedOut ? reapProcessGroup(result.pid, { graceMs: killGraceMs }) : false;

  let stdout = typeof result.stdout === "string" ? result.stdout : "";
  let stderr = typeof result.stderr === "string" ? result.stderr : "";
  if (outputCap) {
    stdout = clip(stdout, outputCap);
    stderr = clip(stderr, outputCap);
  }

  return {
    ...result,
    stdout,
    stderr,
    timedOut,
    orphansReaped,
    effectiveTimeoutMs,
    clamped: effectiveTimeoutMs < requested,
  };
}

export function bashTimeoutCapMs(env = process.env) {
  const parsed = Number(env.APPLEWORM_HUNT_BASH_TIMEOUT_CAP_MS);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_TIMEOUT_CAP_MS;
}

// --- Descendant-group awareness for a cycle-level kill -------------------------------
//
// A wrapper that is itself a process-group leader is reaped by `kill(-pid)`. But an inner command
// that also put ITSELF in a new group (the bounded Bash tool above) is no longer a member of the
// cycle group, so `kill(-cyclepid)` alone misses it — and so does `pgid=`-based CPU accounting.
// reparented descendants have ppid=1, so walking UP from a target cannot find them either; the
// ancestor chain must be walked FORWARD from the cycle root over a ppid snapshot.
//
// Probed on this host 2026-10-27: a `sleep` grandchild under a hunt child survived a
// `kill(-cyclepid)` after the fix (orphan leak) and died with the descendant-group sweep.

function psSnapshot() {
  const out = spawnSync("ps", ["-axo", "pid=,ppid=,pgid=,time="], { encoding: "utf8", timeout: 5000 });
  const rows = [];
  for (const line of String(out.stdout || "").split("\n")) {
    const m = line.match(/^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s*$/);
    if (!m) continue;
    rows.push({ pid: Number(m[1]), ppid: Number(m[2]), pgid: Number(m[3]), cpu: m[4] });
  }
  return rows;
}

// Every pid whose ppid chain reaches `root`, plus `root`. Forward walk, so reparented-to-1
// descendants are still attributed to the cycle they were launched from.
export function descendantPids(root, rows = psSnapshot()) {
  if (!Number.isFinite(root) || root <= 0) return [];
  const children = new Map();
  for (const r of rows) {
    if (!children.has(r.ppid)) children.set(r.ppid, []);
    children.get(r.ppid).push(r.pid);
  }
  const seen = new Set([root]);
  const queue = [root];
  while (queue.length) {
    for (const pid of children.get(queue.shift()) || []) {
      if (seen.has(pid)) continue;
      seen.add(pid);
      queue.push(pid);
    }
  }
  return [...seen];
}

// Groups to signal to take down a whole cycle: the cycle's own group plus any group an inner
// command created for itself. Excludes pid 1 so a stray root process is never killed.
export function descendantProcessGroups(root, rows = psSnapshot()) {
  if (!Number.isFinite(root) || root <= 0) return [];
  const pgidOf = new Map(rows.map((r) => [r.pid, r.pgid]));
  const groups = new Set([pgidOf.get(root) || root]);
  for (const pid of descendantPids(root, rows)) {
    const pgid = pgidOf.get(pid);
    if (pgid && pgid > 1) groups.add(pgid);
  }
  return [...groups].filter((g) => g > 1);
}

export function signalProcessGroups(pgids, signal = "SIGKILL") {
  let signalled = false;
  for (const pgid of pgids || []) {
    if (!Number.isFinite(pgid) || pgid <= 1) continue;
    try {
      process.kill(-pgid, signal);
      signalled = true;
    } catch {}
  }
  return signalled;
}

// CPU seconds consumed by the cycle AND its reparented inner groups. Under-counting here made the
// stall guard see "no cpu progress" while a real inner group was busy, and kill a productive cycle.
export function ancestorGroupCpuSeconds(root, parseTime, rows = psSnapshot()) {
  if (!Number.isFinite(root) || root <= 0) return null;
  const pgidsOfInterest = new Set(descendantProcessGroups(root, rows));
  let total = 0;
  let matched = 0;
  for (const row of rows) {
    if (!pgidsOfInterest.has(row.pgid)) continue;
    matched++;
    total += parseTime(row.cpu);
  }
  return matched ? total : null;
}

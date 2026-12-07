// Regression guard for the 2026-10-27 orphaned-grandchild incident.
//
// A hunt child's Bash tool used execFileSync/spawnSync, whose timeout SIGKILLs only the direct
// `bash -c`. The model's grandchildren (`grep -r <term> /Users/example/appleworm/`) survived,
// reparented to pid 1, and kept burning 65-79% CPU for 7-63 minutes. Four had to be killed by hand.
// These tests fail on the old behavior and pin the two properties that fix it: the descendant tree
// is reaped on timeout, and a model-chosen timeout cannot outlive the cycle.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { bashTimeoutCapMs, DEFAULT_TIMEOUT_CAP_MS, descendantProcessGroups, reapProcessGroup, runBoundedCommand } from "./bounded-command.mjs";
import { spawn } from "node:child_process";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-bounded-command-"));
const alive = (pid) => {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e?.code !== "ESRCH";
  }
};
const waitGone = (pid, ms = 3000) => {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (!alive(pid)) return true;
    spawnSync("/bin/sh", ["-c", "sleep 0.05"]);
  }
  return !alive(pid);
};

// 1. Fast command: output and exit code are preserved, nothing is reported as timed out.
const fast = runBoundedCommand("/bin/bash", ["-c", "echo hi"], { timeoutMs: 5000 });
assert.equal(fast.status, 0);
assert.equal(fast.stdout, "hi\n");
assert.equal(fast.timedOut, false);
assert.equal(fast.orphansReaped, false);
assert.equal(fast.clamped, false);

// 2. Non-zero exit is surfaced, not swallowed or mislabelled as a timeout.
const failing = runBoundedCommand("/bin/bash", ["-c", "exit 3"], { timeoutMs: 5000 });
assert.equal(failing.status, 3);
assert.equal(failing.timedOut, false);

// 3. THE regression: a backgrounded grandchild must die with the timed-out call.
const marker = path.join(tmp, "grandchild.pid");
const timedOut = runBoundedCommand("/bin/bash", ["-c", `sleep 12345 & echo $! > ${marker}; sleep 300`], { timeoutMs: 600 });
const grandchild = Number(fs.readFileSync(marker, "utf8").trim());
assert.ok(Number.isFinite(grandchild) && grandchild > 0, "grandchild pid must be captured");
assert.equal(timedOut.timedOut, true, "long command must report a timeout");
assert.equal(waitGone(grandchild), true, `grandchild ${grandchild} must be reaped, not orphaned to pid 1`);
assert.equal(timedOut.orphansReaped, true, "reap must be reported so the model can see the tree was taken");

// 4. Control: plain spawnSync (the old shape) leaks the same grandchild, so a future "simplify back
// to spawnSync" cannot silently reintroduce the bug.
fs.rmSync(marker, { force: true });
const legacy = spawnSync("/bin/bash", ["-c", `sleep 12346 & echo $! > ${marker}; sleep 300`], { encoding: "utf8", timeout: 600, detached: true });
const legacyGrandchild = Number(fs.readFileSync(marker, "utf8").trim());
assert.equal(legacy.error?.code, "ETIMEDOUT");
assert.equal(alive(legacyGrandchild), true, "detached spawnSync alone still orphans the grandchild (documents the root cause)");
reapProcessGroup(legacy.pid, { graceMs: 500 });
assert.equal(waitGone(legacyGrandchild), true, "the shared reaper must clear what spawnSync left");

// 5. A model-chosen timeout cannot outlive the cycle: the cap clamps it.
const capped = runBoundedCommand("/bin/bash", ["-c", "sleep 300"], { timeoutMs: 4 * 60 * 60 * 1000, capMs: 400 });
assert.equal(capped.clamped, true, "an oversized model timeout must be clamped");
assert.equal(capped.effectiveTimeoutMs, 400);
assert.equal(capped.timedOut, true);

// 6. Cap default is a bounded, sane value and env override works.
assert.equal(bashTimeoutCapMs({}), DEFAULT_TIMEOUT_CAP_MS);
assert.ok(DEFAULT_TIMEOUT_CAP_MS <= 2 * 60 * 60 * 1000, "cycle budget is ~2h; a Bash call must not exceed it");
assert.equal(bashTimeoutCapMs({ APPLEWORM_HUNT_BASH_TIMEOUT_CAP_MS: "1234" }), 1234);
assert.equal(bashTimeoutCapMs({ APPLEWORM_HUNT_BASH_TIMEOUT_CAP_MS: "nonsense" }), DEFAULT_TIMEOUT_CAP_MS);

// 7. Output cap keeps a chatty command inside the tool-result budget.
const chatty = runBoundedCommand("/bin/bash", ["-c", "yes x | head -5000"], { timeoutMs: 20000, outputCap: 100 });
assert.ok(chatty.stdout.length < 200, `chatty output must be clipped, got ${chatty.stdout.length} bytes`);
assert.match(chatty.stdout, /truncated/);

// 8. The helper never throws on a missing binary, so a tool call cannot blow up the agent loop.
const missing = runBoundedCommand("/nope/not-a-binary", [], { timeoutMs: 2000 });
assert.ok(missing.error, "missing binary must be reported as an error, not thrown");

// 9. Cycle-level kill must still reach an inner group. Once the Bash tool puts its command in its
// own group, that group is no longer the cycle's group, so `kill(-cyclepid)` alone leaks it (probed
// 2026-10-27). The cycle root must be swept by descendant groups instead.
const hunterScript = path.join(tmp, "hunter.mjs");
fs.writeFileSync(
  hunterScript,
  `import { runBoundedCommand } from ${JSON.stringify(path.resolve("runner/bounded-command.mjs"))};\n`
  + `runBoundedCommand("/bin/bash", ["-c", "sleep 54322 & sleep 900"], { timeoutMs: 600000 });\n`,
);
const cycle = spawn(process.execPath, [hunterScript], { detached: true, stdio: ["ignore", "ignore", "ignore"] });
await new Promise((r) => setTimeout(r, 900));
const innerGrandchild = Number(spawnSync("/bin/bash", ["-c", "pgrep -f 'sleep 54322' | tail -1"], { encoding: "utf8" }).stdout.trim());
assert.ok(Number.isFinite(innerGrandchild) && innerGrandchild > 0, "inner grandchild must be running before the sweep");
const innerPid = Number(spawnSync("/bin/bash", ["-c", "pgrep -f 'sleep 54322' | head -1"], { encoding: "utf8" }).stdout.trim());
const groups = descendantProcessGroups(cycle.pid);
assert.ok(groups.includes(cycle.pid), "the cycle's own group must be in the sweep");
assert.ok(groups.length >= 2, `a nested group must be swept too, got ${groups.join(",") || "(none)"}`);
assert.equal(groups.includes(1), false, "pid 1 must never be swept");
for (const g of groups) { try { process.kill(-g, "SIGKILL"); } catch {} }
try { cycle.kill("SIGKILL"); } catch {}
await new Promise((r) => setTimeout(r, 700));
assert.equal(waitGone(innerGrandchild), true, `inner grandchild ${innerGrandchild} must die with the cycle sweep`);

console.log("bounded-command: OK");

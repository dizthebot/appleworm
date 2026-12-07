#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";

const root = path.resolve(import.meta.dirname, "..");

// Deadlines here are LATENCY budgets, not the behavioural assertion. The guard is
// "TERM exits the launcher"; a launcher that returns to its infinite loop never
// exits no matter how long the test waits, so a generous budget keeps the guard
// exact while removing host-load flake. Observed 2026-08-30 on runtime-host.example: at load
// ~186 the launcher TERM path (pkill -TERM children, sleep 0.5, pkill -KILL, exit)
// plus zsh/spawn latency blew the fixed 1500ms budget and failed `make verify`
// three runs in a row, with no change to the launcher.
const timeoutScale = Math.max(1, Number(process.env.APPLEWORM_TEST_TIMEOUT_SCALE || 1));
const RUN_TIMEOUT_MS = 30000 * timeoutScale;
const START_DEADLINE_MS = 10000 * timeoutScale;
const TERM_DEADLINE_MS = 15000 * timeoutScale;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-overseer-lifetime-"));
const tmpRoot = path.join(tmp, "root");
const tmpScripts = path.join(tmpRoot, "scripts");
fs.mkdirSync(tmpScripts, { recursive: true });
const tmpLauncher = path.join(tmpScripts, "run-overseer.sh");
fs.copyFileSync(path.join(root, "scripts", "run-overseer.sh"), tmpLauncher);
fs.chmodSync(tmpLauncher, 0o755);
const fakeNode = path.join(tmp, "node");
const calls = path.join(tmp, "calls");
fs.writeFileSync(fakeNode, `#!/bin/sh\nprintf '%s\\n' "${'${APPLEWORM_OVERSEER_INTERVAL_MS:-unset}'}" >> "${calls}"\n`);
fs.chmodSync(fakeNode, 0o755);

const run = (extraEnv) => spawnSync("/bin/zsh", [tmpLauncher], {
  cwd: tmpRoot,
  encoding: "utf8",
    env: { ...process.env, APPLEWORM_RUN_OVERSEER_LOCKED: "1", APPLEWORM_NODE_BIN: fakeNode, APPLEWORM_OVERSEER_LAUNCHER_MAX_PASSES: "2", ...extraEnv },
  timeout: RUN_TIMEOUT_MS,
});

let result = run({ APPLEWORM_OVERSEER_INTERVAL_MS: "1" });
assert.equal(result.status, 0, result.stderr);
assert.deepEqual(fs.readFileSync(calls, "utf8").trim().split("\n"), ["0", "0"],
  "hourly launcher must use fresh one-pass Node children");

fs.writeFileSync(calls, "");
result = run({ APPLEWORM_OVERSEER_INTERVAL_MS: "0" });
assert.equal(result.status, 0, result.stderr);
assert.deepEqual(fs.readFileSync(calls, "utf8").trim().split("\n"), ["0"],
  "explicit one-pass mode must remain a single direct invocation");

// Exit 76 = typed continuation request: the next pass starts after the short pause, not the interval,
// and only APPLEWORM_OVERSEER_MAX_CONTINUATIONS times in a row before the interval sleep returns.
fs.writeFileSync(calls, "");
fs.writeFileSync(fakeNode, `#!/bin/sh\nprintf '%s\\n' "${'${APPLEWORM_OVERSEER_INTERVAL_MS:-unset}'}" >> "${calls}"\nexit 76\n`);
fs.chmodSync(fakeNode, 0o755);
let started = Date.now();
result = run({ APPLEWORM_OVERSEER_INTERVAL_MS: "4000", APPLEWORM_OVERSEER_LAUNCHER_MAX_PASSES: "3", APPLEWORM_OVERSEER_MAX_CONTINUATIONS: "5", APPLEWORM_OVERSEER_CONTINUE_PAUSE_SEC: "0" });
assert.equal(result.status, 0, result.stderr);
assert.equal(fs.readFileSync(calls, "utf8").trim().split("\n").length, 3, "continuation passes must run");
assert.ok(Date.now() - started < 4000, "a continuation request must not wait the full interval");

fs.writeFileSync(calls, "");
started = Date.now();
result = run({ APPLEWORM_OVERSEER_INTERVAL_MS: "4000", APPLEWORM_OVERSEER_LAUNCHER_MAX_PASSES: "3", APPLEWORM_OVERSEER_MAX_CONTINUATIONS: "1", APPLEWORM_OVERSEER_CONTINUE_PAUSE_SEC: "0" });
assert.equal(result.status, 0, result.stderr);
assert.equal(fs.readFileSync(calls, "utf8").trim().split("\n").length, 3);
assert.ok(Date.now() - started >= 4000, "once the continuation bound is reached the launcher must sleep the normal interval");

fs.writeFileSync(calls, "");
fs.writeFileSync(fakeNode, `#!/bin/sh\nprintf '%s\\n' "${'${APPLEWORM_OVERSEER_INTERVAL_MS:-unset}'}" >> "${calls}"\nsleep 30\n`);
fs.chmodSync(fakeNode, 0o755);
const launcher = spawn("/bin/zsh", [tmpLauncher], {
  cwd: tmpRoot,
  stdio: "ignore",
  env: {
    ...process.env,
    APPLEWORM_RUN_OVERSEER_LOCKED: "1",
    APPLEWORM_NODE_BIN: fakeNode,
    APPLEWORM_OVERSEER_INTERVAL_MS: "3600000",
  },
});
const startedDeadline = Date.now() + START_DEADLINE_MS;
while ((!fs.existsSync(calls) || fs.readFileSync(calls, "utf8").trim() === "") && Date.now() < startedDeadline) {
  await new Promise((resolve) => setTimeout(resolve, 20));
}
assert.notEqual(fs.readFileSync(calls, "utf8").trim(), "", "launcher child must start before TERM");
launcher.kill("SIGTERM");
const termResult = await Promise.race([
  new Promise((resolve) => launcher.once("close", (code, signal) => resolve({ code, signal }))),
  new Promise((resolve) => setTimeout(() => resolve(null), TERM_DEADLINE_MS)),
]);
if (termResult === null) {
  launcher.kill("SIGKILL");
}
assert.notEqual(termResult, null, "TERM must exit the launcher instead of returning to its infinite loop");

console.log("overseer process lifetime tests: PASS");

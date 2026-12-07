#!/usr/bin/env node
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { withFileLockSync } from "./locked-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const supervisor = path.join(ROOT, "runner", "agentd.mjs");
const localDisabled = fs.existsSync(path.join(ROOT, "data", "APPLEWORM_LOCAL_DISABLED"));
const testRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-agentd-test-"));
const testLockPath = path.join(testRoot, "agentd.lock");
const supervisorSource = fs.readFileSync(supervisor, "utf8");
const lockStart = supervisorSource.indexOf("function acquireSingletonLock(");
const lockEnd = supervisorSource.indexOf("\nfunction sleepMs(", lockStart);
assert.ok(lockStart >= 0 && lockEnd > lockStart, "singleton recovery helpers must be present");
const sandbox = { fs, path, process, Buffer, withFileLockSync, LOCK_PATH: testLockPath, LOCK_DIR: testRoot };
vm.runInNewContext(`${supervisorSource.slice(lockStart, lockEnd)}
globalThis.withSingletonLock = withSingletonLock;
globalThis.withSingletonLockAsync = withSingletonLockAsync;`, sandbox);

const exited = spawnSync(process.execPath, ["-e", ""], { timeout: 5000 });
assert.equal(exited.status, 0);
const abandoned = JSON.stringify({ pid: exited.pid, mode: "observe", started_at: "2026-01-01T00:00:00Z" });
fs.writeFileSync(testLockPath, abandoned);
assert.equal(sandbox.withSingletonLock("dry-run", () => {
  assert.equal(JSON.parse(fs.readFileSync(testLockPath)).pid, process.pid);
  return "recovered";
}), "recovered");
assert.equal(fs.existsSync(testLockPath), false);

fs.writeFileSync(testLockPath, abandoned);
assert.equal(await sandbox.withSingletonLockAsync("dry-run", async () => "async-recovered"), "async-recovered");
assert.equal(fs.existsSync(testLockPath), false);

for (const owner of [JSON.stringify({ pid: process.pid }), "{", JSON.stringify({ pid: 0 })]) {
  fs.writeFileSync(testLockPath, owner);
  assert.throws(() => sandbox.withSingletonLock("dry-run", () => assert.fail("lock stolen")), /singleton lock unavailable/);
  assert.equal(fs.readFileSync(testLockPath, "utf8"), owner);
  fs.unlinkSync(testLockPath);
}

fs.writeFileSync(testLockPath, abandoned);
sandbox.process = { pid: process.pid, kill() { throw Object.assign(new Error("denied"), { code: "EPERM" }); } };
assert.throws(() => sandbox.withSingletonLock("dry-run", () => assert.fail("unknown owner stolen")), /singleton lock unavailable/);
assert.equal(fs.readFileSync(testLockPath, "utf8"), abandoned);
fs.unlinkSync(testLockPath);
sandbox.process = process;

fs.writeFileSync(testLockPath, abandoned);
sandbox.process = { pid: process.pid, kill() {
  fs.writeFileSync(testLockPath, "replacement created during owner probe\n");
  throw Object.assign(new Error("dead"), { code: "ESRCH" });
} };
assert.throws(() => sandbox.withSingletonLock("dry-run", () => assert.fail("changed lock stolen")), /lock changed during owner check/);
assert.equal(fs.readFileSync(testLockPath, "utf8"), "replacement created during owner probe\n");
fs.unlinkSync(testLockPath);
sandbox.process = process;

sandbox.withSingletonLock("dry-run", () => {
  fs.renameSync(testLockPath, path.join(testRoot, "original.lock"));
  fs.writeFileSync(testLockPath, "replacement owner\n");
});
assert.equal(fs.readFileSync(testLockPath, "utf8"), "replacement owner\n");
fs.unlinkSync(testLockPath);

sandbox.fs = { ...fs, writeFileSync(target, ...args) {
  if (typeof target === "number") throw Object.assign(new Error("disk full"), { code: "ENOSPC" });
  return fs.writeFileSync(target, ...args);
} };
assert.throws(() => sandbox.withSingletonLock("dry-run", () => assert.fail("unwritten lock accepted")), /disk full/);
assert.equal(fs.existsSync(testLockPath), false);
sandbox.fs = fs;

const guardPath = testLockPath + ".lockdir";
fs.mkdirSync(guardPath);
fs.writeFileSync(path.join(guardPath, "owner.json"), JSON.stringify({ pid: exited.pid, created_ms: 1 }));
const staleGuard = fs.statSync(guardPath).ino;
assert.throws(() => sandbox.withSingletonLock("dry-run", () => assert.fail("stale coordination guard stolen")), /file lock timeout/);
assert.equal(fs.statSync(guardPath).ino, staleGuard);
fs.rmSync(guardPath, { recursive: true });

let createdFd;
const closedFds = [];
sandbox.fs = { ...fs,
  openSync(...args) { const fd = fs.openSync(...args); if (args[0] === testLockPath) createdFd = fd; return fd; },
  fstatSync(fd) { if (fd === createdFd) throw new Error("injected fstat failure"); return fs.fstatSync(fd); },
  closeSync(fd) { closedFds.push(fd); return fs.closeSync(fd); },
};
assert.throws(() => sandbox.withSingletonLock("dry-run", () => assert.fail("unverified descriptor accepted")), /injected fstat failure/);
assert.ok(closedFds.includes(createdFd));
fs.unlinkSync(testLockPath);
sandbox.fs = fs;

fs.writeFileSync(testLockPath, abandoned);
sandbox.fs = { ...fs, closeSync(fd) { fs.closeSync(fd); throw new Error("injected stale close failure"); } };
assert.throws(() => sandbox.withSingletonLock("dry-run", () => assert.fail("stale close failure ignored")), /injected stale close failure/);
assert.equal(fs.readFileSync(testLockPath, "utf8"), abandoned);
fs.unlinkSync(testLockPath);
sandbox.fs = fs;

const symlinkTarget = path.join(testRoot, "not-a-lock.json");
fs.writeFileSync(symlinkTarget, abandoned);
fs.symlinkSync(symlinkTarget, testLockPath);
assert.throws(() => sandbox.withSingletonLock("dry-run", () => assert.fail("symlink lock stolen")), /singleton lock unavailable/);
assert.equal(fs.lstatSync(testLockPath).isSymbolicLink(), true);
assert.equal(fs.readFileSync(symlinkTarget, "utf8"), abandoned);
fs.unlinkSync(testLockPath);

assert.throws(() => sandbox.withSingletonLock("dry-run", () => { throw new Error("callback failed"); }), /callback failed/);
assert.equal(fs.existsSync(testLockPath), false);
await assert.rejects(sandbox.withSingletonLockAsync("dry-run", async () => { throw new Error("async callback failed"); }), /async callback failed/);
assert.equal(fs.existsSync(testLockPath), false);

const worker = `import fs from "node:fs";
import path from "node:path";
import { withFileLockSync } from ${JSON.stringify(pathToFileURL(path.join(ROOT, "runner", "locked-file.mjs")).href)};
const LOCK_PATH = ${JSON.stringify(testLockPath)};
const LOCK_DIR = ${JSON.stringify(testRoot)};
${supervisorSource.slice(lockStart, lockEnd)}
try {
  await withSingletonLockAsync("dry-run", async () => {
    if (process.send) {
      process.send("held");
      await new Promise((resolve) => process.once("message", resolve));
    }
  });
} catch (error) { console.error(error.message); process.exitCode = 1; }`;
const fifo = spawnSync("mkfifo", [testLockPath], { encoding: "utf8", timeout: 5000 });
assert.equal(fifo.status, 0, fifo.stderr);
const fifoProbe = spawnSync(process.execPath, ["--input-type=module", "-e", worker], { encoding: "utf8", timeout: 5000 });
assert.equal(fifoProbe.status, 1, fifoProbe.stderr);
assert.match(fifoProbe.stderr, /not a private regular file/);
assert.equal(fs.lstatSync(testLockPath).isFIFO(), true);
fs.unlinkSync(testLockPath);
const holder = spawn(process.execPath, ["--input-type=module", "-e", worker], { stdio: ["ignore", "ignore", "pipe", "ipc"] });
try {
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("holder did not acquire singleton")), 5000);
    holder.once("message", () => { clearTimeout(timer); resolve(); });
    holder.once("error", (error) => { clearTimeout(timer); reject(error); });
    holder.once("exit", (code) => { clearTimeout(timer); reject(new Error(`holder exited ${code} before readiness`)); });
  });
  const contender = spawnSync(process.execPath, ["--input-type=module", "-e", worker], { encoding: "utf8", timeout: 5000 });
  assert.equal(contender.status, 1, contender.stderr);
  assert.match(contender.stderr, /singleton lock unavailable/);
  assert.equal(JSON.parse(fs.readFileSync(testLockPath)).pid, holder.pid);
  holder.send("release");
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("holder did not release singleton")), 5000);
    holder.once("exit", (code) => { clearTimeout(timer); code === 0 ? resolve() : reject(new Error(`holder exited ${code}`)); });
  });
  assert.equal(fs.existsSync(testLockPath), false);
} finally {
  if (holder.exitCode === null) holder.kill("SIGKILL");
}

function agentdEnv(env = {}) {
  const merged = {
    ...process.env,
    ...env,
    APPLEWORM_AGENTD_LIVE_APPEND: "0",
    APPLEWORM_AGENTD_LOCK_PATH: testLockPath,
    APPLEWORM_AGENTD_WORK_DIR: path.join(testRoot, "work"),
    APPLEWORM_AGENTD_EVENT_LOG: path.join(testRoot, "hunt_events.jsonl"),
    APPLEWORM_AGENTD_STATUS_OUT: path.join(testRoot, "agent_status.json"),
    APPLEWORM_AGENTD_IGNORE_ENABLED_ENV: "1",
    APPLEWORM_AGENTD_DISABLE_DEFAULT_AGENTS: "1",
  };
  delete merged.APPLEWORM_AGENTD_LOCAL_LIVE_OVERRIDE;
  return merged;
}

function run(args, env = {}) {
  return execFileSync(process.execPath, [supervisor, ...args], {
    cwd: ROOT,
    env: agentdEnv(env),
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    timeout: 180000,
  });
}

const off = JSON.parse(run(["--mode", "off"]));
assert.equal(off.schema, "appleworm.agentd.supervisor_status/v1");
assert.equal(off.mode, "off");
assert.deepEqual(off.actions, ["off"]);

const dryRun = JSON.parse(run(["--mode", "dry-run"]));
assert.equal(dryRun.mode, "dry-run");
assert.match(dryRun.registry_rev, /^sha256:/);
assert.deepEqual(dryRun.enabled_agents, []);
assert.ok(dryRun.actions.includes("no-live-append"));

const live = spawnSync(process.execPath, [supervisor, "--mode", "observe"], {
  cwd: ROOT,
  env: agentdEnv(),
  encoding: "utf8",
  maxBuffer: 1024 * 1024,
  timeout: 30000,
});
if (localDisabled) {
  assert.notEqual(live.status, 0);
  assert.match(live.stderr, /refusing agentd mode observe/);
} else {
  assert.equal(live.status, 0, live.stderr);
  const observed = JSON.parse(live.stdout);
  assert.equal(observed.mode, "observe");
  assert.equal(observed.local_disabled, false);
  assert.deepEqual(observed.enabled_agents, []);
  assert.deepEqual(observed.actions, ["parity-observers"]);
  assert.deepEqual(observed.observer_results, []);
}

console.log("agentd-supervisor-ok");

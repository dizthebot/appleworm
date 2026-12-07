import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const DEFAULT_LOCK_TIMEOUT_MS = 15000;
const DEFAULT_STALE_LOCK_MS = 10 * 60 * 1000;

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function lockTimeoutMs(opts = {}) {
  return positiveInt(opts.timeoutMs || process.env.APPLEWORM_NODE_FILE_LOCK_TIMEOUT_MS, DEFAULT_LOCK_TIMEOUT_MS);
}

function staleLockMs(opts = {}) {
  return positiveInt(opts.staleMs || process.env.APPLEWORM_NODE_FILE_LOCK_STALE_MS, DEFAULT_STALE_LOCK_MS);
}

function sleepSync(ms) {
  const wait = Math.max(1, Math.floor(ms));
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, wait);
}

function lockDirFor(file) {
  return `${file}.lockdir`;
}

function processAlive(pid) {
  if (!pid || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e?.code === "EPERM";
  }
}

function readLockOwner(lockDir) {
  try {
    return JSON.parse(fs.readFileSync(path.join(lockDir, "owner.json"), "utf8"));
  } catch {
    return {};
  }
}

function lockAgeMs(lockDir, owner = {}) {
  const createdMs = Number(owner.created_ms || 0);
  if (Number.isFinite(createdMs) && createdMs > 0) return Date.now() - createdMs;
  try {
    return Date.now() - fs.statSync(lockDir).mtimeMs;
  } catch {
    return 0;
  }
}

function maybeBreakStaleLock(lockDir, opts = {}) {
  const owner = readLockOwner(lockDir);
  const age = lockAgeMs(lockDir, owner);
  if (age < staleLockMs(opts)) return false;
  if (processAlive(Number(owner.pid || 0))) return false;
  fs.rmSync(lockDir, { recursive: true, force: true });
  return true;
}

export function withFileLockSync(fileOrLockDir, fn, opts = {}) {
  const lockDir = opts.lockDir ? fileOrLockDir : lockDirFor(fileOrLockDir);
  fs.mkdirSync(path.dirname(lockDir), { recursive: true });
  const deadline = Date.now() + lockTimeoutMs(opts);
  let delay = 25;
  for (;;) {
    try {
      fs.mkdirSync(lockDir, { mode: 0o755 });
      fs.writeFileSync(path.join(lockDir, "owner.json"), JSON.stringify({
        pid: process.pid,
        host: os.hostname(),
        created_ms: Date.now(),
        created_at: new Date().toISOString(),
      }) + "\n");
      try {
        return fn();
      } finally {
        try { fs.rmSync(lockDir, { recursive: true, force: true }); } catch {}
      }
    } catch (e) {
      if (e?.code !== "EEXIST") throw e;
      try {
        if (maybeBreakStaleLock(lockDir, opts)) continue;
      } catch {}
      if (Date.now() >= deadline) {
        throw new Error(`file lock timeout after ${lockTimeoutMs(opts)}ms: ${lockDir}`);
      }
      sleepSync(delay);
      delay = Math.min(delay * 2, 250);
    }
  }
}

function fsyncDir(dir) {
  try {
    const fd = fs.openSync(dir, "r");
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch {}
}

export function writeFileAtomicSync(file, data, opts = {}) {
  const mode = opts.mode || 0o644;
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`);
  let cleanup = true;
  try {
    const fd = fs.openSync(tmp, "w", mode);
    try {
      fs.writeFileSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, file);
    cleanup = false;
    fsyncDir(dir);
  } finally {
    if (cleanup) {
      try { fs.unlinkSync(tmp); } catch {}
    }
  }
}

export function writeFileLockedAtomicSync(file, data, opts = {}) {
  return withFileLockSync(file, () => writeFileAtomicSync(file, data, opts), opts);
}

export function writeJsonAtomicSync(file, value, opts = {}) {
  return writeFileAtomicSync(file, JSON.stringify(value, null, opts.indent ?? 2) + "\n", opts);
}

export function writeJsonLockedAtomicSync(file, value, opts = {}) {
  return writeFileLockedAtomicSync(file, JSON.stringify(value, null, opts.indent ?? 2) + "\n", opts);
}

function appendLineUnlockedSync(file, line, opts = {}) {
  const mode = opts.mode || 0o644;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const fd = fs.openSync(file, "a", mode);
  try {
    fs.writeFileSync(fd, String(line).endsWith("\n") ? String(line) : `${line}\n`);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function appendLineLockedSync(file, line, opts = {}) {
  return withFileLockSync(file, () => appendLineUnlockedSync(file, line, opts), opts);
}

export function appendJsonlLockedSync(file, row, opts = {}) {
  const line = typeof row === "string" ? row : JSON.stringify(row);
  const maxRows = Number(opts.maxRows || 0);
  return withFileLockSync(file, () => {
    if (Number.isFinite(maxRows) && maxRows > 0) {
      let rows = [];
      try { rows = fs.readFileSync(file, "utf8").split("\n").filter(Boolean); } catch {}
      rows.push(line);
      if (rows.length > maxRows) rows = rows.slice(-maxRows);
      writeFileAtomicSync(file, rows.join("\n") + "\n", opts);
      return;
    }
    appendLineUnlockedSync(file, line, opts);
  }, opts);
}

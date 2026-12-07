import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { appendJsonlLockedSync, writeJsonLockedAtomicSync, withFileLockSync } from "./locked-file.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-locked-file-"));
const jsonl = path.join(root, "events.jsonl");

appendJsonlLockedSync(jsonl, { n: 1 }, { maxRows: 2 });
appendJsonlLockedSync(jsonl, { n: 2 }, { maxRows: 2 });
appendJsonlLockedSync(jsonl, { n: 3 }, { maxRows: 2 });
assert.deepEqual(
  fs.readFileSync(jsonl, "utf8").trim().split("\n").map((line) => JSON.parse(line).n),
  [2, 3],
  "locked JSONL append must trim under the same lock",
);

const state = path.join(root, "state.json");
writeJsonLockedAtomicSync(state, { ok: true });
assert.equal(JSON.parse(fs.readFileSync(state, "utf8")).ok, true, "locked JSON write must persist valid JSON");

const staleFile = path.join(root, "stale.jsonl");
const staleLock = `${staleFile}.lockdir`;
fs.mkdirSync(staleLock);
fs.writeFileSync(path.join(staleLock, "owner.json"), JSON.stringify({ pid: 999999, created_ms: Date.now() - 60000 }) + "\n");
appendJsonlLockedSync(staleFile, { stale_recovered: true }, { staleMs: 1, timeoutMs: 1000 });
assert.equal(JSON.parse(fs.readFileSync(staleFile, "utf8")).stale_recovered, true, "dead-owner stale lock must be recoverable");

const liveFile = path.join(root, "live.jsonl");
const liveLock = `${liveFile}.lockdir`;
fs.mkdirSync(liveLock);
fs.writeFileSync(path.join(liveLock, "owner.json"), JSON.stringify({ pid: process.pid, created_ms: Date.now() - 60000 }) + "\n");
assert.throws(
  () => withFileLockSync(liveFile, () => {}, { staleMs: 1, timeoutMs: 50 }),
  /file lock timeout/,
  "live-owner lock must time out rather than stealing a valid writer",
);

console.log("ok - test-locked-file");

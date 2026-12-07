#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pruneClaudeDebugLogs } from "./claude-debug.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-claude-debug-root-"));
const home = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-claude-debug-home-"));
const debugDir = path.join(home, ".claude", "debug");
fs.mkdirSync(debugDir, { recursive: true });
const now = Date.parse("2026-07-18T00:00:00Z");

function writeDebug(name, size, ageHours) {
  const file = path.join(debugDir, name);
  fs.writeFileSync(file, "x".repeat(size));
  const when = new Date(now - ageHours * 3600 * 1000);
  fs.utimesSync(file, when, when);
  return file;
}

const recentA = writeDebug("recent-a.txt", 700 * 1024, 1);
const recentB = writeDebug("recent-b.txt", 700 * 1024, 2);
const recentC = writeDebug("recent-c.txt", 700 * 1024, 3);
const stale = writeDebug("stale.txt", 4, 48);

const result = pruneClaudeDebugLogs({
  root,
  home,
  keep: 2,
  capMB: 4,
  ageDays: 1,
  now,
});

assert.equal(result.scanned, 4);
assert.ok(result.removed >= 2, `removed=${result.removed}`);
assert.equal(fs.existsSync(recentA), true);
assert.equal(fs.existsSync(recentB), true);
assert.equal(fs.existsSync(stale), false);
assert.equal(fs.existsSync(recentC), false);

const capHome = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-claude-debug-cap-home-"));
const capDir = path.join(capHome, ".claude", "debug");
fs.mkdirSync(capDir, { recursive: true });
function writeCapDebug(name, size, ageHours) {
  const file = path.join(capDir, name);
  fs.writeFileSync(file, "x".repeat(size));
  const when = new Date(now - ageHours * 3600 * 1000);
  fs.utimesSync(file, when, when);
  return file;
}
const newest = writeCapDebug("newest.txt", 700 * 1024, 1);
const middle = writeCapDebug("middle.txt", 700 * 1024, 2);
const oldest = writeCapDebug("oldest.txt", 700 * 1024, 3);
const capResult = pruneClaudeDebugLogs({ root, home: capHome, keep: 10, capMB: 1, ageDays: 10, now });
assert.equal(capResult.scanned, 3);
assert.equal(fs.existsSync(newest), true);
assert.equal(fs.existsSync(middle), false);
assert.equal(fs.existsSync(oldest), false);

console.log("ok - test-claude-debug");

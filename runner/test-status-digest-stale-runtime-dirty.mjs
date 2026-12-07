#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");
const start = source.indexOf("function dirtyPathFromStatusLine");
const end = source.indexOf("\nfunction lastDigest", start);
assert.ok(start >= 0 && end > start, "could not locate stale runtime-dirty reconciliation helpers");

const context = {};
vm.createContext(context);
vm.runInContext(`${source.slice(start, end)}\nglobalThis.reconcileDoctorWithGit = reconcileDoctorWithGit;`, context);

const staleLine = "[WARN] runtime source dirty — 2 dirty/untracked row(s): M runner/hunt-orchestrator.mjs; M runner/test-fold-skeptic-wiring.mjs";
const stale = context.reconcileDoctorWithGit(
  { healthy: false, active: false, source: "self-audit", warn: [staleLine], key: [staleLine] },
  { dirty_count: 0, dirty: [] },
);
assert.equal(stale.healthy, true, "clean current git status must suppress stale runtime source dirty warning");
assert.deepEqual(stale.warn, []);
assert.deepEqual(stale.key, []);
assert.equal(stale.stale_runtime_dirty_suppressed, true);

const live = context.reconcileDoctorWithGit(
  { healthy: false, active: false, source: "self-audit", warn: [staleLine], key: [staleLine] },
  { dirty_count: 1, dirty: [" M runner/hunt-orchestrator.mjs"] },
);
assert.equal(live.healthy, false, "current dirty path must keep runtime source dirty warning");
assert.deepEqual(live.warn, [staleLine]);
assert.deepEqual(live.key, [staleLine]);

console.log("ok test-status-digest-stale-runtime-dirty");

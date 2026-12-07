#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function variantEvidenceMissingAutoRepair");
const end = source.indexOf("function packageQuarantineMetaAutoBackfill", start);
assert.ok(start >= 0 && end > start, "could not extract variant evidence auto-repair helper");

const calls = [];
const sandbox = {
  console: { log() {} },
  MEM: "/repo/bin/appleworm-mem",
  ROOT: "/repo",
  MEM_TIMEOUT_MS: 1000,
  clip(value) {
    return String(value || "");
  },
  execFileSync(cmd, args) {
    calls.push({ cmd, args: [...args] });
    return JSON.stringify({ fixed_missing: 1, missing_evidence_refs: 1 });
  },
};

vm.runInNewContext(`${source.slice(start, end)}
globalThis.variantEvidenceMissingAutoRepair = variantEvidenceMissingAutoRepair;`, sandbox);

let result = sandbox.variantEvidenceMissingAutoRepair({
  variants: { evidence: { missing_count: 1 } },
});
assert.equal(result.changed, true);
assert.equal(result.result.fixed_missing, 1);
assert.deepEqual(calls[0], {
  cmd: "/repo/bin/appleworm-mem",
  args: ["apple-cves", "audit", "-fix-missing", "-json"],
});

calls.length = 0;
sandbox.execFileSync = (cmd, args) => {
  calls.push({ cmd, args: [...args] });
  return JSON.stringify({ fixed_deferred: 12, blocked_needs_diff: 12 });
};
result = sandbox.variantEvidenceMissingAutoRepair({
  variants: {
    evidence: { missing_count: 0 },
    lifecycle_audit: { blocked_needs_diff: 12 },
  },
});
assert.equal(result.changed, true);
assert.equal(result.result.fixed_deferred, 12);
assert.deepEqual(calls[0], {
  cmd: "/repo/bin/appleworm-mem",
  args: ["apple-cves", "audit", "-fix-defer", "-json"],
});

calls.length = 0;
result = sandbox.variantEvidenceMissingAutoRepair({
  variants: {
    evidence: { missing_count: 0 },
    lifecycle_audit: { blocked_needs_diff: 0, empty_locations: 0 },
  },
});
assert.equal(result.changed, false);
assert.equal(calls.length, 0, "healthy evidence state must not mutate the ledger");

sandbox.execFileSync = () => JSON.stringify({ fixed_missing: 0, missing_evidence_refs: 1 });
result = sandbox.variantEvidenceMissingAutoRepair({
  variants: { evidence: { missing_count: 1 } },
});
assert.equal(result.changed, false, "unrepaired missing evidence must remain visible");
assert.equal(result.result.fixed_missing, 0);

console.log("ok: overseer variant evidence recovery");

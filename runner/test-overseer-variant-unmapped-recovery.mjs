#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function variantUnmappedAutoMapRepair");
const end = source.indexOf("function variantEvidenceMissingAutoRepair", start);
assert.ok(start >= 0 && end > start, "could not extract variant unmapped auto-map helper");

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
    return JSON.stringify({
      mapped: [{ lead_key: "apple-cve-known", status: "needs-diff" }],
      skipped: [{ lead_key: "apple-cve-unknown", reason: "no deterministic macOS mapping" }],
    });
  },
};

vm.runInNewContext(`${source.slice(start, end)}
globalThis.variantUnmappedAutoMapRepair = variantUnmappedAutoMapRepair;`, sandbox);

let result = sandbox.variantUnmappedAutoMapRepair({
  variants: { statuses: { unmapped: 2 } },
});
assert.equal(result.changed, true);
assert.equal(result.result.mapped.length, 1);
assert.deepEqual(calls[0], {
  cmd: "/repo/bin/appleworm-mem",
  args: ["apple-cves", "auto-map", "-product", "macOS", "-json"],
});

calls.length = 0;
result = sandbox.variantUnmappedAutoMapRepair({
  variants: { statuses: { unmapped: 0 } },
});
assert.equal(result.changed, false);
assert.equal(calls.length, 0, "zero unmapped rows must not mutate the ledger");

sandbox.execFileSync = () => JSON.stringify({
  mapped: [],
  skipped: [{ lead_key: "apple-cve-unknown", reason: "no deterministic macOS mapping" }],
});
result = sandbox.variantUnmappedAutoMapRepair({
  variants: { statuses: { unmapped: 1 } },
});
assert.equal(result.changed, false, "unknown components must remain visible and unmapped");
assert.equal(result.result.skipped.length, 1);

console.log("ok: overseer variant unmapped auto-map recovery");

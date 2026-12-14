#!/usr/bin/env node
// Go owns the concurrent Tart VM cap; JS readers derive it from `appleworm-mem lab-resources
// -tart-max-concurrent`, once per process, failing closed to 1.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { tartMaxConcurrent, resetTartMaxConcurrentCacheForTest } from "./lib/tart-cap.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
let calls = 0; const warns = [];
const ok = (out) => () => { calls++; return out; };

resetTartMaxConcurrentCacheForTest();
assert.equal(tartMaxConcurrent({ exec: ok("2\n"), warn: (m) => warns.push(m) }), 2);
assert.equal(tartMaxConcurrent({ exec: ok("9\n") }), 2, "cached for the process");
assert.equal(calls, 1);
assert.equal(warns.length, 0);

for (const bad of [() => { throw new Error("no binary"); }, () => "not-a-number", () => "0", () => ""]) {
  resetTartMaxConcurrentCacheForTest();
  const w = [];
  assert.equal(tartMaxConcurrent({ exec: bad, warn: (m) => w.push(m) }), 1, "fail closed to 1");
  assert.equal(w.length, 1);
  assert.match(w[0], /WARN/);
}

// every JS reader goes through the shared helper; no re-typed defaults remain
for (const f of ["hunt-orchestrator.mjs", "pipeline-metrics.mjs", "adaptive-control.mjs", "overseer.mjs"]) {
  const src = fs.readFileSync(path.join(here, f), "utf8");
  assert.match(src, /tartMaxConcurrent\(/, `${f} uses the shared helper`);
  assert.ok(!/process\.env\.APPLEWORM_(TART_MAX_RUNNING|VERIFY_VM_MAX_CONCURRENT)/.test(src), `${f} must not read the cap env directly`);
}
console.log("test-tart-cap: ok");

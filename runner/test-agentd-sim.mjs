#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const fixture = path.join(ROOT, "fixtures", "agentd", "known-cve-rediscovery", "fixture.json");

const output = execFileSync(process.execPath, [path.join(ROOT, "runner", "agentd-sim.mjs"), "--fixture", fixture], {
  cwd: ROOT,
  encoding: "utf8",
  maxBuffer: 16 * 1024 * 1024,
  timeout: 180000,
});
const result = JSON.parse(output);

assert.equal(result.schema, "appleworm.agentd.sim_result/v1");
assert.equal(result.ok, true);
assert.match(result.registry_rev, /^sha256:/);
assert.equal(result.trace_status, "found");
assert.ok(result.assertions.length >= 8);
assert.ok(result.assertions.every((entry) => entry.ok === true));

console.log("agentd-sim-ok");

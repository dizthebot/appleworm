#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-agentd-platforms-"));
const output = execFileSync(process.execPath, [path.join(ROOT, "runner", "agentd-sim.mjs"), "--out-dir", outDir], {
  cwd: ROOT,
  encoding: "utf8",
  maxBuffer: 16 * 1024 * 1024,
  timeout: 180000,
});
const result = JSON.parse(output);
const status = JSON.parse(fs.readFileSync(result.agent_status, "utf8"));

assert.equal(result.schema, "appleworm.agentd.sim_result/v1");
assert.equal(result.ok, true);
assert.equal(result.platform_trace_status, "found");
assert.equal(status.platforms.ios.present, true);
assert.equal(status.platforms.ipados.present, true);
assert.equal(status.platforms.macos.present, true);
assert.ok(status.platforms.execution_lanes.some((lane) => lane.lane === "ios-simulator" && lane.does_not_satisfy.includes("ios-physical")));
assert.ok(status.platforms.proof_gaps.some((gap) => gap.platform === "ios" && gap.capability_key === "ios-physical-device" && gap.state === "missing"));
assert.ok(status.domains.capabilities.demands.some((demand) => demand.capability === "ios-physical-device" && demand.blocking === true));

console.log("agentd-platforms-ok");

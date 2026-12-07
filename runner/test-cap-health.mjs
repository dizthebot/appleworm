#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function resourcePostureSummary(");
const capStart = source.indexOf("function capHealth(", start);
const end = source.indexOf("\n// dupAudit", capStart);
const labJSON = JSON.stringify({ version: 1, tart: { clone_prefix: "appleworm-vm", sip_off_base: "macos-26.5-25f71-sipoff", sip_on_base: "macos-26.5-25f71-sipon", protected_bases: ["macos-26.5-25f71-sipoff", "macos-26.5-25f71-sipon"] } });
assert.ok(start >= 0 && capStart > start && end > capStart, "could not locate capHealth() and resource preflight helpers in overseer.mjs");

function runCapHealth(outputs, preflight = {}) {
  const calls = [];
  const fakeRoot = "/repo";
  const fakeProcess = { env: {} };
  function sh(cmd) {
    calls.push(cmd);
    for (const [needle, value] of Object.entries(outputs)) {
      if (cmd.includes(needle)) return typeof value === "function" ? value(cmd) : value;
    }
    return "";
  }
  function nonNegativeInt(value, fallback) {
    const n = Number(value);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
  }
  const fn = new Function("path", "ROOT", "process", "sh", "nonNegativeInt", "preflight", `${source.slice(start, end)}\nreturn capHealth(preflight);`);
  return { output: fn(path, fakeRoot, fakeProcess, sh, nonNegativeInt, preflight), calls };
}

{
  const preflight = {
    checked: true,
    resource_throttled: true,
    summary: 'mode=vm-heavy pause=false worker_cap=1 counts={"fuzzing":0,"verify_vm":1,"mlx":0} reasons=heavy=1',
    posture: { mode: "vm-heavy", pause: false, worker_cap: 1, counts: { fuzzing: 0, verify_vm: 1, mlx: 0 }, reasons: ["heavy=1"] },
  };
  const { output, calls } = runCapHealth({
    "command -v ipsw": "/opt/homebrew/bin/ipsw\n",
    "command -v tart": "/opt/homebrew/bin/tart\n",
    "lab-resources -json": "SHOULD_NOT_CALL",
    "tart list": "SHOULD_NOT_CALL",
  }, preflight);
  assert.match(output, /resource preflight: mode=vm-heavy/, "throttled capHealth must surface structured resource posture");
  assert.match(output, /lab resources: skipped \(resource-throttled prompt preflight\)/, "throttled capHealth must skip appleworm-mem lab-resources");
  assert.match(output, /verify-vm base image\(s\): skipped \(resource-throttled prompt preflight\)/, "throttled capHealth must not probe Tart inventory");
  assert.doesNotMatch(calls.join("\n"), /lab-resources -json|tart list/, "throttled capHealth must not call heavy lab inventory helpers");
}

{
  const selfMetaRecord = '{"unix":1782898356,"id":"overseer-verify-vm-caphealth-stalled-djn2v1m9xc7s","kind":"observation","lead":"overseer-verify-vm-caphealth-stalled","outcome":"fixed","oracle_result":"capHealth now reports verify-vm: STALLED when recent verify-vm clone failed before guest execution exists"}\n';
  const { output } = runCapHealth({
    "command -v ipsw": "/opt/homebrew/bin/ipsw\n",
    "command -v tart": "/opt/homebrew/bin/tart\n", "lab-resources -json": labJSON,
    "tart list": "macos-26.5-25f71-sipoff\nmacos-26.5-25f71-sipon\n",
    "feedback.jsonl": selfMetaRecord,
    "find '/repo/work/variant-diff' -name '*.json'": "/repo/work/variant-diff/leads/foo.json\n",
  });
  assert.doesNotMatch(output, /verify-vm: STALLED/i, "capHealth must not classify its own meta-evolve record as a verify-vm stall");
  assert.match(output, /verify-vm base image\(s\): macos-26.5-25f71-sipoff/, "self-referential verify-vm meta records should fall back to base-image health");
}

{
  const metaActionRecord = '{"unix":1782921204,"id":"overseer-verify-vm-meta-action-filter-djncthyr1urs","kind":"action","lead":"overseer-verify-vm-meta-action-filter","action_type":"meta-evolve","boundary":"capability health prompt -> hunter lead selection","target":"runner/overseer.mjs capHealth verify-vm stall selector","expected_artifact":"capHealth ignores meta-evolve feedback action rows but still surfaces real verify-vm pre-guest failures"}\n';
  const { output } = runCapHealth({
    "command -v ipsw": "/opt/homebrew/bin/ipsw\n",
    "command -v tart": "/opt/homebrew/bin/tart\n", "lab-resources -json": labJSON,
    "tart list": "macos-26.5-25f71-sipoff\nmacos-26.5-25f71-sipon\n",
    "feedback.jsonl": metaActionRecord,
    "find '/repo/work/variant-diff' -name '*.json'": "/repo/work/variant-diff/leads/foo.json\n",
  });
  assert.doesNotMatch(output, /verify-vm: STALLED/i, "capHealth must ignore feedback action/meta-evolve verify-vm planning rows");
  assert.match(output, /verify-vm base image\(s\): macos-26.5-25f71-sipoff/, "meta action rows alone should fall back to base-image health");
}

{
  const { output } = runCapHealth({
    "command -v ipsw": "/opt/homebrew/bin/ipsw\n",
    "command -v tart": "/opt/homebrew/bin/tart\n", "lab-resources -json": labJSON,
    "tart list": "macos-26.5-25f71-sipoff\nmacos-26.5-25f71-sipon\n",
    "feedback.jsonl": "verify-vm clone failed before guest execution: utimes(2) Operation not permitted\n",
    "find '/repo/work/variant-diff' -name '*.json'": "/repo/work/variant-diff/leads/foo.json\n",
  });
  assert.match(output, /verify-vm: STALLED/i, "recent verify-vm clone failures must be surfaced as stalled capability health");
  assert.doesNotMatch(output, /verify-vm base image\(s\): macos-26.5-25f71-sipoff/, "base image presence alone must not mask functional verify-vm stall");
}

for (const status of ["build_failed", "run_error"]) {
  const { output } = runCapHealth({
    "command -v ipsw": "/opt/homebrew/bin/ipsw\n",
    "command -v tart": "/opt/homebrew/bin/tart\n", "lab-resources -json": labJSON,
    "tart list": "macos-26.5-25f71-sipoff\nmacos-26.5-25f71-sipon\n",
    "feedback.jsonl": JSON.stringify({
      unix: 1784371270,
      id: `verify-vm-payload-${status}`,
      kind: "observation",
      lead: "verify-vm:macos-26.5-25f71-sipon",
      outcome: status,
      oracle_result: `verify-vm status=${status} vm=appleworm-vm-6437 evidence=payload command failed after guest boot`,
      memory_write: `verify-vm ${status}`,
    }) + "\n",
    "find '/repo/work/variant-diff' -name '*.json'": "/repo/work/variant-diff/leads/foo.json\n",
  });
  assert.doesNotMatch(output, /verify-vm: STALLED/i, `${status} is a payload failure after guest boot, not capability stall`);
  assert.match(output, /verify-vm base image\(s\): macos-26.5-25f71-sipoff/, `${status} must preserve healthy verify-vm capability reporting`);
}

{
  const { output } = runCapHealth({
    "command -v ipsw": "/opt/homebrew/bin/ipsw\n",
    "command -v tart": "/opt/homebrew/bin/tart\n", "lab-resources -json": labJSON,
    "tart list": "macos-26.5-25f71-sipoff\nmacos-26.5-25f71-sipon\n",
    "feedback.jsonl": '{"unix":1784371270,"kind":"observation","lead":"verify-vm:macos-26.5-25f71-sipon","outcome":"boot_timeout","oracle_result":"verify-vm status=boot_timeout vm=appleworm-vm-6437 evidence=guest never became reachable","memory_write":"verify-vm boot_timeout"}\n',
    "find '/repo/work/variant-diff' -name '*.json'": "/repo/work/variant-diff/leads/foo.json\n",
  });
  assert.match(output, /verify-vm: STALLED/i, "boot_timeout remains a true pre-guest capability stall");
}

{
  const { output } = runCapHealth({
    "command -v ipsw": "/opt/homebrew/bin/ipsw\n",
    "command -v tart": "/opt/homebrew/bin/tart\n", "lab-resources -json": labJSON,
    "tart list": "macos-26.5-25f71-sipoff\nmacos-26.5-25f71-sipon\n",
    "feedback.jsonl": "verify-vm clone failed before guest execution: utimes(2) Operation not permitted\n{\"unix\":1789999999,\"id\":\"verify-vm-success-test\",\"kind\":\"observation\",\"lead\":\"verify-vm:macos-26.5-25f71-sipoff\",\"outcome\":\"completed_no_crash\",\"oracle_result\":\"verify-vm status=completed_no_crash vm=appleworm-vm-1 evidence=ok\",\"memory_write\":\"verify-vm completed_no_crash\"}\n",
    "find '/repo/work/variant-diff' -name '*.json'": "/repo/work/variant-diff/leads/foo.json\n",
  });
  assert.doesNotMatch(output, /verify-vm: STALLED/i, "later verify-vm success should clear older stall");
  assert.match(output, /verify-vm base image\(s\): macos-26.5-25f71-sipoff/, "later success should restore healthy base-image health");
}

{
  const { output } = runCapHealth({
    "command -v ipsw": "/opt/homebrew/bin/ipsw\n",
    "command -v tart": "/opt/homebrew/bin/tart\n", "lab-resources -json": labJSON,
    "tart list": "macos-26.5-25f71-sipoff\nmacos-26.5-25f71-sipon\n",
    "feedback.jsonl": "",
    "find '/repo/work/variant-diff' -name '*.json'": "/repo/work/variant-diff/leads/foo.json\n",
  });
  assert.match(output, /verify-vm base image\(s\): macos-26.5-25f71-sipoff/, "healthy base image listing should remain when there is no recent verify-vm stall");
}

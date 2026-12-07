#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const fixture = path.join(ROOT, "fixtures", "agentd", "review-lanes", "fixture.json");
const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-agentd-review-"));
const logPath = path.join(outDir, "hunt_events.jsonl");
const statusPath = path.join(outDir, "agent_status.json");
const manifestPath = path.join(outDir, "review_manifest.json");

function mem(args) {
  const env = { ...process.env, APPLEWORM_AGENTD_LIVE_APPEND: "0" };
  if (process.env.APPLEWORM_MEM_BIN) {
    return execFileSync(process.env.APPLEWORM_MEM_BIN, args, {
      cwd: ROOT,
      env,
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
      timeout: 120000,
    });
  }
  return execFileSync("go", ["run", "./cmd/appleworm-mem", ...args], {
    cwd: ROOT,
    env,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    timeout: 120000,
  });
}

function parseJSON(text, label) {
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(`${label} did not return JSON: ${err.message}\n${text}`);
  }
}

function readJSON(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function makeReviewBatch(caseID, taskID, outputPath, registryRev) {
  mem([
    "agentd",
    "review-fixture",
    "-agent-id",
    "review-lane-importer",
    "-task-id",
    taskID,
    "-registry-rev",
    registryRev,
    "-input",
    fixture,
    "-case",
    caseID,
    "-output",
    outputPath,
  ]);
  return readJSON(outputPath);
}

function appendBatch(batchPath, batch, registryRev) {
  const validation = parseJSON(
    mem([
      "agentd",
      "validate-result",
      "-kind",
      "batch",
      "-registry-rev",
      registryRev,
      "-idempotency-key",
      batch.idempotency.key,
      "-input",
      batchPath,
    ]),
    "validate-result",
  );
  assert.equal(validation.ok, true, JSON.stringify(validation.errors));

  return parseJSON(
    mem([
      "agentd",
      "append-batch",
      "-registry-rev",
      registryRev,
      "-idempotency-key",
      batch.idempotency.key,
      "-input",
      batchPath,
      "-log",
      logPath,
      "-status-out",
      statusPath,
    ]),
    "append-batch",
  );
}

const registry = parseJSON(mem(["agentd", "registry-rev"]), "registry-rev");
assert.equal(registry.ok, true, JSON.stringify(registry.errors));

const admittedPath = path.join(outDir, "review-admitted.json");
const admitted = makeReviewBatch("complete-usb-oob-read", "review-cli-admitted", admittedPath, registry.registry_rev);
assert.deepEqual(admitted.events.map((event) => event.type), [
  "agent/proposal",
  "cue/discovered",
  "cue/queued",
  "threat_model/recorded",
  "entrypoint/discovered",
  "context/enriched",
  "hypothesis/generated",
  "hypothesis/validated",
]);
assert.ok(admitted.events.every((event) => !event.type.startsWith("poc/") && !event.type.startsWith("fuzz/")));
assert.ok(admitted.events.every((event) => event.type !== "artifact/recorded" && event.type !== "verdict/recorded"));

const append = appendBatch(admittedPath, admitted, registry.registry_rev);
assert.equal(append.status, "appended");

mem(["hunt-log", "project", "-name", "review_manifest", "-log", logPath, "-out", manifestPath]);
const manifest = readJSON(manifestPath);
assert.equal(manifest.complete_units, 1);
assert.equal(manifest.incomplete_units, 0);
assert.equal(manifest.units[0].lead_id, "usb-billboard-short-descriptor-count");
assert.equal(manifest.units[0].complete, true);

const trace = parseJSON(mem(["agentd", "trace", "-lead", "usb-billboard-short-descriptor-count", "-log", logPath]), "trace");
assert.equal(trace.status, "found");
assert.ok(trace.admission_bridge.length === 1);
assert.ok(trace.timeline.some((event) => event.type === "hypothesis/validated"));

const heldPath = path.join(outDir, "review-held.json");
const held = makeReviewBatch("stale-provenance-held", "review-cli-held", heldPath, registry.registry_rev);
assert.deepEqual(held.events.map((event) => event.type), ["agent/proposal", "agent/scheduler_decision"]);
assert.equal(held.terminal_event.type, "agent/nochange");

console.log("agentd-review-ok");

#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import crypto from "node:crypto";

const source = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
const start = source.indexOf("function reviewQueueLeadToken(");
const end = source.indexOf("\nfunction hunterQueueKind(", start);
assert.ok(start >= 0 && end > start);
const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-model-review-"));
try {
  const messages = [];
  const context = { ROOT: root, fs, path, crypto, Buffer, console: { log: (message) => messages.push(message) }, foldSkepticCurrentBuild: () => "test-build" };
  vm.runInNewContext(source.slice(start, end), context);
  for (const lead of ["short-lead", `reachable-parser:${"long-segment_".repeat(25)}`]) {
    context.scheduleModelCrossReview(lead, { kind: "high-reward-lead", stage: "reach", priority: 195 });
    context.scheduleModelCrossReview(lead, { kind: "high-reward-lead", stage: "reach", priority: 195 });
    context.scheduleFalsifierReview(lead, { kind: "high-reward-lead", stage: "reach", priority: 195 });
  }
  context.scheduleModelCrossReview("short-lead", { kind: "high-reward-lead", stage: "reach", priority: 195, build: "other-build" });
  assert.deepEqual(messages, [], "queue writes must not fail");
  for (const queue of ["model-agreement-queue", "falsifier-queue"]) {
    const dir = path.join(root, "work", queue);
    const files = fs.readdirSync(dir);
    assert.equal(files.length, queue === "model-agreement-queue" ? 3 : 2);
    assert.ok(files.every((file) => Buffer.byteLength(file) <= 255));
    assert.deepEqual(new Set(files.map((file) => JSON.parse(fs.readFileSync(path.join(dir, file), "utf8")).lead)),
      new Set(["short-lead", `reachable-parser:${"long-segment_".repeat(25)}`]));
    if (queue === "model-agreement-queue") {
      assert.deepEqual(new Set(files.map((file) => JSON.parse(fs.readFileSync(path.join(dir, file), "utf8")).build)),
        new Set(["test-build", "other-build"]));
    }
  }
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}

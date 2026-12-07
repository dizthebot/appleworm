#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { appendJsonlLockedSync, writeFileLockedAtomicSync } from "./locked-file.mjs";
import { HUNTABLE_QUEUE_KINDS, QUEUE_KIND } from "./queue-kinds.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
globalThis.__APPLEWORM_TEST_QUEUE_KINDS = { HUNTABLE_QUEUE_KINDS, QUEUE_KIND };
for (const kind of ["high-reward-recovery", "high-reward-retackle"]) {
  assert.ok(HUNTABLE_QUEUE_KINDS.has(kind), `${kind} must be runnable when yield-plan emits it`);
}
const start = source.indexOf("function queueKindFromEvalOpportunity(");
const end = source.indexOf("\nfunction maybeLaunchVariantAutoStage", start);
assert.ok(start >= 0 && end > start, "could not locate queue-kind eval helpers");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-kind-eval-"));
fs.mkdirSync(path.join(tmp, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(tmp, "data", "learning", "model_task_outcomes.jsonl"), JSON.stringify({
  task_class: "queue-kind:other-scout",
  nested: { task_class: "queue-kind:new-surface-scout" },
  note: "nested task_class is not the top-level measured task",
}) + "\n");

const fn = new Function(
  "fs",
  "path",
  "ROOT",
  "writeFileLockedAtomicSync",
  "appendJsonlLockedSync",
  `${source.slice(start, end)}
return queueKindEvalAutoMeasure({
  capability_opportunities: [],
  yield_queue: [
    {
      kind: "capability-opportunity",
      lead_key: "capability-opportunity:queue-kind-eval-seed:queue-kind:new-surface-scout:research-intel-delivery-provenance-gatekeeper-lead-sieve",
      why: "new-surface-scout appears in yield queue without deterministic reviewer coverage",
      required_artifact: "oracle: queue sample plus deterministic reviewer",
      next: "materialize queue-kind eval artifact",
    },
    {
      kind: "new-surface-scout",
      lead_key: "research-intel-delivery-provenance-gatekeeper-lead-sieve",
      required_artifact: "one-cycle scout only: Safari/quarantine baseline, spctl/unified-log evidence, and concrete bypass path",
      reject_if: "Gatekeeper cue is treated as proof",
    },
  ],
});`,
);

const result = fn(fs, path, tmp, writeFileLockedAtomicSync, appendJsonlLockedSync);
assert.equal(result.changed, true);
assert.equal(result.results.length, 1);
assert.equal(result.results[0].kind, "new-surface-scout");

const ledger = fs.readFileSync(path.join(tmp, "data", "learning", "model_task_outcomes.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line));
assert.equal(ledger.length, 2);
const measuredRow = ledger.find((row) => row.task_class === "queue-kind:new-surface-scout");
assert.ok(measuredRow, "structured queue-kind match, not substring prose, must control dedupe");
assert.equal(measuredRow.backend, "deterministic-reviewer");
assert.equal(measuredRow.combo, "deterministic-reviewer+queue-contract-audit");
assert.equal(measuredRow.measurement_kind, "queue-contract-audit");

const artifact = path.join(tmp, measuredRow.artifact);
const body = fs.readFileSync(artifact, "utf8");
assert.match(body, /# new-surface-scout queue evaluation/);
assert.match(body, /research-intel-delivery-provenance-gatekeeper-lead-sieve/);
assert.match(body, /materialize queue-kind eval artifact/);
assert.match(body, /Safari\/quarantine baseline/);
assert.match(body, /Gatekeeper cue is treated as proof/);
assert.match(body, /not a known-finding replay/);

const duplicate = fn(fs, path, tmp, writeFileLockedAtomicSync, appendJsonlLockedSync);
assert.equal(duplicate.changed, false, "exact structured queue-kind row must still prevent duplicate measurement");

const batchKinds = ["high-reward-lead", "zero-click-scout", "finding-audit", "impact-upgrade", "chain-upgrade"];
const batchTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-kind-eval-batch-"));
fs.mkdirSync(path.join(batchTmp, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(batchTmp, "data", "learning", "model_task_outcomes.jsonl"), "");
const batchFn = new Function(
  "fs",
  "path",
  "ROOT",
  "writeFileLockedAtomicSync",
  "appendJsonlLockedSync",
  `${source.slice(start, end)}
return queueKindEvalAutoMeasure({
  capability_opportunities: ${JSON.stringify(batchKinds.map((kind) => ({
    kind: "queue-kind-eval-seed",
    id: `queue-kind-eval-seed:queue-kind:${kind}:sample`,
    why: `${kind} appears in yield queue without deterministic reviewer coverage`,
    experiment: `measure ${kind}`,
    oracle: `oracle ${kind}`,
  })))},
  yield_queue: ${JSON.stringify(batchKinds.map((kind) => ({
    kind,
    lead_key: `${kind}:sample`,
    required_artifact: `artifact for ${kind}`,
    reject_if: `reject ${kind}`,
  })))},
});`,
);
const batch = batchFn(fs, path, batchTmp, writeFileLockedAtomicSync, appendJsonlLockedSync);
assert.equal(batch.changed, true);
assert.deepEqual(batch.results.map((row) => row.kind), batchKinds, "deterministic queue-kind eval must clear the bounded top-kind batch in one pass");

console.log("ok - test-overseer-queue-kind-eval");

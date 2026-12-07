#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { quarantineCauseMetrics } from "./pipeline-metrics.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-quarantine-causes-"));
const quarantineRoot = path.join(root, "submissions", "quarantine");
fs.mkdirSync(quarantineRoot, { recursive: true });

function quarantinePackage(name, reason, meta) {
  const dir = path.join(quarantineRoot, name);
  fs.mkdirSync(dir, { recursive: true });
  fs.mkdirSync(path.join(dir, "evidence"));
  if (reason) fs.writeFileSync(path.join(dir, "QUARANTINE_REASON.txt"), reason);
  if (meta !== undefined) {
    const body = typeof meta === "string" ? meta : JSON.stringify(meta, null, 2);
    fs.writeFileSync(path.join(dir, "QUARANTINE_META.json"), body);
  }
}

quarantinePackage("off-surface-a", "reason text stays prose\n", {
  cause: "bijective-evidence-mapping",
  trigger_rule: "1",
  package: "submissions/off-surface-a",
  evidence: ["apple/EVIDENCE_MANIFEST.txt"],
});
quarantinePackage("lint-b", "reason text stays prose\n", {
	cause: "package lint blocker",
	trigger_rule: "4",
	package: "submissions/lint-b",
	evidence: ["apple/REPORT.md"],
});
quarantinePackage("legacy-c", "legacy reason without structured metadata\n");
quarantinePackage("broken-d", "broken structured metadata\n", "{");
fs.mkdirSync(path.join(quarantineRoot, "_scratch_tests"));
fs.writeFileSync(path.join(quarantineRoot, "_scratch_tests", "QUARANTINE_REASON.txt"), "not a package\n");
fs.mkdirSync(path.join(quarantineRoot, "1784000004-offsurface-evidence-debris"));
fs.writeFileSync(path.join(quarantineRoot, "1784000004-offsurface-evidence-debris", "QUARANTINE_REASON.txt"), "not a package\n");

const metrics = quarantineCauseMetrics(root);
assert.equal(metrics.reason_files, 4);
assert.equal(metrics.meta_files, 3);
assert.equal(metrics.missing_meta, 1);
assert.equal(metrics.invalid_meta, 1);
assert.equal(metrics.cause_counts["bijective-evidence-mapping"], 1);
assert.equal(metrics.cause_counts["package-lint-blocker"], 1);
assert.equal(metrics.cause_counts["unstructured-reason"], 1);
assert.equal(metrics.cause_counts["invalid-meta"], 1);
assert.equal(metrics.cause_rule_counts["package-lint-blocker:rule-4"], 1);
assert.deepEqual(metrics.cause_samples["bijective-evidence-mapping"], ["submissions/quarantine/off-surface-a"]);
assert.deepEqual(metrics.cause_rule_samples["package-lint-blocker:rule-4"], ["submissions/quarantine/lint-b"]);

console.log("ok - test-pipeline-metrics-quarantine-causes");

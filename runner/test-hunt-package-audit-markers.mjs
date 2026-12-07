#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "package-audit.mjs"), "utf8");
const auditSource = source.slice(
  source.indexOf("const APPLE_FACING_INTERNAL_TEMPLATE_MARKERS"),
  source.indexOf("function packageLintSummary"),
);
const huntSource = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");
assert.match(huntSource, /from "\.\/package-audit\.mjs"/, "hunt runner must use the shared package audit module");
assert.doesNotMatch(huntSource, /\nconst APPLE_FACING_INTERNAL_TEMPLATE_MARKERS/, "hunt runner must not fork its own audit marker list");

assert.ok(auditSource.length > 0, "package audit source must be discoverable");

for (const marker of ["DRAFT", "TO COMPLETE", "Gate workflow", "APPLEWORM", "autonomous workflow", "red-team workflow", "internal bookkeeping"]) {
  assert.match(auditSource, new RegExp(JSON.stringify(marker).slice(1, -1).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), `audit must reject ${marker}`);
}

for (const file of ["REPORT.md", "README.txt", "EVIDENCE_MANIFEST.txt"]) {
  assert.match(
    auditSource,
    new RegExp(`${file.replace(".", "\\.")} contains stale internal template marker`),
    `audit must apply stale-marker checks to ${file}`,
  );
}

assert.match(
  auditSource,
  /internal review\/status files inside Apple ZIP/,
  "audit must reject internal checklist/status files copied under apple/",
);
assert.match(
  auditSource,
  /COMPLETENESS\\\.txt\|REDTEAM_CHECKLIST\\\.txt\|PACKAGE_STATUS\\\.json/,
  "audit must name every internal package-root file forbidden from apple/",
);

console.log("ok - test-hunt-package-audit-markers");

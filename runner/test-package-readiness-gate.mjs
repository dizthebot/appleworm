#!/usr/bin/env node
// Structural readiness gate: a package may only present as green/review-ready when it has a
// typed security impact (triage-ready) and, for submit-ready, a human red-team sign-off.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  auditPackage,
  packageTypedImpactSatisfied,
  packageHumanSignoffPresent,
  packageReadinessImpactSignoffDowngrade,
} from "./package-audit.mjs";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-readiness-gate-"));
try {
  const dir = path.join(tmp, "pkg");
  fs.mkdirSync(path.join(dir, "apple"), { recursive: true });

  // --- typed security impact (QA_STATUS.json) ---
  assert.equal(packageTypedImpactSatisfied(dir), false, "no QA_STATUS => no proven impact");
  fs.writeFileSync(path.join(dir, "QA_STATUS.json"), JSON.stringify({ claims: { target_flag: "not_applicable" } }) + "\n");
  assert.equal(packageTypedImpactSatisfied(dir), false, "only target_flag=not_applicable => no proven impact");
  fs.writeFileSync(path.join(dir, "QA_STATUS.json"), JSON.stringify({ claims: { target_flag: "not_applicable", protected_bytes_read: true } }) + "\n");
  assert.equal(packageTypedImpactSatisfied(dir), true, "protected_bytes_read=true => proven impact");

  // --- human red-team sign-off (REDTEAM_CHECKLIST.txt) ---
  assert.equal(packageHumanSignoffPresent(dir), false, "no checklist => not signed");
  fs.writeFileSync(path.join(dir, "REDTEAM_CHECKLIST.txt"), "[x] angle 1\nHUMAN-SIGNOFF: pending (operator handle + YYYY-MM-DD)\n");
  assert.equal(packageHumanSignoffPresent(dir), false, "pending placeholder => not signed");
  fs.writeFileSync(path.join(dir, "REDTEAM_CHECKLIST.txt"), "[x] angle 1\nHUMAN-SIGNOFF: njl 2026-10-22\n");
  assert.equal(packageHumanSignoffPresent(dir), true, "operator handle + date => signed");

  // --- card downgrade is tri-state: only explicit false downgrades ---
  assert.equal(packageReadinessImpactSignoffDowngrade("triage-ready", { impact_ok: true }), null, "triage-ready with impact => no downgrade (green)");
  assert.equal(packageReadinessImpactSignoffDowngrade("triage-ready", {}), null, "unknown gate => presentation unchanged");
  assert.equal(packageReadinessImpactSignoffDowngrade("gated-review", { impact_ok: false }), null, "non-ready statuses are never downgraded here");
  assert.equal(packageReadinessImpactSignoffDowngrade("triage-ready", { impact_ok: false }).emoji, ":yellow_circle:", "triage-ready without impact => downgraded off green");
  assert.equal(packageReadinessImpactSignoffDowngrade("submit-ready", { impact_ok: true, signoff_ok: true }), null, "submit-ready with impact + sign-off => no downgrade");
  assert.match(packageReadinessImpactSignoffDowngrade("submit-ready", { impact_ok: true, signoff_ok: false }).action, /sign-off/i, "submit-ready without sign-off => blocked");
  assert.match(packageReadinessImpactSignoffDowngrade("submit-ready", { impact_ok: false, signoff_ok: true }).action, /impact/i, "submit-ready without impact => blocked");

  // --- auditPackage folds impact into the readiness verdict ---
  fs.writeFileSync(path.join(dir, "QA_STATUS.json"), JSON.stringify({ claims: { target_flag: "not_applicable" } }) + "\n");
  const noImpact = auditPackage(dir, {}, { lintSummary: () => [] });
  assert.equal(noImpact.ready, false, "package without typed impact must not be review-ready");
  assert.ok(noImpact.missing.some((m) => /typed security-impact/.test(m)), "missing list must name the absent typed impact");

  console.log("ok - test-package-readiness-gate");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

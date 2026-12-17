// Paired adversarial test for the retackle impact-ceiling suppression in hunt-orchestrator.mjs.
//
// packageNeedsRetackle only stops when a package proves PAC bypass, arbitrary R/W, RCE,
// sandbox escape, a captured Target Flag, or a hard wall. A non-corruption finding
// (authorization/logic bug) can satisfy none of those, so it was re-queued for retackle on
// every scan forever. impact.impact_ceiling_reached is the typed declaration that a finding
// is at the ceiling for ITS bug class.
//
// Must fire (the fix):        ceiling declared -> no retackle
// Must still fire (opposite): ceiling absent   -> retackle, unchanged
// Must never fire:            ceiling asserted in REPORT.md prose -> retackle anyway,
//                             because the signal is structured-only.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

const start = source.indexOf("const RETACKLE_ELIGIBLE_STATUSES");
const end = source.indexOf("function scanRetackleWorthyPackages", start);
assert.ok(start >= 0 && end > start, "could not locate the retackle block in hunt-orchestrator.mjs");

// The runner-side signal must be read from the structured metadata branch only. If someone
// re-derives it from REPORT.md/REDTEAM_CHECKLIST text, this assertion fails.
const block = source.slice(start, end);
assert.ok(block.includes("hasImpactCeiling: !!im.impact_ceiling_reached"), "impact ceiling must come from APPLEWORM_PACKAGE.json impact metadata");
// The text-heuristic path (packages that carry no APPLEWORM_PACKAGE.json) reads the ceiling from the
// structured QA_STATUS.json claims field via a dedicated helper -- still structured JSON, still
// never inferred from REPORT.md / REDTEAM prose. It must not be hard-coded false (that made the
// ceiling unreachable for every real package, which all use the standard PACKAGE/QA_STATUS shape).
assert.ok(block.includes("hasImpactCeiling: structuredImpactCeilingReached(dir)"), "text-heuristic ceiling must be read via the structured helper, not hard-coded or inferred from prose");
assert.ok(block.includes("function structuredImpactCeilingReached"), "the structured ceiling helper must be defined inside the retackle block");
assert.ok(/structuredImpactCeilingReached[\s\S]*?QA_STATUS\.json/.test(block), "the ceiling helper must read the structured QA_STATUS.json field");
assert.ok(!/hasImpactCeiling:\s*false/.test(block), "the text-heuristic ceiling must no longer be hard-coded to false");
assert.ok(block.includes("if (sig.hasImpactCeiling) return null;"), "retackle must suppress on the typed impact ceiling");

// The field must exist in the canonical Go schema too, or producers have no declared field.
const goSchema = fs.readFileSync(path.join(root, "cmd", "appleworm-mem", "package_structured_review.go"), "utf8");
assert.ok(goSchema.includes(`json:"impact_ceiling_reached,omitempty"`), "impact_ceiling_reached must be declared in packageMetadataImpact");
assert.ok(goSchema.includes(`json:"candidates,omitempty"`), "structured retackle candidates must be declared in package metadata");

const context = { fs, path, crypto, PACKAGE_STATUS_FILE: "PACKAGE_STATUS.json", packagePayloadDir: (d) => path.join(d, "apple"), out: null };
vm.createContext(context);
vm.runInContext(block, context);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-retackle-"));
function mkPackage(name, impact, reportText) {
  const dir = path.join(tmp, name);
  fs.mkdirSync(path.join(dir, "apple"), { recursive: true });
  fs.writeFileSync(path.join(dir, "APPLEWORM_PACKAGE.json"), JSON.stringify({
    schema_version: "1", surface: "s", component: "c", status: "hold", reason: "r", impact,
  }));
  if (reportText) fs.writeFileSync(path.join(dir, "apple", "REPORT.md"), reportText);
  return dir;
}
const rec = (dir) => ({ package: path.basename(dir), path: dir, status: "hold", blocker_class: "" });
const needs = (dir) => vm.runInContext("packageNeedsRetackle", context)(rec(dir), dir);

const logicBug = { logic_bug: true, distinct_victim: true };

// 1. Opposite edge: an unceilinged logic bug still retackles (behaviour must not regress).
const open_ = mkPackage("open", logicBug);
assert.ok(needs(open_), "logic bug without an impact ceiling must still be retackled");

// 2. The fix: a declared ceiling suppresses the retackle churn.
const ceiling = mkPackage("ceiling", { ...logicBug, impact_ceiling_reached: true });
assert.equal(needs(ceiling), null, "declared impact_ceiling_reached must stop the retackle loop");

// 3. Must-still-fail: prose cannot create the ceiling.
const prose = mkPackage("prose", logicBug, "Impact ceiling reached: impact_ceiling_reached for this authorization bug.\n");
assert.ok(needs(prose), "impact ceiling asserted only in report prose must not suppress retackle");

// 4. Neighbouring suppressions still work, and a real corruption finding still retackles.
assert.equal(needs(mkPackage("walled", { ...logicBug, hard_wall: true })), null, "hard_wall suppression must survive");
assert.ok(needs(mkPackage("corruption", { memory_corruption: true, distinct_victim: true })), "memory-corruption package without a ceiling must still retackle");

// 5. Typed candidates must turn retackle from a generic ladder into a bounded checker.
const candidate = path.join(tmp, "candidate");
fs.mkdirSync(path.join(candidate, "apple"), { recursive: true });
fs.writeFileSync(path.join(candidate, "APPLEWORM_PACKAGE.json"), JSON.stringify({
  schema_version: "1",
  surface: "CoreSymbolication",
  component: "coresymbolicationd",
  status: "hold",
  reason: "impact-upgrade",
  impact: { memory_corruption: true, distinct_victim: true },
  retackle: {
    eligible: true,
    plan: "context plan",
    candidates: [{
      id: "cache-hole",
      primitive: "state mutation",
      next_action: "build cache deletion side-effect PoC",
      required_artifact: "ORACLE_VALID=1 plus present-before/absent-after",
      checker: "cmd=10 readback before/after",
      stop_rule: "runtime artifact or hard-wall fields",
    }],
  },
}));
const candidateNeed = needs(candidate);
assert.ok(candidateNeed, "candidate package must retackle");
assert.match(candidateNeed.plan, /cache-hole: build cache deletion side-effect PoC/);
assert.match(candidateNeed.plan, /required artifact: ORACLE_VALID=1 plus present-before\/absent-after/);
assert.match(candidateNeed.plan, /checker: cmd=10 readback before\/after/);
assert.match(candidateNeed.plan, /stop rule: runtime artifact or hard-wall fields/);
assert.doesNotMatch(candidateNeed.plan, /full PAC bypass/);

// 7. Submitted-surface suppression: a package whose SURFACE is already in a submitted ledger must
//    not retackle (it re-opens finished work), matched by SURFACE not package id -- a stale
//    sibling with a DIFFERENT numeric id still matches the sent surface. Structured signal only.
assert.ok(block.includes("function loadSubmittedSurfaceSet"), "submitted-surface loader must be defined in the retackle block");
assert.ok(/e\?\.token/.test(block) && /d\?\.entries/.test(block), "submitted-surface set must be built from the structured entries[].token field, not a substring scan");
assert.ok(block.includes("if (submitted.has(packageSurface(rec, dir))) return null;"), "retackle must suppress an already-submitted surface");
{
  const pnr = vm.runInContext("packageNeedsRetackle", context);
  const subSurface = "com-apple-mediaremoted-spoofed-identity-bypass";
  const sentPkg = mkPackage(`1793853253-${subSurface}`, logicBug);
  assert.equal(pnr(rec(sentPkg), sentPkg, new Set([subSurface])), null, "a package whose surface is already submitted must not retackle");
  assert.ok(pnr(rec(sentPkg), sentPkg, new Set()), "a surface NOT in the submitted set must still retackle (opposite edge)");
  const siblingPkg = mkPackage(`1794399629-${subSurface}`, logicBug);
  assert.equal(pnr(rec(siblingPkg), siblingPkg, new Set([subSurface])), null, "surface match must ignore the numeric package id");
}

// 6. Text-heuristic path (no APPLEWORM_PACKAGE.json, the real submission shape): a structured
//    QA_STATUS.json ceiling suppresses retackle, its absence still retackles, and a ceiling
//    asserted only in REPORT.md prose never suppresses.
function mkTextPackage(name, { qa, report }) {
  const dir = path.join(tmp, name);
  fs.mkdirSync(path.join(dir, "apple"), { recursive: true });
  if (qa !== undefined) fs.writeFileSync(path.join(dir, "QA_STATUS.json"), JSON.stringify(qa));
  if (report) fs.writeFileSync(path.join(dir, "apple", "REPORT.md"), report);
  return dir;
}
const logicReport = "Authorization bypass confused deputy against a distinct victim com.apple.AppStore container.\n";
assert.ok(
  needs(mkTextPackage("text-open", { qa: { schema_version: 2, claims: {} }, report: logicReport })),
  "text-path logic bug without a QA_STATUS ceiling must still retackle",
);
assert.equal(
  needs(mkTextPackage("text-ceiling", { qa: { schema_version: 2, claims: { impact_ceiling_reached: true } }, report: logicReport })),
  null,
  "a structured QA_STATUS.json impact_ceiling_reached must stop the text-path retackle loop",
);
assert.ok(
  needs(mkTextPackage("text-prose", { qa: { schema_version: 2, claims: {} }, report: logicReport + "impact_ceiling_reached is reached for this bug.\n" })),
  "impact_ceiling_reached asserted only in REPORT.md prose must not suppress the text path",
);

fs.rmSync(tmp, { recursive: true, force: true });
console.log("ok — test-retackle-impact-ceiling (hunt-orchestrator.mjs + APPLEWORM_PACKAGE.json schema)");

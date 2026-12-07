#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import {
  PACKAGE_CONVERSION_REPAIR_KINDS,
  PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS,
  PACKAGE_REPAIR_OR_BLOCKER_KINDS,
  PACKAGE_STALE_HOLD_FINALIZER_KINDS,
  QUEUE_KIND,
} from "./queue-kinds.mjs";
import { refreshPackageCompleteness as realRefreshPackageCompleteness } from "./package-audit.mjs";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("const TERMINAL_PACKAGE_STATUSES");
const end = source.indexOf("// Deterministic suppression", start);
assert.ok(start >= 0 && end > start, "could not locate package finalizer block");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-overseer-package-finalizer-"));
for (const name of [
  "stale-yield-lint",
  "stale-yield-lint-nonzero-json",
  "stale-yield-evidence-clean",
  "stale-yield-deep",
  "stale-yield-operator-lint",
  "lab-base-resolved-clean",
]) {
  fs.mkdirSync(path.join(tmp, "submissions", name), { recursive: true });
}

const packageStatusWrites = [];
const lintCalls = [];
const sandbox = {
  fs,
  path,
  ROOT: tmp,
  MEM: "appleworm-mem",
  MEM_TIMEOUT_MS: 1000,
  __APPLEWORM_TEST_QUEUE_KINDS: {
    PACKAGE_CONVERSION_REPAIR_KINDS,
    PACKAGE_REPAIR_OR_BLOCKER_KINDS,
    PACKAGE_STALE_HOLD_FINALIZER_KINDS,
    PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS,
    QUEUE_KIND,
  },
  console: { log() {} },
  // Real completeness audit, with package-lint stubbed clean so the test needs no appleworm-mem binary.
  refreshPackageCompleteness: (dir, ev, opts = {}) => realRefreshPackageCompleteness(dir, ev, { ...opts, lintSummary: () => [] }),
  clip: (s, n = 200) => String(s || "").slice(0, n),
  execFileSync: (_cmd, args) => {
    if (args[0] === "package-lint" && args.includes("-structured-json")) {
      const target = args[args.indexOf("-dir") + 1];
      lintCalls.push(target);
      if (target === "submissions/stale-yield-operator-lint") {
        throw new Error("operator-owned stale hold reached package-lint");
      }
      if (target === "submissions/stale-yield-lint") {
        return JSON.stringify([{
          code: "missing-poc-source",
          message: "REPORT claims a reproducer but no packaged PoC source exists",
          blocker_class: "poc-missing",
          owner: "autonomous",
          required_artifact: "packaged PoC source under apple/poc or apple/xcode-poc",
        }]);
      }
      if (target === "submissions/stale-yield-lint-nonzero-json") {
        const err = new Error("package-lint found issues");
        err.stdout = JSON.stringify([{
          code: "insufficient-impact",
          message: "app-sandbox impact claim missing structured sandbox_impact",
          blocker_class: "insufficient-impact",
          owner: "autonomous",
          required_artifact: "typed sandbox_impact or hold for conversion",
        }]);
        throw err;
      }
      return "[]";
    }
    if (args[0] === "package-status") {
      packageStatusWrites.push(args);
      return "package-status: hold\n";
    }
    throw new Error(`unexpected command ${args.join(" ")}`);
  },
};

vm.runInNewContext(`${source.slice(start, end)}
globalThis.packageUpgradeReviewAutoFinalize = packageUpgradeReviewAutoFinalize;
globalThis.packageUpgradeReviewDecision = packageUpgradeReviewDecision;
globalThis.packageCompletenessAutoRefresh = packageCompletenessAutoRefresh;`, sandbox);

const lintResult = sandbox.packageUpgradeReviewAutoFinalize({
  submissions: { package_blockers: [] },
  yield_queue: [{
    kind: "package-repair",
    blocker_reason: "stale-package-hold",
    target: "submissions/stale-yield-lint",
    status: "hold",
    reason: "missing-artifact",
    blocker_class: "producer-materialization",
    owner: "autonomous",
  }],
});
assert.equal(lintResult.changed, true, "stale package-repair rows from yield_queue must be finalized");
assert.deepEqual(
  packageStatusWrites.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/stale-yield-lint"],
);
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-reason") + 1], "missing-poc-source");
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-blocker-class") + 1], "poc-missing");

packageStatusWrites.length = 0;
lintCalls.length = 0;
const nonzeroJsonResult = sandbox.packageUpgradeReviewAutoFinalize({
  submissions: { package_blockers: [] },
  yield_queue: [{
    kind: "package-upgrade",
    blocker_reason: "stale-package-hold",
    target: "submissions/stale-yield-lint-nonzero-json",
    status: "hold",
    reason: "evidence-integrity-hold",
    owner: "autonomous",
  }],
});
assert.equal(nonzeroJsonResult.changed, true, "nonzero package-lint with structured JSON must refresh a typed hold");
assert.deepEqual(
  packageStatusWrites.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/stale-yield-lint-nonzero-json"],
);
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-reason") + 1], "insufficient-impact");
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-blocker-class") + 1], "insufficient-impact");
assert.match(
  packageStatusWrites[0][packageStatusWrites[0].indexOf("-next-action") + 1],
  /typed sandbox_impact/,
);

packageStatusWrites.length = 0;
lintCalls.length = 0;
const cleanEvidenceResult = sandbox.packageUpgradeReviewAutoFinalize({
  submissions: { package_blockers: [] },
  yield_queue: [{
    kind: "package-upgrade",
    blocker_reason: "stale-package-hold",
    target: "submissions/stale-yield-evidence-clean",
    status: "hold",
    reason: "evidence-integrity-hold",
    blocker_class: "evidence-integrity-hold",
    owner: "autonomous",
  }],
});
assert.equal(cleanEvidenceResult.changed, true, "clean stale evidence-integrity holds must move out of autonomous hold");
assert.deepEqual(
  packageStatusWrites.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/stale-yield-evidence-clean"],
);
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-status") + 1], "gated-review");
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-reason") + 1], "package-lint-auto-resolved");
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-blocker-class") + 1], "red-team-review");
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-owner") + 1], "operator");
assert.match(
  packageStatusWrites[0][packageStatusWrites[0].indexOf("-next-action") + 1],
  /human red-team\/portal review/,
);

packageStatusWrites.length = 0;
lintCalls.length = 0;
const deepRows = Array.from({ length: 14 }, (_, i) => ({
  kind: "package-upgrade",
  blocker_reason: "stale-package-hold",
  target: `submissions/stale-yield-operator-${i}`,
  status: "hold",
  reason: "operator-review",
  owner: "operator",
}));
deepRows.push({
  kind: "package-repair",
  blocker_reason: "stale-package-hold",
  target: "submissions/stale-yield-operator-lint",
  status: "hold",
  reason: "operator-review",
  owner: "operator",
});
deepRows.push({
  kind: "impact-upgrade",
  blocker_reason: "stale-package-hold",
  target: "submissions/stale-yield-deep",
  status: "hold",
  reason: "insufficient-impact",
  blocker_class: "insufficient-impact",
  owner: "autonomous",
  next_action: "run deep impact conversion",
});

const deepResult = sandbox.packageUpgradeReviewAutoFinalize({
  submissions: { package_blockers: [] },
  yield_queue: deepRows,
});
assert.equal(deepResult.changed, true, "deep autonomous yield_queue stale hold must be reached");
assert.deepEqual(
  packageStatusWrites.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/stale-yield-deep"],
);
assert.ok(
  deepResult.results.some((r) => r.target === "submissions/stale-yield-operator-lint" && r.state === "blocked"),
  "operator-owned yield_queue stale hold must remain visible as blocked",
);
assert.ok(
  !lintCalls.includes("submissions/stale-yield-operator-lint"),
  "operator-owned stale hold must be blocked before package-lint can rewrite it",
);

packageStatusWrites.length = 0;
lintCalls.length = 0;
const labBaseResult = sandbox.packageUpgradeReviewAutoFinalize({
  submissions: { package_blockers: [] },
  yield_queue: [{
    kind: "package-upgrade",
    blocker_reason: "lab-base-resolved",
    target: "submissions/lab-base-resolved-clean",
    status: "hold",
    reason: "target-exact-vm-base-missing",
    blocker_class: "lab-base-absent",
    owner: "autonomous",
    required_artifact: "fresh verify-vm evidence on the registered required base/build",
    blockers: [
      "required_base=macos-27.0.1-26a434-sipon",
      "required_build=26A434",
      "required_sip=on",
    ],
  }],
});
assert.equal(labBaseResult.changed, true, "resolved typed lab-base holds must be finalized");
assert.deepEqual(
  packageStatusWrites.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/lab-base-resolved-clean"],
);
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-reason") + 1], "target-exact-vm-base-ready");
assert.equal(packageStatusWrites[0][packageStatusWrites[0].indexOf("-blocker-class") + 1], "sip-on-proof");
assert.match(
  packageStatusWrites[0][packageStatusWrites[0].indexOf("-next-action") + 1],
  /verify-vm.*required_build=26A434/,
);

packageStatusWrites.length = 0;
lintCalls.length = 0;
const starvedRows = Array.from({ length: 40 }, (_, i) => ({
  kind: "package-repair",
  blocker_reason: "stale-package-hold",
  target: `submissions/stale-yield-noisy-${i}`,
  status: "hold",
  reason: "missing-artifact",
  blocker_class: "producer-materialization",
  owner: "autonomous",
  priority: 170,
}));
starvedRows.push({
  kind: "package-upgrade",
  blocker_reason: "lab-base-resolved",
  target: "submissions/lab-base-resolved-clean",
  status: "hold",
  reason: "target-exact-vm-base-missing",
  blocker_class: "lab-base-absent",
  owner: "autonomous",
  priority: 223,
  blockers: ["required_build=26A434", "required_sip=on"],
});

const starvedResult = sandbox.packageUpgradeReviewAutoFinalize({
  submissions: { package_blockers: [] },
  yield_queue: starvedRows,
});
assert.equal(starvedResult.changed, true, "resolved lab-base row must not be starved behind stale package holds");
assert.equal(
  packageStatusWrites[0][packageStatusWrites[0].indexOf("-dir") + 1],
  "submissions/lab-base-resolved-clean",
);

// Every hold this finalizer mints must be typed: package-status rejects an
// untyped operator-owned hold (blocker_class + next_action required).
const analystHold = sandbox.packageUpgradeReviewDecision({
  status: "triage-ready",
  status_note: "analyst risk=70 verdict=hold-upgrade",
  blockers: ["analyst risk=70 verdict=hold-upgrade: need distinct-victim artifact"],
}, "submissions/analyst-hold");
assert.equal(analystHold.status, "hold");
assert.equal(analystHold.blockerClass, "insufficient-impact");
assert.equal(analystHold.owner, "autonomous");
assert.match(analystHold.nextAction, /distinct-victim artifact/);
const flagHold = sandbox.packageUpgradeReviewDecision({
  status: "triage-ready",
  status_note: "target_flag_audit=captured-commpage-user-codeexec human-provenance-boundary-audit",
}, "submissions/flag-hold");
assert.equal(flagHold.status, "hold");
assert.equal(flagHold.blockerClass, "target-flag");
assert.equal(flagHold.owner, "operator");
assert.ok(flagHold.nextAction.length > 0, "operator-owned Target Flag hold must carry next_action");
// Opposite edge: a draft row with no hold signal still routes to gated-review, not a hold.
const draftDecision = sandbox.packageUpgradeReviewDecision({ status: "draft" }, "submissions/draft");
assert.equal(draftDecision.status, "gated-review");

// New gates: incomplete COMPLETENESS.txt (especially missing PoC) must not promote draft -> gated-review.
fs.mkdirSync(path.join(tmp, "submissions", "draft-missing-poc"), { recursive: true });
fs.writeFileSync(path.join(tmp, "submissions", "draft-missing-poc", "COMPLETENESS.txt"), "MISSING (agent must complete before red-team):\n  - PoC build/run command\n  - referenced runtime artifact\nGate-4 set: ...\n");
const missingPoCDecision = sandbox.packageUpgradeReviewDecision({ status: "draft" }, "submissions/draft-missing-poc");
assert.equal(missingPoCDecision.status, "hold", "draft with missing PoC must be held, not promoted");
assert.equal(missingPoCDecision.reason, "missing-poc");
assert.equal(missingPoCDecision.blockerClass, "poc-missing");
assert.match(missingPoCDecision.nextAction, /build\/get PoC source/);
const refreshedPoCDecision = sandbox.packageCompletenessRefreshDecision(
  { status: "hold", reason: "completeness-incomplete", owner: "autonomous" },
  "submissions/draft-missing-poc",
  { missing: ["PoC source"] },
);
assert.equal(refreshedPoCDecision.reason, "missing-poc");
assert.equal(refreshedPoCDecision.blockerClass, "poc-missing");

fs.mkdirSync(path.join(tmp, "submissions", "draft-incomplete"), { recursive: true });
fs.writeFileSync(path.join(tmp, "submissions", "draft-incomplete", "COMPLETENESS.txt"), "MISSING:\n  - codesign-entitlements proof\nGate-4 set: ...\n");
const incompleteDecision = sandbox.packageUpgradeReviewDecision({ status: "draft" }, "submissions/draft-incomplete");
assert.equal(incompleteDecision.status, "hold", "draft with non-PoC COMPLETENESS missing items must be held");
assert.equal(incompleteDecision.reason, "completeness-incomplete");

// New gate: explicit Apple report ID in the package -> suppress as duplicate.
fs.mkdirSync(path.join(tmp, "submissions", "draft-dup"), { recursive: true });
fs.mkdirSync(path.join(tmp, "submissions", "draft-dup", "apple"), { recursive: true });
fs.writeFileSync(path.join(tmp, "submissions", "draft-dup", "apple", "REPORT.md"), "Possible duplicate of Apple report OE9000000000070.\n");
fs.mkdirSync(path.join(tmp, "data"), { recursive: true });
fs.writeFileSync(path.join(tmp, "data", "submitted_surfaces.json"), JSON.stringify({
  entries: [{
    token: "security qlgenerator parsedunicodestrings",
    ticket: "OE9000000000070",
    reason: "Duplicate of Apple report OE9000000000070",
  }],
}));
const dupDecision = sandbox.packageUpgradeReviewDecision({ status: "draft" }, "submissions/draft-dup");
assert.equal(dupDecision.status, "suppressed", "draft naming a known Apple report ID must be suppressed");
assert.equal(dupDecision.reason, "duplicate-apple-report");
assert.match(dupDecision.note, /OE9000000000070/);


// COMPLETENESS.txt is a derived cache. A payload edited after it was written must be re-derived
// before any hold routes on it (1791985199-imageio-etc-xpc: held missing-poc with a PoC present).
const staleCompleteness = "APPLEWORM package completeness — INCOMPLETE\nsurface=imageio-etc-xpc strategy=artifact-to-impact-upgrade\n\nMISSING (agent must complete before red-team):\n  - PoC source (.c/.m/.swift/.py) with build command\n  - REDTEAM_CHECKLIST.txt has uncleared rejection checks\n\nGate-4 set: ...\n";
function makeCompletenessPkg(name, { poc, redteamChecked = false, owner = "autonomous", reason = "missing-poc", stale = true } = {}) {
  const dir = path.join(tmp, "submissions", name);
  fs.mkdirSync(path.join(dir, "apple", "evidence"), { recursive: true });
  fs.writeFileSync(path.join(dir, "apple", "REPORT.md"), "Victim crash.\n\nBuild: `clang -o poc poc.c`; evidence/victim.ips\n");
  fs.writeFileSync(path.join(dir, "apple", "README.txt"), "Build with clang -o poc poc.c and run ./poc.\n");
  fs.writeFileSync(path.join(dir, "apple", "EVIDENCE_MANIFEST.txt"), "evidence/victim.ips records the victim crash.\n");
  fs.writeFileSync(path.join(dir, "apple", "evidence", "victim.ips"), JSON.stringify({ procName: "ImageIOXPCService", exception: { type: "EXC_BAD_ACCESS" } }) + "\n" + "x".repeat(64));
  fs.writeFileSync(path.join(dir, "REDTEAM_CHECKLIST.txt"), redteamChecked ? "[x] angle 1\n" : "[ ] angle 1\n");
  fs.writeFileSync(path.join(dir, "COMPLETENESS.txt"), staleCompleteness);
  fs.writeFileSync(path.join(dir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "hold", reason, blocker_class: reason, owner }));
  fs.writeFileSync(path.join(dir, "QA_STATUS.json"), JSON.stringify({ claims: { target_flag: "not_applicable", security_decision_impact: true } }) + "\n");
  const old = new Date(Date.now() - 3600 * 1000);
  const now = new Date();
  // stale=true: cache older than payload; stale=false: cache newer than every payload file.
  for (const f of ["apple/REPORT.md", "apple/README.txt", "apple/EVIDENCE_MANIFEST.txt", "apple/evidence/victim.ips", "REDTEAM_CHECKLIST.txt"]) {
    fs.utimesSync(path.join(dir, f), stale ? now : old, stale ? now : old);
  }
  if (poc) {
    fs.mkdirSync(path.join(dir, "apple", "poc"), { recursive: true });
    fs.writeFileSync(path.join(dir, "apple", "poc", "poc.c"), "// build: clang -o poc poc.c\nint main(void){return 0;}\n");
    if (!stale) fs.utimesSync(path.join(dir, "apple", "poc", "poc.c"), old, old);
  }
  fs.utimesSync(path.join(dir, "COMPLETENESS.txt"), stale ? old : now, stale ? old : now);
  return dir;
}
const subRoot = path.join(tmp, "submissions");
for (const name of fs.readdirSync(subRoot)) fs.rmSync(path.join(subRoot, name), { recursive: true, force: true });
const pocAdded = makeCompletenessPkg("stale-poc-added", { poc: true });
const pocAbsent = makeCompletenessPkg("stale-poc-absent", { poc: false });
const fresh = makeCompletenessPkg("fresh-missing-poc", { poc: false, stale: false });
const operatorOwned = makeCompletenessPkg("stale-operator-hold", { poc: true, owner: "operator" });
const allClear = makeCompletenessPkg("stale-all-clear", { poc: true, redteamChecked: true });
// Fresh cache already re-derived by another consumer (no PoC item) while status still says missing-poc.
const freshRederived = makeCompletenessPkg("fresh-rederived-missing-poc", { poc: true, stale: false });
fs.writeFileSync(path.join(freshRederived, "COMPLETENESS.txt"), staleCompleteness.replace("  - PoC source (.c/.m/.swift/.py) with build command\n", ""));
fs.utimesSync(path.join(freshRederived, "COMPLETENESS.txt"), new Date(), new Date());
const freshBefore = fs.readFileSync(path.join(fresh, "COMPLETENESS.txt"), "utf8");
packageStatusWrites.length = 0;
const refresh = sandbox.packageCompletenessAutoRefresh();
const byTarget = Object.fromEntries(refresh.results.map((r) => [r.target, r]));
const writeFor = (name) => packageStatusWrites.find((args) => args[args.indexOf("-dir") + 1] === `submissions/${name}`);

// Stale cache + PoC now present: hold re-routes off missing-poc to the real remaining blocker.
assert.doesNotMatch(fs.readFileSync(path.join(pocAdded, "COMPLETENESS.txt"), "utf8"), /- PoC source/, "re-derived cache must drop the PoC item once a PoC exists");
assert.match(fs.readFileSync(path.join(pocAdded, "COMPLETENESS.txt"), "utf8"), /REDTEAM_CHECKLIST\.txt has uncleared rejection checks/);
assert.equal(byTarget["submissions/stale-poc-added"].reason, "completeness-incomplete");
assert.ok(writeFor("stale-poc-added"), "stale missing-poc hold must be rewritten");
// Must-still-fail: stale cache but PoC genuinely absent keeps missing-poc (refresh only, no transition).
assert.match(fs.readFileSync(path.join(pocAbsent, "COMPLETENESS.txt"), "utf8"), /- PoC source/);
assert.equal(writeFor("stale-poc-absent"), undefined, "genuinely missing PoC must stay missing-poc");
// Opposite edge: a fresh cache is trusted and untouched.
assert.equal(fs.readFileSync(path.join(fresh, "COMPLETENESS.txt"), "utf8"), freshBefore, "fresh COMPLETENESS.txt must not be rewritten");
assert.equal(byTarget["submissions/fresh-missing-poc"], undefined);
// Fresh-but-reconciled-elsewhere cache: status must follow the cache, not the stale missing-poc reason.
assert.equal(byTarget["submissions/fresh-rederived-missing-poc"]?.reason, "completeness-incomplete", "fresh cache without PoC item must re-route a stale missing-poc hold");
assert.ok(writeFor("fresh-rederived-missing-poc"), "fresh-cache missing-poc hold must be rewritten");
assert.equal(writeFor("fresh-rederived-missing-poc")?.[writeFor("fresh-rederived-missing-poc").indexOf("-blocker-class") + 1], "completeness-incomplete");
// Operator-owned holds: cache refreshed, status never auto-overwritten.
assert.equal(writeFor("stale-operator-hold"), undefined, "operator-owned hold must not be auto-transitioned");
assert.doesNotMatch(fs.readFileSync(path.join(operatorOwned, "COMPLETENESS.txt"), "utf8"), /- PoC source/);
// Fully complete after re-derivation: promote only to gated-review (human red-team), never submit-ready.
assert.equal(byTarget["submissions/stale-all-clear"].status, "gated-review");
assert.equal(byTarget["submissions/stale-all-clear"].owner, "operator");
assert.match(fs.readFileSync(path.join(allClear, "COMPLETENESS.txt"), "utf8"), /TRIAGE-READY/);

// packageUpgradeReviewDecision must also re-derive before routing a draft on its cache.
const draftStale = makeCompletenessPkg("draft-stale-poc", { poc: true });
fs.writeFileSync(path.join(draftStale, "PACKAGE_STATUS.json"), JSON.stringify({ status: "draft" }));
fs.utimesSync(path.join(draftStale, "COMPLETENESS.txt"), new Date(Date.now() - 3600 * 1000), new Date(Date.now() - 3600 * 1000));
const draftStaleDecision = sandbox.packageUpgradeReviewDecision({ status: "draft" }, "submissions/draft-stale-poc");
assert.equal(draftStaleDecision.reason, "completeness-incomplete", "draft must not be held missing-poc on a stale cache");

fs.rmSync(tmp, { recursive: true, force: true });
console.log("ok - test-overseer-package-finalizer");

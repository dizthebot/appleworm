import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
  isFoldWallOutcome, FOLD_WALL_OUTCOMES, foldWallComplete, foldSkepticPrompt,
  reChallengeFold, downgradeFoldToHold, stampFoldSurvived, foldAlreadyRechallenged,
  normalizeFeedbackWall, foldSkepticTick,
} from "./fold-skeptic.mjs";

function tmpDir() { return fs.mkdtempSync(path.join(os.tmpdir(), "foldsk-")); }
const jline = (o) => JSON.stringify(o) + "\n";

// --- Task 1: classifier + Go drift guard ---
test("wall/dead outcomes are folds; terminal-non-walls are not", () => {
  for (const o of ["walled", "wall", "dead", "patched-public", "audited-neg", "known-neg"])
    assert.equal(isFoldWallOutcome(o), true, `${o} should be a fold wall`);
  for (const o of ["submitted", "duplicate", "suppressed", "rejected", "not-viable", "crashed", "leaked", "hold"])
    assert.equal(isFoldWallOutcome(o), false, `${o} must NOT be a fold wall`);
});

test("FOLD_WALL_OUTCOMES stays in sync with cmd/appleworm-mem/chain.go isTerminalChainOutcome", () => {
  const go = fs.readFileSync(new URL("../cmd/appleworm-mem/chain.go", import.meta.url), "utf8");
  const fnStart = go.indexOf("func isTerminalChainOutcome");
  assert(fnStart !== -1, "isTerminalChainOutcome function not found");
  const fn = go.slice(fnStart);
  const caseStart = fn.indexOf("case");
  assert(caseStart !== -1, "case statement not found");
  const caseSection = fn.slice(caseStart, fn.indexOf("return", caseStart));
  const extracted = [...caseSection.matchAll(/"([a-z-]+)"/g)].map((m) => m[1]).sort();
  assert.deepEqual([...FOLD_WALL_OUTCOMES].sort(), extracted,
    "JS FOLD_WALL_OUTCOMES drifted from chain.go isTerminalChainOutcome — update one to match the other");
});

// --- Task 2: wall-completeness pre-check (evidence OPTIONAL: complete = build + reason) ---
test("a wall with build + reason is complete; evidence is not required", () => {
  const r = foldWallComplete({ outcome: "wall", build: "25G83", note: "cmp/b.gt bounds it; only OOB-read tried" }, { root: "/repo" });
  assert.equal(r.complete, true);
  assert.ok(!r.missing.includes("evidence-artifact"));
});
test("missing build is incomplete", () => {
  const r = foldWallComplete({ outcome: "wall", build: "", note: "a reason" }, { root: "/repo" });
  assert.equal(r.complete, false); assert.ok(r.missing.includes("build"));
});
test("missing reason is incomplete", () => {
  const r = foldWallComplete({ outcome: "wall", build: "25G83", note: "" }, { root: "/repo" });
  assert.equal(r.complete, false); assert.ok(r.missing.includes("reason"));
});
test("killed-fp with disproof_class=unknown has no real reason -> incomplete", () => {
  const r = foldWallComplete({ outcome: "killed-fp", build: "25G83", note: "", disproof_class: "unknown" }, { root: "/repo" });
  assert.equal(r.complete, false); assert.ok(r.missing.includes("reason"));
});

// --- normalizeFeedbackWall: feedback.jsonl telemetry row -> wall record ---
test("normalizeFeedbackWall maps target/provenance/oracle_result and parses build", () => {
  const w = normalizeFeedbackWall({
    id: "imageio-x-dlals", lead: "imageio-x", target: "ImageIO texture decoder",
    provenance: "source=diff;target_build=25G83;host=rhyno.local",
    oracle_result: "geometry rejected before reaching sink", failure_class: "reachability-wall",
    artifact: "work/leads/x/evidence/a.ips", action_type: "investigate", outcome: "wall",
  });
  assert.equal(w.lead, "imageio-x");
  assert.equal(w.surface, "ImageIO texture decoder");
  assert.equal(w.build, "25G83");
  assert.equal(w.note, "geometry rejected before reaching sink");
  assert.equal(w.evidence, "work/leads/x/evidence/a.ips");
  assert.equal(w.strategy, "investigate");
  assert.equal(w.outcome, "wall");
});
test("normalizeFeedbackWall falls back through id/boundary/failure_class", () => {
  const w = normalizeFeedbackWall({ id: "fallback-id", boundary: "IORegistry", failure_class: "reachability-wall", outcome: "wall" });
  assert.equal(w.lead, "fallback-id");
  assert.equal(w.surface, "IORegistry");
  assert.equal(w.build, "");
  assert.equal(w.note, "reachability-wall");
});

// --- Task 3: independent BREAK-the-wall skeptic (fail-open) ---
const skRow = { lead: "x", surface: "cd9660", outcome: "wall", note: "only OOB-read attempted" };
test("BROKEN verdict returns the untried method", () => {
  const r = reChallengeFold(skRow, { runSkeptic: () => "WALL_VERDICT=BROKEN: type-confusion via RRIP CE never tried" });
  assert.equal(r.broken, true); assert.match(r.untried, /type-confusion/);
});
test("HOLDS verdict returns not-broken + reason", () => {
  const r = reChallengeFold(skRow, { runSkeptic: () => "WALL_VERDICT=HOLDS: cmp/b.gt bounds every index on 25G83" });
  assert.equal(r.broken, false); assert.match(r.reason, /b\.gt/);
});
test("skeptic throw fails open to HOLDS", () => {
  assert.equal(reChallengeFold(skRow, { runSkeptic: () => { throw new Error("model offline"); } }).broken, false);
});
test("unparseable output fails open to HOLDS", () => {
  assert.equal(reChallengeFold(skRow, { runSkeptic: () => "the model rambled with no verdict line" }).broken, false);
});

// --- Task 4: effect = escalate-reopen (NOT the invalid observe retry-later) + dedup ---
test("downgradeFoldToHold re-opens the walled escalation with the untried method", () => {
  const calls = [];
  downgradeFoldToHold({ lead: "x", surface: "cd9660" }, "UAF via RRIP CE never tried", { memExec: (a) => calls.push(a) });
  assert.equal(calls.length, 1);
  const a = calls[0];
  assert.equal(a[0], "escalate-reopen");
  assert.ok(a.includes("-lead") && a.includes("x"));
  assert.ok(a.includes("-reason") && a.some((s) => /UAF via RRIP CE/.test(s)));
  assert.ok(!a.includes("observe") && !a.includes("retry-later"), "must not use the invalid observe/retry-later effect");
});
test("a processed wall is deduped on the same build; a new build re-opens", () => {
  const led = path.join(tmpDir(), "fr.jsonl");
  const row = { lead: "x", surface: "cd9660", build: "25G83" };
  assert.equal(foldAlreadyRechallenged(row, { ledgerPath: led }), false);
  stampFoldSurvived(row, "downgraded", { ledgerPath: led, verdict: "downgraded" }); // any verdict dedups
  assert.equal(foldAlreadyRechallenged(row, { ledgerPath: led }), true);
  assert.equal(foldAlreadyRechallenged({ ...row, build: "26A5388g" }, { ledgerPath: led }), false);
});

// --- Task 5: foldSkepticTick cursor-tailer over feedback.jsonl ---
function baseDeps(d, over = {}) {
  return {
    sourcePath: path.join(d, "feedback.jsonl"),
    cursorPath: path.join(d, "feedback.jsonl.fold_cursor"),
    root: d, currentBuild: "25G83",
    rechallengeLedgerPath: path.join(d, "fr.jsonl"),
    enabled: true, maxPerTick: 3,
    memExec: () => {}, runSkeptic: () => "WALL_VERDICT=HOLDS: x",
    ...over,
  };
}

test("first run with no cursor baselines to EOF and processes nothing (skips history)", () => {
  const d = tmpDir();
  fs.writeFileSync(path.join(d, "feedback.jsonl"), jline({ lead: "a", target: "s", provenance: "target_build=25G83", oracle_result: "r", outcome: "wall" }));
  let skeptics = 0; const calls = [];
  foldSkepticTick(baseDeps(d, { memExec: (a) => calls.push(a), runSkeptic: () => { skeptics++; return "WALL_VERDICT=HOLDS: x"; } }));
  assert.equal(skeptics, 0); assert.equal(calls.length, 0);
  assert.equal(Number(fs.readFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "utf8").trim()), 1, "cursor baselined to line count");
});

test("incomplete wall downgrades via escalate-reopen with no skeptic call", () => {
  const d = tmpDir();
  fs.writeFileSync(path.join(d, "feedback.jsonl"), jline({ lead: "a", target: "s", outcome: "wall" })); // no provenance/oracle -> build & reason empty
  fs.writeFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "0"); // not first-run
  let skeptics = 0; const calls = [];
  foldSkepticTick(baseDeps(d, { memExec: (a) => calls.push(a), runSkeptic: () => { skeptics++; return "WALL_VERDICT=HOLDS: x"; } }));
  assert.equal(skeptics, 0, "no skeptic on an incomplete wall");
  assert.ok(calls.length === 1 && calls[0][0] === "escalate-reopen", "incomplete wall re-opened");
});

test("complete wall + BROKEN re-opens with the untried method", () => {
  const d = tmpDir();
  fs.writeFileSync(path.join(d, "feedback.jsonl"), jline({ lead: "a", target: "s", provenance: "target_build=25G83", oracle_result: "only OOB-read tried", outcome: "wall" }));
  fs.writeFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "0");
  const calls = [];
  foldSkepticTick(baseDeps(d, { memExec: (a) => calls.push(a), runSkeptic: () => "WALL_VERDICT=BROKEN: UAF via RRIP CE never tried" }));
  assert.ok(calls.some((a) => a[0] === "escalate-reopen" && a.some((s) => /UAF via RRIP CE never tried/.test(s))), "BROKEN re-queued the untried method");
});

test("complete wall + HOLDS stamps survived, no escalate-reopen", () => {
  const d = tmpDir();
  fs.writeFileSync(path.join(d, "feedback.jsonl"), jline({ lead: "a", target: "s", provenance: "target_build=25G83", oracle_result: "cmp/b.gt bounds it", outcome: "wall" }));
  fs.writeFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "0");
  const calls = [];
  foldSkepticTick(baseDeps(d, { memExec: (a) => calls.push(a), runSkeptic: () => "WALL_VERDICT=HOLDS: cmp/b.gt bounds it" }));
  assert.equal(calls.length, 0, "a surviving wall is not re-opened");
  const led = fs.readFileSync(path.join(d, "fr.jsonl"), "utf8");
  assert.match(led, /"verdict":"holds"/);
});

test("per-tick cap limits work; the next tick drains the rest", () => {
  const d = tmpDir();
  const rows = ["a", "b", "c"].map((k) => jline({ lead: k, target: "s", provenance: "target_build=25G83", oracle_result: "r", outcome: "wall" })).join("");
  fs.writeFileSync(path.join(d, "feedback.jsonl"), rows);
  fs.writeFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "0");
  const calls = [];
  const deps = baseDeps(d, { maxPerTick: 2, memExec: (a) => calls.push(a), runSkeptic: () => "WALL_VERDICT=BROKEN: untried X" });
  foldSkepticTick(deps);
  assert.equal(calls.length, 2, "first tick processes at most maxPerTick walls");
  foldSkepticTick(deps);
  assert.equal(calls.length, 3, "next tick drains the remaining wall");
});

test("terminal-non-wall and malformed lines are skipped; cursor still advances", () => {
  const d = tmpDir();
  fs.writeFileSync(path.join(d, "feedback.jsonl"), jline({ lead: "a", target: "s", outcome: "submitted" }) + "{ this is : not json\n");
  fs.writeFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "0");
  let skeptics = 0; const calls = [];
  foldSkepticTick(baseDeps(d, { memExec: (a) => calls.push(a), runSkeptic: () => { skeptics++; return "WALL_VERDICT=HOLDS: x"; } }));
  assert.equal(calls.length, 0); assert.equal(skeptics, 0);
  assert.equal(Number(fs.readFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "utf8").trim()), 2, "cursor advanced past both lines");
});

test("disabled tick does not read or advance the cursor", () => {
  const d = tmpDir();
  fs.writeFileSync(path.join(d, "feedback.jsonl"), jline({ lead: "a", target: "s", provenance: "target_build=25G83", oracle_result: "r", outcome: "wall" }));
  fs.writeFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "0");
  const calls = [];
  foldSkepticTick(baseDeps(d, { enabled: false, memExec: (a) => calls.push(a) }));
  assert.equal(calls.length, 0);
  assert.equal(fs.readFileSync(path.join(d, "feedback.jsonl.fold_cursor"), "utf8").trim(), "0", "cursor untouched when disabled");
});

test("normalizeFeedbackWall accepts bare build= provenance and typed build; must-still-fail without either", () => {
  assert.equal(normalizeFeedbackWall({ lead: "a", provenance: "build=26C5056a; x=y" }).build, "26C5056a");
  assert.equal(normalizeFeedbackWall({ lead: "a", build: "26C1", provenance: "target_build=other" }).build, "26C1");
  assert.equal(normalizeFeedbackWall({ lead: "a", provenance: "rebuild=zzz" }).build, "");
});

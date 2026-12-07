#!/usr/bin/env node
// Regression: generated skill-index drift must be repaired deterministically by its owner
// (the overseer), from ANY origin — relay pull, foreign-checkout commit reset onto this HEAD,
// hunter, or operator — instead of leaving doctor FAIL "skill metadata" without an owner or
// rolling back an otherwise-good skill commit over a regenerable artifact.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function skillIndexDriftAutoRepair()");
const end = source.indexOf("function repairSkillIndexDriftCheck(check)", start);
assert.ok(start >= 0 && end > start, "could not extract skillIndexDriftAutoRepair block");
const block = source.slice(start, end);

const DRIFT = "skill index drift: data/skill_index.json does not match skills/*/SKILL.md; run './bin/appleworm-mem skill-index -write'";

function runRepair({ driftRuns, writeOk = true, dirtyAfterWrite = true, dirtyBeforeWrite = false, checkOutput = DRIFT, maintenance = false, commitThrows = false }) {
  const calls = [];
  let checkIndex = 0;
  let wroteIndex = false;
  const sandbox = {
    console: { log() {} },
    MEM: "/repo/bin/appleworm-mem",
    ROOT: "/repo",
    doctorOutputCache: "cached",
    clip: (s, n) => String(s || "").slice(0, n),
    maintenanceRestartActive: () => maintenance,
    skillIndexDriftOutput: (out = "") => /\bskill index (?:drift|missing\/stale)\b/i.test(String(out || "")),
    dirtySkillIndexPath: () => (dirtyBeforeWrite || (wroteIndex && dirtyAfterWrite) ? "data/skill_index.json" : ""),
    runPostChangeCheck(label, cmd, args) {
      calls.push({ kind: "check", label, cmd, args: [...args] });
      if (args.includes("-write")) {
        wroteIndex = writeOk;
        return writeOk ? { ok: true, label } : { ok: false, label, output: "write failed" };
      }
      const drift = checkIndex < driftRuns;
      checkIndex += 1;
      return drift ? { ok: false, label, output: checkOutput } : { ok: true, label };
    },
    execFileSync(cmd, args) {
      calls.push({ kind: "exec", cmd, args: [...args] });
      if (commitThrows && args[0] === "commit") throw new Error("nothing to commit");
      return "";
    },
  };
  const result = vm.runInNewContext(`${block}; skillIndexDriftAutoRepair();`, sandbox, { timeout: 5000 });
  return { result, calls, sandbox };
}

{
  const { result, calls } = runRepair({ driftRuns: 1, dirtyBeforeWrite: true });
  assert.equal(result.changed, false);
  assert.match(result.result, /unattributed edits/);
  assert.equal(calls.length, 0, "preexisting generated-index edits must not be regenerated or staged");
}

// RED->GREEN: drift present, regenerate succeeds -> index committed alone, doctor cache invalidated.
{
  const { result, calls, sandbox } = runRepair({ driftRuns: 1 });
  assert.equal(result.changed, true, "drift must be repaired");
  assert.match(result.result, /regenerated and committed: data\/skill_index\.json/);
  const wrote = calls.find((c) => c.kind === "check" && c.args.includes("-write"));
  assert.ok(wrote, "repair must run 'skill-index -write'");
  const commit = calls.find((c) => c.kind === "exec" && c.args[0] === "commit");
  assert.ok(commit, "repaired index must be committed, not left dirty");
  assert.ok(commit.args.includes("--only") && commit.args.at(-1) === "data/skill_index.json",
    "commit must be path-scoped to the generated index so unrelated work is not absorbed");
  assert.equal(sandbox.doctorOutputCache, null, "doctor cache must be invalidated after repair");
}

// OPPOSITE EDGE: no drift -> no regeneration, no commit, no churn.
{
  const { result, calls } = runRepair({ driftRuns: 0 });
  assert.equal(result.changed, false, "clean index must not be rewritten");
  assert.equal(result.result, "");
  assert.equal(calls.filter((c) => c.args?.includes?.("-write")).length, 0, "no -write on a clean index");
  assert.equal(calls.filter((c) => c.kind === "exec").length, 0, "no git activity on a clean index");
}

// MUST-STILL-FAIL: drift persists after -write -> never claim repaired, never commit.
{
  const { result, calls } = runRepair({ driftRuns: 2 });
  assert.equal(result.changed, false, "unrepaired drift must not report changed");
  assert.match(result.result, /still drifting after -write/);
  assert.equal(calls.filter((c) => c.kind === "exec").length, 0, "must not commit an index that still drifts");
}

// MUST-STILL-FAIL: a non-drift skill-index failure (build/parse error) is NOT auto-committed.
{
  const { result, calls } = runRepair({ driftRuns: 1, checkOutput: "skill index build: unreadable frontmatter" });
  assert.equal(result.changed, false, "non-drift skill-index failure must not be auto-repaired");
  assert.match(result.result, /non-drift reason/);
  assert.equal(calls.filter((c) => c.args?.includes?.("-write")).length, 0, "must not blind-write over a build failure");
}

// -write failure surfaces, no commit.
{
  const { result, calls } = runRepair({ driftRuns: 1, writeOk: false });
  assert.equal(result.changed, false);
  assert.match(result.result, /regenerate failed/);
  assert.equal(calls.filter((c) => c.kind === "exec").length, 0);
}

// Maintenance restart window: repair stays out of the way.
{
  const { result, calls } = runRepair({ driftRuns: 1, maintenance: true });
  assert.equal(result.changed, false);
  assert.equal(calls.length, 0, "no skill-index work during a maintenance restart");
}

// Commit failure is reported, not swallowed as success prose.
{
  const { result } = runRepair({ driftRuns: 1, commitThrows: true });
  assert.equal(result.changed, true);
  assert.match(result.result, /commit failed/);
}

// Wiring: the repair runs in the deterministic pass driver, feeds autoWork, stays advisory
// (a deterministic regeneration must not burn an agentic model pass), and rescues the
// committed-change validator instead of rolling back a good skill commit.
assert.match(source, /const skillIndexRepair = skillIndexDriftAutoRepair\(\);/,
  "overseer pass must run the deterministic skill-index repair every interval");
assert.match(source, /skillIndexRepair\.changed \? `skill index regenerate \$\{skillIndexRepair\.result\}` : ""/,
  "skill-index repair must be reported in autoWork");
assert.match(source, /part\.startsWith\("skill index regenerate "\)/,
  "deterministic skill-index regeneration must be advisory-only auto-work");
const validator = source.slice(source.indexOf("function validateCommittedOverseerSourceChange"));
assert.match(validator.slice(0, 1600), /skillIndexDriftAutoRepair\(\)/,
  "committed-change validation must repair generated index drift instead of rolling back the commit");

console.log("overseer skill-index drift repair: OK");

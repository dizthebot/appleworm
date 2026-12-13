#!/usr/bin/env node
// Paired adversarial coverage for directYieldObservationShape in hunt-orchestrator.mjs.
// A wall-clock timeout on a large CVE-diff is a transient infra limit (retry-later),
// NOT a malformed command. Regression guard: timeout must never record
// invalid/invalid-command/modify (that poisons a viable lead and mis-directs the
// hunter to rewrite a correct command). Opposite edges must still classify as
// before: a genuine nonzero exit is invalid-command, and a clean run is parsed.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

// The over-cap handoff must satisfy the feedback CLI's required memory-write
// argument, just like the in-cap observation. Otherwise it leaves an unresolved
// action and the hunter re-leases the same row.
{
  const start = source.indexOf("if (budgetPlan.overCap) {");
  const end = source.indexOf("  console.log(`[direct-yield] start cycle=", start);
  assert.ok(start >= 0 && end > start, "could not bound over-cap handoff");
  const branch = source.slice(start, end);
  assert.match(branch, /"-memory-write",/, "over-cap observation must supply memory-write");
  assert.match(branch, /"-pre-target-blocked", "true"/, "over-cap handoff stays pre-target-blocked");
  assert.match(branch, /release-worker/, "over-cap handoff must still release its worker");
}

const start = source.indexOf("function directYieldRunDeadlineExceeded(");
assert.ok(start >= 0, "could not locate direct yield observation helpers in hunt-orchestrator.mjs");
const end = source.indexOf("\nfunction parseFeedbackActionID(", start);
assert.ok(end > start, "could not bound direct yield observation helper slice");
const directYieldObservationShape = new Function(
  `${source.slice(start, end)}\nreturn directYieldObservationShape;`,
)();

// RED-equivalent: the exact failure the fix targets. A timeout must be a retriable
// infra hold, never invalid-command/modify.
{
  const obs = directYieldObservationShape({}, { timedOut: true });
  assert.equal(obs.outcome, "hold", "timeout must be hold, not invalid");
  assert.equal(obs.failureClass, "transient-infra", "timeout must be transient-infra");
  assert.equal(obs.failureSubtype, "diff-budget-exhausted", "timeout must route as variant-diff no-progress");
  assert.equal(obs.nextAction, "retry-later", "timeout must be retry-later, not modify");
  assert.notEqual(obs.failureClass, "invalid-command", "timeout must never be invalid-command");
  assert.equal(obs.preTargetBlocked, true, "a timeout before any paired result is pre-target-blocked so the no-progress suppressor engages");
}

// If the lead-specific Go executor lock is still live, the wrapper must not
// write a fake transient-infra row. The active executor owns the eventual result.
{
  const obs = directYieldObservationShape({}, { timedOut: true }, { pid: 12345, path: "lock" });
  assert.equal(obs.outcome, "hold", "lock-live timeout stays hold");
  assert.equal(obs.failureClass, "none", "lock-live timeout is not transient infra");
  assert.equal(obs.nextAction, "retry-later", "lock-live timeout waits for the active executor");
  assert.match(obs.oracleResult, /active execution lock pid=12345/, "oracle result names the lock owner");
}

// The live appleworm-mem path can exit nonzero while reporting a typed internal
// deadline instead of surfacing as spawnSync timedOut. That exact shape must be
// the same transient infra hold, not a generic invalid-command.
{
  const obs = directYieldObservationShape({}, {
    status: 2,
    stderr: "diff: DEADLINE_EXCEEDED=1 budget=30m0s elapsed=30m2s pair=26A5425a->26A428",
  });
  assert.equal(obs.outcome, "hold", "typed deadline exit must be hold");
  assert.equal(obs.failureClass, "transient-infra", "typed deadline exit must be transient-infra");
  assert.equal(obs.failureSubtype, "diff-budget-exhausted", "typed deadline exit must route as variant-diff no-progress");
  assert.equal(obs.nextAction, "retry-later", "typed deadline exit must retry later");
  assert.equal(obs.preTargetBlocked, true, "typed deadline exit is pre-target-blocked (diff never reached the victim)");
}

// scripts/bounded-command.sh enforces the deadline itself (before the Node spawn
// timeout), so run.timedOut stays false: it exits 124, prints DEADLINE_EXCEEDED=1
// on STDOUT, and its killed watchdog leaves job-control noise on STDERR. The
// marker must be found on stdout even when stderr is non-empty, and exit 124
// alone is the bounded-command deadline contract.
{
  const obs = directYieldObservationShape({}, {
    status: 124,
    stdout: "DEADLINE_EXCEEDED=1\n",
    stderr: "scripts/bounded-command.sh: line 142: 4242 Terminated: 15          sleep 1\n",
  });
  assert.equal(obs.outcome, "hold", "bounded-command deadline must be hold, not invalid");
  assert.equal(obs.failureClass, "transient-infra", "bounded-command deadline must be transient-infra");
  assert.equal(obs.failureSubtype, "diff-budget-exhausted", "bounded-command deadline must route as variant-diff no-progress");
  assert.equal(obs.nextAction, "retry-later", "bounded-command deadline must retry later");
}
{
  const obs = directYieldObservationShape({}, { status: 124, stderr: "scripts/bounded-command.sh: line 142: 4242 Terminated: 15 sleep 1\n" });
  assert.equal(obs.failureClass, "transient-infra", "exit 124 is the bounded-command deadline contract even without the stdout marker");
  assert.equal(obs.nextAction, "retry-later", "exit 124 must retry later");
}

// Typed exit 3 (exitYieldIntentNotRunnable): the lead does not derive a
// runnable intent under this kind. The flags were correct, so this must NOT be
// invalid-command/modify (which poisons a viable CVE lead); it is a structural,
// pre-target hold routed to the correct variant lane.
{
  const obs = directYieldObservationShape({}, {
    status: 3,
    stderr: "yield-plan execute: lead apple-cve-cve-2026-65407-macos-27-appleavd does not derive a runnable apple-cve-variant-diff intent",
  });
  assert.equal(obs.outcome, "hold", "intent-not-runnable must be hold, not invalid");
  assert.notEqual(obs.failureClass, "invalid-command", "intent-not-runnable must never be invalid-command");
  assert.equal(obs.failureClass, "none", "intent-not-runnable carries no negative-learning failure class");
  assert.equal(obs.failureSubtype, "intent-not-runnable", "intent-not-runnable stays structured");
  assert.notEqual(obs.nextAction, "modify", "intent-not-runnable must not tell the hunter to rewrite a correct command");
  assert.equal(obs.nextAction, "retry-later", "intent-not-runnable routes to retry-later for the correct lane");
  assert.equal(obs.preTargetBlocked, true, "intent-not-runnable never reached the victim; pre-target-blocked engages the no-progress suppressor");
}

// Opposite edge 1: a genuine nonzero exit (command actually failed) is still
// invalid-command/modify so real command defects are not hidden.
{
  const obs = directYieldObservationShape({}, { status: 2, stderr: "bad flag" });
  assert.equal(obs.outcome, "invalid", "nonzero exit stays invalid");
  assert.equal(obs.failureClass, "invalid-command", "nonzero exit stays invalid-command");
  assert.equal(obs.nextAction, "modify", "nonzero exit stays modify");
  assert.ok(!obs.preTargetBlocked, "a real command defect is not a pre-target block");
}

// Opposite edge 2: a clean run still parses as forward progress.
{
  const obs = directYieldObservationShape(
    { status: "diffed", artifact: "work/x.md", lead_count: 1, marked: true },
    { status: 0 },
  );
  assert.equal(obs.outcome, "parsed", "clean run stays parsed");
  assert.equal(obs.failureClass, "none", "clean run has no failure class");
  assert.equal(obs.nextAction, "extend", "clean run extends");
  assert.ok(!obs.preTargetBlocked, "a clean forward-progress run is not a pre-target block");
}

// Variant-mutation rows already run a lead-local bounded mutation executor that
// records the inner no-crash observation and writes the next plan. The wrapper
// must preserve that contract instead of flattening it to generic extend.
{
  const obs = directYieldObservationShape(
    {
      kind: "apple-cve-variant-mutation",
      status: "completed_no_crash",
      artifact: "work/leads/apple-cve/evidence/APPLEWORM-VARIANT-MUTATION.log",
    },
    { status: 0 },
  );
  assert.equal(obs.outcome, "parsed", "variant mutation no-crash is parsed progress");
  assert.equal(obs.failureClass, "none", "variant mutation no-crash has no failure class");
  assert.equal(obs.nextAction, "modify", "variant mutation wrapper must continue mutation, not generic extend");
  assert.match(obs.oracleResult, /next mutation or typed blocker/, "oracle result preserves continuation contract");
}

// A missing/exhausted mutation recipe is a format gate on the structure-preserving
// mutation lane. It is not generic forward progress and should not consume another
// model cycle pretending the lead advanced.
{
  const obs = directYieldObservationShape(
    {
      kind: "apple-cve-variant-mutation",
      status: "mutation-recipe-exhausted",
      artifact: "work/leads/apple-cve/evidence/APPLEWORM-VARIANT-MUTATION-PLAN.md",
    },
    { status: 0 },
  );
  assert.equal(obs.outcome, "hold", "exhausted mutation recipe is a hold");
  assert.equal(obs.failureClass, "format-gate", "exhausted mutation recipe is a format gate");
  assert.equal(obs.failureSubtype, "mutation-space-exhausted", "exhaustion subtype remains structured");
  assert.equal(obs.nextAction, "modify", "exhausted mutation recipe asks for recipe/PoC refresh");
}

// Opposite edge 3: a still-unsatisfied CVE contract (changed-leaf-required) stays a
// format-gate hold, unaffected by the timeout reclassification. A COMPLETED diff
// that mapped no leaf must additionally be pre-target-blocked and pivot to the
// leaf-mapping lane, never re-issue the identical diff as nextAction=modify
// (regression guard for the apple-cve-cve-2026-84554-cups 45x re-run wedge).
{
  const obs = directYieldObservationShape(
    { status: "changed-leaf-required" },
    { status: 0 },
  );
  assert.equal(obs.outcome, "hold", "changed-leaf-required stays hold");
  assert.equal(obs.failureClass, "format-gate", "changed-leaf-required stays format-gate");
  assert.equal(obs.failureSubtype, "diff-complete-leaf-unmapped", "completed diff with no mapped leaf carries a structured subtype");
  assert.equal(obs.preTargetBlocked, true, "a completed diff that mapped no leaf is pre-target-blocked so the no-progress suppressor stops re-serving the diff kind");
  assert.notEqual(obs.nextAction, "modify", "a completed-but-unmapped diff must never re-issue the identical diff command");
}

// Opposite edge 3b: a genuinely clean diff that DID advance (lead_count>0, status
// not in the unmet-contract set) must still be a parsed/extend forward step, so the
// anti-wedge guard above does not swallow real progress.
{
  const obs = directYieldObservationShape(
    { status: "complete", lead_count: 3, marked: true },
    { status: 0 },
  );
  assert.equal(obs.outcome, "parsed", "a completed advancing diff stays parsed");
  assert.equal(obs.failureClass, "none", "an advancing diff is not a format gate");
  assert.equal(obs.nextAction, "extend", "an advancing diff extends forward");
}

// Duplicate direct execution is not a new transient infra failure. The active
// executor owns the row; recording it as transient-infra/retry-later lets the
// hunter immediately re-lease the same direct-yield row while the lock holder is
// still running.
{
  const obs = directYieldObservationShape(
    { skipped: true, status: "in-progress", artifact: "work/variant-diff/leads/example.json" },
    { status: 0 },
  );
  assert.equal(obs.outcome, "hold", "in-progress skip stays a hold");
  assert.equal(obs.failureClass, "none", "in-progress skip must not be transient-infra");
  assert.equal(obs.nextAction, "retry-later", "in-progress skip waits for the active executor");
  assert.match(obs.oracleResult, /in-progress/i, "oracle result names the active execution state");
}

console.log("ok - direct-yield-observation-shape timeout-is-transient-infra");

// Over-cap fast-fail (source request 20261015-direct-yield-runner-cap-below-
// variant-diff-deadline). A dry-run deadline above the in-cycle cap must not be
// launched in-cycle; it is handed off once per shared artifact. Opposite edge:
// a deadline equal to the cap (grace is wrapper slack) still runs in-cycle.
{
  const bStart = source.indexOf("function directYieldPriorBudgetExhausted(");
  const bEnd = source.indexOf("\nfunction directYieldObservationShape(", bStart);
  assert.ok(bStart >= 0 && bEnd > bStart, "could not bound direct yield budget helpers");
  const os = await import("node:os");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-overcap-"));
  let dry = {};
  const helpers = new Function(
    "positiveInt", "execText", "MEM", "MEM_CMD_TIMEOUT_MS", "fs", "path", "ROOT", "directYieldDryRunArgs",
    "DIRECT_YIELD_EXECUTE_TIMEOUT_MS", "DIRECT_YIELD_EXECUTE_TIMEOUT_GRACE_MS", "DIRECT_YIELD_EXECUTE_MAX_TIMEOUT_MS",
    `${source.slice(bStart, bEnd)}\nreturn { directYieldBudgetPlan, directYieldHandoffOverCapIntent, directYieldOverCapObservation, directYieldOverCapIntentsPath, yieldQueueOverCapIntentPending };`,
  )(
    (v, f) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.floor(n) : f; },
    () => JSON.stringify(dry), "appleworm-mem", 1000, fs, path, tmp, () => ["yield-plan", "execute", "-dry-run", "-json"],
    35 * 60 * 1000, 60 * 1000, 45 * 60 * 1000,
  );
  const art = "work/variant-diff/leads/25E253__25F71__arm64e__ecf7f5d4.json";
  dry = { kind: "apple-cve-variant-diff", artifact: art, timeout_seconds: 300, deadline_seconds: 8100 };
  const over = helpers.directYieldBudgetPlan({ lead: "a" }, {});
  assert.equal(over.overCap, true, "8100s executor deadline over 2700s cap must fail fast");
  assert.equal(over.artifact, art);
  const obs = helpers.directYieldOverCapObservation(over, { reason: "queued" });
  assert.equal(obs.outcome, "hold");
  assert.equal(obs.failureClass, "transient-infra");
  assert.equal(obs.failureSubtype, "diff-budget-exhausted");
  assert.equal(obs.preTargetBlocked, true);
  assert.equal(obs.nextAction, "retry-later");
  assert.match(obs.oracleResult, /deadline_seconds=8100 exceeds in-cycle cap_seconds=2700/);
  // Re-lease against an already-queued intent is not a new counted failure.
  const pending = helpers.directYieldOverCapObservation(over, { reason: "already-queued" });
  assert.equal(pending.failureClass, "none", "already-queued re-lease must not count as transient-infra");
  assert.equal(pending.failureSubtype, "over-cap-handoff-pending");
  assert.equal(pending.preTargetBlocked, true, "pending handoff stays pre-target-blocked for no-progress rotation");
  assert.equal(pending.nextAction, "retry-later");
  assert.equal(pending.outcome, "hold");
  // Opposite edge: a failed handoff is still a real counted infra failure.
  const failed = helpers.directYieldOverCapObservation(over, { reason: "handoff-failed" });
  assert.equal(failed.failureClass, "transient-infra", "handoff failure keeps counted class");
  assert.equal(failed.failureSubtype, "diff-budget-exhausted");
  const file = helpers.directYieldOverCapIntentsPath();
  assert.equal(file, path.join(tmp, "work", "variant-diff", "over-cap-intents.jsonl"));
  assert.equal(helpers.yieldQueueOverCapIntentPending("a", file), null, "no intent queued yet: nothing pending");
  assert.equal(helpers.directYieldHandoffOverCapIntent({ lead: "a", kind: "apple-cve-variant-diff" }, over, file).queued, true);
  // 2026-10-17: a lead with a queued intent must not be re-leased every cycle while the drain owns it.
  assert.equal(helpers.yieldQueueOverCapIntentPending("a", file)?.artifact, art, "queued intent is pending for its lead");
  assert.equal(
    helpers.yieldQueueOverCapIntentPending({
      lead_key: "b",
      execution_intent: {
        kind: "apple-cve-variant-diff",
        lead_key: "b",
        apple_cve_variant_diff: { artifact: art },
      },
    }, file)?.artifact,
    art,
    "sibling lead sharing the queued artifact is pending even when another lead owns the intent",
  );
  assert.equal(
    helpers.yieldQueueOverCapIntentPending({
      lead_key: "b",
      execution_intent: {
        kind: "apple-cve-variant-diff",
        lead_key: "b",
        apple_cve_variant_diff: { artifact: "work/variant-diff/leads/unrelated.json" },
      },
    }, file),
    null,
    "a sibling with an unrelated artifact remains leaseable",
  );
  assert.equal(helpers.yieldQueueOverCapIntentPending("zzz", file), null, "other leads are not blocked");
  assert.equal(helpers.yieldQueueOverCapIntentPending("", file), null, "empty lead key blocks nothing");
  assert.equal(helpers.directYieldHandoffOverCapIntent({ lead: "b", kind: "apple-cve-variant-diff" }, over, file).reason, "already-queued", "sibling rows sharing one artifact must dedup to one producer run");
  // 2026-12-13: the sibling is recorded against the SAME artifact. The drain runs a shared artifact once and
  // retires every row naming it (scripts/test-variant-over-cap-drain.sh "shared artifact must run exactly
  // once"), so one producer run is preserved while a queue row with NO execution_intent artifact is still
  // withheld by plain lead match instead of being re-leased every cycle (live: CVE-2026-112659 took 9 of 43
  // cycles in 3 minutes behind CVE-2026-112623's queued artifact).
  const intentRows = fs.readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(intentRows.map((r) => r.lead), ["a", "b"], "sibling lead recorded once against the shared artifact");
  assert.ok(intentRows.every((r) => r.artifact === intentRows[0].artifact), "sibling row names the shared artifact");
  assert.equal(intentRows[1].deadline_seconds, intentRows[0].deadline_seconds, "sibling inherits the drain deadline");
  assert.equal(helpers.yieldQueueOverCapIntentPending("b", file)?.artifact, art, "sibling with no intent artifact is withheld by lead match");
  assert.equal(helpers.directYieldHandoffOverCapIntent({ lead: "b", kind: "apple-cve-variant-diff" }, over, file).reason, "already-queued");
  assert.equal(fs.readFileSync(file, "utf8").trim().split("\n").length, 2, "re-handoff of a recorded sibling appends nothing");
  assert.equal(helpers.directYieldHandoffOverCapIntent({ lead: "c", kind: "apple-cve-variant-diff" }, { ...over, artifact: "" }, file).queued, false, "no artifact means no handoff row");
  dry = { kind: "apple-cve-variant-diff", artifact: art, timeout_seconds: 300, deadline_seconds: 2700 };
  const atCap = helpers.directYieldBudgetPlan({ lead: "a" }, {});
  assert.equal(atCap.overCap, false, "deadline equal to cap still runs in-cycle");
  assert.equal(atCap.timeoutMs, 45 * 60 * 1000);
  // Repeat-timeout (source request 20261016-direct-yield-at-cap-variant-diff-
  // repeat-timeout): at-cap deadline + prior typed diff-budget-exhausted row for
  // the same lead + absent artifact -> hand off, never re-run in-cycle.
  const exhausted = [{ kind: "observation", lead: "a", failure_subtype: "diff-budget-exhausted", outcome: "hold" }];
  const repeat = helpers.directYieldBudgetPlan({ lead: "a" }, {}, exhausted);
  assert.equal(repeat.overCap, true, "at-cap deadline with prior budget exhaustion and absent artifact must hand off");
  assert.equal(repeat.repeatTimeout, true);
  const repeatObs = helpers.directYieldOverCapObservation(repeat, { reason: "queued" });
  assert.equal(repeatObs.failureSubtype, "diff-budget-exhausted");
  assert.match(repeatObs.oracleResult, /prior in-cycle run for this lead exhausted its budget/);
  const file2 = path.join(tmp, "intents2.jsonl");
  assert.equal(helpers.directYieldHandoffOverCapIntent({ lead: "a", kind: "apple-cve-variant-diff" }, repeat, file2).queued, true, "repeat timeout appends an over-cap intent");
  const repeatRow = JSON.parse(fs.readFileSync(file2, "utf8").trim());
  assert.equal(repeatRow.repeat_timeout, true);
  assert.equal(repeatRow.drain_deadline_seconds, 5400, "repeat timeout widens the drain deadline past the exhausted one");
  const staticRow = JSON.parse(fs.readFileSync(file, "utf8").trim().split("\n")[0]);
  assert.equal(staticRow.drain_deadline_seconds, 8100, "static over-cap keeps its own deadline");
  // Opposite edges: different lead, untyped prose-only row, action rows, and an existing artifact must all still run in-cycle.
  assert.equal(helpers.directYieldBudgetPlan({ lead: "b" }, {}, exhausted).overCap, false, "another lead's exhaustion never suppresses this lead");
  assert.equal(helpers.directYieldBudgetPlan({ lead: "a" }, {}, [{ kind: "observation", lead: "a", oracle_result: "diff-budget-exhausted timed out" }]).overCap, false, "prose mention without typed subtype does not gate");
  assert.equal(helpers.directYieldBudgetPlan({ lead: "a" }, {}, [{ kind: "action", lead: "a", failure_subtype: "diff-budget-exhausted" }]).overCap, false, "action rows are not observations");
  fs.mkdirSync(path.join(tmp, path.dirname(art)), { recursive: true });
  fs.writeFileSync(path.join(tmp, art), "{}");
  assert.equal(helpers.directYieldBudgetPlan({ lead: "a" }, {}, exhausted).overCap, false, "produced artifact means the cached run completes in-cycle");
  dry = {};
  assert.equal(helpers.directYieldBudgetPlan({ lead: "a" }, {}, exhausted).overCap, false, "missing dry-run budget falls back, never fast-fails");
  assert.equal(helpers.directYieldBudgetPlan({ lead: "a" }, {}).overCap, false, "missing dry-run budget falls back, never fast-fails");
  fs.rmSync(tmp, { recursive: true, force: true });
}
{
  const qStart = source.indexOf("function nextYieldQueueItem(");
  const qEnd = source.indexOf("\nfunction ", qStart + 10);
  const qBody = source.slice(qStart, qEnd);
  const pendingAt = qBody.indexOf("yieldQueueOverCapIntentPending(item, leadKey)");
  const directAt = qBody.indexOf("yieldQueueActiveDirectExecuteBlocksLease(item, leadKey)");
  assert.ok(pendingAt > 0 && pendingAt < directAt, "nextYieldQueueItem must skip over-cap-pending leads before leasing");
}
console.log("over-cap fast-fail: ok");

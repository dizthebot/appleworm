#!/usr/bin/env node
// Regression: a confirmed finding with NO escalation row is invisible to every escalate-first lane --
// no row means escalate-next never leases it and GATE 0c never forces it across the boundary. Reconcile
// only ever QUARANTINED row-less leads; it never ADMITTED a finding's own lead, and `escalate-backfill`
// (the admit half) had no automatic caller at all. The ledger had grown 4 -> 50 only because the command
// was run by hand. runEscalationReconcile must therefore BACKFILL before it reconciles, every pass.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function runEscalationReconcile()");
const end = source.indexOf("function researchIntelFreshnessAutoRepair()", start);
assert.ok(start >= 0 && end > start, "could not extract runEscalationReconcile block");
const block = source.slice(start, end);

const RECONCILE_CLEAN = "reconciled escalations: 0 wrongful wall/hint repair(s), 0 stale row(s) walled";
const BACKLOG_CLEAN = "reconciled backlog: 0 stale zero-attempt row(s) deferred; 0 stalled-no-progress row(s) deferred (recoverable, reopen on blocker-clear/build-bump)";

function runReconcile({ backfillOut = "backfilled escalations: 0 new row(s)", reconcileOut = RECONCILE_CLEAN, backlogOut = BACKLOG_CLEAN, backfillThrows = false, reconcileThrows = false } = {}) {
  const calls = [];
  const sandbox = {
    console: { log() {} },
    mem(args) {
      calls.push([...args]);
      if (args[0] === "escalate-backfill") {
        if (backfillThrows) throw new Error("backfill boom");
        return backfillOut;
      }
      if (args[0] === "escalate-reconcile" && args[1] === "backlog") {
        return backlogOut;
      }
      if (args[0] === "escalate-reconcile") {
        if (reconcileThrows) throw new Error("reconcile boom");
        return reconcileOut;
      }
      return "";
    },
  };
  const result = vm.runInNewContext(`${block}; runEscalationReconcile();`, sandbox, { timeout: 5000 });
  return { result, calls };
}

// The load-bearing case: backfill MUST run, and MUST run before reconcile (reconcile quarantines
// row-less leads, so it must not wall a lead backfill is about to open).
{
  const { result, calls } = runReconcile({ backfillOut: "backfilled escalations: 3 new row(s)" });
  assert.ok(calls.some((c) => c[0] === "escalate-backfill"), "backfill must run every pass");
  assert.equal(calls[0][0], "escalate-backfill", "backfill must run BEFORE reconcile");
  assert.equal(result, "3 backfilled");
}

// No-op stays a no-op (no churn reported when nothing changed).
{
  const { result, calls } = runReconcile();
  assert.equal(calls.length, 5, "backfill + reconcile + backlog + aliases + submitted-overlap all run on a clean ledger");
  assert.ok(calls.some((c) => c[0] === "escalate-reconcile" && c[1] === "backlog"), "the stalled-churn backlog defer must be wired into every pass (else leads that reach a primitive but never convert re-lease forever)");
  assert.ok(calls.some((c) => c[0] === "escalate-reconcile" && c[1] === "aliases"), "the alias-twin reconcile must be wired into every pass");
  assert.ok(calls.some((c) => c[0] === "escalate-reconcile" && c[1] === "submitted-overlap"), "the submitted-overlap retire must be wired into every pass");
  assert.equal(result, "");
}

// The stalled-churn backlog defer surfaces when it retires leads — the wiring that was missing
// (handler existed + tested, but the overseer never passed `backlog`, so it was dead in production).
{
  const { result } = runReconcile({ backlogOut: "reconciled backlog: 2 stale zero-attempt row(s) deferred; 7 stalled-no-progress row(s) deferred (recoverable, reopen on blocker-clear/build-bump)" });
  assert.match(result, /7 stalled-churn \+ 2 zero-attempt deferred/);
}

// Reconcile changes still surface, and both halves compose.
{
  const { result } = runReconcile({ reconcileOut: "reconciled escalations: 2 wrongful wall/hint repair(s), 1 stale row(s) walled" });
  assert.match(result, /2 repaired, 1 walled/);
}
{
  const { result } = runReconcile({ backfillOut: "backfilled escalations: 5 new row(s)", reconcileOut: "reconciled escalations: 1 wrongful wall/hint repair(s), 0 stale row(s) walled" });
  assert.equal(result, "5 backfilled; 1 repaired, 0 walled");
}

// A backfill failure must NOT skip reconcile (independent try blocks).
{
  const { result, calls } = runReconcile({ backfillThrows: true, reconcileOut: "reconciled escalations: 1 wrongful wall/hint repair(s), 0 stale row(s) walled" });
  assert.ok(calls.some((c) => c[0] === "escalate-reconcile"), "reconcile must still run after a backfill failure");
  assert.match(result, /1 repaired, 0 walled/);
}
{
  const { result } = runReconcile({ backfillOut: "backfilled escalations: 2 new row(s)", reconcileThrows: true });
  assert.match(result, /2 backfilled/);
}

// Wiring: the overseer pass runs it and reports it through autoWork.
assert.match(source, /const escalationReconcile = runEscalationReconcile\(\);/,
  "overseer pass must run the escalation reconcile/backfill every interval");

console.log("overseer escalation reconcile backfill: OK");

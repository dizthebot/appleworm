#!/usr/bin/env node
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { actionabilityOrderedYieldRows, leadManifestBlocksLease } from "./hunt-actionability.mjs";
// This suite evaluates slices of the hunter source with new Function; expose
// the production predicate that the sliced source now imports.
globalThis.leadManifestBlocksLease = leadManifestBlocksLease;
globalThis.__APPLEWORM_TEST_RESOURCE_ABSENCE_SUBTYPES = new Set(Object.keys(JSON.parse(fs.readFileSync(new URL("../config/resource-absence-subtypes.json", import.meta.url), "utf8"))));
// nextYieldQueueItem also consults the over-cap intent ledger (work/variant-diff/over-cap-intents.jsonl); these
// slices model leases with no queued intent. The pending-intent skip is covered in test-direct-yield-observation-shape.
globalThis.yieldQueueOverCapIntentPending = () => null;
import {
  BLOCKER_UNLOCK_YIELD_KINDS,
  CAP_SAFE_YIELD_KINDS,
  DIRECT_YIELD_EXECUTE_KINDS,
  HIGH_REWARD_YIELD_PREEMPT_KINDS,
  HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS,
  HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS,
  HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS,
  HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS,
  HUNTER_STARVED_YIELD_SKIP_KINDS,
  PACKAGE_REPAIR_YIELD_KINDS,
  QUEUE_KIND_MODEL_EVAL_SKIP_KINDS,
  QUEUE_KIND,
  VARIANT_YIELD_KINDS,
} from "./queue-kinds.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");
{
  const start = source.indexOf("function yieldQueueAppleCVEDiffedRunnableRow(");
  const end = source.indexOf("\nfunction yieldQueueVariantMissReviewLeadId(", start);
  assert.ok(start >= 0 && end > start);
  let currentRow = { lead_key: "apple-cve-test", status: "diffed", status_substatus: "needs-reach" };
  const check = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "hunterQueueKindSet", "hunterQueueKind", "directYieldExecuteSpec", "hunterCanonicalPackageStatus", "HUNTER_APPLE_CVE_NON_RUNNABLE_STATUSES", "hunterDeferredYieldStatusBlocksRow", "parseJsonArrayFromMixedOutput", `${source.slice(start, end)}\nreturn yieldQueueCurrentAppleCVEBlocksLease;`)(
    () => JSON.stringify([currentRow]),
    "appleworm-mem", 1000, () => VARIANT_YIELD_KINDS, (name) => QUEUE_KIND[name], () => null,
    (value) => String(value || "").toLowerCase(),
    new Set(["blocked", "closed", "covered", "dead", "deferred", "diffed"]),
    () => false, (raw) => JSON.parse(raw),
  );
  assert.equal(check("apple-cve-test", { kind: QUEUE_KIND.VARIANT_TRIAGE, status: "needs-reach" }), false,
    "a diffed CVE with typed needs-reach work must remain leaseable");
  currentRow = { ...currentRow, diff_blocker_code: "missing-pair" };
  assert.equal(check("apple-cve-test", { kind: QUEUE_KIND.VARIANT_TRIAGE, status: "needs-reach" }), true,
    "a typed source blocker must still stop the reachability lease");
  currentRow = { lead_key: "apple-cve-test", status: "deferred", status_substatus: "blocked" };
  assert.equal(check("apple-cve-test", { kind: QUEUE_KIND.VARIANT_TRIAGE, status: "needs-reach" }), true,
    "deferred CVE rows must remain blocked");
}
{
  const start = source.indexOf("const RESEARCH_INTEL_TERMINAL_CUE_STATUSES");
  const end = source.indexOf("\nfunction yieldQueueCurrentAppleCVEBlocksLease(", start);
  assert.ok(start >= 0 && end > start, "research-intel terminal cue helper must exist");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ri-state-"));
  const state = path.join(tmp, "state.json");
  fs.writeFileSync(state, JSON.stringify({ cues: { "feed-a": { status: "covered" }, "feed-b": { status: "queued-diff" } } }));
  const terminal = new Function("fs", "path", "ROOT", `${source.slice(start, end)}\nreturn yieldQueueResearchIntelCueTerminal;`)(fs, path, root);
  assert.equal(terminal("research-intel-feed-a", state), "covered", "covered cue must refuse the stale cache lease");
  assert.equal(terminal("research-intel-feed-b", state), "", "non-terminal cue must stay leaseable");
  assert.equal(terminal("research-intel-feed-missing", state), "", "unknown cue must stay leaseable");
  assert.equal(terminal("apple-cve-feed-a", state), "", "non research-intel leads are untouched");
  assert.equal(terminal("research-intel-feed-a", path.join(tmp, "absent.json")), "", "unreadable state must fail open");
}
{
  const start = source.indexOf("function modelAgreementRequiredForYield(");
  const end = source.indexOf("\nfunction nextYieldQueueItem(", start);
  assert.ok(start >= 0 && end > start, "model agreement admission helper must exist");
  const required = new Function("hunterQueueKind", "hunterQueueKindSet", `${source.slice(start, end)}\nreturn modelAgreementRequiredForYield;`)(
    (name) => QUEUE_KIND[name],
    (name) => ({ HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS, QUEUE_KIND_MODEL_EVAL_SKIP_KINDS }[name] || new Set()),
  );
  assert.equal(required({ kind: QUEUE_KIND.VARIANT_DIFF, status: "changed-leaf-required", priority: 143 }), false,
    "read-only changed-leaf attribution must bypass runtime agreement");
  assert.equal(required({ kind: QUEUE_KIND.VARIANT_DIFF, status: "open", priority: 131,
    next_command: "./bin/appleworm-mem workspace -lead sample && cat work/variant-diff-ios/leads/sample.json" }), false,
    "open variant source inspection must bypass runtime agreement");
  assert.equal(required({ kind: QUEUE_KIND.VARIANT_DIFF, status: "needs-reach", priority: 143 }), true,
    "runtime reach work must retain agreement");
  assert.equal(required({ kind: QUEUE_KIND.VARIANT_DIFF, status: "open", priority: 143,
    next_command: "./bin/appleworm-mem verify-vm -lead sample" }), true,
    "open variant runtime verification must retain agreement");
  assert.equal(required({ kind: "high-reward-lead", status: "changed-leaf-required", priority: 145 }), true,
    "ordinary high-priority yield row must retain model agreement");
  assert.equal(required({ kind: "package-upgrade", status: "changed-leaf-required", priority: 145 }), false,
    "model-eval-skip package repair rows must bypass model agreement");
  assert.equal(required({ kind: "capability-opportunity", priority: 150 }), false,
    "model-eval-skip capability rows must bypass model agreement");
  assert.equal(required({ kind: "blocker-unlock", priority: 233 }), false,
    "admin blocker-unlock rows must bypass model agreement");
  assert.equal(required({ kind: "exploration-recovery", lead_key: "self-audit:coverage-flat", priority: 205 }), false,
    "self-audit coverage recovery must bypass model agreement");
}
{
  const start = source.indexOf("function reviewQueueLeadToken(");
  const end = source.indexOf("\nfunction hunterQueueKind(", start);
  assert.ok(start >= 0 && end > start, "model agreement queue helpers must be extractable");
  const tmpRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-model-agreement-gate-"));
  const helpers = new Function(
    "fs",
    "path",
    "crypto",
    "ROOT",
    "foldSkepticCurrentBuild",
    "MODEL_AGREEMENT_REVIEW_TIMEOUT_MS",
    "MODEL_AGREEMENT_MAX_DEFER_COUNT",
    `${source.slice(start, end)}\nreturn { scheduleModelCrossReview, modelAgreementQueueFile, modelAgreementReviewGateState };`,
  )(fs, path, crypto, tmpRoot, () => "26A434", 15 * 60 * 1000, 1);
  const item = { kind: "high-reward-lead", lead_key: "lead-needs-review", build: "26A434", priority: 130 };
  assert.equal(helpers.modelAgreementReviewGateState(item.lead_key, item).state, "missing",
    "first sighting should request review before leasing");
  helpers.scheduleModelCrossReview(item.lead_key, item);
  const queued = JSON.parse(fs.readFileSync(helpers.modelAgreementQueueFile(item.lead_key, item.build), "utf8"));
  assert.equal(queued.seen_count, 1, "first queued review records one deferral");
  const afterFirstDeferral = helpers.modelAgreementReviewGateState(item.lead_key, item);
  assert.equal(afterFirstDeferral.defer, false, "undrained model agreement review must fail open after the bounded deferral window");
  assert.equal(afterFirstDeferral.state, "defer-window-exhausted");
}
globalThis.__APPLEWORM_TEST_QUEUE_KINDS = {
  BLOCKER_UNLOCK_YIELD_KINDS,
  CAP_SAFE_YIELD_KINDS,
  DIRECT_YIELD_EXECUTE_KINDS,
  HIGH_REWARD_YIELD_PREEMPT_KINDS,
  HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS,
  HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS,
  HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS,
  HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS,
  HUNTER_STARVED_YIELD_SKIP_KINDS,
  PACKAGE_REPAIR_YIELD_KINDS,
  QUEUE_KIND_MODEL_EVAL_SKIP_KINDS,
  QUEUE_KIND,
  VARIANT_YIELD_KINDS,
};
assert.match(source, /HUNTER_DEFERRED_YIELD_STATUSES[\s\S]*external-admission-blocked/, "hunter yield leasing must defer external-admission-blocked rows");
assert.match(source, /HUNTER_DEFERRED_YIELD_STATUSES[\s\S]*missing-version-cache/, "hunter yield leasing must defer missing-version-cache rows");
assert.match(source, /QUEUE_KIND_MODEL_EVAL_SKIP_KINDS/, "model-agreement gate must honor queue kinds marked as model-eval-skip");
assert.match(source, /leadKey\.startsWith\("self-audit:"\)[\s\S]*return false/, "self-audit repair rows must bypass model-agreement so recovery can execute deterministically");
assert.match(source, /HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS[\s\S]*return false/, "admin unblocker rows must bypass model-agreement so prerequisite repairs do not starve behind review");

const start = source.indexOf("function yieldQueueRows(");
const end = source.indexOf("\nfunction sh", start);
assert.ok(start >= 0 && end > start, "could not locate yield queue scheduler helpers in hunt-orchestrator.mjs");

function runYieldFallback(leaseByKey, queueRows = null) {
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "escalate-next") return "";
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify(queueRows || [
        { kind: "chain-upgrade", lead_key: "busy-lead", next_command: "yield-plan harness -lane busy", priority: 100 },
        { kind: "chain-upgrade", lead_key: "free-lead", next_command: "yield-plan harness -lane free", priority: 90 },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return leaseByKey[key] || "busy\n";
    }
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const fn = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "actionabilityOrderedYieldRows", `${source.slice(start, end)}\nreturn nextEscalation("worker-a", { includeYieldQueue: true });`);
  return { lead: fn(execText, "appleworm-mem", 1000, actionabilityOrderedYieldRows), calls };
}

{
  const calls = [];
  function execText(_bin, args) {
    calls.push(args);
    if (args[0] === "yield-plan") return "[]";
    if (args[0] === "escalate-next") {
      return JSON.stringify({ lead_key: "__help__", surface: "s", stage: "primitive", evidence: "NONE", next_mutation: "backlog-deferred: zero attempts, never leased; queue rot, reopen if blocker clears" });
    }
    if (args[0] === "release-worker") return "ok\n";
    throw new Error(`unexpected command: ${args.join(" ")}`);
  }
  const fn = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "actionabilityOrderedYieldRows", `${source.slice(start, end)}\nreturn nextEscalation("worker-malformed", {});`);
  assert.equal(fn(execText, "appleworm-mem", 1000, actionabilityOrderedYieldRows), null, "runner must reject a malformed leased escalation before prompt construction");
  assert.equal(calls.some((args) => args[0] === "release-worker"), true, "runner must release the malformed escalation lease");
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-cache-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: {
      yield_queue: [{
        kind: "variant-diff",
        lead: "ipsw-cross-version-diff:macos:cached-starved",
        target: "ipsw-cross-version-diff:macos:cached-starved",
        next: "./bin/appleworm-mem workspace -lead cached-starved",
        priority: 133,
      }],
    },
  }));
  function timedOutLiveQueue(bin, args) {
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    throw new Error("live yield queue timed out");
  }
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "fs",
    "path",
    "ROOT",
    "positiveInt",
    `${source.slice(start, end)}\nreturn yieldQueueRows(8);`,
  );
  const rows = fn(
    timedOutLiveQueue,
    "appleworm-mem",
    30000,
    fs,
    path,
    cacheRoot,
    (_value, fallback) => fallback,
  );
  assert.equal(rows[0]?.lead_key, "ipsw-cross-version-diff:macos:cached-starved", "live timeout must fall back to the last known-good pipeline queue");
  assert.equal(rows[0]?.next_command, "./bin/appleworm-mem workspace -lead cached-starved", "cached queue schema must normalize to the live scheduler contract");

  const wrongHead = JSON.parse(fs.readFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), "utf8"));
  wrongHead.head = "old-head";
  wrongHead.generated_at = new Date().toISOString();
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify(wrongHead));
  const wrongHeadRows = fn(
    timedOutLiveQueue,
    "appleworm-mem",
    30000,
    fs,
    path,
    cacheRoot,
    (_value, fallback) => fallback,
  );
  assert.deepEqual(wrongHeadRows, [], "a fresh queue snapshot from a different git head must not lease obsolete cached work");

  function benignHeadDrift(bin, args) {
    if (bin !== "git") throw new Error("live yield queue timed out");
    if (args.includes("rev-parse")) return "current-head\n";
    if (args.includes("merge-base")) return "";
    if (args.includes("diff")) return "";
    throw new Error(`unexpected git command: ${args.join(" ")}`);
  }
  const benignRows = fn(benignHeadDrift, "appleworm-mem", 30000, fs, path, cacheRoot, (_value, fallback) => fallback);
  assert.equal(benignRows[0]?.lead_key, "ipsw-cross-version-diff:macos:cached-starved", "fresh queue must survive learning-only HEAD drift when queue producers are unchanged");

  function producerHeadDrift(bin, args) {
    if (bin !== "git") throw new Error("live yield queue timed out");
    if (args.includes("rev-parse")) return "current-head\n";
    if (args.includes("merge-base")) return "";
    if (args.includes("diff")) throw new Error("queue producer changed");
    throw new Error(`unexpected git command: ${args.join(" ")}`);
  }
  const changedRows = fn(producerHeadDrift, "appleworm-mem", 30000, fs, path, cacheRoot, (_value, fallback) => fallback);
  assert.deepEqual(changedRows, [], "source-changing HEAD drift must still reject cached queue rows");

  const liveRows = fn(
    () => JSON.stringify([{ kind: "high-reward-lead", lead_key: "live-row", next_command: "live command" }]),
    "appleworm-mem",
    30000,
    fs,
    path,
    cacheRoot,
    (_value, fallback) => fallback,
  );
  assert.equal(liveRows[0]?.lead_key, "live-row", "a healthy live queue must remain authoritative over the cache");

  const stale = JSON.parse(fs.readFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), "utf8"));
  stale.head = "current-head";
  stale.generated_at = "2000-01-01T00:00:00Z";
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify(stale));
  const staleRows = fn(
    timedOutLiveQueue,
    "appleworm-mem",
    30000,
    fs,
    path,
    cacheRoot,
    (_value, fallback) => fallback,
  );
  assert.deepEqual(staleRows, [], "a stale queue snapshot must fail closed instead of leasing obsolete work");
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "high-reward-lead", lead_key: "unseen-sibling", next_command: "yield-plan research -target sibling", priority: 999 },
        { kind: "variant-triage", lead_key: "exact-stale-target", next_command: "yield-plan variant -target stale", priority: 10 },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:exact-stale-target" ? "ok\n" : "busy\n";
    }
    if (args[0] === "escalate-next") throw new Error("exact stale target should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 12,
      starvation_cycles: 6,
      by_kind: {
        "high-reward-lead": { count: 5, last_cycle: 12, cycles_since: 0 },
        "variant-triage": { count: 1, last_cycle: 4, cycles_since: 8 },
      },
      by_target: {
        "some-other-high-reward-target": { kind: "high-reward-lead", count: 1, last_cycle: 12, cycles_since: 0 },
        "exact-stale-target": { kind: "variant-triage", count: 1, last_cycle: 4, cycles_since: 8 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-target-fallback", { includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "exact-stale-target", "an unseen sibling of a recently serviced kind must not manufacture target-level starvation");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:unseen-sibling")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "escalate-next") return "";
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([{
        kind: "chain-lane-cluster",
        lead_key: "chain-lane-cluster:privileged-consumer-conversion-lane",
        next_command: "yield-plan harness -lane privileged-consumer-conversion-lane",
        priority: 177,
      }]);
    }
    if (args[0] === "lease") {
      const method = args[args.indexOf("-method") + 1];
      const location = args[args.indexOf("-location") + 1];
      return method === "lane-preflight" && location === "chain-lane-cluster:privileged-consumer-conversion-lane" ? "ok\n" : "blocked: inherited closed child dossier\n";
    }
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const fn = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "actionabilityOrderedYieldRows", `${source.slice(start, end)}\nreturn nextEscalation("worker-lane", { includeYieldQueue: true });`);
  const lead = fn(execText, "appleworm-mem", 1000, actionabilityOrderedYieldRows);
  assert.equal(lead?.lead_key, "chain-lane-cluster:privileged-consumer-conversion-lane", "lane cluster must lease with its own preflight identity instead of inheriting a closed child dossier");
  const lease = calls.find((c) => c.args[0] === "lease");
  assert.equal(lease.args[lease.args.indexOf("-strategy") + 1], "lane-preflight");
  assert.equal(lease.args[lease.args.indexOf("-class") + 1], "chain-lane-cluster");
}

{
  const { lead, calls } = runYieldFallback({
    "yield:busy-lead": "busy\n",
    "yield:free-lead": "ok\n",
  });
  assert.equal(lead.lead_key, "free-lead");
  assert.equal(lead.lease_key, "yield:free-lead");
  assert.equal(calls.filter((c) => c.args[0] === "lease").length, 2, "fallback should skip busy yield row and lease next row");
  assert.deepEqual(calls.find((c) => c.args[0] === "yield-plan").args.slice(0, 4), ["yield-plan", "next", "-n", "40"]);
}

{
  const { lead } = runYieldFallback({});
  assert.equal(lead, null, "all-busy yield queue must not hand out an unleased row");
}

{
  const { lead, calls } = runYieldFallback({}, [{
    kind: "research-intel-precondition",
    status: "precondition-missing",
    lead_key: "research-intel-precondition:privacy-state",
    next_command: "yield-plan research -target privacy-state",
    priority: 500,
    reward_ceiling_usd: 2000000,
    why: "privacy protected-data setup row waiting on a runtime precondition",
  }]);
  assert.equal(lead, null, "precondition-missing yield row must be deferred, not leased by generic fallback");
  assert.equal(calls.some((c) => c.args[0] === "lease"), false, "deferred precondition row must not consume a lease attempt");
}

{
  const { lead, calls } = runYieldFallback({
    "yield:runnable-after-missing-cache": "ok\n",
  }, [
    {
      kind: "variant-needs-diff",
      status: "needs-diff",
      status_substatus: "missing-version-cache",
      lead_key: "missing-cache-deferred-row",
      next_command: "stage missing version cache first",
      priority: 600,
      reward_ceiling_usd: 1000000,
    },
    {
      kind: "high-reward-lead",
      lead_key: "runnable-after-missing-cache",
      next_command: "yield-plan research -target runnable",
      priority: 90,
      reward_ceiling_usd: 500000,
    },
  ]);
  assert.equal(lead?.lead_key, "runnable-after-missing-cache", "missing-version-cache substatus rows must defer behind runnable hunt work");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:missing-cache-deferred-row")), false, "missing-version-cache rows must not consume hunter lease attempts");
}

{
  const { lead, calls } = runYieldFallback({}, [{
    kind: "high-reward-lead",
    status: "blocked",
    lead_key: "blocked-generic-row",
    next_command: "wait for external state",
    priority: 500,
    reward_ceiling_usd: 2000000,
  }]);
  assert.equal(lead, null, "generic blocked yield rows must be deferred, not leased by generic fallback");
  assert.equal(calls.some((c) => c.args[0] === "lease"), false, "generic blocked rows must not consume a lease attempt");
}

{
  const { lead, calls } = runYieldFallback({
    "yield:active-held-impact": "ok\n",
  }, [
    {
      kind: "high-reward-lead",
      status: "hold",
      lead_key: "held-generic-row",
      next_command: "await package decision",
      priority: 500,
      reward_ceiling_usd: 2000000,
    },
    {
      kind: "impact-upgrade",
      status: "hold",
      lead_key: "active-held-impact",
      next_command: "yield-plan stage -text protected bytes",
      priority: 170,
      reward_ceiling_usd: 100000,
    },
  ]);
  assert.equal(lead?.lead_key, "active-held-impact", "held conversion repair rows must remain leasable");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:held-generic-row")), false, "generic held rows must not consume a hunter lease");
}

{
  const { lead, calls } = runYieldFallback({
    "yield:blocker-unlock:verification-lab": "ok\n",
  }, [
    {
      kind: "blocker-unlock",
      lead_key: "blocker-unlock:verification-lab",
      next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:verification-lab",
      priority: 430,
      reward_ceiling_usd: 2000000,
      status: "unlock-task",
      blocker_class: "verification-lab",
    },
  ]);
  assert.equal(lead, null, "generic yield fallback must not lease blocker-unlock rows outside the explicit blocker-unlock lane");
  assert.equal(calls.some((c) => c.args[0] === "lease"), false, "generic yield fallback must not consume a blocker-unlock lease");
}

{
  const { lead, calls } = runYieldFallback({}, [
    { kind: "high-reward-lead", lead_key: "sent-package", status: "sent", next_command: "yield-plan research -target sent", priority: 300, reward_ceiling_usd: 2000000 },
    { kind: "chain-upgrade", lead_key: "duplicate-package", status: "duplicate-submitted", next_command: "yield-plan harness -lane duplicate", priority: 280, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "follow-up-evidence-package", status: "follow-up-evidence", next_command: "same-ticket follow-up evidence", priority: 270, reward_ceiling_usd: 1000000 },
    { kind: "chain-upgrade", lead_key: "addendum-ready-package", status: "addendum-ready", next_command: "same-ticket addendum", priority: 265, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "submit-ready-handoff", status: "submission-ready", next_command: "pending human portal upload", priority: 260, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "triage-ready-handoff", status: "triage-ready", next_command: "pending human review", priority: 255, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "review-ready-handoff", status: "review-ready", next_command: "pending human review", priority: 254, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "gated-review-handoff", status: "gated-review", next_command: "pending human gate", priority: 253, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "gated-handoff", status: "gated", next_command: "pending human gate", priority: 252, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "not-ready-package", status: "not-ready", next_command: "closed package decision", priority: 251, reward_ceiling_usd: 1000000 },
    { kind: "target-flag-upgrade", lead_key: "operator-held-flag", status: "hold", owner: "operator", next_command: "human provenance audit", priority: 240, reward_ceiling_usd: 1000000 },
  ]);
  assert.equal(lead, null, "terminal package rows, follow-up/addendum rows, review states, not-ready rows, and human handoffs must not be leased by generic yield fallback");
  assert.equal(calls.some((c) => c.args[0] === "lease"), false, "terminal/follow-up/addendum/review/not-ready/handoff rows must not consume lease attempts");
}

{
  const { lead, calls } = runYieldFallback({
    "yield:active-submit-ready-flag": "ok\n",
  }, [
    {
      kind: "target-flag-upgrade",
      lead_key: "active-submit-ready-flag",
      status: "submit-ready",
      next_command: "yield-plan flags -text active-submit-ready-flag",
      priority: 180,
      reward_ceiling_usd: 1000000,
    },
    {
      kind: "impact-upgrade",
      lead_key: "active-held-impact",
      status: "hold",
      next_command: "yield-plan stage -text protected bytes",
      priority: 170,
      reward_ceiling_usd: 100000,
    },
  ]);
  assert.equal(lead?.lead_key, "active-submit-ready-flag", "submit-ready Target Flag repair rows must remain leasable");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:active-submit-ready-flag")), true);
}

{
  const { lead, calls } = runYieldFallback({
    "yield:active-gated-review-flag": "ok\n",
  }, [
    {
      kind: "target-flag-upgrade",
      lead_key: "active-gated-review-flag",
      status: "gated-review",
      owner: "autonomous",
      blocker_class: "target-flag",
      next_command: "yield-plan flags -text active-gated-review-flag",
      priority: 175,
      reward_ceiling_usd: 1000000,
    },
  ]);
  assert.equal(lead?.lead_key, "active-gated-review-flag", "autonomous gated-review Target Flag repair rows must remain leasable");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:active-gated-review-flag")), true);
}

{
  const { lead, calls } = runYieldFallback({
    "yield:active-held-flag": "ok\n",
  }, [
    { kind: "high-reward-lead", lead_key: "precondition-substatus", status: "open", status_substatus: "precondition-missing", next_command: "wait for precondition", priority: 500, reward_ceiling_usd: 2000000 },
    { kind: "chain-upgrade", lead_key: "duplicate-substatus", status: "open", status_substatus: "duplicate-submitted", next_command: "canonical duplicate", priority: 490, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "follow-up-substatus", status: "open", status_substatus: "follow-up-evidence", next_command: "same-ticket follow-up", priority: 480, reward_ceiling_usd: 1000000 },
    { kind: "chain-upgrade", lead_key: "quarantined-substatus", status: "open", status_substatus: "quarantined", next_command: "quarantined package", priority: 470, reward_ceiling_usd: 1000000 },
    { kind: "target-flag-upgrade", lead_key: "active-held-flag", status: "hold", status_substatus: "hold", next_command: "yield-plan flags -text active-held-flag", priority: 180, reward_ceiling_usd: 1000000 },
  ]);
  assert.equal(lead?.lead_key, "active-held-flag", "substatus-deferred rows must not preempt active conversion repair work");
  for (const blocked of ["precondition-substatus", "duplicate-substatus", "follow-up-substatus", "quarantined-substatus"]) {
    assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes(`yield:${blocked}`)), false, `${blocked} must not consume a hunter lease`);
  }
}

{
  const { lead, calls } = runYieldFallback({
    "yield:free-after-blocked": "ok\n",
  }, [
    { kind: "high-reward-lead", lead_key: "tart-blocked-uaf", status: "verification-lab-blocked", next_command: "verify-vm gated", priority: 180, reward_ceiling_usd: 2000000 },
    { kind: "chain-upgrade", lead_key: "lane-child", status: "routed-lane-cluster", next_command: "yield-plan harness -lane child", priority: 170, reward_ceiling_usd: 1000000 },
    { kind: "high-reward-lead", lead_key: "free-after-blocked", next_command: "yield-plan research -target fresh", priority: 80, reward_ceiling_usd: 100000 },
  ]);
  assert.equal(lead.lead_key, "free-after-blocked");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:tart-blocked-uaf")), false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:lane-child")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "escalate-next") return "";
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "combined-vicinity", lead_key: "combined-vicinity:rapportd:rti", next_command: "yield-plan combined -target rapportd", priority: 122 },
        { kind: "combined-vicinity", lead_key: "combined-vicinity:safari-webkit:browser-sandbox", next_command: "yield-plan combined -target safari", priority: 122 },
        { kind: "high-reward-lead", lead_key: "research-intel-browser-webcontent-sandbox-escape-reward-lane", next_command: "yield-plan research -target safari", priority: 82 },
        { kind: "chain-upgrade", lead_key: "chain-upgrade:pcc-vre-service-lane-launchservices-registration", next_command: "yield-plan harness -lane pcc", priority: 115 },
        { kind: "hardware-synthesis", lead_key: "hardware-synthesis:companion", next_command: "yield-plan hardware -target companion", priority: 100 },
        { kind: "hardware-synthesis", lead_key: "hardware-synthesis:bluetooth", next_command: "yield-plan hardware -target bluetooth", priority: 97 },
        { kind: "hardware-synthesis", lead_key: "hardware-synthesis:smb-netauth", next_command: "yield-plan hardware -target smb", priority: 91 },
        { kind: "capability-opportunity", lead_key: "capability-opportunity:loop-fix", next_command: "yield-plan capability -target loop", priority: 85 },
        { kind: "chain-upgrade", lead_key: "stale-stage:archive-service-consumer-conversion-protocol-probe", next_command: "yield-plan stage -text archive", priority: 115 },
        { kind: "combined-vicinity", lead_key: "combined-vicinity:iosurface:gpu-broker", next_command: "yield-plan combined -target iosurface", priority: 114 },
        { kind: "combined-vicinity", lead_key: "combined-vicinity:quicklook:quicklook-thumbnail", next_command: "yield-plan combined -target quicklook-thumbnail", priority: 114 },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:combined-vicinity:quicklook:quicklook-thumbnail" ? "ok\n" : "busy\n";
    }
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const fn = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "actionabilityOrderedYieldRows", `${source.slice(start, end)}\nreturn nextEscalation("worker-window", { includeYieldQueue: true });`);
  const lead = fn(execText, "appleworm-mem", 1000, actionabilityOrderedYieldRows);
  assert.deepEqual(calls.find((c) => c.args[0] === "yield-plan").args.slice(0, 4), ["yield-plan", "next", "-n", "40"]);
  assert.equal(lead.lead_key, "combined-vicinity:quicklook:quicklook-thumbnail");
  assert.equal(lead.raw_queue_rank, 11);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:combined-vicinity:quicklook:quicklook-thumbnail")), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "combined-vicinity", lead_key: "combined-vicinity:rapportd", next_command: "yield-plan combined -target rapportd", priority: 100 },
        { kind: "capability-opportunity", lead_key: "capability-opportunity:loop-fix", next_command: "yield-plan capability -target loop", priority: 95 },
        { kind: "high-reward-lead", lead_key: "research-intel-webcontent-sandbox", next_command: "yield-plan research -target webcontent", priority: 90 },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:research-intel-webcontent-sandbox" ? "ok\n" : "busy\n";
    }
    if (args[0] === "escalate-next") throw new Error("starved yield row should preempt escalate-next");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 10,
      starvation_cycles: 6,
      by_kind: {
        "combined-vicinity": { count: 2, last_cycle: 10, cycles_since: 0 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-a", { includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "research-intel-webcontent-sandbox");
  assert.equal(lead.surface, "high-reward-lead");
  assert.equal(lead.starvation_override, true);
  assert.equal(calls.some((c) => c.args[0] === "escalate-next"), false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:capability-opportunity:loop-fix")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "blocker-unlock",
          lead_key: "blocker-unlock:external-admission",
          next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:external-admission -action-type meta-evolve",
          priority: 277,
          reward_ceiling_usd: 1000000,
          status: "unlock-task",
          blocker_class: "external-admission",
        },
        {
          kind: "variant-triage",
          lead_key: "apple-cve-cve-2026-43812-macos-26-6-pro-res",
          next_command: "./bin/appleworm-mem apple-cves matrix -json -status diffed",
          priority: 190,
          reward_ceiling_usd: 100000,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("starved blocker-unlock should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 7,
      starvation_cycles: 6,
      by_kind: {},
      by_target: {},
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-starved-unlock", { includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "blocker-unlock:external-admission");
  assert.equal(lead.surface, "blocker-unlock");
  assert.equal(lead.starvation_override, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:blocker-unlock:external-admission")), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "research-intel-precondition",
          lead_key: "research-intel-wireless-proximity-awdl-airdrop-ap-control-lane",
          next_command: "yield-plan research -target awdl-precondition",
          priority: 210,
          reward_ceiling_usd: 2000000,
        },
        {
          kind: "variant-map",
          lead_key: "apple-cve-cve-2026-mobile-kernel-map",
          next_command: "yield-plan variants -target CVE-2026-mobile-kernel-map",
          priority: 96,
          reward_ceiling_usd: 100000,
          required_artifact: "mapped Apple victim binary and staged diff input",
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:research-intel-wireless-proximity-awdl-airdrop-ap-control-lane")) {
      throw new Error("research-intel-precondition must not monopolize high-reward preempt");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("artifact-producing variant-map row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-precondition-skip", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "apple-cve-cve-2026-mobile-kernel-map");
  assert.equal(lead.surface, "variant-map");
  assert.equal(lead.high_reward_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:apple-cve-cve-2026-mobile-kernel-map")), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "zero-click-scout",
          status: "contextual-scout",
          lead_key: "zero-click-scout:researchintelwebkitgpuprocessipcsandboxhop",
          next_command: "yield-plan scout -target webkit-gpuprocess",
          priority: 190,
          reward_ceiling_usd: 1000000,
        },
        {
          kind: "high-reward-lead",
          lead_key: "reachable-parser:afp_mount_server_reply",
          next_command: "yield-plan convert -target afp",
          priority: 95,
          reward_ceiling_usd: 100000,
          required_artifact: "trusted field plus distinct-victim Gate-0 artifact",
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:zero-click-scout:researchintelwebkitgpuprocessipcsandboxhop")) {
      throw new Error("zero-click scout must not consume immediate high-reward preempt before concrete conversion rows");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("concrete high-reward row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-scout-highreward-skip", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "reachable-parser:afp_mount_server_reply");
  assert.equal(lead.surface, "high-reward-lead");
  assert.equal(lead.high_reward_preempt, true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "impact-upgrade",
          lead_key: "research-intel-obts-v9-macos-exploit-mixtape-root-tcc-sip",
          next_command: "yield-plan stage -text storagekitd-root-fixture",
          priority: 240,
          reward_ceiling_usd: 1000000,
          urgency: "near-term conversion",
          failure_class: "transient-infra",
          failure_subtype: "session-absent",
          next_action: "retry-later",
          required_artifact: "unsandboxed administrator/Aqua session where sudo -n true succeeds",
        },
        {
          kind: "high-reward-lead",
          lead_key: "reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif",
          next_command: "yield-plan convert -target quicklook-applejpeg",
          priority: 110,
          reward_ceiling_usd: 100000,
          urgency: "hunt",
          required_artifact: "stock QuickLook victim artifact",
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("concrete high-reward row behind blocker should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-pretarget-blocker-skip", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif");
  assert.equal(lead.surface, "high-reward-lead");
  assert.equal(lead.high_reward_preempt, true);
}

{
  function execText(bin, args) {
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "impact-upgrade",
          lead_key: "managed-host-policy-blocked",
          next_command: "yield-plan stage -text managed-host-policy",
          priority: 240,
          reward_ceiling_usd: 1000000,
          urgency: "near-term conversion",
          failure_class: "transient-infra",
          failure_subtype: "host-policy",
          next_action: "retry-later",
          required_artifact: "host policy/resource delta before managed lane retry",
        },
        {
          kind: "high-reward-lead",
          lead_key: "reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif",
          next_command: "yield-plan convert -target quicklook-applejpeg",
          priority: 110,
          reward_ceiling_usd: 100000,
          urgency: "hunt",
          required_artifact: "stock QuickLook victim artifact",
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:managed-host-policy-blocked")) {
      throw new Error("host-policy retry-later row must not be leased before a resource delta");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("concrete high-reward row behind host-policy blocker should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-host-policy-blocker-skip", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif");
  assert.equal(lead.surface, "high-reward-lead");
  assert.equal(lead.high_reward_preempt, true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "blocker-unlock",
          lead_key: "blocker-unlock:producer-materialization",
          next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:producer-materialization",
          priority: 420,
          reward_ceiling_usd: 1000000,
          status: "unlock-task",
          blocker_class: "producer-materialization",
        },
        {
          kind: "research-intel-precondition",
          lead_key: "research-intel-precondition:airdrop-admission",
          next_command: "yield-plan research -target airdrop-admission",
          priority: 210,
          reward_ceiling_usd: 2000000,
        },
        {
          kind: "chain-synthesis",
          lead_key: "chain-synthesis:gatekeeper:ditto-archive",
          next_command: "appleworm-mem chain synthesize -n 8",
          priority: 84,
          reward_ceiling_usd: 500000,
        },
      ]);
    }
    if (args[0] === "lease" && (
      args.includes("yield:blocker-unlock:producer-materialization") ||
      args.includes("yield:research-intel-precondition:airdrop-admission")
    )) {
      throw new Error("starvation override must skip blocker/precondition rows when concrete artifact rows are available");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("starved chain-synthesis row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 10,
      starvation_cycles: 6,
      by_target: {
        "blocker-unlock:producer-materialization": { kind: "blocker-unlock", cycles_since: 10 },
        "research-intel-precondition:airdrop-admission": { kind: "research-intel-precondition", cycles_since: 10 },
        "chain-synthesis:gatekeeper:ditto-archive": { kind: "chain-synthesis", cycles_since: 10 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-starved-admin-skip", { includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "chain-synthesis:gatekeeper:ditto-archive");
  assert.equal(lead.surface, "chain-synthesis");
  assert.equal(lead.starvation_override, true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "chain-bridge",
          lead_key: "bridge-backupd-repeat",
          next_command: "appleworm-mem chain compose",
          priority: 144,
          reward_ceiling_usd: 500000,
        },
        {
          kind: "exploration-recovery",
          status: "interrupt",
          lead_key: "self-audit:coverage-flat",
          next_command: "appleworm-mem coverage -gaps",
          priority: 170,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("structured interrupt row must preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-interrupt", { includeInterruptYieldQueue: true, includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "self-audit:coverage-flat");
  assert.equal(lead.surface, "exploration-recovery");
  assert.equal(lead.interrupt_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "escalate-next"), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "variant-diff",
          lead_key: "apple-cve-cve-2026-43670-macos-26-5-webkit",
          next_command: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead apple-cve-cve-2026-43670-macos-26-5-webkit",
          priority: 201,
          reward_ceiling_usd: 50000,
        },
        {
          kind: "exploration-recovery",
          status: "interrupt",
          lead_key: "self-audit:frame",
          lease_key: "frame-recovery-high-payout-methodology",
          next_command: "./bin/appleworm-mem feedback action -lead self-audit:frame -action-type meta-evolve",
          priority: 225,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("self-audit frame interrupt must preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-interrupt-before-direct", { includeDirectExecutableYieldQueue: true, includeInterruptYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "self-audit:frame", "self-audit frame interrupt must preempt direct-executable variant rows");
  assert.equal(lead.interrupt_preempt, true);
  assert.equal(lead.direct_execute_preempt, false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:apple-cve-cve-2026-43670-macos-26-5-webkit")), false);
}

{
  const rows = [
    { kind: "variant-diff", lead_key: "fresh-direct-variant", next_command: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead fresh-direct-variant", priority: 201 },
    { kind: "new-surface-scout", lead_key: "starved-scout", next_command: "./bin/appleworm-mem workspace -lead starved-scout", priority: 72 },
  ];
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "positiveInt", "actionabilityOrderedYieldRows", "recentQueueService", "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-starved-before-direct", { includeDirectExecutableYieldQueue: true, includeStarvedYieldQueue: true });`);
  const run = (cyclesSince) => fn((_bin, args) => {
    if (args[0] === "yield-plan") return JSON.stringify(rows);
    if (args[0] === "lease") return "ok\n";
    throw new Error(`unexpected command ${args.join(" ")}`);
  }, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows,
  () => ({ cycles_observed: 8, starvation_cycles: 6, by_target: { "fresh-direct-variant": { cycles_since: 0 }, "starved-scout": { cycles_since: cyclesSince } } }), root);
  assert.equal(run(8)?.lead_key, "starved-scout", "starved runnable scout must preempt recurring direct variant work");
  assert.equal(run(1)?.lead_key, "fresh-direct-variant", "fresh scout must not displace direct variant work");
}

{
  const start = source.indexOf("function nextForcedBreadthPreemptYieldQueueItem(");
  const finish = source.indexOf("\nfunction selectionYieldQueueRows(", start);
  assert.ok(start >= 0 && finish > start);
  const select = new Function("selectionYieldQueueRows", "nextInterruptYieldQueueItem", "nextBlockerUnlockYieldQueueItem", "nextStarvedYieldQueueItem", "nextDirectExecutableYieldQueueItem", "nextHighRewardYieldQueueItem", "nextActionabilityYieldQueueItem", "nextYieldQueueItem", "hunterQueueKindSet",
    `${source.slice(start, finish)}\nreturn nextForcedBreadthPreemptYieldQueueItem;`)(
    () => [], () => null, () => null, (_worker, opts) => opts.queueRows().find((row) => row.starved) || null,
    (_worker, opts) => opts.queueRows().find((row) => row.direct) || null,
    () => null, () => null, () => null, () => new Set(),
  );
  const direct = { lead_key: "fresh-direct", direct: true };
  const starved = { lead_key: "old-scout", starved: true };
  assert.equal(select("worker-breadth", { queueRows: () => [direct, starved] })?.lead_key, "old-scout",
    "forced breadth must honor debt before recurring direct work");
  assert.equal(select("worker-breadth", { queueRows: () => [direct] })?.lead_key, "fresh-direct",
    "forced breadth still services direct work without starvation debt");
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "variant-diff",
          lead_key: "apple-cve-cve-2026-43670-macos-26-5-webkit",
          next_command: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead apple-cve-cve-2026-43670-macos-26-5-webkit",
          priority: 201,
          reward_ceiling_usd: 50000,
        },
        {
          kind: "blocker-unlock",
          lead_key: "blocker-unlock:boundary-artifact",
          next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:boundary-artifact -action-type meta-evolve",
          priority: 225,
          reward_ceiling_usd: 100000,
          status: "unlock-task",
          blocker_class: "boundary-artifact",
          related_lead_keys: ["research-intel-storeprivilegedtaskservice-sandbox-root-chain"],
        },
        { kind: "high-reward-lead", lead_key: "blocked-boundary-1", status: "cooled-no-progress", blocker_class: "boundary-artifact", reward_ceiling_usd: 100000, next_command: "wait for distinct victim" },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("blocker-unlock row must preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-blocker-before-direct", { includeDirectExecutableYieldQueue: true, includeBlockerUnlockYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "blocker-unlock:boundary-artifact", "producer-backed one-related-row blocker-unlock rows must preempt direct-executable variant rows");
  assert.equal(lead.blocker_unlock_preempt, true);
  assert.equal(lead.direct_execute_preempt, false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:apple-cve-cve-2026-43670-macos-26-5-webkit")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "high-reward-lead",
          lead_key: "fresh-million-dollar-lane",
          next_command: "yield-plan research -target fresh",
          priority: 120,
          reward_ceiling_usd: 1000000,
        },
        {
          kind: "variant-diff",
          lead_key: "starved-top-variant",
          next_command: "yield-plan variant -target starved",
          priority: 20,
          reward_ceiling_usd: 300000,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("starved row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 8,
      starvation_cycles: 6,
      by_target: {
        "fresh-million-dollar-lane": { cycles_since: 1 },
        "starved-top-variant": { cycles_since: 8 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-fairness", { includeHighRewardYieldQueue: true, includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  // Once the shared telemetry threshold is crossed, starvation debt gets one
  // bounded turn before the always-nonempty fresh high-reward pool. Keep this
  // row lower-priority so it cannot pass accidentally through actionability.
  assert.equal(lead.lead_key, "starved-top-variant");
  assert.equal(lead.high_reward_preempt, false);
  assert.equal(lead.starvation_override, true);
  assert.equal(calls[0].args[3], "40", "fairness scan must respect the hunter in-cycle fetch cap");
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "high-reward-lead",
          lead_key: "fresh-million-dollar-lane",
          next_command: "yield-plan research -target fresh",
          priority: 120,
          reward_ceiling_usd: 1000000,
        },
        {
          kind: "variant-map",
          lead_key: "recently-serviced-variant",
          next_command: "yield-plan variant -target recent",
          priority: 20,
          reward_ceiling_usd: 300000,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("fresh high reward should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 8,
      starvation_cycles: 6,
      by_target: {
        "fresh-million-dollar-lane": { cycles_since: 1 },
        "recently-serviced-variant": { cycles_since: 1 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-fresh", { includeHighRewardYieldQueue: true, includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "fresh-million-dollar-lane");
  assert.equal(lead.high_reward_preempt, true);
  assert.equal(lead.starvation_override, false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "chain-upgrade",
          lead_key: "chain-upgrade:frontier-heavy",
          next_command: "yield-plan harness -lane exploit",
          priority: 180,
        },
        {
          kind: "variant-transactional-rollback",
          lead_key: "txrollback-macos-iogpufamily-25f84-to-25g70-a1b2c3",
          next_command: "appleworm-mem workspace -lead txrollback-macos-iogpufamily-25f84-to-25g70-a1b2c3",
          priority: 170,
          reward_ceiling_usd: 500000,
        },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:txrollback-macos-iogpufamily-25f84-to-25g70-a1b2c3" ? "ok\n" : "busy\n";
    }
    if (args[0] === "escalate-next") throw new Error("variant queue preemption must not call escalate-next");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-txrollback", { includeVariantQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "txrollback-macos-iogpufamily-25f84-to-25g70-a1b2c3");
  assert.equal(lead.lease_key, "yield:txrollback-macos-iogpufamily-25f84-to-25g70-a1b2c3");
  assert.equal(lead.surface, "variant-transactional-rollback");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:chain-upgrade:frontier-heavy")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "chain-upgrade",
          lead_key: "starved-non-cap-safe-chain",
          next_command: "yield-plan harness -lane chain",
          priority: 150,
        },
        {
          kind: "firmware-static-lead",
          lead_key: "starved-cap-safe-firmware",
          next_command: "yield-plan firmware -target p12",
          priority: 95,
        },
        {
          kind: "variant-diff",
          lead_key: "fresh-cap-safe-variant",
          next_command: "yield-plan variant -target fresh",
          priority: 108,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cap-safe fallback must not inspect escalation queue");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 12,
      starvation_cycles: 6,
      by_target: {
        "starved-non-cap-safe-chain": { cycles_since: 12 },
        "starved-cap-safe-firmware": { cycles_since: 12 },
        "fresh-cap-safe-variant": { cycles_since: 1 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-cap-safe-fairness", { includeCapSafeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "starved-cap-safe-firmware");
  assert.equal(lead.starvation_override, true);
  assert.equal(lead.cap_safe_yield, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:starved-non-cap-safe-chain")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "exploration-recovery",
          status: "advisory",
          lead_key: "self-audit:coverage-watch",
          next_command: "appleworm-mem coverage -gaps",
          priority: 170,
        },
      ]);
    }
    if (args[0] === "escalate-next") {
      return JSON.stringify({ lead_key: "existing-primitive", surface: "kernel", stage: "primitive", next_mutation: "reach the stock kernel victim" });
    }
    if (args[0] === "lease") throw new Error("advisory row must not preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-advisory", { includeInterruptYieldQueue: true, includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "existing-primitive");
  assert.equal(calls.some((c) => c.args[0] === "lease"), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "combined-vicinity", lead_key: "combined-vicinity:rapportd:rti", next_command: "yield-plan combined -target rapportd", priority: 122 },
        { kind: "combined-vicinity", lead_key: "combined-vicinity:safari-webkit:browser-sandbox", next_command: "yield-plan combined -target safari", priority: 122 },
        { kind: "high-reward-lead", lead_key: "research-intel-browser-webcontent-sandbox-escape-reward-lane", next_command: "yield-plan research -target safari", priority: 82 },
        { kind: "chain-upgrade", lead_key: "chain-upgrade:local-vre-stock-target-availability", next_command: "yield-plan harness -lane pcc", priority: 70 },
        { kind: "hardware-synthesis", lead_key: "hardware-synthesis:companion", next_command: "yield-plan hardware -target companion", priority: 91 },
        { kind: "stale-stage", lead_key: "race-toctou:ditto-archive-extraction:archive-service-consumer-conversion-protocol-probe", next_command: "yield-plan stage -text ditto", priority: 110 },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:race-toctou:ditto-archive-extraction:archive-service-consumer-conversion-protocol-probe" ? "ok\n" : "busy\n";
    }
    if (args[0] === "escalate-next") throw new Error("target-starved yield row should preempt escalate-next");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 18,
      starvation_cycles: 6,
      by_kind: {
        "combined-vicinity": { count: 3, last_cycle: 17, cycles_since: 1 },
        "high-reward-lead": { count: 3, last_cycle: 14, cycles_since: 4 },
        "chain-upgrade": { count: 3, last_cycle: 15, cycles_since: 3 },
        "hardware-synthesis": { count: 3, last_cycle: 18, cycles_since: 0 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-b", { includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "race-toctou:ditto-archive-extraction:archive-service-consumer-conversion-protocol-probe");
  assert.equal(lead.surface, "stale-stage");
  assert.equal(lead.starvation_override, true);
  assert.equal(calls.find((c) => c.args[0] === "lease").args.includes("yield:race-toctou:ditto-archive-extraction:archive-service-consumer-conversion-protocol-probe"), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "combined-vicinity", lead_key: "combined-vicinity:rapportd:rti", next_command: "yield-plan combined -target rapportd", priority: 122 },
        { kind: "combined-vicinity", lead_key: "combined-vicinity:safari-webkit:browser-sandbox", next_command: "yield-plan combined -target safari", priority: 122 },
        { kind: "combined-vicinity", lead_key: "combined-vicinity:quicklook:fda-file-read", next_command: "yield-plan combined -target quicklook", priority: 116 },
        { kind: "high-reward-lead", lead_key: "research-intel-wireless-proximity-awdl-airdrop-ap-control-lane", next_command: "yield-plan research -target awdl", priority: 82 },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:combined-vicinity:quicklook:fda-file-read" ? "ok\n" : "busy\n";
    }
    if (args[0] === "escalate-next") throw new Error("exact target-starved yield row should preempt escalate-next");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 11,
      starvation_cycles: 6,
      by_kind: {
        "combined-vicinity": { count: 2, last_cycle: 10, cycles_since: 1 },
        "high-reward-lead": { count: 1, last_cycle: 8, cycles_since: 3 },
      },
      by_target: {
        "combined-vicinity:rapportd:rti": { kind: "combined-vicinity", count: 2, last_cycle: 10, cycles_since: 1 },
        "combined-vicinity:quicklook:fda-file-read": { kind: "combined-vicinity", count: 1, last_cycle: 0, cycles_since: 11 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-c", { includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  // Starvation override now preserves the starvation order (debt/priority/index)
  // rather than re-sorting by actionability, so quicklook may not be the first
  // lease attempt, but it must still be reached and leased.
  assert.ok(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:combined-vicinity:quicklook:fda-file-read")), "starved quicklook row should be leased");
  assert.equal(lead.lead_key, "combined-vicinity:quicklook:fda-file-read");
  assert.equal(lead.surface, "combined-vicinity");
  assert.equal(lead.raw_queue_rank, 3);
  assert.equal(lead.starvation_override, true);
}

{
  const calls = [];
  const deepTarget = "chain-synthesis:gatekeeper:ditto-archive";
  const queue = Array.from({ length: 7 }, (_, i) => ({
    kind: "high-reward-lead",
    lead_key: `front-row-${i + 1}`,
    next_command: `yield-plan research -target front-${i + 1}`,
    priority: 100 - i,
  }));
  queue.push({
    kind: "chain-synthesis",
    lead_key: deepTarget,
    next_command: "appleworm-mem chain synthesize -n 8",
    priority: 84,
  });
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      const n = Number(args[args.indexOf("-n") + 1]);
      return JSON.stringify(queue.slice(0, n));
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === `yield:${deepTarget}` ? "ok\n" : "busy\n";
    }
    if (args[0] === "escalate-next") throw new Error("deep starved row should preempt escalate-next");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return {
      cycles_observed: 8,
      starvation_cycles: 6,
      by_target: {
        [deepTarget]: { kind: "chain-synthesis", count: 0, cycles_since: 8 },
      },
    };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-deep", { includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(calls.find((c) => c.args[0] === "yield-plan").args[3], "40", "starvation scan must respect the hunter in-cycle fetch cap");
  assert.equal(lead.lead_key, deepTarget);
  assert.equal(lead.raw_queue_rank, 8);
  assert.equal(lead.starvation_override, true);

  const filter = new Function(
    "positiveInt",
    "actionabilityOrderedYieldRows",
    `${source.slice(schedulerStart, end)}\nreturn starvedYieldRows(arguments[2], arguments[3]);`,
  );
  const recentlyServiced = filter(
    (_value, fallback) => fallback,
    actionabilityOrderedYieldRows,
    [queue.at(-1)],
    {
      cycles_observed: 8,
      starvation_cycles: 6,
      by_target: { [deepTarget]: { kind: "chain-synthesis", count: 1, cycles_since: 1 } },
    },
  );
  assert.deepEqual(recentlyServiced, [], "deep visibility must not preempt a recently serviced target");
}

{
  const calls = [];
  const outsideBound = "chain-synthesis:outside-telemetry-bound";
  const queue = Array.from({ length: 40 }, (_, i) => ({
    kind: "high-reward-lead",
    lead_key: `bounded-front-row-${i + 1}`,
    next_command: `yield-plan research -target bounded-${i + 1}`,
    priority: 100,
  }));
  queue.push({ kind: "chain-synthesis", lead_key: outsideBound, next_command: "appleworm-mem chain synthesize -n 8", priority: 84 });
  function execText(_bin, args) {
    calls.push({ args });
    if (args[0] === "yield-plan") {
      const n = Number(args[args.indexOf("-n") + 1]);
      return JSON.stringify(queue.slice(0, n));
    }
    if (args[0] === "escalate-next") return JSON.stringify({ lead_key: "bounded-depth-fallback", surface: "kernel", stage: "primitive", next_mutation: "reach the stock kernel victim" });
    if (args[0] === "lease") throw new Error("rank 41 must remain outside the hunter in-cycle fetch cap");
    throw new Error(`unexpected command: ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 8, starvation_cycles: 6, by_target: { [outsideBound]: { cycles_since: 8 } } };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText", "MEM", "MEM_CMD_TIMEOUT_MS", "positiveInt", "actionabilityOrderedYieldRows", "recentQueueService", "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-boundary", { includeStarvedYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "bounded-depth-fallback");
  assert.equal(calls.find((c) => c.args[0] === "yield-plan").args[3], "40");
}

{
	const calls = [];
	function execText(bin, args) {
		calls.push({ bin, args });
		if (args[0] === "yield-plan" && args[1] === "next") {
			return JSON.stringify([
				{ kind: "chain-upgrade", lead_key: "chain-upgrade:frontier-heavy", next_command: "yield-plan harness -lane exploit", priority: 180 },
				{ kind: "package-blocker", lead_key: "submissions/pkg-evidence", next_command: "yield-plan package -dir submissions/pkg-evidence", priority: 95 },
				{ kind: "variant-map", lead_key: "apple-cve-cve-2026-test", next_command: "yield-plan variants -target CVE-2026-test", priority: 70 },
			]);
		}
		if (args[0] === "lease") {
			const key = args[args.indexOf("-key") + 1];
			return key === "yield:submissions/pkg-evidence" ? "ok\n" : "busy\n";
		}
		if (args[0] === "escalate-next") throw new Error("cap-safe yield must not call escalate-next while Codex escalation is held");
		throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
	}
	function recentQueueService() { return { cycles_observed: 0 }; }
	const schedulerStart = source.indexOf("const QUEUE_KIND");
	const fn = new Function(
		"execText",
		"MEM",
		"MEM_CMD_TIMEOUT_MS",
		"positiveInt",
		"actionabilityOrderedYieldRows",
		"recentQueueService",
		"ROOT",
		`${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-cap", { includeCapSafeYieldQueue: true });`,
	);
	const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
	assert.equal(lead.lead_key, "submissions/pkg-evidence");
	assert.equal(lead.surface, "package-blocker");
assert.equal(lead.cap_safe_yield, true);
assert.equal(calls.some((c) => c.args[0] === "escalate-next"), false);
}

{
	const calls = [];
	function execText(bin, args) {
		calls.push({ bin, args });
		if (args[0] === "yield-plan" && args[1] === "next") {
			return JSON.stringify([
				{ kind: "capability-opportunity", lead_key: "capability-opportunity:loop-fix", next_command: "yield-plan capability -target loop", priority: 220 },
				{ kind: "capability-opportunity", lead_key: "capability-opportunity:critical-output-stale", next_command: "yield-plan critical-output", priority: 214 },
				{ kind: "high-reward-lead", lead_key: "research-intel-browser-webcontent-sandbox-escape-reward-lane", next_command: "yield-plan research -target safari", priority: 190, reward_ceiling_usd: 1000000 },
				{ kind: "package-blocker", lead_key: "submissions/pkg-evidence", next_command: "yield-plan package -dir submissions/pkg-evidence", priority: 110 },
			]);
		}
		if (args[0] === "lease") {
			const key = args[args.indexOf("-key") + 1];
			return key === "yield:capability-opportunity:critical-output-stale" ? "ok\n" : "busy\n";
		}
		if (args[0] === "escalate-next") throw new Error("cap-safe critical-output repair must not call escalate-next");
		throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
	}
	function recentQueueService() { return { cycles_observed: 0 }; }
	const schedulerStart = source.indexOf("const QUEUE_KIND");
	const fn = new Function(
		"execText",
		"MEM",
		"MEM_CMD_TIMEOUT_MS",
		"positiveInt",
		"actionabilityOrderedYieldRows",
		"recentQueueService",
		"ROOT",
		`${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-cap-critical", { includeCapSafeYieldQueue: true });`,
	);
	const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
	assert.equal(lead.lead_key, "capability-opportunity:critical-output-stale");
	assert.equal(lead.surface, "capability-opportunity");
	assert.equal(lead.cap_safe_yield, true);
	assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:capability-opportunity:loop-fix")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "escalate-next") return "";
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "high-reward-lead",
          lead_key: "reachable-parser-hot-target",
          next_command: "yield-plan research -target quicklook",
          priority: 195,
          reward_ceiling_usd: 1000000,
        },
        {
          kind: "capability-opportunity",
          lead_key: "capability-opportunity:critical-output-stale",
          next_command: "yield-plan critical-output",
          priority: 214,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-critical-preempt", { includeHighRewardYieldQueue: true, includeCapSafeYieldQueue: true, includeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "capability-opportunity:critical-output-stale", "critical-output repair must preempt ordinary high-reward rows in the fallback route");
  assert.equal(lead.cap_safe_yield, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:reachable-parser-hot-target")), false);
}

{
  const feedbackRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-critical-output-feedback-"));
  fs.mkdirSync(path.join(feedbackRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(feedbackRoot, "data", "learning", "feedback.jsonl"), `${JSON.stringify({
    kind: "observation",
    lead: "capability-opportunity:critical-output-stale",
    outcome: "rejected",
    failure_class: "stale-evidence",
    next_action: "retry-later",
    unix: 1791928607,
  })}\n`);
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "capability-opportunity",
          lead_key: "capability-opportunity:critical-output-stale",
          next_command: "yield-plan critical-output",
          priority: 214,
        },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:capability-opportunity:critical-output-stale" ? "ok\n" : "busy\n";
    }
    if (args[0] === "escalate-next") throw new Error("stale critical-output repair must not fall back to breadth");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "fs",
    "path",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-cap-critical-feedback", { includeCapSafeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, fs, path, feedbackRoot);
  assert.equal(lead.lead_key, "capability-opportunity:critical-output-stale", "critical-output repair must not be suppressed by its stale-evidence symptom row");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:capability-opportunity:critical-output-stale")), true);
}

{
  const feedbackRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-generic-stale-feedback-"));
  fs.mkdirSync(path.join(feedbackRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(feedbackRoot, "data", "learning", "feedback.jsonl"), `${JSON.stringify({
    kind: "observation",
    lead: "static-stale-target",
    outcome: "rejected",
    failure_class: "stale-evidence",
    next_action: "retry-later",
    unix: 1791928607,
  })}\n`);
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "static-lead", lead_key: "static-stale-target", next_command: "yield-plan static -target stale", priority: 214 },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "fs",
    "path",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-generic-stale-feedback", { includeCapSafeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, fs, path, feedbackRoot);
  assert.equal(lead, null, "ordinary stale-evidence rows must still suppress repeat leasing");
  assert.equal(calls.some((c) => c.args[0] === "lease"), false, "blocked stale-evidence rows must not consume a lease");
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "chain-bridge",
          lead_key: "chain-bridge:non-cap-safe-conversion",
          next_command: "yield-plan bridge -target backupd",
          priority: 86,
          reward_ceiling_usd: 100000,
        },
      ]);
    }
    if (args[0] === "escalate-next") return "";
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:chain-bridge:non-cap-safe-conversion" ? "ok\n" : "busy\n";
    }
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-cap-safe-fallback", { includeCapSafeYieldQueue: true, includeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead?.lead_key, "chain-bridge:non-cap-safe-conversion", "cap-safe miss must fall through to generic queue fallback when full fallback is enabled");
  assert.equal(lead?.cap_safe_yield, undefined);
  assert.equal(calls.some((c) => c.args[0] === "escalate-next"), true, "empty depth-first escalation should still be checked before generic fallback");
}

{
  // Claude full path: includeCapSafeYieldQueue without includeYieldQueue must still reach
  // escalate-next on a cap-safe miss (regression: every Claude cycle returned null here).
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") return JSON.stringify([]);
    if (args[0] === "escalate-next") {
      return JSON.stringify({
        lead_key: "depth-first-primitive-lead",
        surface: "com.apple.example",
        stage: "primitive",
        evidence: "work/leads/depth-first-primitive-lead/evidence/crash.ips",
        next_mutation: "drive the primitive to a distinct-victim artifact",
      });
    }
    if (args[0] === "release-worker") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const run = (opts) => new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-claude-full", ${JSON.stringify(opts)});`,
  )(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  const lead = run({ includeCapSafeYieldQueue: true, includeEscalationQueue: true });
  assert.equal(lead?.lead_key, "depth-first-primitive-lead", "Claude full path must serve escalate-next after a cap-safe miss");
  calls.length = 0;
  assert.equal(run({ includeCapSafeYieldQueue: true }), null, "cap-safe-only path still stops after the cap-safe lanes");
  assert.equal(calls.some((c) => c.args[0] === "escalate-next"), false, "cap-safe-only path must not lease depth-first escalations");

  // The typed lane trace records exactly which lanes a selection consulted.
  const traced = (opts) => new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nconst trace = [];\nconst lead = nextEscalation("worker-trace", { ...${JSON.stringify(opts)}, trace });\nreturn { lead, trace };`,
  )(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  const full = traced({ includeCapSafeYieldQueue: true, includeEscalationQueue: true });
  assert.deepEqual(full.trace, ["critical-output", "cap-safe", "escalate-next"], "full path trace ends at the escalate-next hit");
  const capSafeOnly = traced({ includeCapSafeYieldQueue: true });
  assert.deepEqual(capSafeOnly.trace, ["critical-output", "cap-safe"], "cap-safe-only trace never reaches escalate-next");
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "capability-opportunity",
          lead_key: "capability-opportunity:loop-fix",
          next_command: "yield-plan capability -target loop",
          priority: 200,
          reward_ceiling_usd: 1000000,
        },
        {
          kind: "hardware-synthesis",
          lead_key: "hardware-synthesis:companion",
          next_command: "yield-plan hardware -target companion",
          priority: 190,
          reward_ceiling_usd: 1000000,
          hardware_gated: true,
        },
        {
          kind: "high-reward-lead",
          lead_key: "research-intel-browser-webcontent-sandbox-escape-reward-lane",
          next_command: "yield-plan research -target safari",
          priority: 120,
          reward_ceiling_usd: 1000000,
        },
        {
          kind: "package-blocker",
          lead_key: "submissions/pkg-evidence",
          next_command: "yield-plan package -dir submissions/pkg-evidence",
          priority: 110,
          reward_ceiling_usd: 1000000,
        },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      return key === "yield:research-intel-browser-webcontent-sandbox-escape-reward-lane" ? "ok\n" : "busy\n";
    }
    if (args[0] === "escalate-next") throw new Error("high-reward yield row should preempt escalate-next");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-high", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "research-intel-browser-webcontent-sandbox-escape-reward-lane");
  assert.equal(lead.surface, "high-reward-lead");
  assert.equal(lead.raw_queue_rank, 3);
  assert.equal(lead.high_reward_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "escalate-next"), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "high-reward-lead",
          lead_key: "research-intel-browser-webcontent-sandbox-escape-reward-lane",
          next_command: "yield-plan research -target safari",
          priority: 120,
          reward_ceiling_usd: 1000000,
        },
      ]);
    }
    if (args[0] === "lease") return "busy\n";
    if (args[0] === "escalate-next") {
      return JSON.stringify({ lead_key: "race-toctou-cvmserv-shmem-elementcreate", surface: "com.apple.cvmsServ", stage: "primitive", next_mutation: "reach the stock service victim" });
    }
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-high", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "race-toctou-cvmserv-shmem-elementcreate");
  assert.equal(calls.some((c) => c.args[0] === "escalate-next"), true);
}

{
  const ordered = actionabilityOrderedYieldRows([
    {
      kind: "chain-bridge",
      lead_key: "bridge-backupd-repeat",
      next_command: "yield-plan bridge -target backupd",
      priority: 144,
      reward_ceiling_usd: 500000,
      status: "routed-no-progress",
      why: "QuickLook FDA protected bridge already tried without fresh state",
      required_artifact: "distinct victim protected readback",
      reject_if: "same-process source only",
    },
    {
      kind: "high-reward-lead",
      lead_key: "fresh-protected-data-lead",
      next_command: "yield-plan research -target tcc",
      priority: 82,
      reward_ceiling_usd: 100000,
      expected_value: 7047,
      why: "TCC protected-data conversion with fresh stock-target oracle",
    },
  ]);
  assert.equal(ordered[0].lead_key, "fresh-protected-data-lead");
  assert.ok(ordered[0].actionability_score > ordered[1].actionability_score);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "chain-bridge",
          lead_key: "bridge-backupd-repeat",
          next_command: "yield-plan bridge -target backupd",
          priority: 144,
          reward_ceiling_usd: 500000,
          status: "routed-no-progress",
        },
        {
          kind: "high-reward-lead",
          lead_key: "fresh-webcontent-lead",
          next_command: "yield-plan research -target webcontent",
          priority: 96,
          reward_ceiling_usd: 300000,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("fresh high-reward row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-fresh-over-cooled", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "fresh-webcontent-lead");
  assert.equal(lead.high_reward_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:bridge-backupd-repeat")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "impact-upgrade",
          lead_key: "fresh-tcc-impact-upgrade",
          next_command: "yield-plan stage -text tcc",
          priority: 82,
          reward_ceiling_usd: 100000,
          expected_value: 5167,
          why: "TCC protected-data conversion fresh stock-target oracle",
          required_artifact: "TCC Target Flag/TCC.db mutation, App-Sandbox escape plus TCC flag, or non-TCC chain impact",
        },
        {
          kind: "high-reward-lead",
          lead_key: "endpoint-string-public-intel-proof",
          next_command: "yield-plan research -target endpoint-string",
          priority: 78,
          reward_ceiling_usd: 1000000,
          why: "runtime request-builder public-intel proof",
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:endpoint-string-public-intel-proof")) {
      throw new Error("lower-actionability high-reward row must not jump ahead of impact-upgrade conversion work");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("actionable impact-upgrade row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-impact-upgrade", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "fresh-tcc-impact-upgrade");
  assert.equal(lead.surface, "impact-upgrade");
  assert.equal(lead.high_reward_preempt, true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "chain-bridge",
          lead_key: "bridge-backupd-repeat",
          next_command: "yield-plan bridge -target backupd",
          priority: 144,
          reward_ceiling_usd: 500000,
          status: "routed-no-progress",
        },
      ]);
    }
    if (args[0] === "lease") throw new Error("deferred no-progress row must not be leased as high-reward preempt");
    if (args[0] === "escalate-next") {
      return JSON.stringify({ lead_key: "existing-primitive", surface: "kernel", stage: "primitive", next_mutation: "reach the stock kernel victim" });
    }
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-deferred-only", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "existing-primitive");
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "high-reward-lead",
          lead_key: "remote-mobile-hardware-absent",
          next_command: "yield-plan research -target messages",
          priority: 160,
          reward_ceiling_usd: 1000000,
          status: "prerequisite-gated",
          hardware_gated: true,
        },
        {
          kind: "chain-upgrade",
          lead_key: "fresh-local-kernel-conversion",
          next_command: "yield-plan harness -lane kernel",
          priority: 95,
          reward_ceiling_usd: 500000,
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:remote-mobile-hardware-absent")) {
      throw new Error("hardware/prerequisite-gated row must not be leased by generic yield fallback");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "actionabilityOrderedYieldRows",
    `${source.slice(start, end)}\nreturn nextEscalation("worker-prereq-gated", { includeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, actionabilityOrderedYieldRows);
assert.equal(lead.lead_key, "fresh-local-kernel-conversion");
}

{
  const oracleContract = {
    kind: "llm-steered-deterministic-crash-audit",
    target: "raw crash corpus unresolved Apple victim signatures",
    oracle: "LLM may rank replay order; deterministic IPS and Gate-0 evidence decide final disposition.",
    required_artifact: "crash_corpus_audit.jsonl disposition row plus paired feedback observation",
    reject_if: "LLM-only crash validity decision",
    metric: "suspicious crash signatures decrease only with structured resolution",
    satisfied_by: ["crash-audit record disposition deterministic note"],
  };
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "escalate-next") return "";
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "high-reward-lead",
          lead_key: "generic-browser-million-dollar-lead",
          next_command: "yield-plan research -target browser",
          priority: 140,
          reward_ceiling_usd: 1000000,
          why: "Safari WebContent producer-gated public-intel lead",
        },
        {
          kind: "finding-audit",
          lead_key: "finding-audit:crash-corpus-reaudit",
          next_command: "./bin/appleworm-mem crash-audit -json",
          priority: 85,
          why: "raw crash corpus unresolved Apple victim signatures",
          oracle_contract: oracleContract,
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:generic-browser-million-dollar-lead")) {
      throw new Error("generic high-reward row must not lease before deterministic audit steering row");
    }
    if (args[0] === "lease") return "ok\n";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "actionabilityOrderedYieldRows",
    `${source.slice(start, end)}\nreturn nextEscalation("worker-oracle-contract", { includeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, actionabilityOrderedYieldRows);
assert.equal(lead.lead_key, "finding-audit:crash-corpus-reaudit");
assert.deepEqual(lead.oracle_contract, oracleContract);
assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:finding-audit:crash-corpus-reaudit")), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "escalate-next") return "";
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "finding-audit",
          lead_key: "finding-audit:crash-corpus-spotcheck",
          next_command: "./bin/appleworm-mem crash-audit -n 50 -json",
          priority: 75,
          reward_ceiling_usd: 0,
          status: "clean-spotcheck",
          oracle_contract: {
            kind: "llm-steered-deterministic-crash-audit-spotcheck",
            target: "resolved crash corpus signatures",
          },
        },
        {
          kind: "chain-upgrade",
          lead_key: "fresh-million-dollar-target-flag-conversion",
          next_command: "yield-plan flags -text fresh",
          priority: 120,
          reward_ceiling_usd: 1000000,
          required_artifact: "Target Flag capture in a distinct Apple victim",
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:finding-audit:crash-corpus-spotcheck")) {
      throw new Error("clean audit spot-check must not lease before fresh high-payout conversion work");
    }
    if (args[0] === "lease") return "ok\n";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "actionabilityOrderedYieldRows",
    `${source.slice(start, end)}\nreturn nextEscalation("worker-clean-audit-spotcheck", { includeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, actionabilityOrderedYieldRows);
  assert.equal(lead.lead_key, "fresh-million-dollar-target-flag-conversion");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:fresh-million-dollar-target-flag-conversion")), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      const filler = Array.from({ length: 44 }, (_, i) => ({
        kind: i === 0 ? "conversion-pressure" : "new-surface-scout",
        lead_key: i === 0 ? "hardware-blocked-conversion" : `scout-filler-${i}`,
        next_command: i === 0 ? "yield-plan harness -lane wireless" : "yield-plan scout",
        priority: i === 0 ? 180 : 20,
        reward_ceiling_usd: i === 0 ? 1000000 : 0,
        hardware_gated: i === 0,
      }));
      return JSON.stringify([
        ...filler,
        {
          kind: "impact-upgrade",
          lead_key: "deep-runnable-target-flag-conversion",
          next_command: "yield-plan flags -text deep-runnable",
          priority: 150,
          reward_ceiling_usd: 1000000,
          required_artifact: "Target Flag capture, or FLAG_NOT_CAPTURED=hard_wall with exact primitive, target, failed conversion step, alternate shaping, root cause",
          reject_if: "new breadth starts before target-flag conversion",
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:hardware-blocked-conversion")) {
      throw new Error("hardware-gated actionability row must not be leased");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("deep runnable actionability row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-actionability-preempt", { includeActionabilityYieldQueue: true, includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "deep-runnable-target-flag-conversion");
  // impact-upgrade is in HIGH_REWARD_YIELD_PREEMPT_KINDS and carries a $1M ceiling,
  // so the high-reward lane now wins before actionability; the row is still
  // serviced and is not lost to depth-first escalation.
  assert.equal(lead.high_reward_preempt, true);
  assert.equal(lead.actionability_preempt, false);
  assert.deepEqual(calls.find((c) => c.args[0] === "yield-plan").args.slice(0, 4), ["yield-plan", "next", "-n", "40"]);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "blocker-unlock",
          lead_key: "blocker-unlock:producer-materialization",
          next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:producer-materialization",
          priority: 420,
          reward_ceiling_usd: 1000000,
          status: "unlock-task",
          blocker_class: "producer-materialization",
        },
        {
          kind: "chain-upgrade",
          lead_key: "fresh-million-dollar-target-flag-conversion",
          next_command: "yield-plan flags -text fresh",
          priority: 120,
          reward_ceiling_usd: 1000000,
          required_artifact: "Target Flag capture from a distinct Apple victim",
        },
      ]);
    }
    if (args[0] === "lease" && args.includes("yield:blocker-unlock:producer-materialization")) {
      throw new Error("blocker-unlock must not monopolize high-reward preempt");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("fresh high-reward row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-blocker-unlock-skip", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "fresh-million-dollar-target-flag-conversion");
  assert.equal(lead.high_reward_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:fresh-million-dollar-target-flag-conversion")), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "impact-upgrade",
          lead_key: "single-fetch-actionability-row",
          next_command: "yield-plan flags -text single-fetch",
          priority: 90,
          // 2026-10-22: this row's "yield-plan flags" next_command now resolves to the lower
          // target-flag-fresh-capture urgency band (hunt-actionability.mjs demotes a fresh/speculative flag
          // mention below protected-data/boundary-conversion). The test's intent here is unrelated to Target
          // Flag semantics -- it only needs ONE row that clears the actionability-preempt score threshold so
          // the single-fetch/dedup mechanism is exercised -- so a realistic high reward ceiling carries the
          // row over the threshold on its own, instead of riding the now-fixed keyword over-match.
          reward_ceiling_usd: 1000000,
          actionability_score: 920,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("actionability row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-single-fetch", { includeStarvedYieldQueue: true, includeBlockerUnlockYieldQueue: true, includeActionabilityYieldQueue: true, includeVariantQueue: true, includeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "single-fetch-actionability-row");
  assert.equal(lead.actionability_preempt, true);
  const yieldCalls = calls.filter((c) => c.args[0] === "yield-plan" && c.args[1] === "next");
  assert.equal(yieldCalls.length, 1, "one lead-selection pass must reuse the same capped queue rows instead of rebuilding yield-plan for each lane");
  assert.deepEqual(yieldCalls[0].args.slice(0, 4), ["yield-plan", "next", "-n", "40"]);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-wide-yield-cache-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  const cachedQueue = [
    { kind: "blocker-unlock", lead_key: "blocker-unlock:boundary-artifact", next_command: "yield-plan unlock boundary", priority: 245, status: "unlock-task", blocker_class: "boundary-artifact", reward_ceiling_usd: 1000000 },
    { kind: "blocker-unlock", lead_key: "blocker-unlock:external-admission", next_command: "yield-plan unlock external", priority: 245, status: "unlock-task", blocker_class: "external-admission", reward_ceiling_usd: 1000000 },
    { kind: "impact-upgrade", lead_key: "held-impact-upgrade", next_command: "yield-plan stage -text held", priority: 205, status: "hold", owner: "autonomous", blocker_class: "insufficient-impact", reward_ceiling_usd: 1000000 },
    { kind: "package-repair", lead_key: "package-repair-row", next_command: "package-lint -fix", priority: 105, status: "hold", owner: "autonomous" },
    { kind: "zero-click-scout", lead_key: "zero-click-scout:a", next_command: "scout a", priority: 180, status: "contextual-scout", reward_ceiling_usd: 1000000 },
    { kind: "zero-click-scout", lead_key: "zero-click-scout:b", next_command: "scout b", priority: 157, status: "contextual-scout", reward_ceiling_usd: 1000000 },
    { kind: "memunsafe-radar-refresh", lead_key: "memunsafe-radar:refresh", next_command: "radar refresh", priority: 140 },
    { kind: "package-upgrade", lead_key: "package-upgrade-a", next_command: "package upgrade a", priority: 193, status: "hold" },
    { kind: "package-upgrade", lead_key: "package-upgrade-b", next_command: "package upgrade b", priority: 150, status: "hold" },
    { kind: "package-upgrade", lead_key: "package-upgrade-c", next_command: "package upgrade c", priority: 130, status: "hold" },
    {
      kind: "high-reward-lead",
      lead_key: "reachable-parser:rank-eleven-critical-render-materialization",
      target: "reachable-parser:rank-eleven-critical-render-materialization",
      next_command: "yield-plan render-materialization -target critical",
      priority: 195,
      reward_ceiling_usd: 1000000,
      expected_value: 20000,
    },
  ];
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: cachedQueue },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") {
      throw new Error("wide cached queue should be consulted before capped live yield-plan fetch");
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("rank-11 high-reward cached row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-wide-cache", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "reachable-parser:rank-eleven-critical-render-materialization");
  assert.equal(lead.high_reward_preempt, true);
  assert.equal(lead.raw_queue_rank, 11);
  assert.equal(calls.some((c) => c.args[0] === "yield-plan" && c.args[1] === "next"), false, "wide cached preempt must not rebuild live yield-plan");
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-local-hold-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "leads", "static-lead_cached-stale"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "leads", "static-lead_cached-stale", "manifest.json"), JSON.stringify({
    status: "open",
    last_outcome: "hold",
    last_note: "TARGET_TRIGGER_SENT=0; exact staged image exists; host is wrong build; no leaf/field offset or caller chain",
    next_mutation: "TARGET_TRIGGER_SENT=0; require read-only RE anchor, then exact-build runtime seat",
    recent: [{ outcome: "hold", note: "TARGET_TRIGGER_SENT=0; no exact leaf/field; replay on exact build required" }],
  }));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "static-lead",
        lead_key: "static-lead:cached-stale",
        next_command: "yield-plan static -target stale",
        priority: 999,
        reward_ceiling_usd: 1000000,
      },
      {
        kind: "static-lead",
        lead_key: "static-lead:fresh",
        next_command: "yield-plan static -target fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached high-reward static row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-local-hold", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "static-lead:fresh", "cached yield rows must not re-lease a pre-target HOLD that requires exact-build/anchor replay");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:static-lead:cached-stale")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-local-hold-review-packet-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "leads", "chain-lane-cluster_sandbox-tcc-sensitive-data-lane"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "leads", "chain-lane-cluster_sandbox-tcc-sensitive-data-lane", "manifest.json"), JSON.stringify({
    status: "open",
    last_outcome: "hold",
    last_note: "TARGET_TRIGGER_SENT=0; no progress-marker delta; exact 26A434 trusted field/offset and review packet absent; no protected readback",
    next_mutation: "derive trusted field/offset and validated review packet before any target trigger",
    recent: [{ outcome: "hold", note: "TARGET_TRIGGER_SENT=0; no progress-marker delta; exact 26A434 trusted field/offset missing" }],
  }));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "chain-lane-cluster",
        lead_key: "chain-lane-cluster:sandbox-tcc-sensitive-data-lane",
        next_command: "yield-plan harness -lane sandbox-tcc-sensitive-data-lane",
        priority: 999,
        reward_ceiling_usd: 1000000,
      },
      {
        kind: "static-lead",
        lead_key: "static-lead:fresh-after-review-packet-hold",
        next_command: "yield-plan static -target fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease" && args.includes("yield:chain-lane-cluster:sandbox-tcc-sensitive-data-lane")) return "busy\n";
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fresh row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-local-hold-review-packet", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "static-lead:fresh-after-review-packet-hold", "cached yield rows must not re-lease a pre-target HOLD missing review-lane packets");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:chain-lane-cluster:sandbox-tcc-sensitive-data-lane")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-local-hold-aqua-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "leads", "gui-resource-gated-critical"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "leads", "gui-resource-gated-critical", "manifest.json"), JSON.stringify({
    status: "open",
    last_outcome: "hold",
    last_note: "TARGET_TRIGGER_SENT=0; SIP-on base is stopped with aqua_verified=false; no resource-state delta from prior cycle",
    next_mutation: "retry only after typed Aqua verification before any protected-byte replay",
    recent: [{ outcome: "hold", note: "TARGET_TRIGGER_SENT=0; no protected-byte replay attempted; retry only after typed Aqua verification" }],
  }));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "high-reward-lead",
        lead_key: "gui-resource-gated-critical",
        next_command: "yield-plan replay -target gui-resource-gated-critical",
        priority: 999,
        reward_ceiling_usd: 1000000,
      },
      {
        kind: "high-reward-lead",
        lead_key: "fresh-after-aqua-hold",
        next_command: "yield-plan replay -target fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fresh row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-local-hold-aqua", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "fresh-after-aqua-hold", "cached yield rows must not re-lease a GUI/Aqua resource-gated HOLD before a typed resource delta");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:gui-resource-gated-critical")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-local-hold-lab-base-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "leads", "ipsw-cross-version-diff_macos_ipswxd-eb0943ce33c45a4d"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "leads", "ipsw-cross-version-diff_macos_ipswxd-eb0943ce33c45a4d", "manifest.json"), JSON.stringify({
    status: "open",
    last_outcome: "hold",
    last_note: "Exact 25D2140 protected SIP-on historical base absent from typed LAB INVENTORY; TARGET_TRIGGER_SENT=0; required control build 25E246 also absent; retry after typed base resource delta.",
    next_mutation: "Exact 25D2140 protected SIP-on historical base absent from typed LAB INVENTORY; TARGET_TRIGGER_SENT=0; required control build 25E246 also absent; retry after typed base resource delta.",
    recent: [{
      outcome: "hold",
      note: "Exact 25D2140 vulnerable SIP-on victim base and 25E246 fixed control absent from typed inventory; TARGET_TRIGGER_SENT=0; GATE0_ARTIFACT=NONE; no resource delta; retry only after protected historical base registration",
    }],
  }));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "variant-diff",
        lead_key: "ipsw-cross-version-diff:macos:ipswxd-eb0943ce33c45a4d",
        next_command: "yield-plan diff stale lab-base",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 999,
      },
      {
        kind: "variant-diff",
        lead_key: "ipsw-cross-version-diff:macos:fresh-after-lab-base-hold",
        next_command: "yield-plan diff fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextYieldQueueItem("worker-local-hold-lab-base", { rows: cachedYieldQueueRows(2), onlyKinds: VARIANT_YIELD_KINDS });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "ipsw-cross-version-diff:macos:fresh-after-lab-base-hold", "cached yield rows must not re-lease a pre-target HOLD waiting on typed lab base inventory");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:ipsw-cross-version-diff:macos:ipswxd-eb0943ce33c45a4d")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-local-hold-cooled-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "leads", "ipsw-cross-version-diff_macos_ipswxd-e21b57924021785a"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "leads", "ipsw-cross-version-diff_macos_ipswxd-e21b57924021785a", "manifest.json"), JSON.stringify({
    status: "cooled-no-progress",
    consecutive_no_progress_holds: 3,
    cool_reason: "3 consecutive pre-target-blocked holds (TARGET_TRIGGER_SENT=0); re-opens on an attempt that reaches the target",
    last_outcome: "hold",
    last_note: "25F84 guest absent from typed tart.bases; no resource delta; TARGET_TRIGGER_SENT=0; denied baseline and stock victim artifact pending exact guest",
    next_mutation: "25F84 guest absent from typed tart.bases; no resource delta; TARGET_TRIGGER_SENT=0; denied baseline and stock victim artifact pending exact guest",
    recent: [{
      outcome: "hold",
      note: "25F84 guest absent from typed tart.bases; no resource delta from prior cycle; TARGET_TRIGGER_SENT=0",
    }],
  }));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "variant-diff",
        lead_key: "ipsw-cross-version-diff:macos:ipswxd-e21b57924021785a",
        next_command: "yield-plan diff cooled lab-base",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 999,
      },
      {
        kind: "variant-diff",
        lead_key: "ipsw-cross-version-diff:macos:fresh-after-cooled-hold",
        next_command: "yield-plan diff fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextYieldQueueItem("worker-local-hold-cooled", { rows: cachedYieldQueueRows(2), onlyKinds: VARIANT_YIELD_KINDS });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "ipsw-cross-version-diff:macos:fresh-after-cooled-hold", "cached yield rows must not re-lease a structured cooled-no-progress lead");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:ipsw-cross-version-diff:macos:ipswxd-e21b57924021785a")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-local-hold-no-progress-count-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "leads", "quicklook-preview-high-impact"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "leads", "quicklook-preview-high-impact", "manifest.json"), JSON.stringify({
    status: "open",
    attempt_count: 2,
    consecutive_no_progress_holds: 2,
    last_outcome: "hold",
    outcome_counts: { hold: 2 },
  }));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "high-reward-lead",
        lead_key: "quicklook-preview-high-impact",
        next_command: "yield-plan quicklook preview stale",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 999,
      },
      {
        kind: "high-reward-lead",
        lead_key: "fresh-after-no-progress-count",
        next_command: "yield-plan quicklook fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fallback row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-local-hold-no-progress-count", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "fresh-after-no-progress-count", "cached yield rows must not re-lease an open manifest with repeated no-progress holds");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:quicklook-preview-high-impact")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-feedback-pretarget-alias-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "feedback.jsonl"), `${JSON.stringify({
    unix: 2000,
    kind: "observation",
    lead: "yield:research-intel-high-impact",
    outcome: "hold",
    failure_class: "transient-infra",
    failure_subtype: "device-absent",
    next_action: "retry-later",
    pre_target_blocked: true,
    resource_delta: "",
  })}\n`);
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "high-reward-lead",
        lead_key: "research-intel-high-impact",
        next_command: "yield-plan research -target ios",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 990,
      },
      {
        kind: "high-reward-lead",
        lead_key: "research-intel-fallback-critical",
        next_command: "yield-plan research -target macos",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fallback row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-feedback-pretarget-alias", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "research-intel-fallback-critical", "typed pre-target blocker feedback must suppress raw/yield alias re-lease until resource delta or progress");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:research-intel-high-impact")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-feedback-coverage-lease-key-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "feedback.jsonl"), `${JSON.stringify({
    unix: 2000,
    kind: "observation",
    lead: "yield:self-audit:coverage-flat",
    target: "NFSv4.1 back-channel callback:current-build-slot24-pointer-alias",
    outcome: "hold",
    failure_class: "transient-infra",
    failure_subtype: "prerequisite-missing",
    next_action: "retry-later",
    pre_target_blocked: true,
    resource_delta: "",
  })}\n`);
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "lease") return "ok\n";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextYieldQueueItem("worker-coverage-lease-key", { rows: [
      {
        kind: "exploration-recovery",
        lead_key: "self-audit:coverage-flat",
        lease_key: "coverage-recovery-kernelprimitiveconversionruntimetracenfsv41backchannelslot26",
        next_command: "yield-plan coverage slot26",
        priority: 205,
        status: "interrupt",
      },
      {
        kind: "exploration-recovery",
        lead_key: "self-audit:coverage-flat-fallback",
        lease_key: "coverage-recovery-fallback",
        next_command: "yield-plan coverage fallback",
        priority: 100,
        status: "interrupt",
      },
    ] });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "self-audit:coverage-flat", "display lead must stay stable for self-audit coverage alerts");
  assert.equal(lead.lease_key, "yield:coverage-recovery-kernelprimitiveconversionruntimetracenfsv41backchannelslot26", "stale generic coverage feedback must not suppress a concrete recovery lease");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:coverage-recovery-fallback")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-feedback-stale-evidence-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "feedback.jsonl"), `${JSON.stringify({
    unix: 2050,
    kind: "observation",
    lead: "reachable-parser:quicklook-critical-stale-current-build",
    outcome: "hold",
    failure_class: "stale-evidence",
    next_action: "retry-later",
    pre_target_blocked: true,
    resource_delta: "",
    artifact: "work/leads/reachable-parser_quicklook-critical-stale-current-build/notes/26A434-admission.txt",
  })}\n`);
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "high-reward-lead",
        lead_key: "reachable-parser:quicklook-critical-stale-current-build",
        next_command: "yield-plan quicklook -target audiovisual",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 990,
      },
      {
        kind: "high-reward-lead",
        lead_key: "fresh-critical-after-stale-evidence",
        next_command: "yield-plan quicklook -target fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fallback row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-feedback-stale-evidence", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "fresh-critical-after-stale-evidence", "typed stale-evidence/retry-later feedback must suppress immediate high-reward re-lease until refreshed evidence exists");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:reachable-parser:quicklook-critical-stale-current-build")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-feedback-invalid-command-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "feedback.jsonl"), `${JSON.stringify({
    unix: 2100,
    kind: "observation",
    lead: "yield:quicklook-preview-high-impact",
    outcome: "invalid",
    failure_class: "invalid-command",
    next_action: "modify",
    pre_target_blocked: true,
    resource_delta: "",
  })}\n`);
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "high-reward-lead",
        lead_key: "quicklook-preview-high-impact",
        next_command: "yield-plan quicklook -target preview",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 990,
      },
      {
        kind: "high-reward-lead",
        lead_key: "fresh-critical-after-invalid-command",
        next_command: "yield-plan quicklook -target thumbnail",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fallback row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-feedback-invalid-command", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "fresh-critical-after-invalid-command", "typed invalid-command/modify feedback must route away from same high-reward row until repair/progress");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:quicklook-preview-high-impact")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-feedback-reachability-wall-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "feedback.jsonl"), `${JSON.stringify({
    unix: 2200,
    kind: "observation",
    lead: "reachable-parser:quicklook_handler-com_apple_qlgenerator_audio_audio__public_audio_-public_audio-quicklook-generator-uti_com_apple_qlgenerator_audio_public_audio",
    outcome: "rejected",
    failure_class: "reachability-wall",
    failure_subtype: "parser-leaf-absent",
    next_action: "pivot",
    pre_target_blocked: true,
    resource_delta: "",
  })}\n`);
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "high-reward-lead",
        lead_key: "reachable-parser:quicklook_handler-com_apple_qlgenerator_audio_audio__public_audio_-public_audio-quicklook-generator-uti_com_apple_qlgenerator_audio_public_audio",
        next_command: "yield-plan quicklook -target audio-generator",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 990,
      },
      {
        kind: "high-reward-lead",
        lead_key: "fresh-critical-after-reachability-wall",
        next_command: "yield-plan quicklook -target real-parser",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fallback row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-feedback-reachability-wall", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "fresh-critical-after-reachability-wall", "typed reachability-wall/pivot feedback must route away from same high-reward row until refresh/progress");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:reachable-parser:quicklook_handler-com_apple_qlgenerator_audio_audio__public_audio_-public_audio-quicklook-generator-uti_com_apple_qlgenerator_audio_public_audio")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-local-hold-gate0-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "leads", "jsc-dfg-graph-deletenode-vs-cse-nodeptr-cache"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "leads", "jsc-dfg-graph-deletenode-vs-cse-nodeptr-cache", "manifest.json"), JSON.stringify({
    status: "open",
    last_outcome: "hold",
    last_note: "TARGET_TRIGGER_SENT=0; source-only check finds zero deleteNode calls in DFGCSEPhase at trunk 83683abb; current shipping target and indirect call path not verified; Gate-0 absent",
    next_mutation: "TARGET_TRIGGER_SENT=0; source-only check finds zero deleteNode calls in DFGCSEPhase at trunk 83683abb; current shipping target and indirect call path not verified; Gate-0 absent",
    recent: [{
      outcome: "hold",
      note: "TARGET_TRIGGER_SENT=0; source-only check finds zero deleteNode calls in DFGCSEPhase; current shipping target and indirect call path not verified; Gate-0 absent",
    }],
  }));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "static-lead",
        lead_key: "jsc-dfg-graph-deletenode-vs-cse-nodeptr-cache",
        next_command: "yield-plan static stale gate0",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 999,
      },
      {
        kind: "static-lead",
        lead_key: "static-lead:fresh-after-gate0-hold",
        next_command: "yield-plan static fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fresh row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-local-hold-gate0", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "static-lead:fresh-after-gate0-hold", "cached yield rows must not re-lease a source-only pre-target HOLD with Gate-0 absent");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:jsc-dfg-graph-deletenode-vs-cse-nodeptr-cache")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-apple-cve-repark-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "variant-diff",
        lead_key: "apple-cve-cve-2026-64715-ios-26-6-1-webkit",
        next_command: "yield-plan diff stale apple cve",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 990,
        status: "changed-leaf-required",
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "apple-cves" && args[1] === "leads" && args.includes("-lead")) {
      return `apple-cves leads: re-parked lead=apple-cve-cve-2026-64715-ios-26-6-1-webkit requested-status="needs-diff" observed-status="deferred" status-substatus=blocked\n${JSON.stringify([{
        lead_key: "apple-cve-cve-2026-64715-ios-26-6-1-webkit",
        status: "deferred",
        status_substatus: "blocked",
        diff_blocker_code: "missing-pair",
        status_reason: "deferred pending input/cache",
      }])}`;
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("fresh cached row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextYieldQueueItem("worker-apple-cve-repark", { rows: cachedYieldQueueRows(2), onlyKinds: VARIANT_YIELD_KINDS });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead, null, "cached apple-cve rows must revalidate current blocked/missing-pair state before leasing");
  assert.equal(calls.some((c) => c.args[0] === "apple-cves" && c.args[1] === "leads" && c.args.includes("apple-cve-cve-2026-64715-ios-26-6-1-webkit")), true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:apple-cve-cve-2026-64715-ios-26-6-1-webkit")), false);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-miss-review-classified-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "variant-diff", "leads"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "variant-diff", "leads", "26A5425a__26A428__arm64e__classified.json"), JSON.stringify([
    {
      id: "ipswxd-stale-classified",
      source: "ipsw-cross-version-diff",
      target_binary: "/usr/lib/libsandbox.1.dylib",
      target_function: "sub_184e5ff28",
      metadata: {
        miss_retrospective_class: "semantic-false-positive",
        miss_retrospective_command: "./bin/appleworm-mem variant-miss-fix -lead ipswxd-stale-classified -class <CLASS> -details '<why missed>'",
      },
    },
  ]));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "variant-miss-review",
        lead_key: "ipsw-cross-version-diff:macos:ipswxd-stale-classified",
        next_command: "variant miss stale",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 990,
        status: "needs-classification",
      },
      {
        kind: "variant-miss-review",
        lead_key: "ipsw-cross-version-diff:macos:ipswxd-fresh-unclassified",
        next_command: "variant miss fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
        status: "needs-classification",
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fresh miss-review row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-miss-review-classified", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "ipsw-cross-version-diff:macos:ipswxd-fresh-unclassified", "cached variant-miss-review rows must revalidate current miss-retrospective classification before leasing");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:ipsw-cross-version-diff:macos:ipswxd-stale-classified")), false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:ipsw-cross-version-diff:macos:ipswxd-fresh-unclassified")), true);
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-yield-miss-review-fact-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "variant-diff", "leads"), { recursive: true });
  fs.mkdirSync(path.join(cacheRoot, "work", "leads", "ipswxd-stale-fact"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "work", "variant-diff", "leads", "26A5425a__26A428__arm64e__fact.json"), JSON.stringify([
    {
      id: "ipswxd-stale-fact",
      source: "ipsw-cross-version-diff",
      target_binary: "/System/Library/Frameworks/Security.framework/Versions/A/Security",
      target_function: "CFDataPerformWithHexString.10714",
      metadata: {
        miss_retrospective_class: "TBD",
        miss_retrospective_command: "./bin/appleworm-mem variant-miss-fix -lead ipswxd-stale-fact -class <CLASS> -details '<why missed>'",
      },
    },
  ]));
  fs.writeFileSync(path.join(cacheRoot, "work", "leads", "ipswxd-stale-fact", "manifest.json"), JSON.stringify({
    version: 1,
    lead_key: "ipswxd-stale-fact",
    facts: [{
      unix: 1791054194,
      text: "variant-miss-retrospective class=semantic-false-positive routed=\"appleworm-mem variant-miss-fix -lead ipswxd-stale-fact -class semantic-false-positive\"",
      source: "test",
    }],
  }));
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "current-head",
    generated_at: new Date().toISOString(),
    metrics: { yield_queue: [
      {
        kind: "variant-miss-review",
        lead_key: "ipsw-cross-version-diff:macos:ipswxd-stale-fact",
        next_command: "variant miss stale fact",
        priority: 999,
        reward_ceiling_usd: 1000000,
        actionability_score: 990,
        status: "needs-classification",
      },
      {
        kind: "variant-miss-review",
        lead_key: "ipsw-cross-version-diff:macos:ipswxd-fresh-unclassified",
        next_command: "variant miss fresh",
        priority: 900,
        reward_ceiling_usd: 1000000,
        actionability_score: 900,
        status: "needs-classification",
      },
    ] },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("wide cached queue should preempt live fetch");
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("cached fresh miss-review row should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "fs",
    "path",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-miss-review-fact", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, cacheRoot, fs, path);
  assert.equal(lead.lead_key, "ipsw-cross-version-diff:macos:ipswxd-fresh-unclassified", "cached variant-miss-review rows must revalidate canonical workspace miss-retrospective facts before leasing");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:ipsw-cross-version-diff:macos:ipswxd-stale-fact")), false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:ipsw-cross-version-diff:macos:ipswxd-fresh-unclassified")), true);
}

{
  const rows = [
    { kind: "package-repair", lead_key: "package-repair-row", next_command: "package-lint -fix", priority: 105, status: "hold", owner: "autonomous" },
    { kind: "zero-click-scout", lead_key: "zero-click-scout:context", next_command: "scout", priority: 180, status: "contextual-scout", reward_ceiling_usd: 1000000 },
    {
      kind: "high-reward-lead",
      lead_key: "reachable-parser:forced-breadth-critical-render",
      next_command: "yield-plan render-materialization -target critical",
      priority: 195,
      reward_ceiling_usd: 1000000,
      actionability_score: 980,
    },
  ];
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("forced-breadth high-EV preempt must not lease depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function queueRows() {
    return rows;
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "queueRows",
    `${source.slice(schedulerStart, end)}\nreturn nextForcedBreadthPreemptYieldQueueItem("worker-forced-breadth", { queueRows });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root, queueRows);
  assert.equal(lead.lead_key, "reachable-parser:forced-breadth-critical-render");
  assert.equal(lead.high_reward_preempt, true);
  assert.equal(lead.forced_breadth_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:reachable-parser:forced-breadth-critical-render")), true);
}

{
  const directLead = "apple-cve-cve-2026-43719-macos-27-smb";
  const rows = [
    {
      kind: "exploration-recovery",
      lead_key: "self-audit:coverage-flat",
      next_command: "appleworm-mem coverage -gaps",
      priority: 999,
      status: "interrupt",
    },
    {
      kind: "high-reward-lead",
      lead_key: "reachable-parser:model-only-million-dollar",
      next_command: "yield-plan materialize -target reachable-parser",
      priority: 250,
      reward_ceiling_usd: 1000000,
      actionability_score: 980,
    },
    {
      kind: "variant-mutation",
      lead_key: directLead,
      next_command: `./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-mutation -lead ${directLead}`,
      priority: 230,
      reward_ceiling_usd: 100000,
      status: "open",
      stage: "variant-mutation",
    },
  ];
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("forced-breadth interrupt preempt must not lease depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function queueRows() {
    return rows;
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "queueRows",
    `${source.slice(schedulerStart, end)}\nreturn nextForcedBreadthPreemptYieldQueueItem("worker-forced-breadth-direct-exec", { queueRows });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root, queueRows);
  assert.equal(lead.lead_key, "self-audit:coverage-flat", "forced breadth must repair self-audit interrupts before exact internal executor work");
  assert.equal(lead.interrupt_preempt, true);
  assert.equal(lead.direct_execute_preempt, false);
  assert.equal(lead.forced_breadth_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes(`yield:${directLead}`)), false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:self-audit:coverage-flat")), true);
}

{
  const directLead = "apple-cve-direct-exec-regression";
  const rows = [
    {
      kind: "exploration-recovery",
      lead_key: "self-audit:coverage-flat",
      next_command: "appleworm-mem coverage -gaps",
      priority: 999,
      status: "interrupt",
    },
    {
      kind: "high-reward-lead",
      lead_key: "reachable-parser:model-only-million-dollar",
      next_command: "yield-plan materialize -target reachable-parser",
      priority: 260,
      reward_ceiling_usd: 1000000,
      actionability_score: 990,
      status: "open",
    },
    {
      kind: "blocker-unlock",
      lead_key: "blocker-unlock:admin-lane",
      next_command: "unlock external admission",
      priority: 250,
      reward_ceiling_usd: 1000000,
      actionability_score: 980,
      status: "blocked",
    },
    {
      kind: "variant-mutation",
      lead_key: directLead,
      next_command: `./bin/appleworm-mem yield-plan -kind apple-cve-variant-mutation -lead ${directLead}`,
      execution_intent: {
        kind: "apple-cve-variant-mutation",
        lead_key: directLead,
        apple_cve_variant_mutation: { lead_key: directLead },
      },
      priority: 200,
      reward_ceiling_usd: 100000,
      actionability_score: 600,
      status: "open",
      stage: "variant-mutation",
    },
  ];
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("normal direct executor preempt must not lease depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function queueRows() {
    return rows;
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "queueRows",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-direct-exec-normal", { includeDirectExecutableYieldQueue: true, includeHighRewardYieldQueue: true, includeBlockerUnlockYieldQueue: true, includeActionabilityYieldQueue: true, includeVariantQueue: true, includeYieldQueue: true, queueRows });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root, queueRows);
  assert.equal(lead.lead_key, directLead, "normal queue escalation must run exact internal executor work before model prompts when interrupt lane is disabled");
  assert.equal(lead.direct_execute_preempt, true);
  assert.equal(lead.interrupt_preempt, false);
  assert.equal(lead.high_reward_preempt, false);
  assert.equal(lead.blocker_unlock_preempt, false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes(`yield:${directLead}`)), true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:self-audit:coverage-flat")), false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:reachable-parser:model-only-million-dollar")), false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:blocker-unlock:admin-lane")), false);
}

{
  const directLead = "apple-cve-cve-2026-43719-macos-27-smb";
  const ordered = actionabilityOrderedYieldRows([
    { kind: "blocker-unlock", lead_key: "blocker-unlock:external-admission", next_command: "unlock external admission", priority: 227, reward_ceiling_usd: 250000, status: "unlock-task" },
    { kind: "memunsafe-radar-refresh", lead_key: "memunsafe-radar:refresh", next_command: "radar refresh", priority: 140, reward_ceiling_usd: 100000 },
    { kind: "variant-triage", lead_key: "apple-cve-cve-2026-64764-ios-26-6-scenekit", next_command: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-triage -lead apple-cve-cve-2026-64764-ios-26-6-scenekit", priority: 197, reward_ceiling_usd: 100000, stage: "diffed" },
    { kind: "variant-mutation", lead_key: directLead, next_command: `./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-mutation -lead ${directLead}`, priority: 187, reward_ceiling_usd: 100000, status: "mutation-required", stage: "runtime-mutation", next_action: "modify" },
  ]);
  assert.equal(ordered[0].lead_key, directLead, "actionability must rank bounded runtime mutation above admin/context/triage rows");
  assert.ok(ordered[0].actionability_score > ordered[1].actionability_score, "runtime mutation should win by urgency, not raw queue rank");
}

{
  const directLead = "apple-cve-cve-2026-43719-macos-27-smb";
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-direct-stale-cache-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "pipeline_latest.json"), JSON.stringify({
    head: "old-source-head",
    generated_at: new Date().toISOString(),
    metrics: {
      yield_queue: [
        { kind: "blocker-unlock", lead_key: "blocker-unlock:external-admission", next_command: "unlock external admission", priority: 227, reward_ceiling_usd: 250000, status: "unlock-task" },
        { kind: "memunsafe-radar-refresh", lead_key: "memunsafe-radar:refresh", next_command: "radar refresh", priority: 140, reward_ceiling_usd: 100000 },
        { kind: "variant-mutation", lead_key: directLead, next_command: `./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-mutation -lead ${directLead}`, priority: 187, reward_ceiling_usd: 100000, status: "mutation-required", stage: "runtime-mutation", next_action: "modify" },
      ],
    },
  }));
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "git" && args.includes("rev-parse")) return "current-source-head\n";
    if (bin === "git") throw new Error("source drift");
    if (args[0] === "yield-plan" && args[1] === "next") throw new Error("live yield queue timed out");
    if (args[0] === "apple-cves") return JSON.stringify([{ lead_key: directLead, status: "diffed" }]);
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("stale direct cache must not lease depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "fs",
    "path",
    "crypto",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextDirectExecutableYieldQueueItem("worker-stale-cache-direct");`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, fs, path, crypto, cacheRoot);
  assert.equal(lead.lead_key, directLead, "direct-exec preempt must keep safe typed rows from stale cache when live queue generation times out");
  assert.equal(lead.direct_execute_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes(`yield:${directLead}`)), true);
}

{
  const rows = [
    { kind: "package-repair", lead_key: "package-repair-row", next_command: "package-lint -fix", priority: 105, status: "hold", owner: "autonomous" },
    { kind: "zero-click-scout", lead_key: "zero-click-scout:context", next_command: "scout", priority: 180, status: "contextual-scout", reward_ceiling_usd: 1000000 },
    { kind: "memunsafe-radar-refresh", lead_key: "memunsafe-radar:refresh", next_command: "radar refresh", priority: 140, actionability_score: 300 },
  ];
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "lease") throw new Error("forced-breadth preempt must not lease admin/scout-only rows");
    if (args[0] === "escalate-next") throw new Error("forced-breadth preempt probe must not lease depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function queueRows() {
    return rows;
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "queueRows",
    `${source.slice(schedulerStart, end)}\nreturn nextForcedBreadthPreemptYieldQueueItem("worker-forced-breadth-empty", { queueRows });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root, queueRows);
  assert.equal(lead, null);
  assert.equal(calls.length, 0);
}

{
  const rows = [
    { kind: "package-repair", lead_key: "package-repair-row", next_command: "package-lint -fix", priority: 105, status: "hold", owner: "autonomous" },
    { kind: "variant-diff", lead_key: "ipsw-cross-version-diff:forced-breadth-variant", next_command: "variant diff", priority: 120, status: "open", stage: "static-audit" },
  ];
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("forced-breadth variant preempt must not lease depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function queueRows() {
    return rows;
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    "queueRows",
    `${source.slice(schedulerStart, end)}\nreturn nextForcedBreadthPreemptYieldQueueItem("worker-forced-breadth-variant", { queueRows });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root, queueRows);
  assert.equal(lead.lead_key, "ipsw-cross-version-diff:forced-breadth-variant");
  assert.equal(lead.forced_breadth_preempt, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:ipsw-cross-version-diff:forced-breadth-variant")), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "high-reward-lead",
          lead_key: "blocked-runtime-conversion-a",
          next_command: "yield-plan flags -text a",
          reward_ceiling_usd: 1000000,
          status: "producer-materialization-required",
          blocker_class: "producer-materialization",
        },
        {
          kind: "chain-upgrade",
          lead_key: "blocked-runtime-conversion-b",
          next_command: "yield-plan flags -text b",
          reward_ceiling_usd: 500000,
          status: "build-frozen-wall",
          blocker_class: "build-bump-or-new-mediator",
        },
        {
          kind: "conversion-pressure",
          lead_key: "blocked-runtime-conversion-c",
          next_command: "yield-plan flags -text c",
          reward_ceiling_usd: 100000,
          status: "verification-lab-blocked",
          blocker_class: "verification-lab",
        },
        {
          kind: "blocker-unlock",
          lead_key: "blocker-unlock:producer-materialization",
          next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:producer-materialization -action-type meta-evolve",
          priority: 430,
          reward_ceiling_usd: 1000000,
          status: "unlock-task",
          blocker_class: "producer-materialization",
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("blocker-unlock should preempt depth-first escalation when high-reward rows are blocked");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-blocker-unlock", { includeHighRewardYieldQueue: true, includeBlockerUnlockYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "blocker-unlock:producer-materialization");
  assert.equal(lead.blocker_unlock_preempt, true);
  assert.equal(lead.high_reward_preempt, false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:blocker-unlock:producer-materialization")), true);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "blocker-unlock",
          lead_key: "blocker-unlock:boundary-artifact",
          next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:boundary-artifact -action-type meta-evolve",
          priority: 225,
          reward_ceiling_usd: 100000,
          status: "unlock-task",
          blocker_class: "boundary-artifact",
        },
        {
          kind: "high-reward-lead",
          lead_key: "fresh-million-dollar-target-flag-conversion",
          next_command: "yield-plan flags -text fresh",
          priority: 120,
          reward_ceiling_usd: 1000000,
          status: "open",
        },
        { kind: "chain-upgrade", lead_key: "blocked-runtime-conversion-a", next_command: "yield-plan flags -text a", reward_ceiling_usd: 1000000, status: "verification-lab-blocked", blocker_class: "verification-lab" },
        { kind: "chain-upgrade", lead_key: "blocked-runtime-conversion-b", next_command: "yield-plan flags -text b", reward_ceiling_usd: 1000000, status: "verification-lab-blocked", blocker_class: "verification-lab" },
        { kind: "chain-upgrade", lead_key: "blocked-runtime-conversion-c", next_command: "yield-plan flags -text c", reward_ceiling_usd: 1000000, status: "verification-lab-blocked", blocker_class: "verification-lab" },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") throw new Error("front blocker-unlock should preempt depth-first escalation");
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-front-blocker-unlock", { includeHighRewardYieldQueue: true, includeBlockerUnlockYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead.lead_key, "blocker-unlock:boundary-artifact", "front blocker-unlock row must be serviced before lower-rank high-reward prompt work");
  assert.equal(lead.blocker_unlock_preempt, true);
  assert.equal(lead.high_reward_preempt, false);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:blocker-unlock:boundary-artifact")), true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:fresh-million-dollar-target-flag-conversion")), false);
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "high-reward-lead", lead_key: "sent-high-reward", status: "sent", blocker_class: "package-lint", next_command: "already submitted", reward_ceiling_usd: 1000000 },
        { kind: "chain-upgrade", lead_key: "duplicate-high-reward", status: "duplicate-submitted", blocker_class: "package-lint", next_command: "canonical duplicate", reward_ceiling_usd: 1000000 },
        { kind: "high-reward-lead", lead_key: "follow-up-high-reward", status: "follow-up-evidence", blocker_class: "package-lint", next_command: "same-ticket follow-up evidence", reward_ceiling_usd: 1000000 },
        { kind: "chain-upgrade", lead_key: "addendum-high-reward", status: "addendum-ready", blocker_class: "package-lint", next_command: "same-ticket addendum", reward_ceiling_usd: 1000000 },
        { kind: "high-reward-lead", lead_key: "legacy-follow-up-high-reward", status: "follow-up", blocker_class: "package-lint", next_command: "same-ticket follow-up", reward_ceiling_usd: 1000000 },
        { kind: "high-reward-lead", lead_key: "ready-high-reward", status: "submission-ready", blocker_class: "operator-review", next_command: "pending human portal upload", reward_ceiling_usd: 1000000 },
        {
          kind: "blocker-unlock",
          lead_key: "blocker-unlock:package-lint",
          next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:package-lint",
          priority: 430,
          status: "unlock-task",
          blocker_class: "package-lint",
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-terminal-blocker-unlock", { includeBlockerUnlockYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead, null, "terminal, lifecycle, and human-handoff rows must not trigger blocker-unlock preemption");
  assert.equal(calls.some((c) => c.args[0] === "lease"), false, "blocker-unlock must not consume a lease when only terminal/lifecycle/handoff rows look blocked");
}

{
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "high-reward-lead", lead_key: "duplicate-substatus-high-reward", status: "open", status_substatus: "duplicate-submitted", blocker_class: "package-lint", next_command: "canonical duplicate", reward_ceiling_usd: 1000000 },
        { kind: "high-reward-lead", lead_key: "follow-up-substatus-high-reward", status: "open", status_substatus: "follow-up-evidence", blocker_class: "package-lint", next_command: "same-ticket follow-up evidence", reward_ceiling_usd: 1000000 },
        { kind: "high-reward-lead", lead_key: "quarantined-substatus-high-reward", status: "open", status_substatus: "quarantined", blocker_class: "package-lint", next_command: "quarantined package", reward_ceiling_usd: 1000000 },
        {
          kind: "blocker-unlock",
          lead_key: "blocker-unlock:package-lint-substatus",
          next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:package-lint-substatus",
          priority: 430,
          status: "unlock-task",
          blocker_class: "package-lint",
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-terminal-substatus-blocker-unlock", { includeBlockerUnlockYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead, null, "terminal, lifecycle, and quarantined substatus rows must not trigger blocker-unlock preemption");
  assert.equal(calls.some((c) => c.args[0] === "lease"), false, "blocker-unlock must not consume a lease when only terminal/lifecycle/quarantine substatus rows look blocked");
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-no-progress-cooldown-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "model_cycle_progress.jsonl"), JSON.stringify({
    unix: Math.floor(Date.now() / 1000),
    lead_key: "burned-critical",
    mode: "yield-escalation",
    est_tokens: 9100,
    had_progress: false,
    provider_no_work: false,
    cooldown_until_unix: Math.floor(Date.now() / 1000) + 3600,
  }) + "\n");
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "high-reward-lead", lead_key: "burned-critical", next_command: "retry same no-progress row", priority: 250, reward_ceiling_usd: 1000000 },
        { kind: "high-reward-lead", lead_key: "fresh-critical", next_command: "work next high-reward row", priority: 240, reward_ceiling_usd: 1000000 },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      assert.notEqual(key, "yield:burned-critical", "cooled no-progress row must not be leased again immediately");
      return "ok\n";
    }
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "fs",
    "path",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-no-progress-cooldown", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, fs, path, cacheRoot);
  assert.equal(lead.lead_key, "fresh-critical", "scheduler must try the next high-EV row while no-progress cooldown is active");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:fresh-critical")), true, "fresh row must still be leaseable");
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-split-key-no-progress-cooldown-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "model_cycle_progress.jsonl"), JSON.stringify({
    unix: Math.floor(Date.now() / 1000),
    lead_key: "self-audit:coverage-flat",
    mode: "yield-escalation",
    est_tokens: 9125,
    had_progress: false,
    provider_no_work: false,
    cooldown_until_unix: Math.floor(Date.now() / 1000) + 3600,
  }) + "\n");
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "exploration-recovery",
          lead_key: "self-audit:coverage-flat",
          lease_key: "coverage-recovery-info-leak-aslr-runtime-trace-audiotoolboxcore",
          status: "interrupt",
          next_command: "retry same split-key coverage-flat row",
          priority: 205,
        },
        {
          kind: "high-reward-lead",
          lead_key: "fresh-critical",
          next_command: "work next high-reward row",
          priority: 190,
          reward_ceiling_usd: 1000000,
        },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      assert.notEqual(key, "yield:coverage-recovery-info-leak-aslr-runtime-trace-audiotoolboxcore", "split-key cooldown must suppress the derived lease key when the progress row used the visible lead");
      return "ok\n";
    }
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "fs",
    "path",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-split-key-cooldown", { includeInterruptYieldQueue: true, includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, fs, path, cacheRoot);
  assert.equal(lead.lead_key, "fresh-critical", "scheduler must skip a cooled visible lead even when the queued row leases a derived key");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:fresh-critical")), true, "fresh row must still be leased after split-key cooldown skip");
}

{
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const directEnd = source.indexOf("\nfunction sh", schedulerStart);
  assert.ok(schedulerStart >= 0 && directEnd > schedulerStart, "could not locate direct yield helpers in hunt-orchestrator.mjs");
  const helperCalls = [];
  function helperExecText(bin, args) {
    helperCalls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "execute" && args.includes("-dry-run")) {
      return JSON.stringify({ kind: "apple-cve-variant-diff", lead_key: "budgeted-lead", timeout_seconds: 300, deadline_seconds: 2700 });
    }
    throw new Error(`unexpected direct helper execText call: ${bin} ${args.join(" ")}`);
  }
  const directYieldHelpers = new Function(
    "positiveInt",
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    `${source.slice(schedulerStart, directEnd)}\nreturn { directYieldExecuteSpec, directYieldBudgetedTimeoutMs, directYieldWatchdogArgs, parseMatchingUnresolvedFeedbackActionID };`,
  )((value, fallback) => {
    const n = Number(value);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
  }, helperExecText, "appleworm-mem", 1000);
  const { directYieldExecuteSpec, directYieldBudgetedTimeoutMs, directYieldWatchdogArgs, parseMatchingUnresolvedFeedbackActionID } = directYieldHelpers;
  const exact = directYieldExecuteSpec({
    yield_queue: true,
    surface: "variant-diff",
    lead_key: "apple-cve-cve-2026-86897-macos-27-safe-browsing",
    next_mutation: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead apple-cve-cve-2026-86897-macos-27-safe-browsing",
  });
  assert.deepEqual(exact?.args, [
    "yield-plan", "execute", "-kind", "apple-cve-variant-diff", "-lead", "apple-cve-cve-2026-86897-macos-27-safe-browsing", "-json",
  ], "exact deterministic yield execute rows should be internally executable without a model prompt");
  const legacy = directYieldExecuteSpec({
    yield_queue: true,
    surface: "variant-diff",
    lead_key: "apple-cve-cve-2026-86911-macos-27-foundation",
    next_mutation: "./bin/appleworm-mem yield-plan -kind apple-cve-variant-diff -lead apple-cve-cve-2026-86911-macos-27-foundation",
  });
  assert.equal(legacy, null, "legacy yield-plan -kind rows without structured execution_intent must not enter the direct wrapper");
  const structuredLegacyLead = "apple-cve-cve-2026-86911-macos-27-foundation";
  const structuredLegacyCommand = `./bin/appleworm-mem yield-plan -kind apple-cve-variant-diff -lead ${structuredLegacyLead}`;
  const structuredLegacy = directYieldExecuteSpec({
    yield_queue: true,
    surface: "variant-diff",
    lead_key: structuredLegacyLead,
    next_mutation: structuredLegacyCommand,
    execution_intent: {
      kind: "apple-cve-variant-diff",
      lead_key: structuredLegacyLead,
      apple_cve_variant_diff: { lead_key: structuredLegacyLead },
    },
  });
  assert.deepEqual(structuredLegacy?.args, [
    "yield-plan", "execute", "-kind", "apple-cve-variant-diff", "-lead", "apple-cve-cve-2026-86911-macos-27-foundation", "-json",
  ], "structured execution_intent should canonicalize stale display command text into typed execute argv");
  assert.equal(
    structuredLegacy?.command,
    "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead apple-cve-cve-2026-86911-macos-27-foundation",
    "feedback action input should record the canonical typed execute command from structured intent",
  );
  assert.equal(structuredLegacy?.original_command, structuredLegacyCommand, "direct wrapper should preserve stale display text only as diagnostic context");
  const budgeted = directYieldExecuteSpec({
    yield_queue: true,
    surface: "variant-diff",
    lead_key: "budgeted-lead",
    next_mutation: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead budgeted-lead",
  });
  assert.equal(directYieldBudgetedTimeoutMs(budgeted, {
    APPLEWORM_DIRECT_YIELD_EXECUTE_TIMEOUT_MS: String(35 * 60 * 1000),
    APPLEWORM_DIRECT_YIELD_EXECUTE_TIMEOUT_GRACE_MS: String(60 * 1000),
    APPLEWORM_DIRECT_YIELD_EXECUTE_MAX_TIMEOUT_MS: String(2 * 60 * 60 * 1000),
  }), (2700 * 1000) + (60 * 1000), "direct wrapper timeout must follow Go dry-run deadline plus grace");
  assert.equal(directYieldBudgetedTimeoutMs(budgeted, {}), 45 * 60 * 1000, "direct wrapper must cap autonomous dry-run budgets so one lead cannot occupy the worker for hours");
  assert.deepEqual(directYieldWatchdogArgs(budgeted, 2700 * 1000), [
    "--deadline", "2700", "--", "appleworm-mem",
    "yield-plan", "execute", "-kind", "apple-cve-variant-diff", "-lead", "budgeted-lead", "-json",
  ], "direct wrapper must run through bounded-command so timeout enforcement is outside the hunter event loop");
  assert.equal(helperCalls.some((c) => c.args.includes("-dry-run") && c.args.includes("-json")), true, "direct timeout derivation must use typed dry-run JSON");
  assert.equal(directYieldExecuteSpec({
    yield_queue: true,
    surface: "variant-diff",
    lead_key: "safe-lead",
    next_mutation: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead other-lead",
  }), null, "direct execute must not run if next_command lead differs from leased lead");
  assert.equal(directYieldExecuteSpec({
    yield_queue: true,
    surface: "variant-diff",
    lead_key: "safe-lead",
    next_mutation: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead safe-lead; rm -rf work",
  }), null, "direct execute must reject shell metacharacters instead of shelling arbitrary text");
  assert.equal(directYieldExecuteSpec({
    yield_queue: true,
    surface: "package-repair",
    lead_key: "package-row",
    next_mutation: "./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead package-row",
  }), null, "non-variant rows must keep using their existing model/materialization path");
  assert.equal(
    parseMatchingUnresolvedFeedbackActionID('feedback action: matching unresolved action "apple-cve-cve-2026-86902-macos-27-nsdocument-dlvkww9vxxm8" already exists for lead "apple-cve-cve-2026-86902-macos-27-nsdocument"; pair its observation before retrying the same method'),
    "apple-cve-cve-2026-86902-macos-27-nsdocument-dlvkww9vxxm8",
    "direct yield should resume a matching unresolved action instead of falling back to a model wrapper",
  );
  assert.equal(
    parseMatchingUnresolvedFeedbackActionID("feedback action: lead remains parked by prior resource block"),
    "",
    "direct yield must only resume duplicate unresolved actions, not arbitrary feedback rejections",
  );
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-active-direct-yield-lock-"));
  const activeLead = "active-direct-yield-lead";
  const freshLead = "fresh-direct-yield-lead";
  const kind = "apple-cve-variant-diff";
  const compact = `${kind}-${activeLead}`.toLowerCase().replace(/[^a-z0-9]/g, "");
  const sum = crypto.createHash("sha256").update(`${kind}\x00${activeLead}`).digest("hex").slice(0, 12);
  const lockDir = path.join(cacheRoot, "data", "learning", "yield-execute-locks");
  fs.mkdirSync(lockDir, { recursive: true });
  fs.writeFileSync(path.join(lockDir, `${compact}-${sum}.lock`), `pid=${process.pid} kind=${kind} lead=${activeLead} started=2030-01-01T00:00:00Z`);

  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "/bin/ps") {
      return `/Users/example/appleworm/bin/appleworm-mem yield-plan execute -kind ${kind} -lead ${activeLead} -json\n`;
    }
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "variant-diff",
          lead_key: activeLead,
          next_command: `./bin/appleworm-mem yield-plan execute -kind ${kind} -lead ${activeLead}`,
          priority: 250,
        },
        {
          kind: "variant-diff",
          lead_key: freshLead,
          next_command: `./bin/appleworm-mem yield-plan execute -kind ${kind} -lead ${freshLead}`,
          priority: 240,
        },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      assert.notEqual(key, `yield:${activeLead}`, "active direct-yield execution lock must suppress re-leasing that lead");
      return "ok\n";
    }
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "fs",
    "path",
    "crypto",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-active-direct-lock", { includeVariantQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, fs, path, crypto, cacheRoot);
  assert.equal(lead, null, "scheduler must not start a second direct-yield row while one direct executor is active");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes(`yield:${freshLead}`)), false, "fresh direct-yield row must wait for direct-yield capacity");
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-stale-direct-yield-lock-"));
  const staleLead = "stale-direct-yield-lead";
  const kind = "apple-cve-variant-diff";
  const compact = `${kind}-${staleLead}`.toLowerCase().replace(/[^a-z0-9]/g, "");
  const sum = crypto.createHash("sha256").update(`${kind}\x00${staleLead}`).digest("hex").slice(0, 12);
  const lockDir = path.join(cacheRoot, "data", "learning", "yield-execute-locks");
  const lockPath = path.join(lockDir, `${compact}-${sum}.lock`);
  fs.mkdirSync(lockDir, { recursive: true });
  fs.writeFileSync(lockPath, `pid=${process.pid} kind=${kind} lead=${staleLead} started=2030-01-01T00:00:00Z`);

  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (bin === "/bin/ps") {
      return `node runner/test-yield-queue-lease.mjs\n`;
    }
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        {
          kind: "variant-diff",
          lead_key: staleLead,
          next_command: `./bin/appleworm-mem yield-plan execute -kind ${kind} -lead ${staleLead}`,
          priority: 250,
        },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "fs",
    "path",
    "crypto",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-stale-direct-lock", { includeVariantQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, fs, path, crypto, cacheRoot);
  assert.equal(lead.lead_key, staleLead, "scheduler must not let a reused PID in a stale direct-yield lock block the row");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes(`yield:${staleLead}`)), true, "stale direct-yield lock row must remain leaseable");
  assert.equal(fs.existsSync(lockPath), true, "mismatched live PID lock is ignored but not deleted because it may belong to another process");
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-provider-no-work-cooldown-"));
  fs.mkdirSync(path.join(cacheRoot, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(cacheRoot, "data", "learning", "model_cycle_progress.jsonl"), JSON.stringify({
    unix: Math.floor(Date.now() / 1000),
    lead_key: "provider-burned-critical",
    mode: "yield-escalation",
    est_tokens: 26000,
    had_progress: false,
    provider_no_work: true,
    cooldown_until_unix: Math.floor(Date.now() / 1000) + 3600,
  }) + "\n");
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "high-reward-lead", lead_key: "provider-burned-critical", next_command: "retry same provider no-work row", priority: 250, reward_ceiling_usd: 1000000 },
        { kind: "high-reward-lead", lead_key: "fresh-provider-critical", next_command: "work next high-reward row", priority: 240, reward_ceiling_usd: 1000000 },
      ]);
    }
    if (args[0] === "lease") {
      const key = args[args.indexOf("-key") + 1];
      assert.notEqual(key, "yield:provider-burned-critical", "provider-no-work cooldown row must not be leased again immediately");
      return "ok\n";
    }
    if (args[0] === "escalate-next") return "";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() {
    return { cycles_observed: 0 };
  }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText",
    "MEM",
    "MEM_CMD_TIMEOUT_MS",
    "positiveInt",
    "actionabilityOrderedYieldRows",
    "recentQueueService",
    "fs",
    "path",
    "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-provider-no-work-cooldown", { includeHighRewardYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, fs, path, cacheRoot);
  assert.equal(lead.lead_key, "fresh-provider-critical", "scheduler must try the next high-EV row while provider-no-work cooldown is active");
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:fresh-provider-critical")), true, "fresh provider row must still be leaseable");
}

{
  const cacheRoot = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "appleworm-provider-no-work-record-"));
  const cooldownStart = source.indexOf("function modelCycleProgressPath(");
  const cooldownEnd = source.indexOf("\nfunction nextInterruptYieldQueueItem", cooldownStart);
  const recordStart = source.indexOf("function recordModelCycleProgress(");
  const recordEnd = source.indexOf("\nfunction codexContentFlagFresh", recordStart);
  assert.ok(cooldownStart >= 0 && cooldownEnd > cooldownStart, "could not locate model-cycle cooldown helpers in hunt-orchestrator.mjs");
  assert.ok(recordStart >= 0 && recordEnd > recordStart, "could not locate model-cycle record helper in hunt-orchestrator.mjs");
  const captured = [];
  const oldCooldown = process.env.APPLEWORM_NO_PROGRESS_LEAD_COOLDOWN_SEC;
  process.env.APPLEWORM_NO_PROGRESS_LEAD_COOLDOWN_SEC = "3600";
  try {
    const fn = new Function(
      "fs",
      "path",
      "ROOT",
      "RUN_ID",
      "appendJsonlLockedSync",
      "positiveInt",
      "hadProgress",
      "providerNoWork",
      `${source.slice(cooldownStart, cooldownEnd)}\n${source.slice(recordStart, recordEnd)}\nreturn recordModelCycleProgress({ lead_key: "provider-no-work-record", queue_kind: "variant-diff", mode: "yield-escalation", provider_no_work: providerNoWork, had_progress: hadProgress, est_tokens: 26000 });`,
    );
    const row = fn(fs, path, cacheRoot, "test-run", (_file, row) => captured.push(row), (_value, fallback) => fallback, false, true);
    assert.equal(row.provider_no_work, true);
    assert.ok(row.cooldown_until_unix > Math.floor(Date.now() / 1000), "provider-no-work/no-progress rows must record a cooldown");
    assert.equal(captured.length, 1, "progress row should be appended once");
    const cappedWithLedgerProgress = fn(fs, path, cacheRoot, "test-run", (_file, row) => captured.push(row), (_value, fallback) => fallback, true, true);
    assert.ok(cappedWithLedgerProgress.cooldown_until_unix > Math.floor(Date.now() / 1000), "provider failure must cool the lead even when unrelated ledger progress exists");
    const productive = fn(fs, path, cacheRoot, "test-run", (_file, row) => captured.push(row), (_value, fallback) => fallback, true, false);
    assert.equal(productive.cooldown_until_unix, 0, "productive provider cycles must remain leaseable");
  } finally {
    if (oldCooldown === undefined) delete process.env.APPLEWORM_NO_PROGRESS_LEAD_COOLDOWN_SEC;
    else process.env.APPLEWORM_NO_PROGRESS_LEAD_COOLDOWN_SEC = oldCooldown;
  }
}

{
  const start = source.indexOf("function modelOutcomeForAttempt(");
  const end = source.indexOf("\nfunction appendModelOutcomeEvent(", start);
  assert.ok(start >= 0 && end > start, "model outcome consistency guard must exist before the publisher");
  const classify = new Function(`${source.slice(start, end)}\nreturn modelOutcomeForAttempt;`)();
  const capped = classify({ had_progress: true, findings: 1 }, true, false, "");
  assert.equal(capped.outcome, "provider-no-work");
  assert.equal(capped.correct, false, "lead ledger progress cannot validate a failed provider attempt");
  assert.equal(capped.failure_class, "provider-no-work");
  assert.equal(capped.candidate_findings, 0, "lead ledger findings cannot be credited to a failed provider attempt");
  assert.equal(capped.artifact, "NONE");
  const productive = classify({ had_progress: true, findings: 1 }, false, false, "");
  assert.equal(productive.outcome, "progress");
  assert.equal(productive.correct, true, "a productive attempt remains credited");
  assert.equal(productive.candidate_findings, 1);
}

// Paired adversarial coverage for the intent-not-runnable lease gate.
// RED: yield-plan execute's typed pre-target exit is recorded as
// failure_class=none/failure_subtype=intent-not-runnable/pre_target_blocked=true.
// It fell through every lease gate, so the cached snapshot re-served the same
// non-runnable apple-cve variant-diff rows every cycle with artifact=NONE.
{
  const gStart = source.indexOf("function yieldQueueStructuredBool(");
  assert.ok(gStart >= 0, "could not locate yieldQueueStructuredBool");
  const helpers = [
    "function yieldQueueStructuredBool(",
    "function yieldQueueHasResourceDelta(",
    "const HUNTER_INTENT_NOT_RUNNABLE_COOLDOWN_SEC",
    "function yieldQueueFeedbackIntentNotRunnableBlocker(",
  ].map((marker) => {
    const s = source.indexOf(marker);
    assert.ok(s >= 0, `could not locate ${marker}`);
    let e = source.indexOf("\nfunction ", s + 1);
    const c = source.indexOf("\nconst ", s + 1);
    if (c > 0 && (e < 0 || c < e)) e = c;
    const blockEnd = source.indexOf("\n//", s + 1);
    if (blockEnd > 0 && blockEnd < e) e = blockEnd;
    return source.slice(s, e);
  }).join("\n");
  const blocker = new Function(`${helpers}\nreturn yieldQueueFeedbackIntentNotRunnableBlocker;`)();
  const now = 1_800_000_000;
  const base = {
    unix: now - 60,
    kind: "observation",
    lead: "apple-cve-cve-x",
    outcome: "hold",
    failure_class: "none",
    failure_subtype: "intent-not-runnable",
    next_action: "retry-later",
    pre_target_blocked: true,
    resource_delta: "",
  };
  assert.equal(blocker(base, now), true, "fresh typed intent-not-runnable pre-target hold must block re-lease");
  assert.equal(blocker({ ...base, unix: now - 7 * 3600 }, now), false, "cooldown must expire so a later cache/stage change can reopen the lead");
  assert.equal(blocker({ ...base, resource_delta: "caches staged 26A434" }, now), false, "a resource delta must release the block immediately");
  assert.equal(blocker({ ...base, pre_target_blocked: false }, now), false, "without pre_target_blocked the subtype alone must not block");
  assert.equal(blocker({ ...base, failure_subtype: "" }, now), false, "a plain failure_class=none hold must not be blocked by this gate");
  assert.equal(blocker({ ...base, kind: "action" }, now), false, "action rows never block");
  assert.ok(/yieldQueueFeedbackIntentNotRunnableBlocker\(row\)\) return row;/.test(source), "recent-feedback lease gate must consult the intent-not-runnable blocker");
}
console.log("intent-not-runnable lease gate: ok");

// Paired adversarial coverage for the run-slot contention lease gate.
// RED (2026-12-13): verify-vm run-slot contention was typed tart-vm, so the pre-target resource gate
// withheld the lead until a resource delta and live conversions sat parked behind a 44-minute base build.
{
  const helpers = [
    "function yieldQueueStructuredBool(",
    "function yieldQueueHasResourceDelta(",
    "const HUNTER_RUN_SLOT_CONTENTION_COOLDOWN_SEC",
    "function yieldQueueFeedbackRunSlotContentionBlocker(",
  ].map((marker) => {
    const s = source.indexOf(marker);
    assert.ok(s >= 0, `could not locate ${marker}`);
    let e = source.indexOf("\nfunction ", s + 1);
    const c = source.indexOf("\nconst ", s + 1);
    if (c > 0 && (e < 0 || c < e)) e = c;
    const blockEnd = source.indexOf("\n//", s + 1);
    if (blockEnd > 0 && blockEnd < e) e = blockEnd;
    return source.slice(s, e);
  }).join("\n");
  const blocker = new Function(`${helpers}\nreturn yieldQueueFeedbackRunSlotContentionBlocker;`)();
  const now = 1_800_000_000;
  const base = {
    unix: now - 60,
    kind: "observation",
    lead: "reachable-parser:x",
    outcome: "hold",
    failure_class: "transient-infra",
    failure_subtype: "tart-run-slot",
    next_action: "retry-later",
    pre_target_blocked: true,
    resource_delta: "",
  };
  assert.equal(blocker(base, now), true, "fresh run-slot contention must hold the lead briefly");
  assert.equal(blocker({ ...base, unix: now - 31 * 60 }, now), false, "the contention cooldown must expire within the hour");
  assert.equal(blocker({ ...base, resource_delta: "slot free" }, now), false, "a resource delta must release the hold immediately");
  assert.equal(blocker({ ...base, failure_subtype: "tart-vm" }, now), false, "only typed run-slot contention uses this gate");
  assert.equal(blocker({ ...base, kind: "action" }, now), false, "action rows never block");
  assert.ok(/yieldQueueFeedbackRunSlotContentionBlocker\(row\)\) return row;/.test(source), "recent-feedback lease gate must consult the run-slot contention blocker");
}
console.log("run-slot contention lease gate: ok");

// Paired adversarial coverage for the nested-sandbox seat host-policy gate.
// RED: a hunter inside the protected-source sandbox cannot apply a nested sandbox-exec profile,
// recorded transient-infra/host-policy/retry-later, and the resource gate parked the lead until a
// resource delta that could never arrive.
{
  const helpers = [
    "function yieldQueueStructuredBool(",
    "function yieldQueueHasResourceDelta(",
    "const HUNTER_PRETARGET_RESOURCE_BLOCKER_SUBTYPES",
    "function yieldQueueFeedbackPreTargetResourceBlocker(",
    "function yieldQueueFeedbackNestedSandboxSeatHostPolicy(",
    "function yieldQueueFeedbackNestedSandboxSeatBlocker(",
    "const HUNTER_INTENT_NOT_RUNNABLE_COOLDOWN_SEC",
  ].map((marker) => {
    const s = source.indexOf(marker);
    assert.ok(s >= 0, `could not locate ${marker}`);
    let e = source.indexOf("\nfunction ", s + 1);
    const c = source.indexOf("\nconst ", s + 1);
    if (c > 0 && (e < 0 || c < e)) e = c;
    const blockEnd = source.indexOf("\n//", s + 1);
    if (blockEnd > 0 && blockEnd < e) e = blockEnd;
    return source.slice(s, e);
  }).join("\n");
  const [resourceBlocker, seatBlocker] = new Function(`${helpers}\nreturn [yieldQueueFeedbackPreTargetResourceBlocker, yieldQueueFeedbackNestedSandboxSeatBlocker];`)();
  const now = 1_800_000_000;
  const base = {
    unix: now - 60,
    kind: "observation",
    lead: "research-intel-x",
    outcome: "hold",
    failure_class: "transient-infra",
    failure_subtype: "host-policy",
    next_action: "retry-later",
    pre_target_blocked: true,
    host_env: { host: "h", build: "26A434", lockdown_mode: false, sip_enabled: false, nested_sandbox_exec: "unavailable" },
  };
  assert.equal(resourceBlocker(base), false, "nested-seat host-policy must not be an indefinite resource park");
  assert.equal(seatBlocker(base, now), true, "fresh nested-seat host-policy hold must still cool down one window");
  assert.equal(seatBlocker({ ...base, unix: now - 7 * 3600 }, now), false, "nested-seat cooldown must expire so the lead is re-leased");
  assert.equal(seatBlocker({ ...base, resource_delta: true }, now), false, "a resource delta releases the cooldown");
  const unwrapped = { ...base, host_env: { ...base.host_env, nested_sandbox_exec: undefined } };
  assert.equal(resourceBlocker(unwrapped), true, "a host-policy hold from an unwrapped seat is a real host policy and must keep parking");
  assert.equal(seatBlocker(unwrapped, now), false, "unwrapped host-policy is not handled by the seat cooldown");
  const otherSubtype = { ...base, failure_subtype: "gui-session" };
  assert.equal(resourceBlocker(otherSubtype), true, "other pre-target resource subtypes keep parking even from the wrapped seat");
  assert.equal(seatBlocker(otherSubtype, now), false, "seat cooldown is scoped to host-policy");
  assert.ok(/yieldQueueFeedbackNestedSandboxSeatBlocker\(row\)\) return row;/.test(source), "recent-feedback lease gate must consult the nested-seat blocker");
}

{
  // Runner-owned last-known-good queue: fresh cache is served without the
  // synchronous producer; stale or source-drifted caches fall through to it.
  const root = fs.mkdtempSync(path.join(fs.realpathSync(process.env.TMPDIR || "/tmp"), "appleworm-runner-yq-"));
  fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
  const cacheFile = path.join(root, "data", "learning", "hunter_yield_queue_cache.json");
  const cachedRow = { kind: "variant-triage", lead_key: "cached-runner-row", next_command: "./bin/appleworm-mem workspace -lead cached-runner-row", priority: 182 };
  const writeCache = (ageMs, head) => fs.writeFileSync(cacheFile, JSON.stringify({ generated_unix_ms: Date.now() - ageMs, head, rows: [cachedRow] }));
  const run = () => {
    const calls = [];
    function execText(bin, args) {
      calls.push([bin, ...args].join(" "));
      if (bin === "git" && args.includes("rev-parse")) return "current-head\n";
      if (bin === "git") throw new Error("source changed");
      if (args[0] === "yield-plan") return JSON.stringify([{ kind: "variant-diff", lead_key: "live-row", priority: 1 }]);
      return "";
    }
    const fn = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "fs", "path", "ROOT", "positiveInt",
      `${source.slice(start, end)}\nreturn yieldQueueRows(8);`);
    const rows = fn(execText, "appleworm-mem", 30000, fs, path, root, (_v, f) => f);
    return { rows, live: calls.some((c) => c.startsWith("appleworm-mem yield-plan next")) };
  };
  writeCache(60 * 1000, "current-head");
  let r = run();
  assert.equal(r.rows[0]?.lead_key, "cached-runner-row", "fresh runner cache must feed the pickers");
  assert.equal(r.live, false, "fresh runner cache must not block on the synchronous producer");

  writeCache(2 * 60 * 60 * 1000, "current-head");
  r = run();
  assert.equal(r.live, true, "stale runner cache must fall through to the live producer");
  assert.equal(r.rows[0]?.lead_key, "live-row");
  const rewritten = JSON.parse(fs.readFileSync(cacheFile, "utf8"));
  assert.equal(rewritten.rows[0]?.lead_key, "live-row", "a successful live call must refresh the runner cache");
  assert.equal(rewritten.head, "current-head");

  writeCache(60 * 1000, "old-head");
  r = run();
  assert.equal(r.live, true, "runner cache from a source-drifted head must not be trusted");
  assert.equal(r.rows[0]?.lead_key, "live-row");
}

console.log("nested-sandbox seat lease gate: ok");

{
  // A cycle may outlive its 1800s lease (CYCLE_TIMEOUT_MS is 4h): the cycle must renew its leases while
  // alive and stop renewing when it finalizes, or a second worker re-leases the same lead mid-run.
  const src = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
  assert.match(src, /const leaseRenew = setInterval\(\(\) => \{[\s\S]{0,200}spawn\(MEM, \["renew-worker", "-worker", worker\]/);
  assert.match(src, /if \(stall\) clearInterval\(stall\);\s*clearInterval\(leaseRenew\);/);
  console.log("cycle lease renewal wiring: ok");
}

{
  // 2026-12-13: the Go producer keys each convertible hold "capability-opportunity:critical-output-stale:<package>"
  // (one lease per package, so a no-progress hold cools only that package). The lane matched only the bare key,
  // so the per-package row sat at the top of the live queue (p=220) and was never served while the system
  // reported "no submit-ready/triage-ready/sent package transition for 16d".
  const pkgKey = "capability-opportunity:critical-output-stale:1793854039-sideeffect-tcc-spoofed-identity-bypass";
  const calls = [];
  function execText(bin, args) {
    calls.push({ bin, args });
    if (args[0] === "escalate-next") return "";
    if (args[0] === "yield-plan" && args[1] === "next") {
      return JSON.stringify([
        { kind: "high-reward-lead", lead_key: "reachable-parser-hot-target", next_command: "yield-plan research -target quicklook", priority: 195, reward_ceiling_usd: 1000000 },
        { kind: "capability-opportunity", lead_key: pkgKey, next_command: "yield-plan critical-output", priority: 220 },
      ]);
    }
    if (args[0] === "lease") return "ok\n";
    throw new Error(`unexpected execText call: ${bin} ${args.join(" ")}`);
  }
  function recentQueueService() { return { cycles_observed: 0 }; }
  const schedulerStart = source.indexOf("const QUEUE_KIND");
  const fn = new Function(
    "execText", "MEM", "MEM_CMD_TIMEOUT_MS", "positiveInt", "actionabilityOrderedYieldRows", "recentQueueService", "ROOT",
    `${source.slice(schedulerStart, end)}\nreturn nextEscalation("worker-critical-per-package", { includeHighRewardYieldQueue: true, includeCapSafeYieldQueue: true, includeYieldQueue: true });`,
  );
  const lead = fn(execText, "appleworm-mem", 1000, (_value, fallback) => fallback, actionabilityOrderedYieldRows, recentQueueService, root);
  assert.equal(lead?.lead_key, pkgKey, "a per-package critical-output row must be served by the critical-output lane");
  assert.equal(lead.cap_safe_yield, true);
  assert.equal(calls.some((c) => c.args[0] === "lease" && c.args.includes("yield:reachable-parser-hot-target")), false);
  console.log("per-package critical-output lane: ok");
}

{
  // 2026-12-13: the CVE diff-state gate re-parked every cve-miss-review row whose CVE was already diffed
  // (diffed/needs-triage): ~3300 "skip re-parked apple-cve" lines per row in the hunt.log tail while the
  // self-audit reported miss-review debt required=78. Miss review has its own lifecycle: Go queues it for
  // CVEs in every diff status and yield_execute.go judges runnability from miss_review_status alone.
  const start = source.indexOf("function yieldQueueAppleCVEDiffedRunnableRow(");
  const end = source.indexOf("\nfunction yieldQueueVariantMissReviewLeadId(", start);
  assert.ok(start >= 0 && end > start);
  let ledgerCalls = 0;
  let currentRow = { lead_key: "apple-cve-test", status: "diffed", status_substatus: "needs-triage", miss_review_status: "in-progress" };
  const check = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "hunterQueueKindSet", "hunterQueueKind", "directYieldExecuteSpec", "hunterCanonicalPackageStatus", "HUNTER_APPLE_CVE_NON_RUNNABLE_STATUSES", "hunterDeferredYieldStatusBlocksRow", "parseJsonArrayFromMixedOutput", `${source.slice(start, end)}\nreturn yieldQueueCurrentAppleCVEBlocksLease;`)(
    () => { ledgerCalls++; return JSON.stringify([currentRow]); },
    "appleworm-mem", 1000, () => VARIANT_YIELD_KINDS, (name) => QUEUE_KIND[name], () => null,
    (value) => String(value || "").toLowerCase(),
    new Set(["blocked", "closed", "covered", "dead", "deferred", "diffed"]),
    () => false, (raw) => JSON.parse(raw),
  );
  assert.equal(check("apple-cve-test", { kind: QUEUE_KIND.CVE_MISS_REVIEW, status: "in-progress" }), false,
    "a miss review must stay leaseable when its CVE has already been diffed");
  currentRow = { lead_key: "apple-cve-test", status: "needs-diff", status_substatus: "missing-version-cache", diff_blocker_code: "missing-version-cache" };
  assert.equal(check("apple-cve-test", { kind: QUEUE_KIND.CVE_MISS_REVIEW, status: "required" }), false,
    "a CVE diff blocker is not a miss-review blocker");
  assert.equal(ledgerCalls, 0, "a miss-review row must not pay a CVE-ledger subprocess per lane visit");
  assert.equal(check("apple-cve-test", { kind: QUEUE_KIND.VARIANT_TRIAGE, status: "needs-reach" }), true,
    "the CVE diff-state gate still applies to variant work");
  console.log("cve-miss-review bypasses CVE diff-state gate: ok");
}

{
  // Head-of-line blocking: escalate-next always returns the top candidate, so a cooled or
  // non-actionable head must be skipped with -exclude so candidates #2.. are reachable.
  function runEscalationWalk(rows, cooledKeys) {
    const calls = [];
    const trace = [];
    function execText(_bin, args) {
      calls.push(args);
      if (args[0] === "escalate-next") {
        const excluded = [];
        for (let i = 0; i < args.length; i++) if (args[i] === "-exclude") excluded.push(args[i + 1]);
        const row = rows.find((r) => !excluded.includes(r.lead_key));
        return row ? JSON.stringify(row) : "";
      }
      if (args[0] === "release-worker") return "ok\n";
      throw new Error(`unexpected command: ${args.join(" ")}`);
    }
    const fn = new Function("execText", "MEM", "MEM_CMD_TIMEOUT_MS", "actionabilityOrderedYieldRows", "cooledKeys", "trace",
      `${source.slice(start, end)}\nmodelNoProgressCooldown = (k) => (cooledKeys.includes(k) ? { cooldown_until_unix: 9999999999, est_tokens: 1 } : null);\nreturn nextEscalation("worker-walk", { trace });`);
    return { lead: fn(execText, "appleworm-mem", 1000, actionabilityOrderedYieldRows, cooledKeys, trace), calls, trace };
  }
  const mk = (k) => ({ lead_key: k, surface: "Surface", stage: "artifact", evidence: "e", next_mutation: "n" });

  const cooled = runEscalationWalk([mk("lead-A"), mk("lead-B")], ["lead-A"]);
  assert.equal(cooled.lead && cooled.lead.lead_key, "lead-B", "a cooled head lead must not starve the next candidate");
  const escCalls = cooled.calls.filter((a) => a[0] === "escalate-next");
  assert.equal(escCalls.length, 2);
  assert.deepEqual(escCalls[1].slice(escCalls[1].indexOf("-exclude")), ["-exclude", "lead-A"], "second call must carry -exclude for the cooled lead");
  assert.equal(cooled.calls.filter((a) => a[0] === "release-worker").length, 1, "the cooled lease must be released");
  assert.deepEqual(cooled.trace, ["escalate-next", "escalate-next:cooled"]);

  const multi = runEscalationWalk([mk("lead-A"), mk("__help__"), mk("lead-C")], ["lead-A"]);
  assert.equal(multi.lead && multi.lead.lead_key, "lead-C", "cooled then non-actionable heads must both be walked past");
  const multiCalls = multi.calls.filter((a) => a[0] === "escalate-next");
  assert.deepEqual(multiCalls[2].filter((a, i) => multiCalls[2][i - 1] === "-exclude"), ["lead-A", "__help__"]);
  assert.ok(multi.trace.includes("escalate-next:cooled") && multi.trace.includes("escalate-next:non-actionable"));

  const first = runEscalationWalk([mk("lead-A"), mk("lead-B")], []);
  assert.equal(first.lead.lead_key, "lead-A");
  assert.equal(first.calls.filter((a) => a[0] === "escalate-next").length, 1, "an eligible head lead needs exactly one call and no -exclude");
  assert.equal(first.calls[0].includes("-exclude"), false);

  const many = Array.from({ length: 9 }, (_, i) => mk(`cooled-${i}`));
  const bounded = runEscalationWalk(many, many.map((r) => r.lead_key));
  assert.equal(bounded.lead, null, "all-cooled queue falls through to the yield queue lane (null without includeYieldQueue)");
  assert.equal(bounded.calls.filter((a) => a[0] === "escalate-next").length, 5, "walk is bounded at ESCALATE_NEXT_MAX_SKIPS + 1 calls");
  assert.equal(bounded.calls.filter((a) => a[0] === "release-worker").length, 5, "every skipped lease is released");

  const empty = runEscalationWalk([], []);
  assert.equal(empty.lead, null);
  assert.deepEqual(empty.trace, ["escalate-next", "escalate-next:empty"]);
  console.log("escalate-next walks past cooled/non-actionable head leads: ok");
}

#!/usr/bin/env node
// Paired adversarial coverage for the self-audit/doctor health alert.
//
// RED case: on 2026-08-22 `appleworm-mem doctor` hard-FAILed on the victim launch environment, self_audit
// wrote it as a CRIT finding, and pipeline_latest.json still reported alerts: [] for 4.5h while every
// launchd-spawned victim aborted at dyld. A CRIT/FAIL finding must reach the alert array.
// Opposite edges: an all-OK audit must stay silent, WARN-only audits must reach the alert stream
// without being classified as hard blockers, and an unreadable summary must report the producer
// failure rather than manufacture either verdict.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pipelineAlertFeedbackFingerprint, pipelineAlerts, selfAuditHealth } from "./pipeline-metrics.mjs";

const PLIST_INTERVAL_SEC = 1500;

function tmpRoot(summary, { intervalSec = PLIST_INTERVAL_SEC } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-selfaudit-"));
  fs.mkdirSync(path.join(root, "data"), { recursive: true });
  fs.mkdirSync(path.join(root, "scripts"), { recursive: true });
  if (intervalSec > 0) {
    fs.writeFileSync(
      path.join(root, "scripts", "com.appleworm.selfaudit.plist"),
      `<plist><dict><key>StartInterval</key><integer>${intervalSec}</integer></dict></plist>\n`,
    );
  }
  if (summary) fs.writeFileSync(path.join(root, "data", "self_audit_summary.json"), JSON.stringify(summary));
  return root;
}

const nowUnix = Math.floor(Date.now() / 1000);
const critDetail = "doctor FAIL: [FAIL] victim launch environment — user/501: DYLD_INSERT_LIBRARIES => /tmp/airdrop_legacy_hook.dylib (MISSING: /tmp/airdrop_legacy_hook.dylib); every launchd-spawned victim aborts at launch";

function metricsWith(selfAudit) {
  return {
    self_audit: selfAudit,
    appleworm_mem: { ok: true },
    variants: { statuses: {}, macos_coverage: {}, evidence: {}, needs_diff_actionability: {}, needs_diff_leads: [], diffed_leads: [], running: [] },
    submissions: { package_blockers: [], hardware_gated: [] },
    escalations: [],
    feedback: {},
    hunter: { cycles_window: 1, active: 0 },
    hunter_time_health: {},
    hunter_throughput: {},
    mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0 },
    model_capability: {},
    research_intel: { sources: 1 },
    history: {},
    log_telemetry: { counts: {} },
    conversion: { window: 0, positive_rate: 1 },
    capability_opportunities: [],
    yield_queue: [],
    queue_metrics: { by_kind: {} },
    queue_service: { cycles_observed: 0, by_kind: {} },
  };
}

const selfAuditAlerts = (m) => pipelineAlerts(m).filter((line) => /^self-audit\b/i.test(line));

// --- RED: CRIT doctor finding must alert -------------------------------------------------------
const critRoot = tmpRoot({
  health: "CRIT",
  cycle: 16,
  updated_unix: nowUnix - 60,
  findings: [
    { key: "queue", level: "OK", detail: "queue fresh" },
    { key: "appleworm-mem", level: "CRIT", detail: critDetail },
  ],
});
const crit = selfAuditHealth(critRoot);
assert.equal(crit.available, true);
assert.equal(crit.health, "CRIT");
assert.deepEqual(crit.blocking.map((r) => `${r.level}:${r.key}`), ["CRIT:appleworm-mem"]);
assert.equal(crit.stale, false, "a summary written a minute ago is not stale");

const critLines = selfAuditAlerts(metricsWith(crit));
assert.equal(critLines.length, 1, "one blocking finding must produce exactly one alert");
assert.match(critLines[0], /^self-audit CRIT \[appleworm-mem\]: doctor FAIL/, critLines[0]);
assert.match(critLines[0], /victim launch environment/);
assert.equal(
  pipelineAlertFeedbackFingerprint(critLines[0]),
  "self-audit:appleworm-mem",
  "the alert must share the overseer's structured self-audit issue fingerprint so one condition stays one issue",
);

// A FAIL level is treated the same as CRIT.
const failRoot = tmpRoot({ health: "CRIT", updated_unix: nowUnix, findings: [{ key: "capture-host", level: "FAIL", detail: "verify-vm unreachable" }] });
const failLines = selfAuditAlerts(metricsWith(selfAuditHealth(failRoot)));
assert.equal(failLines.length, 1);
assert.match(failLines[0], /^self-audit FAIL \[capture-host\]: verify-vm unreachable/);

// --- Opposite edge 1: a clean audit must stay silent -------------------------------------------
const okRoot = tmpRoot({
  health: "OK",
  updated_unix: nowUnix - 30,
  findings: [{ key: "appleworm-mem", level: "OK", detail: "doctor clean" }, { key: "queue", level: "OK", detail: "fresh" }],
});
const ok = selfAuditHealth(okRoot);
assert.equal(ok.available, true);
assert.deepEqual(ok.blocking, []);
assert.equal(ok.stale, false);
assert.deepEqual(selfAuditAlerts(metricsWith(ok)), [], "a clean self-audit must not emit any health alert");

// --- Opposite edge 2: WARN is not a blocker -----------------------------------------------------
const warnRoot = tmpRoot({ health: "WARN", updated_unix: nowUnix, findings: [{ key: "variants", level: "WARN", detail: "needs-diff backlog" }] });
const warn = selfAuditHealth(warnRoot);
assert.deepEqual(warn.blocking, [], "WARN findings are backlog, not a capability-destroying blocker");
assert.equal(warn.warn_count, 1);
assert.deepEqual(warn.warnings, [{ key: "variants", level: "WARN", detail: "needs-diff backlog" }]);
{
  const warnLines = selfAuditAlerts(metricsWith(warn));
  assert.equal(warnLines.length, 1, "self-audit WARNs must not be hidden from the pipeline alert stream");
  assert.match(warnLines[0], /^self-audit WARN \[variants\]: needs-diff backlog/);
  assert.equal(pipelineAlertFeedbackFingerprint(warnLines[0]), "self-audit:variants");
}

const actionableWarnRoot = tmpRoot({ health: "WARN", updated_unix: nowUnix, findings: [{ key: "apple-cve-miss-review", level: "WARN", detail: "required=5077 visible_groups=5" }] });
const actionableWarn = selfAuditHealth(actionableWarnRoot);
const actionableWarnLines = selfAuditAlerts(metricsWith(actionableWarn));
assert.equal(actionableWarnLines.length, 1, "critical-production WARNs must not be hidden from the pipeline alert stream");
assert.match(actionableWarnLines[0], /^self-audit WARN \[apple-cve-miss-review\]: required=5077/);
assert.equal(pipelineAlertFeedbackFingerprint(actionableWarnLines[0]), "self-audit:apple-cve-miss-review");

const staleSourceDirtyRoot = tmpRoot({
  health: "WARN",
  updated_unix: nowUnix,
  findings: [{
    key: "appleworm-mem",
    level: "WARN",
    detail: "doctor WARN: [WARN] runtime source dirty - 2 dirty/untracked row(s): M runner/status-digest.mjs; M runner/test-status-digest-package-status.mjs",
  }],
});
const staleSourceDirtyClean = selfAuditHealth(staleSourceDirtyRoot, { sourceClean: true });
assert.deepEqual(staleSourceDirtyClean.warnings, [], "resolved runtime-source dirty WARN must not stay in fresh pipeline alerts once git source is clean");
assert.deepEqual(selfAuditAlerts(metricsWith(staleSourceDirtyClean)), []);
const staleSourceDirtyStillDirty = selfAuditHealth(staleSourceDirtyRoot, { sourceClean: false });
assert.equal(staleSourceDirtyStillDirty.warnings.length, 1, "runtime-source dirty WARN must remain visible while source is still dirty");

const overflowRoot = tmpRoot({
  health: "CRIT",
  updated_unix: nowUnix,
  findings: [
    ...Array.from({ length: 7 }, (_, i) => ({ key: `crit-${i}`, level: "CRIT", detail: `blocking ${i}` })),
    ...Array.from({ length: 8 }, (_, i) => ({ key: `warn-${i}`, level: "WARN", detail: `warning ${i}` })),
  ],
});
const overflowLines = selfAuditAlerts(metricsWith(selfAuditHealth(overflowRoot)));
assert.ok(overflowLines.some((line) => /self-audit blocking overflow: 1 additional CRIT\/FAIL/.test(line)), "blocking overflow count must stay visible");
assert.ok(overflowLines.some((line) => /self-audit warning overflow: 2 additional WARN/.test(line)), "warning overflow count must stay visible");

// --- Opposite edge 3: unreadable summary reports the producer, never a verdict ------------------
const missingRoot = tmpRoot(null);
const missing = selfAuditHealth(missingRoot);
assert.equal(missing.available, false);
assert.equal(missing.health, "", "an unreadable summary must not claim any health level");
assert.deepEqual(missing.blocking, []);
const missingLines = selfAuditAlerts(metricsWith(missing));
assert.equal(missingLines.length, 1);
assert.match(missingLines[0], /^self-audit summary unavailable: /);
assert.equal(pipelineAlertFeedbackFingerprint(missingLines[0]), "self-audit:summary-producer");

for (const [label, timestampFields] of [
  ["missing", {}],
  ["null", { updated_unix: null }],
  ["zero", { updated_unix: 0 }],
  ["negative", { updated_unix: -1 }],
  ["nonnumeric", { updated_unix: "not-a-timestamp" }],
  ["boolean", { updated_unix: true }],
]) {
  test(`self-audit ${label} updated_unix reports unknown freshness`, () => {
    const root = tmpRoot({ health: "OK", findings: [], ...timestampFields });
    try {
      const health = selfAuditHealth(root);
      assert.equal(health.available, false, `${label} updated_unix must not establish summary freshness`);
      assert.notEqual(health.age_sec, 0, `${label} updated_unix must not manufacture a fresh age of zero`);
      const lines = selfAuditAlerts(metricsWith(health));
      assert.equal(lines.length, 1, `${label} updated_unix must produce one producer warning`);
      assert.match(lines[0], /^self-audit summary (?:unavailable|freshness unknown): /);
      assert.match(lines[0], /updated_unix|timestamp|freshness/i);
      assert.equal(pipelineAlertFeedbackFingerprint(lines[0]), "self-audit:summary-producer");
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
}

// --- Staleness is derived from the launchd cadence, and only when that cadence is observable ----
const staleRoot = tmpRoot({ health: "OK", updated_unix: nowUnix - (PLIST_INTERVAL_SEC * 4), findings: [] });
const stale = selfAuditHealth(staleRoot);
assert.equal(stale.stale, true, "four missed run intervals is stale");
assert.equal(stale.stale_after_sec, PLIST_INTERVAL_SEC * 3);
const staleLines = selfAuditAlerts(metricsWith(stale));
assert.equal(staleLines.length, 1);
assert.match(staleLines[0], /^self-audit summary stale: \d+m old, budget 75m; health verdict is unproven/);
assert.equal(pipelineAlertFeedbackFingerprint(staleLines[0]), "self-audit:summary-producer");

const noPlistRoot = tmpRoot({ health: "OK", updated_unix: nowUnix - (PLIST_INTERVAL_SEC * 40), findings: [] }, { intervalSec: 0 });
const noPlist = selfAuditHealth(noPlistRoot);
assert.equal(noPlist.stale, false, "without an observable job cadence no staleness claim may be made");
assert.deepEqual(selfAuditAlerts(metricsWith(noPlist)), []);

// --- A missing metric must not break callers ---------------------------------------------------
assert.deepEqual(selfAuditAlerts(metricsWith(undefined)), []);

for (const dir of [critRoot, failRoot, okRoot, warnRoot, actionableWarnRoot, staleSourceDirtyRoot, overflowRoot, missingRoot, staleRoot, noPlistRoot]) fs.rmSync(dir, { recursive: true, force: true });

console.log("ok - test-pipeline-metrics-self-audit-health");

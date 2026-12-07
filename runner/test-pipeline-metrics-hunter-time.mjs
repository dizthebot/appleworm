#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  hunterDigest,
  recentQueueService,
  operationalLogEvent,
  hunterThroughputFromLogLines,
  hunterThroughputFromModelCycleProgress,
  hunterTimeHealthFromLogLines,
  pipelineAlerts,
  renderPipelinePrompt,
} from "./pipeline-metrics.mjs";

for (const provider of ["claude", "codex", "k3", "mlx", "claude-api", "future-provider"]) {
  const providerRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-provider-telemetry-"));
  const lifecycle = `[${provider}] cycle 1 YIELD lead=diagnostic-fixture kind=conversion-pressure stage=error-repair`;
  const providerLines = ["[cycle] ===== hunt cycle 1 =====", lifecycle];
  try {
    fs.writeFileSync(path.join(providerRoot, "hunt.log"), providerLines.join("\n") + "\n");
    const providerThroughput = hunterThroughputFromLogLines(providerLines, { window_min: 5, cycles_window: 1, active: 0, run_total: 1 });
    assert.equal(providerThroughput.focused_lead_starts_window, 1, `${provider}: focused start must remain visible`);
    const providerService = recentQueueService(providerRoot, [{ target: "diagnostic-fixture", kind: "conversion-pressure" }]);
    assert.equal(providerService.by_kind["conversion-pressure"]?.count, 1, `${provider}: queue service must remain visible`);
    assert.equal(operationalLogEvent(lifecycle), null, `${provider}: successful lifecycle text is not an operational error`);
    assert.notEqual(operationalLogEvent(`[${provider}] API Error: 429`), null, `${provider}: real API errors remain visible`);
  } finally {
    fs.rmSync(providerRoot, { recursive: true, force: true });
  }
}

const digestRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunter-digest-"));
fs.writeFileSync(
  path.join(digestRoot, "hunt.log"),
  [
    "[runner up] run=new-run pid=123 adaptive pool (<=3 workers, codex-timeout/stall=120000/60000ms, artifacts=x)",
    "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / file-read/traversal) =====",
  ].join("\n") + "\n",
);
const missingDigest = hunterDigest(digestRoot);
assert.equal(missingDigest.latest_run_id, "new-run");
assert.equal(missingDigest.run_id, "");
assert.equal(missingDigest.digest_stale, true);
assert.doesNotMatch(
  pipelineAlerts(alertFixture({ ...missingDigest }, { digest_stale: true }, { digest_stale: true })).join("\n"),
  /hunter idle/,
);
const noRunnerRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunter-no-runner-"));
fs.writeFileSync(path.join(noRunnerRoot, "hunt.log"), "unrelated log line\n");
const noRunnerDigest = hunterDigest(noRunnerRoot);
assert.equal(noRunnerDigest.line, "");
assert.equal(noRunnerDigest.window_min, 0);
assert.doesNotMatch(
  pipelineAlerts(alertFixture(noRunnerDigest)).join("\n"),
  /hunter idle/,
  "missing digest is unknown telemetry, not a measured idle hunter",
);

const embeddedDigestRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunter-embedded-digest-"));
fs.writeFileSync(
  path.join(embeddedDigestRoot, "hunt.log"),
  [
    "[runner up] run=current-run pid=124 adaptive pool (<=3 workers, codex-timeout/stall=120000/60000ms, artifacts=x)",
    "[stderr] {\"metrics\":{\"hunter\":{\"line\":\"[digest 61m run=stale-run uptime=740m] 0 completed cycles, active=0, launched=167, providers=claude:capped/k3:cooldown/codex:auth-dead/mlx:ok\"}}}",
  ].join("\n") + "\n",
);
const embeddedDigest = hunterDigest(embeddedDigestRoot);
assert.equal(embeddedDigest.run_id, "", "quoted digest telemetry must not become the live hunter digest");
assert.equal(embeddedDigest.providers, "", "quoted provider state must not drive resource posture");
assert.equal(embeddedDigest.digest_stale, true, "current runner without a real digest remains explicitly stale");

fs.appendFileSync(
  path.join(embeddedDigestRoot, "hunt.log"),
  "[digest 2m run=current-run uptime=2m] 1 completed cycles, active=0, launched=1, providers=claude:capped/k3:cooldown/codex:ok/mlx:ok\n",
);
const realDigestAfterEmbedded = hunterDigest(embeddedDigestRoot);
assert.equal(realDigestAfterEmbedded.run_id, "current-run");
assert.equal(realDigestAfterEmbedded.providers, "providers=claude:capped/k3:cooldown/codex:ok/mlx:ok");
assert.equal(realDigestAfterEmbedded.digest_stale, false);

const hunter = {
  line: "[digest 10m run=abc uptime=20m] 4 completed cycles, active=1, launched=5, oldest-active=17m cycle=5/race-toctou/claude-sonnet-5, 2 killed cycles (1 timeout, 1 stall), providers=claude:capped/codex:ok",
  window_min: 10,
  cycles_window: 4,
  active: 1,
  run_total: 5,
  providers: "providers=claude:capped/codex:ok",
};

const logLines = [
"[runner up] run=abc pid=1 adaptive pool (<=3 workers, codex-timeout/stall=120000/60000ms, min-stall-runtime=1800000ms, artifacts=x)",
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / file-read/traversal) =====",
  "[cycle] ===== hunt cycle 2 (claude-sonnet-5 / race-toctou) =====",
  "[codex] cycle 2 YIELD lead=combined-vicinity:rapportd kind=combined-vicinity stage=primitive model=gpt-5.6-sol reasoning=low",
  "[cycle] ===== hunt cycle 3 (claude-sonnet-5 / spoofed-injection) =====",
  "[codex] cycle 3 ESCALATE lead=backupd-messageid2000-protected-read-conversion stage=primitive model=gpt-5.6-sol reasoning=low",
"[cycle 3 killed: SIGKILL after 120000ms timeout (runtime=120005ms idle=120000ms early=1 cpu=0.2s) — loop continues]",
  "[cycle] ===== hunt cycle 4 (claude-sonnet-5 / memory-corruption) =====",
  "[cycle 4 stalled: no child output for 60000ms; runtime=90000ms idle=60000ms reason=min-runtime; deferring kill]",
  "[cycle 4 stalled: no child output for 60000ms; runtime=1860000ms idle=60000ms — killing process group]",
  "[cycle 4 killed: SIGKILL after 60000ms stall (runtime=1860000ms idle=60000ms deferrals=1 cpu=0.3s) — loop continues]",
  "[cycle] ===== hunt cycle 5 (claude-sonnet-5 / sandbox-tcc) =====",
  "[codex] cycle 5 YIELD lead=research-intel-webcontent-sandbox kind=high-reward-lead stage=triage model=gpt-5.6-sol reasoning=low",
];

const throughput = hunterThroughputFromLogLines(logLines, hunter);
assert.equal(throughput.completed_cycles_per_hour, 24);
assert.equal(throughput.focused_lead_starts_per_hour, 18);
assert.equal(throughput.focused_lead_starts_window, 3);
assert.deepEqual(throughput.by_kind, {
  "combined-vicinity": 1,
  escalation: 1,
  "high-reward-lead": 1,
});
assert.equal(throughput.diagnostic_only, true);

const timeHealth = hunterTimeHealthFromLogLines(logLines, hunter);
assert.equal(timeHealth.killed_cycles_window, 2);
assert.equal(timeHealth.timeout_kills_window, 1);
assert.equal(timeHealth.stall_kills_window, 1);
assert.equal(timeHealth.oldest_active_min, 17);
assert.equal(timeHealth.codex_timeout_ms, 120000);
assert.equal(timeHealth.codex_stall_ms, 60000);
assert.equal(timeHealth.min_stall_runtime_ms, 1800000);
assert.equal(timeHealth.stall_deferrals_window, 1);
assert.equal(timeHealth.early_kills_window, 1);
assert.equal(timeHealth.early_stall_kills_window, 0);
assert.equal(timeHealth.recent_kills.at(-1).runtime_ms, 1860000);
assert.equal(timeHealth.recent_stalls[0].deferred, true);
assert.equal(timeHealth.recent_stalls[0].reason, "min-runtime");
assert.ok(timeHealth.threshold_warnings.includes("codex-timeout-under-45m"));
assert.ok(timeHealth.threshold_warnings.includes("codex-stall-under-15m"));
assert.ok(timeHealth.threshold_warnings.includes("codex-stall-below-min-runtime"));
assert.ok(timeHealth.threshold_warnings.includes("stall-kill-deferred-for-progress-or-min-runtime"));
assert.ok(timeHealth.threshold_warnings.includes("timing-kill-before-min-runtime"));
assert.ok(timeHealth.threshold_warnings.includes("high-kill-rate-review-time-budget"));
assert.match(timeHealth.quality_guardrail, /Do not shorten or lengthen timeouts mechanically/);

const prompt = renderPipelinePrompt({
  hunter,
  hunter_throughput: throughput,
  hunter_time_health: timeHealth,
  yield_queue: [],
  queue_metrics: { by_kind: {}, expected_artifacts: [] },
  queue_consistency: { open_nodes: 0, missing_evidence_count: 0, walled_open_count: 0, missing_evidence: [], walled_open: [] },
  escalations: [],
  submissions: { package_blockers: [], hardware_gated: [], dirs: 0, quarantine: 0 },
  variants: { statuses: {}, products: {}, macos_coverage: {}, evidence: {}, top: [], needs_diff_leads: [], diffed_leads: [], needs_diff_actionability: {}, running: [] },
  queue_service: { cycles_observed: 0, by_kind: {} },
  feedback: {},
  mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0, detail: "" },
  model_capability: {},
  history: {},
  research_intel: {},
  token_usage: {},
  log_telemetry: { counts: {} },
  conversion: { window: 0 },
  pipeline_trend: {},
  capability_opportunities: [],
  resource_posture: {},
  alerts: [],
});
assert.match(prompt, /Hunter timing diagnostics:/);
assert.match(prompt, /early=1 deferrals=1/);
assert.match(prompt, /codex_timeout_stall_min_ms=120000\/60000\/1800000/);
assert.match(prompt, /Diagnostic only: do not optimize speed over evidence quality/);

function alertFixture(hunterOverrides = {}, timingOverrides = {}, throughputOverrides = {}) {
  return {
    hunter: { cycles_window: 0, active: 0, window_min: 10, ...hunterOverrides },
    hunter_time_health: { threshold_warnings: [], ...timingOverrides },
    hunter_throughput: { ...throughputOverrides },
    variants: { statuses: {}, macos_coverage: {}, evidence: {}, needs_diff_actionability: {}, needs_diff_leads: [], diffed_leads: [], running: [] },
    queue_metrics: { by_kind: {} },
    yield_queue: [],
    queue_service: { cycles_observed: 0, by_kind: {} },
    submissions: { package_blockers: [], hardware_gated: [] },
    escalations: [],
    feedback: {},
    mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0 },
    model_capability: {},
    research_intel: { sources: 1 },
    history: {},
    log_telemetry: { counts: {} },
    conversion: { window: 0, positive_rate: 1 },
    capability_opportunities: [],
  };
}

assert.doesNotMatch(
  pipelineAlerts(alertFixture({ digest_stale: true }, { digest_stale: true }, { digest_stale: true })).join("\n"),
  /hunter idle/,
);
assert.match(
  pipelineAlerts(alertFixture()).join("\n"),
  /hunter idle: 0 cycles\/10m and no active child/,
);
assert.doesNotMatch(
  pipelineAlerts({ ...alertFixture(), local_disabled: true }).join("\n"),
  /hunter idle/,
);
assert.doesNotMatch(
  pipelineAlerts(alertFixture({ providers: "providers=venice:cooldown/claude:capped/k3:cooldown/codex:auth-dead/mlx:ok" })).join("\n"),
  /hunter idle/,
);
assert.match(
  pipelineAlerts(alertFixture({ providers: "providers=venice:cooldown/claude:capped/k3:cooldown/codex:ok/mlx:ok" })).join("\n"),
  /hunter idle: 0 cycles\/10m and no active child/,
);

{
 const staleHunter = {
 line: "[digest 6m run=old-run uptime=6m] 2 completed cycles, active=1, launched=3, oldest-active=2m cycle=3/race-toctou/claude-sonnet-5, providers=claude:capped/codex:ok",
 run_id: "old-run",
 latest_run_id: "20260712201730-new",
 digest_stale: true,
 stale_reason: "latest runner 20260712201730-new has no matching digest yet",
 window_min: 0,
 cycles_window: 0,
 active: 0,
    run_total: 0,
  };
 const restartedLog = [
 "[digest 6m run=old-run uptime=6m] 2 completed cycles, active=1, launched=3, providers=claude:capped/codex:ok",
 "[codex] cycle 2 ESCALATE lead=old-depth stage=primitive model=gpt-5.6-sol reasoning=low",
 "[runner up] run=20260712201730-new pid=99 adaptive pool (<=3 workers, codex-timeout/stall=7200000/2700000ms, artifacts=x)",
 "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / file-read/traversal) =====",
 "[codex] cycle 1 YIELD lead=research-intel-browser-webcontent-sandbox-escape-reward-lane kind=high-reward-lead stage=high-reward-lead starved=1 model=gpt-5.6-sol reasoning=low",
 "[cycle] ===== hunt cycle 2 (claude-sonnet-5 / race-toctou) =====",
 "[codex] cycle 2 YIELD lead=chain-upgrade:pcc-vre-service-lane kind=chain-upgrade stage=race-primitive starved=1 model=gpt-5.6-sol reasoning=low",
 ];
 const restartedNow = Date.parse("2026-07-12T20:27:30Z") / 1000;
 const restartedThroughput = hunterThroughputFromLogLines(restartedLog, staleHunter, { now_unix: restartedNow });
 assert.equal(restartedThroughput.digest_stale, true);
 assert.equal(restartedThroughput.run_id, "20260712201730-new");
 assert.equal(restartedThroughput.window_min, 10);
 assert.equal(restartedThroughput.window_source, "runner-start");
 assert.equal(restartedThroughput.completed_cycles_per_hour, 0);
 assert.equal(restartedThroughput.focused_lead_starts_window, 2);
 assert.equal(restartedThroughput.focused_lead_starts_per_hour, 12);
 assert.equal(restartedThroughput.yield_starts_window, 2);
 assert.equal(restartedThroughput.escalation_starts_window, 0);
  assert.deepEqual(restartedThroughput.by_kind, {
    "high-reward-lead": 1,
    "chain-upgrade": 1,
  });
 const restartedTime = hunterTimeHealthFromLogLines(restartedLog, staleHunter, { now_unix: restartedNow });
 assert.equal(restartedTime.digest_stale, true);
 assert.equal(restartedTime.run_id, "20260712201730-new");
 assert.equal(restartedTime.window_min, 10);
 assert.equal(restartedTime.window_source, "runner-start");
 assert.equal(restartedTime.codex_timeout_ms, 7200000);
  assert.equal(restartedTime.codex_stall_ms, 2700000);
  assert.equal(restartedTime.killed_cycles_window, 0);
}

{
  const busyNoFocusedWork = alertFixture(
    { window_min: 60, cycles_window: 14, active: 6, providers: "providers=claude:capped/k3:cooldown/codex:ok/mlx:not-ready" },
    { focused_lead_starts_window: 0, digest_stale: false },
    {},
  );
  busyNoFocusedWork.yield_queue = [{
    kind: "high-reward-lead",
    priority: 190,
    target: "kernel-current-build-boundary-conversion",
    next: "run SIP-on victim smoke",
  }];
  const busyAlerts = pipelineAlerts(busyNoFocusedWork).join("\n");
  assert.match(
    busyAlerts,
    /hunter unfocused: 14 completed cycle\(s\) but 0 focused yield\/escalation starts/,
    "busy hunter with actionable rows but no focused starts must alert instead of looking healthy",
  );
  assert.doesNotMatch(
    pipelineAlerts({ ...busyNoFocusedWork, yield_queue: [] }).join("\n"),
    /hunter unfocused/,
    "zero focused starts without actionable rows is not the same scheduler defect",
  );
}

{
  const proseOnlyQueueRow = alertFixture(
    { window_min: 60, cycles_window: 14, active: 6, providers: "providers=claude:capped/k3:cooldown/codex:ok/mlx:not-ready" },
    { focused_lead_starts_window: 0, digest_stale: false },
    {},
  );
  proseOnlyQueueRow.yield_queue = [{
    kind: "variant-triage",
    priority: 120,
    target: "needs-next-command",
    required_artifact: "runtime reachability artifact",
    why: "has triage prose but no executable next command",
  }];
  assert.doesNotMatch(
    pipelineAlerts(proseOnlyQueueRow).join("\n"),
    /hunter unfocused/,
    "prose-only rows without next_command or next are not runnable hunter work",
  );
}

{
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunter-unfocused-blocked-"));
  fs.mkdirSync(path.join(root, "work", "leads", "cooled-lead"), { recursive: true });
  fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(root, "work", "leads", "cooled-lead", "manifest.json"), JSON.stringify({
    status: "cooled-no-progress",
    last_outcome: "hold",
    consecutive_no_progress_holds: 3,
  }));
  fs.writeFileSync(path.join(root, "data", "learning", "feedback.jsonl"), JSON.stringify({
    unix: Math.floor(Date.now() / 1000),
    kind: "observation",
    lead: "repair-lead",
    outcome: "hold",
    failure_class: "invalid-command",
    next_action: "modify",
  }) + "\n");
  const blockedRowsOnly = alertFixture(
    { window_min: 60, cycles_window: 14, active: 6, providers: "providers=claude:capped/k3:cooldown/codex:ok/mlx:not-ready" },
    { focused_lead_starts_window: 0, digest_stale: false },
    {},
  );
  blockedRowsOnly.yield_queue = [
    { kind: "high-reward-lead", priority: 190, target: "cooled-lead", next: "retry exact-build replay" },
    { kind: "variant-diff", priority: 180, target: "repair-lead", next: "rerun broken command" },
  ];
  assert.doesNotMatch(
    pipelineAlerts(blockedRowsOnly, { root }).join("\n"),
    /hunter unfocused/,
    "locally held and feedback-repair rows must not masquerade as actionable hunt work",
  );
}

{
  const progressRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunter-progress-"));
  fs.mkdirSync(path.join(progressRoot, "data", "learning"), { recursive: true });
  const runID = "run-progress";
  const nowUnix = Math.floor(Date.now() / 1000);
  fs.writeFileSync(path.join(progressRoot, "data", "learning", "model_cycle_progress.jsonl"), [
    { unix: nowUnix - 120, run_id: runID, mode: "yield-escalation", queue_kind: "cve-miss-review", lead_key: "apple-cve-x", had_progress: true, provider_no_work: false, killed: false },
    { unix: nowUnix - 60, run_id: runID, mode: "yield-escalation", queue_kind: "capability-opportunity", lead_key: "capability-opportunity:critical-output-stale", had_progress: true, provider_no_work: false, killed: false },
    { unix: nowUnix - 40, run_id: runID, mode: "breadth", queue_kind: "high-reward-lead", lead_key: "breadth-lead", had_progress: true, provider_no_work: false, killed: false },
    { unix: nowUnix - 30, run_id: "old-run", mode: "yield-escalation", queue_kind: "variant-triage", lead_key: "old-lead", had_progress: true, provider_no_work: false, killed: false },
  ].map((row) => JSON.stringify(row)).join("\n") + "\n");
  const progress = hunterThroughputFromModelCycleProgress(progressRoot, { run_id: runID, latest_run_id: runID, window_min: 7 }, { now_unix: nowUnix });
  assert.equal(progress.services.length, 2, "current-run yield/escalation progress rows count as focused service");
  assert.deepEqual(progress.by_kind, { "cve-miss-review": 1, "capability-opportunity": 1 });
}

{
  // Direct-yield executors are focused queue service; breadth cycles are not.
  const directLines = [
    "[runner up] run=dy pid=1 adaptive pool (<=3 workers, codex-timeout/stall=120000/60000ms, artifacts=x)",
    "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / tcc/sandbox-data) =====",
    '[direct-yield] start cycle=1 lead_json="apple-cve-x" lead=apple-cve-x kind=variant-diff execute_kind=apple-cve-variant-diff timeout_ms=3300000',
    '[direct-yield] completed cycle=1 lead_json="apple-cve-x" lead=apple-cve-x kind=variant-diff outcome=hold',
    "[cycle] ===== hunt cycle 2 (claude-sonnet-5 / privileged-sink) =====",
    "[prompt] cycle=2 backend=claude model=claude-sonnet-5 mode=breadth focus=privileged-sink reasoning=brief chars=52000 est_tokens=13000",
    "[cycle] ===== hunt cycle 3 (claude-sonnet-5 / auth-bypass) =====",
    "[k3] cycle 3 YIELD lead=meta-completeness kind=conversion-pressure stage=convert model=k3 reasoning=low",
  ];
  const t = hunterThroughputFromLogLines(directLines, { window_min: 60, cycles_window: 3, active: 0, run_total: 3, latest_run_id: "dy" });
  assert.equal(t.focused_lead_starts_window, 2, "direct-yield start and k3 YIELD count; completed line and breadth cycle do not");
  assert.deepEqual(t.by_kind, { "variant-diff": 1, "conversion-pressure": 1 });
}

console.log("ok - test-pipeline-metrics-hunter-time");

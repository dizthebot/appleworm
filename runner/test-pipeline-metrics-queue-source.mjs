#!/usr/bin/env node
// Regression: a yield-plan producer that times out must not be reported as an
// EMPTY QUEUE. Observed 2026-08-21 in data/learning/pipeline_history.jsonl:
// 141/1895 snapshots collapsed from ~310 rows to 8-24 locally injected rows
// (capability-opportunity / hardware-synthesis / package-upgrade only) and each
// fired the queue-composition alerts "variant actionable unmapped not queued",
// "Apple CVE miss-review required ... but yield queue has no cve-miss-review",
// and "variant diffed artifacts awaiting triage ... but yield queue has no
// variant-triage" — absence claims about a queue the collector never observed,
// waking the agentic overseer on a coverage problem that did not exist.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { parseYieldQueueOutput, pipelineAlerts, producerFailureLabel, queueShapeAlerts, queueStarvationAlerts, yieldQueueProducerDeadlineMs } from "./pipeline-metrics.mjs";

// The collector must leave time for the Go command to finish processing a
// partial queue after its producer deadline, while preserving tighter limits.
assert.equal(yieldQueueProducerDeadlineMs(120000), 90000);
assert.equal(yieldQueueProducerDeadlineMs(120000, 30000), 30000);
assert.equal(yieldQueueProducerDeadlineMs(120000, 120000), 90000);
assert.equal(yieldQueueProducerDeadlineMs(20000), 15000);
const rawStart = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8").indexOf("function yieldQueueRaw(");
const rawSource = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8");
const rawEnd = rawSource.indexOf("\nfunction yieldQueueSource(", rawStart);
assert.ok(rawStart >= 0 && rawEnd > rawStart);
for (const [requested, expected] of [[undefined, "90000"], ["30000", "30000"], ["120000", "90000"]]) {
  let seen;
  const run = vm.runInNewContext(`(${rawSource.slice(rawStart, rawEnd)})`, {
    process: { env: { APPLEWORM_YIELD_NEXT_DEADLINE_MS: requested } },
    PIPELINE_YIELD_QUEUE_N: 20,
    yieldQueueProducerDeadlineMs,
    mem: (_root, _bin, _args, opts) => { seen = opts; return "[]"; },
  });
  assert.equal(run("fixture", "fixture-mem", 120000).raw, "[]");
  assert.equal(seen.timeout, 120000);
  assert.equal(seen.env.APPLEWORM_YIELD_NEXT_DEADLINE_MS, expected);
}

// The full queue producer reads proof-quality history and can legitimately take
// more than 60s under the VM-heavy posture. The first deadline must cover the
// measured healthy path; unavailable output must remain an explicit producer failure.
const pipelineMetricsSource = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8");
const queueSourceStart = pipelineMetricsSource.indexOf("function yieldQueueSource(");
const queueSourceEnd = pipelineMetricsSource.indexOf("\nfunction yieldQueue(", queueSourceStart);
assert.ok(queueSourceStart >= 0 && queueSourceEnd > queueSourceStart);
for (const scenario of [
  { raw: "[]", failure: "", available: true },
  { raw: '[{"kind":"varia', failure: "producer exceeded 120000ms deadline", available: false },
  { raw: "missing binary", failure: "producer binary missing", available: false },
]) {
  let attempts = 0;
  const collectQueue = vm.runInNewContext(`(${pipelineMetricsSource.slice(queueSourceStart, queueSourceEnd)})`, {
    PIPELINE_YIELD_QUEUE_TIMEOUT_MS: 120000,
    yieldQueueRaw: () => {
      attempts++;
      return { raw: scenario.raw, failure: scenario.failure };
    },
    parseYieldQueueOutput,
    yieldQueueRows: (rows) => rows,
  });
  const result = collectQueue("fixture", "fixture-mem");
  assert.equal(attempts, 1, "unchanged producer input must not be retried after unavailable output");
  assert.equal(result.available, scenario.available);
  if (scenario.failure) assert.ok(result.reason.includes(scenario.failure));
}
const queueHardCap = pipelineMetricsSource.match(/PIPELINE_YIELD_QUEUE_HARD_CAP\s*=\s*(\d+);/);
assert.ok(queueHardCap, "queue-source test must find the yield producer hard cap");
assert.ok(Number(queueHardCap[1]) <= 20, "pipeline metrics must not spawn yield-plan fetches above the hunter contract cap");
assert.match(
  pipelineMetricsSource,
  /:\s*PIPELINE_YIELD_QUEUE_HARD_CAP;\n\}\)\(\);/,
  "default yield producer row bound must use the hard cap",
);
assert.match(
  pipelineMetricsSource,
  /Math\.min\(Math\.floor\(n\),\s*PIPELINE_YIELD_QUEUE_HARD_CAP\)/,
  "env-provided yield producer row bounds must be clamped to the same cap",
);
const timeoutDefault = pipelineMetricsSource.match(/PIPELINE_YIELD_QUEUE_TIMEOUT_MS[\s\S]*?:\s*(\d+)\s*;\n\}\)\(\);/);
assert.ok(timeoutDefault, "queue-source test must find the default yield producer deadline");
assert.ok(Number(timeoutDefault[1]) >= 120000, "yield producer base deadline must cover the measured >60s healthy runtime");

// The structured Apple-CVE admission producer scans the same large ledgers as
// yield-plan. Under collector contention it can exceed 120s even though the
// standalone command is healthy. If it times out, queue_admission becomes null
// and fail-open alerting falsely reports fully parked rows as starved.
const admissionTimeoutDefault = pipelineMetricsSource.match(/PIPELINE_QUEUE_ADMISSION_TIMEOUT_MS[\s\S]*?:\s*(\d+)\s*;\n\}\)\(\);/);
assert.ok(admissionTimeoutDefault, "queue-source test must find the Apple-CVE queue-admission default deadline");
assert.ok(Number(admissionTimeoutDefault[1]) >= 180000, "queue-admission deadline must cover the contended healthy producer path");
assert.match(
  pipelineMetricsSource,
  /\["apple-cves", "queue-admission", "-json"\], \{ timeout: PIPELINE_QUEUE_ADMISSION_TIMEOUT_MS \}/,
  "Apple-CVE queue-admission producer must use the bounded admission timeout constant",
);

// ---------------------------------------------------------------- producer parse
const good = parseYieldQueueOutput('[{"kind":"cve-miss-review"}]');
assert.equal(good.available, true, "a parsable row array is an observed queue");
assert.equal(good.rows.length, 1);

// Opposite edge: a VALID empty queue is observed, not degraded. Real absence
// alerts must keep firing for it.
const emptyButParsed = parseYieldQueueOutput("[]");
assert.equal(emptyButParsed.available, true, "a valid empty array is an observed, genuinely empty queue");
assert.equal(emptyButParsed.rows.length, 0);

// Failure repro: killed-on-timeout stdout is truncated JSON, not an empty queue.
const truncated = parseYieldQueueOutput('[{"kind":"cve-miss-review"},{"kind":"varia');
assert.equal(truncated.available, false, "truncated producer stdout must not read as an empty queue");
assert.match(truncated.reason, /no parsable row array/);

for (const raw of ["", "   ", "Command failed: bin/appleworm-mem yield-plan next", "{\"error\":\"boom\"}", null, undefined]) {
  const parsed = parseYieldQueueOutput(raw);
  assert.equal(parsed.available, false, `non-array producer output must be unavailable: ${JSON.stringify(raw)}`);
  assert.deepEqual(parsed.rows, []);
  assert.ok(parsed.reason, "unavailable source must carry a structured reason");
}

// ---------------------------------------------------------------- alert gating
function baseMetrics(overrides = {}) {
  return {
    variants: {
      statuses: {},
      macos_coverage: {},
      evidence: {},
      unclassified_taxonomy: {},
      unmapped_actionability: { actionable: 32 },
      needs_diff_actionability: { queue_ready_mapped: 4 },
      miss_review_required: 3516,
      needs_diff_leads: [],
      diffed_leads: [{ lead: "apple-cve-cve-2025-24228-macos-13-7-5-smb" }],
      running: [],
    },
    queue_consistency: {},
    queue_service: { cycles_observed: 0, by_kind: {} },
    capability_gates: { blocked: [] },
    submissions: { package_blockers: [], hardware_gated: [] },
    escalations: [],
    feedback: {},
    hunter: { cycles_window: 1, active: 1, window_min: 10 },
    hunter_time_health: {},
    mlx: {},
    model_capability: {},
    research_intel: { sources: 1 },
    history: {},
    log_telemetry: { counts: {} },
    capability_opportunities: [],
    conversion: { window: 0, positive_rate: 0 },
    recent_moved_items: { symptoms: [] },
    yield_queue: [],
    ...overrides,
  };
}

const compositionAlerts = [
  "variant actionable unmapped not queued",
  "but yield queue has no cve-miss-review",
  "variant high-value mapped needs-diff not queued",
  "but yield queue has no variant-triage",
];

// RED before the fix: the degraded snapshot (producer unavailable, only injected
// rows present) fired every composition alert.
const degraded = pipelineAlerts(baseMetrics({
  queue_metrics: {
    by_kind: { "hardware-synthesis": 8, "capability-opportunity": 1 },
    source_by_kind: {},
    source_available: false,
    source_unavailable_reason: "yield-plan next -json returned no parsable row array: Command failed",
    package_blocker_reasons: {},
  },
  yield_queue: [{ kind: "hardware-synthesis" }, { kind: "capability-opportunity" }],
}));
for (const phantom of compositionAlerts) {
  assert.equal(
    degraded.some((line) => line.includes(phantom)),
    false,
    `unobserved queue must not assert composition absence: ${phantom}`,
  );
}
assert.ok(
  degraded.some((line) => line.startsWith("yield-plan queue source unavailable:")),
  "producer failure must be reported explicitly instead of silently",
);

// Opposite edge 1: the queue WAS observed and genuinely lacks those kinds — every
// real absence alert must still fire, and the producer alert must not.
const observedMissingKinds = pipelineAlerts(baseMetrics({
  queue_metrics: {
    by_kind: { "high-reward-lead": 250 },
    source_by_kind: { "high-reward-lead": 250 },
    source_available: true,
    source_unavailable_reason: "",
    package_blocker_reasons: {},
  },
  yield_queue: [{ kind: "high-reward-lead" }],
}));
for (const real of compositionAlerts) {
  assert.ok(
    observedMissingKinds.some((line) => line.includes(real)),
    `observed queue missing a producer kind must still alert: ${real}`,
  );
}
assert.equal(
  observedMissingKinds.some((line) => line.startsWith("yield-plan queue source unavailable:")),
  false,
  "an observed queue must not report a producer failure",
);

// Opposite edge 2: legacy snapshots have no source_available field at all. They
// must keep the pre-change behaviour (observed queue) so the gate cannot silence
// real alerts on older metrics payloads.
const legacyShape = pipelineAlerts(baseMetrics({
  queue_metrics: { by_kind: { "high-reward-lead": 250 }, source_by_kind: { "high-reward-lead": 250 }, package_blocker_reasons: {} },
  yield_queue: [{ kind: "high-reward-lead" }],
}));
for (const real of compositionAlerts) {
  assert.ok(legacyShape.some((line) => line.includes(real)), `legacy metrics shape must retain alert: ${real}`);
}

// Opposite edge 3: observed queue that DOES carry the kinds — no alert either way.
const healthy = pipelineAlerts(baseMetrics({
  queue_metrics: {
    by_kind: { "variant-map": 8, "cve-miss-review": 8, "variant-diff": 6, "variant-triage": 4 },
    source_by_kind: { "variant-map": 8, "cve-miss-review": 8, "variant-diff": 6, "variant-triage": 4 },
    source_available: true,
    source_unavailable_reason: "",
    package_blocker_reasons: {},
  },
  yield_queue: [{ kind: "variant-map" }, { kind: "cve-miss-review" }, { kind: "variant-diff" }, { kind: "variant-triage" }],
}));
for (const real of compositionAlerts) {
  assert.equal(healthy.some((line) => line.includes(real)), false, `covered queue must stay quiet: ${real}`);
}
assert.equal(healthy.some((line) => line.startsWith("yield-plan queue source unavailable:")), false);

// A bounded queue fetch can miss a lane that the authoritative admission
// snapshot saw. Preserve that positive production evidence across the window.
const admittedMissReview = pipelineAlerts(baseMetrics({
  variants: { ...baseMetrics().variants, queue_admission: { stages: { "cve-miss-review": { ready: 3865, queued: 1 } } } },
  queue_metrics: { source_available: true, source_by_kind: {}, by_kind: {}, package_blocker_reasons: {} },
}));
assert.equal(admittedMissReview.some((line) => line.includes("but yield queue has no cve-miss-review")), false);
const unqueuedMissReview = pipelineAlerts(baseMetrics({
  variants: { ...baseMetrics().variants, queue_admission: { stages: { "cve-miss-review": { ready: 3865, queued: 0 } } } },
  queue_metrics: { source_available: true, source_by_kind: {}, by_kind: {}, package_blocker_reasons: {} },
}));
assert.ok(unqueuedMissReview.some((line) => line.includes("but yield queue has no cve-miss-review")));

// ------------------------------------------------- ordering/starvation gating
// Second half of the same defect class, observed 2026-08-29 in
// data/learning/pipeline_latest.json: the composition-absence alerts were gated on
// source_available, but the ORDERING alerts were not. With the producer dead the
// snapshot still emitted `queue starvation: package-upgrade target="..." queued #8
// behind capability-opportunity/hardware-synthesis; no service in 8 observed
// cycles` — a position and a "nothing else ran" premise computed from the handful
// of locally injected rows, never from the ~300-row queue the producer owns.
const injectedOnlyQueue = [
  { kind: "capability-opportunity", target: "capability-opportunity:heavy-job-coexistence-profile" },
  { kind: "hardware-synthesis", target: "hardware-synthesis:companion" },
  { kind: "package-upgrade", target: "/submissions/1787983357-smbfs-xsym", status: "draft" },
];
const starvedService = { cycles_observed: 9, by_kind: {}, by_target: {} };
const dominatedQueue = [
  { kind: "stale-stage" },
  { kind: "stale-stage" },
  { kind: "stale-stage" },
  { kind: "chain-upgrade", why: "convert held primitive" },
];

// RED before the fix: ordering claims from an unobserved queue.
const unobservedStarvation = queueStarvationAlerts({
  yield_queue: injectedOnlyQueue,
  queue_service: starvedService,
  queue_metrics: { source_available: false, source_unavailable_reason: "producer timed out" },
}, { threshold_cycles: 5 });
assert.deepEqual(unobservedStarvation, [], "unobserved queue must not assert starvation or queue positions");

const unobservedShape = queueShapeAlerts({
  yield_queue: dominatedQueue,
  queue_service: starvedService,
  queue_metrics: { source_available: false, source_unavailable_reason: "producer timed out" },
}, { threshold_cycles: 5 });
assert.deepEqual(unobservedShape, [], "unobserved queue must not assert stale-stage dominance");

// Opposite edge 1: identical rows with an OBSERVED source must still alert, so the
// gate cannot hide a real starvation or a real stale-stage barrier.
const observedStarvation = queueStarvationAlerts({
  yield_queue: injectedOnlyQueue,
  queue_service: starvedService,
  queue_metrics: { source_available: true, source_unavailable_reason: "" },
}, { threshold_cycles: 5 });
assert.ok(
  observedStarvation.some((line) => line.startsWith("queue starvation: package-upgrade")),
  "observed queue must still report a starved package-upgrade row",
);

const observedShape = queueShapeAlerts({
  yield_queue: dominatedQueue,
  queue_service: starvedService,
  queue_metrics: { source_available: true },
}, { threshold_cycles: 5 });
assert.ok(
  observedShape.some((line) => line.startsWith("queue stale-stage dominance:")),
  "observed queue must still report stale-stage dominance",
);

// Opposite edge 2: legacy snapshots without the field keep pre-change behaviour.
const legacyStarvation = queueStarvationAlerts({
  yield_queue: injectedOnlyQueue,
  queue_service: starvedService,
}, { threshold_cycles: 5 });
assert.ok(
  legacyStarvation.some((line) => line.startsWith("queue starvation: package-upgrade")),
  "legacy metrics shape without source_available must retain starvation alerts",
);

// End-to-end through pipelineAlerts: the degraded snapshot reports the producer
// failure and NOTHING that claims a queue position.
const degradedOrdering = pipelineAlerts(baseMetrics({
  queue_metrics: {
    by_kind: { "hardware-synthesis": 1, "capability-opportunity": 1, "package-upgrade": 1 },
    source_by_kind: {},
    source_available: false,
    source_unavailable_reason: "yield-plan next -json returned no parsable row array: producer apple-cves took 49.67s",
    package_blocker_reasons: {},
  },
  queue_service: starvedService,
  yield_queue: injectedOnlyQueue,
}));
assert.equal(
  degradedOrdering.some((line) => line.startsWith("queue starvation:") || line.startsWith("queue stale-stage dominance:") || line.startsWith("queue valuable work behind stale-stage:")),
  false,
  "degraded snapshot must emit no queue-ordering alert",
);
assert.ok(
  degradedOrdering.some((line) => line.startsWith("yield-plan queue source unavailable:")),
  "degraded snapshot must still name the producer failure",
);

// Opposite edge 3 (must-still-fire): same rows, observed source, alert survives the
// full pipelineAlerts path.
const observedOrdering = pipelineAlerts(baseMetrics({
  queue_metrics: {
    by_kind: { "hardware-synthesis": 1, "capability-opportunity": 1, "package-upgrade": 1 },
    source_by_kind: { "hardware-synthesis": 1, "capability-opportunity": 1, "package-upgrade": 1 },
    source_available: true,
    source_unavailable_reason: "",
    package_blocker_reasons: {},
  },
  queue_service: starvedService,
  yield_queue: injectedOnlyQueue,
}));
assert.ok(
  observedOrdering.some((line) => line.startsWith("queue starvation:")),
  "observed snapshot must still surface queue starvation through pipelineAlerts",
);

// --------------------------------------------------- typed producer failure class
// A deadline kill and a crashed/missing producer need DIFFERENT repairs (shed load
// vs fix the command). execFileSync collapses both into a string, so the snapshot
// labelled the 2026-08-29 deadline kill "no parsable row array: [yield-plan next]
// producer apple-cves took 49.67s ..." — parser wording for a contention failure.
const timeoutErr = Object.assign(new Error("spawnSync ETIMEDOUT"), { killed: true, signal: "SIGTERM", status: null });
assert.match(producerFailureLabel(timeoutErr, 240000), /^producer exceeded the 240000ms deadline \(SIGTERM\)$/);
assert.match(producerFailureLabel(Object.assign(new Error("x"), { code: "ETIMEDOUT" }), 120000), /exceeded the 120000ms deadline/);

// Opposite edge: a producer that ran and FAILED must not be labelled a deadline.
assert.equal(producerFailureLabel(Object.assign(new Error("boom"), { status: 2 }), 240000), "producer exited 2");
assert.equal(producerFailureLabel(Object.assign(new Error("nope"), { code: "ENOENT" }), 240000), "producer binary missing");
assert.equal(producerFailureLabel(Object.assign(new Error("other"), { status: 0 }), 240000), "producer failed");
// Opposite edge: no error at all is not a failure label.
assert.equal(producerFailureLabel(null, 240000), "");
assert.equal(producerFailureLabel(undefined), "");

// The collector must prepend that label to the unavailable reason rather than
// reporting the parse symptom alone.
assert.match(
  pipelineMetricsSource,
  /if \(!source\.available && attempt\.failure\) \{[\s\S]*?reason: `\$\{attempt\.failure\}; \$\{source\.reason\}`/,
  "unavailable queue reason must carry the typed producer failure class",
);

console.log("pipeline-metrics queue-source availability tests passed");

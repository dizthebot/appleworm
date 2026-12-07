#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pipelineAlertFeedbackFingerprint, recentQueueService, queueShapeAlerts, queueStarvationAlerts } from "./pipeline-metrics.mjs";
import { capabilityOpportunityQueueRows } from "./pipeline-metrics.mjs";
import { STARVATION_DERIVED_CAPABILITY_KIND, queueRowIsStarvationDerived } from "./adaptive-control.mjs";

const pipelineSource = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8");
assert.match(pipelineSource, /producer-materialization-required/, "pipeline starvation status routing must keep producer-materialization-required deferred");

const starved = queueStarvationAlerts({
  yield_queue: [
    {
      kind: "package-blocker",
      why: "yield: do not package; use only as chain component",
      required_artifact: "tier-changing protected bytes",
    },
    {
      kind: "variant-triage",
      why: "diffed kernel artifact needs investigation",
      required_artifact: "triage diffed kernel CVE",
    },
    {
      kind: "chain-upgrade",
      why: "convert held primitive",
      required_artifact: "distinct-victim artifact",
    },
  ],
  queue_service: {
    cycles_observed: 9,
    by_kind: {
      "package-blocker": { count: 2, last_cycle: 8, cycles_since: 1 },
    },
  },
}, { threshold_cycles: 5 });

assert.equal(starved.length, 2);
assert.match(starved[0], /queue starvation: variant-triage queued #2 behind chain-only package work; no service in 9 observed cycles/);
assert.match(starved[1], /queue starvation: chain-upgrade queued #3 behind package-blocker\/variant-triage; no service in 9 observed cycles/);

const recentService = queueStarvationAlerts({
  yield_queue: [
    { kind: "variant-triage", why: "diffed kernel artifact needs investigation" },
  ],
  queue_service: {
    cycles_observed: 9,
    by_kind: {
      "variant-triage": { count: 1, last_cycle: 7, cycles_since: 2 },
    },
  },
}, { threshold_cycles: 5 });
assert.deepEqual(recentService, []);

const deepQueue = Array.from({ length: 49 }, (_, i) => ({
  kind: i === 48 ? "cve-miss-review" : "variant-diff",
  target: `queued-${i + 1}`,
}));
const deepService = { cycles_observed: 6, by_kind: {} };
assert.equal(queueStarvationAlerts({ yield_queue: deepQueue, queue_service: deepService }, { threshold_cycles: 5 })
  .some((line) => line.includes("cve-miss-review")), false,
"rank 49 cannot be starved after only six observed cycles");
assert.equal(queueStarvationAlerts({ yield_queue: deepQueue, queue_service: { ...deepService, cycles_observed: 49 } }, { threshold_cycles: 5 })
  .some((line) => line.includes("cve-miss-review")), true,
"a deep row that remains unserved for its reachable window must still alert");

const terminalPackageStates = queueStarvationAlerts({
  yield_queue: [
    { kind: "package-repair", target: "held-package", status: "hold" },
    { kind: "package-upgrade", target: "actionable-draft", status: "draft" },
  ],
  queue_service: { cycles_observed: 9, by_target: {} },
}, { threshold_cycles: 5 });
assert.equal(terminalPackageStates.length, 1, "typed hold package rows must not generate starvation alerts");
assert.match(terminalPackageStates[0], /actionable-draft/, "an actionable draft package must remain visible");

const canonicalTerminalPackageStates = queueStarvationAlerts({
  yield_queue: [
    { kind: "package-upgrade", target: "ready-package", status: "submit-ready" },
    { kind: "chain-upgrade", target: "closed-duplicate", status: "duplicate-submitted" },
    { kind: "package-upgrade", target: "actionable-draft-after-ready", status: "draft" },
  ],
  queue_service: { cycles_observed: 9, by_target: {} },
}, { threshold_cycles: 5 });
assert.equal(canonicalTerminalPackageStates.length, 1, "canonical submit-ready/duplicate terminal aliases must not generate starvation alerts or suppress live rows");
assert.match(canonicalTerminalPackageStates[0], /actionable-draft-after-ready/, "terminal aliases ahead of a draft package must not consume the package-upgrade starvation slot");

{
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-starvation-blocked-"));
  fs.mkdirSync(path.join(root, "work", "leads", "cooled-starve"), { recursive: true });
  fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
  fs.writeFileSync(path.join(root, "work", "leads", "cooled-starve", "manifest.json"), JSON.stringify({
    status: "cooled-no-progress",
    last_outcome: "hold",
    consecutive_no_progress_holds: 3,
  }));
  fs.writeFileSync(path.join(root, "data", "learning", "feedback.jsonl"), JSON.stringify({
    unix: Math.floor(Date.now() / 1000),
    kind: "observation",
    lead: "feedback-starve",
    outcome: "hold",
    failure_class: "invalid-command",
    next_action: "modify",
  }) + "\n");
  const blockedStarvation = queueStarvationAlerts({
    yield_queue: [
      { kind: "variant-diff", target: "cooled-starve", next: "retry exact-build replay" },
      { kind: "variant-triage", target: "feedback-starve", next: "rerun broken command" },
    ],
    queue_service: { cycles_observed: 9, by_target: {}, by_kind: {} },
  }, { root, threshold_cycles: 5 });
  assert.deepEqual(blockedStarvation, [], "locally held and feedback-repair rows must not raise starvation or park-churn alerts");
}

const submitReadyTargetFlagUpgradeStarvation = queueStarvationAlerts({
  yield_queue: [
    {
      kind: "target-flag-upgrade",
      target: "submit-ready-needs-flag",
      status: "submit-ready",
      owner: "autonomous",
      blocker_class: "target-flag",
      required_artifact: "real Target Flag capture",
    },
    {
      kind: "impact-upgrade",
      target: "submit-ready-needs-impact",
      status: "submission-ready",
      required_artifact: "protected bytes or protected-state mutation",
    },
  ],
  queue_service: { cycles_observed: 9, by_target: {} },
}, { threshold_cycles: 5 });
assert.equal(submitReadyTargetFlagUpgradeStarvation.length, 2, "submit-ready conversion repair rows are active repair work, not terminal handoff noise");
assert.match(submitReadyTargetFlagUpgradeStarvation[0], /submit-ready-needs-flag/);
assert.match(submitReadyTargetFlagUpgradeStarvation[1], /submit-ready-needs-impact/);

const holdConversionUpgradeStarvation = queueStarvationAlerts({
  yield_queue: [
    {
      kind: "target-flag-upgrade",
      target: "hold-needs-flag",
      status: "hold",
      required_artifact: "real Target Flag capture",
    },
    {
      kind: "impact-upgrade",
      target: "hold-needs-impact",
      status: "hold",
      required_artifact: "protected bytes or protected-state mutation",
    },
  ],
  queue_service: { cycles_observed: 9, by_target: {} },
}, { threshold_cycles: 5 });
assert.equal(holdConversionUpgradeStarvation.length, 2, "hold conversion repair rows are active repair work, not quiet package holds");
assert.match(holdConversionUpgradeStarvation[0], /hold-needs-flag/);
assert.match(holdConversionUpgradeStarvation[1], /hold-needs-impact/);

const producerMaterializationDeferred = queueStarvationAlerts({
  yield_queue: [
    { kind: "high-reward-lead", target: "producer-gated-lead", status: "producer-materialization-required" },
    { kind: "high-reward-lead", target: "verification-gated-lead", status: "verification-lab-blocked" },
  ],
  queue_service: { cycles_observed: 12, by_target: {} },
}, { threshold_cycles: 5 });
assert.equal(producerMaterializationDeferred.length, 0, "producer-materialization and verification-lab blockers must stay deferred in starvation alerts");

const capabilityTargetServicedByKind = queueStarvationAlerts({
  yield_queue: [
    { kind: "capability-opportunity", target: "capability-opportunity:artifact-to-impact-upgrade" },
    { kind: "capability-opportunity", target: "capability-opportunity:starved-lane:high-reward-lead:browser-webcontent" },
  ],
  queue_service: {
    cycles_observed: 9,
    by_kind: { "capability-opportunity": { count: 1, last_cycle: 8, cycles_since: 1 } },
    by_target: {
      "capability-opportunity:artifact-to-impact-upgrade": { kind: "capability-opportunity", count: 1, last_cycle: 8, cycles_since: 1 },
    },
  },
}, { threshold_cycles: 5 });
assert.deepEqual(capabilityTargetServicedByKind, []);

const deepStaleBehindHighValue = queueStarvationAlerts({
 yield_queue: [
 { kind: "combined-vicinity", target: "combined-vicinity:rapportd:rti" },
 { kind: "high-reward-lead", target: "browser-webcontent-sandbox" },
 { kind: "chain-upgrade", target: "chain-upgrade:local-vre" },
 { kind: "combined-vicinity", target: "combined-vicinity:webkit" },
 { kind: "hardware-synthesis", target: "hardware-synthesis:usb-device" },
 { kind: "capability-opportunity", target: "capability-opportunity:starved-lane-combination-test" },
 { kind: "chain-upgrade", target: "chain-upgrade:cups" },
 { kind: "hardware-synthesis", target: "hardware-synthesis:bluetooth" },
 { kind: "capability-opportunity", target: "capability-opportunity:mlx-pressure" },
 { kind: "chain-upgrade", target: "chain-upgrade:apache" },
 { kind: "stale-stage", target: "audioformat-caf-channelmap:privileged-consumer-conversion-lane-quicktime-default-consumer" },
 ],
 queue_service: {
 cycles_observed: 16,
 by_kind: {
 "combined-vicinity": { count: 3, last_cycle: 15, cycles_since: 1 },
 "high-reward-lead": { count: 1, last_cycle: 13, cycles_since: 3 },
 "chain-upgrade": { count: 2, last_cycle: 14, cycles_since: 2 },
 "hardware-synthesis": { count: 2, last_cycle: 15, cycles_since: 1 },
 "capability-opportunity": { count: 1, last_cycle: 16, cycles_since: 0 },
 "stale-stage": { count: 1, last_cycle: 4, cycles_since: 12 },
 },
 },
}, { threshold_cycles: 5 });
assert.equal(deepStaleBehindHighValue.some((a) => a.includes("stale-stage")), false);

const trulyStarvedDeepStale = queueStarvationAlerts({
 yield_queue: [
 ...Array.from({ length: 10 }, (_, i) => ({ kind: i % 2 ? "chain-upgrade" : "combined-vicinity", target: `front-${i}` })),
 { kind: "stale-stage", target: "old-quicktime-consumer" },
 ],
 queue_service: {
 cycles_observed: 24,
 by_kind: {
 "combined-vicinity": { count: 3, last_cycle: 23, cycles_since: 1 },
 "chain-upgrade": { count: 2, last_cycle: 22, cycles_since: 2 },
 "stale-stage": { count: 1, last_cycle: 1, cycles_since: 23 },
 },
 },
}, { threshold_cycles: 5 });
assert.ok(trulyStarvedDeepStale.some((a) => a.includes("queue starvation: stale-stage target=\"old-quicktime-consumer\"")));

const topUnserviced = queueStarvationAlerts({
  yield_queue: [
    { kind: "package-blocker", why: "runtime artifact missing", required_artifact: "Gate-0 evidence" },
  ],
  queue_service: {
    cycles_observed: 7,
    by_kind: {},
  },
}, { threshold_cycles: 5 });
assert.equal(topUnserviced.length, 1);
assert.match(topUnserviced[0], /queue starvation: package-blocker at top of yield queue; no service in 7 observed cycles/);

const cooledUnserviced = queueStarvationAlerts({
  yield_queue: [
    { kind: "high-reward-lead", target: "research-intel-webkit-gpu-process-ipc-sandbox-hop", status: "cooled-no-progress" },
  ],
  queue_service: {
    cycles_observed: 9,
    by_kind: {},
  },
}, { threshold_cycles: 5 });
assert.deepEqual(cooledUnserviced, []);

const structurallyDeferredUnserviced = queueStarvationAlerts({
  yield_queue: [
    { kind: "high-reward-lead", target: "research-intel-xnu-uaf-primitive-conversion", status: "verification-lab-blocked" },
    { kind: "chain-upgrade", target: "fsl-ios-child", status: "routed-lane-cluster" },
  ],
  queue_service: {
    cycles_observed: 9,
    by_kind: {},
  },
}, { threshold_cycles: 5 });
assert.deepEqual(structurallyDeferredUnserviced, []);

const staleDominance = queueStarvationAlerts({
	yield_queue: [
		{ kind: "stale-stage", target: "stale-1" },
		{ kind: "stale-stage", target: "stale-2" },
		{ kind: "stale-stage", target: "stale-3" },
		{ kind: "stale-stage", target: "stale-4" },
		{ kind: "chain-upgrade", target: "target-flag-conversion" },
		{ kind: "high-reward-lead", target: "browser-sandbox" },
	],
	queue_metrics: {
		front_window: 5,
		stale_stage_front_count: 4,
		stale_stage_front_limit: 2,
		valuable_behind_stale: [
			{ position: 5, kind: "chain-upgrade", target: "target-flag-conversion" },
			{ position: 6, kind: "high-reward-lead", target: "browser-sandbox" },
		],
	},
	queue_service: {
		cycles_observed: 1,
		by_kind: {},
	},
}, { threshold_cycles: 5 });
assert.match(staleDominance[0], /queue stale-stage dominance: 4\/5 front rows/);
assert.match(staleDominance[1], /queue valuable work behind stale-stage: #5 chain-upgrade, #6 high-reward-lead/);

const combinedUnserviced = queueStarvationAlerts({
	yield_queue: [
		{ kind: "combined-vicinity", target: "combined-vicinity:sharingd", related_lead_keys: ["sharingd-a", "sharingd-b"] },
	],
	queue_metrics: {
		combined_vicinity_count: 1,
	},
	queue_service: {
		cycles_observed: 7,
		by_kind: {},
	},
}, { threshold_cycles: 5 });
assert.match(combinedUnserviced[0], /queue starvation: combined-vicinity available 1 across 2 related leads; no service in 7 observed cycles/);

const broadResourceScaledQueue = [
	{ kind: "combined-vicinity", target: "combined-vicinity:sharingd", related_lead_keys: ["sharingd-a", "sharingd-b"] },
	...Array.from({ length: 8 }, (_, i) => ({ kind: `runnable-kind-${i}`, target: `runnable-target-${i}` })),
];
const combinedBeforeScaledThreshold = queueStarvationAlerts({
	yield_queue: broadResourceScaledQueue,
	resource_posture: { worker_cap: 2 },
	queue_service: { cycles_observed: 8, by_kind: {} },
});
assert.equal(
	combinedBeforeScaledThreshold.some((alert) => alert.includes("combined-vicinity available")),
	false,
	"combined-vicinity shape alerts must use the same breadth/worker-cap threshold as row alerts",
);
const combinedAtScaledThreshold = queueStarvationAlerts({
	yield_queue: broadResourceScaledQueue,
	resource_posture: { worker_cap: 2 },
	queue_service: { cycles_observed: 9, by_kind: {} },
});
assert.equal(
	combinedAtScaledThreshold.some((alert) => alert.includes("combined-vicinity available")),
	true,
	"genuine combined-vicinity starvation must still alert at the scaled threshold",
);

const capabilityUnserviced = queueStarvationAlerts({
  yield_queue: [
    { kind: "combined-vicinity", target: "combined-vicinity:rapportd" },
    { kind: "capability-opportunity", target: "capability-opportunity:artifact-to-impact-upgrade" },
  ],
  queue_service: {
    cycles_observed: 8,
    by_kind: {
      "combined-vicinity": { count: 2, last_cycle: 7, cycles_since: 1 },
    },
  },
}, { threshold_cycles: 5 });
assert.deepEqual(capabilityUnserviced, [
  "queue starvation: capability-opportunity target=\"capability-opportunity:artifact-to-impact-upgrade\" queued #2 behind combined-vicinity; no service in 8 observed cycles",
]);

const capabilityKindServiced = queueStarvationAlerts({
  yield_queue: [
    { kind: "combined-vicinity", target: "combined-vicinity:rapportd" },
    { kind: "capability-opportunity", target: "capability-opportunity:starved-lane:high-reward-lead:browser-webcontent" },
  ],
  queue_service: {
    cycles_observed: 8,
    by_kind: {
      "combined-vicinity": { count: 2, last_cycle: 7, cycles_since: 1 },
      "capability-opportunity": { count: 1, last_cycle: 8, cycles_since: 0 },
    },
    by_target: {
      "combined-vicinity:rapportd": { kind: "combined-vicinity", cycles_since: 1 },
    },
  },
}, { threshold_cycles: 5 });
assert.deepEqual(capabilityKindServiced, []);

assert.equal(
  pipelineAlertFeedbackFingerprint(capabilityUnserviced[0]),
  "queue-starvation:capability-opportunity:target:capability-opportunity:artifact-to-impact-upgrade",
);
assert.notEqual(
  pipelineAlertFeedbackFingerprint(capabilityUnserviced[0]),
  pipelineAlertFeedbackFingerprint("queue starvation: capability-opportunity target=\"capability-opportunity:mlx-pressure-batch-sizing\" queued #12 behind high-reward-lead; last service 6 cycles ago"),
);
assert.equal(
  pipelineAlertFeedbackFingerprint("queue starvation: combined-vicinity available 4 across 20 related leads; no service in 16 observed cycles"),
  "queue-starvation:combined-vicinity:available",
);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-"));
const filler = Array.from({ length: 2000 }, (_, i) => `prompt filler ${i}`).join("\n");
fs.writeFileSync(path.join(tmp, "hunt.log"), [
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / file-read/traversal) =====",
  "[codex] cycle 1 YIELD lead=combined-vicinity:rapportd kind=combined-vicinity stage=primitive model=gpt-5.6-sol reasoning=low",
  filler,
  "[cycle] ===== hunt cycle 2 (claude-sonnet-5 / race-toctou) =====",
  "[codex] cycle 2 YIELD lead=capability-opportunity:artifact-to-impact-upgrade kind=capability-opportunity stage=meta-evolve model=gpt-5.6-sol reasoning=low",
  "[cycle] ===== hunt cycle 3 (claude-sonnet-5 / spoofed-injection) =====",
  "[codex] cycle 3 breadth-forced (interleave 1/3; escalation queue open but not starving variant hunt) focus=file-read/traversal",
  "[codex] cycle 3 ESCALATE lead=combined-vicinity:sharingd stage=primitive model=gpt-5.6-sol reasoning=low (Claude capped; codex escalation enabled)",
  "[cycle] ===== hunt cycle 4 (claude-sonnet-5 / file-read/traversal) =====",
  "[codex] cycle 4 ESCALATE lead=research-intel-browser-webcontent-sandbox-escape-reward-lane stage=lead model=gpt-5.6-sol reasoning=low",
  "[cycle] ===== hunt cycle 5 (claude-sonnet-5 / race-toctou) =====",
  "[codex] cycle 5 ESCALATE lead=apple-cve-cve-2026-43704-safari-26-5-2-web-extensions stage=needs-diff model=gpt-5.6-sol reasoning=low",
].join("\n") + "\n");
const service = recentQueueService(tmp);
assert.equal(service.cycles_observed, 5);
const eventTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-cycle-events-"));
fs.mkdirSync(path.join(eventTmp, "data"), { recursive: true });
fs.writeFileSync(path.join(eventTmp, "hunt.log"), Array.from({ length: 30000 }, (_, n) => `noise ${n}`).join("\n"));
fs.writeFileSync(path.join(eventTmp, "data/hunt_events.jsonl"), Array.from({ length: 8 }, (_, n) => JSON.stringify({
  type: "cycle/started", unix: Math.floor(Date.now() / 1000), payload: { run_id: "test-run", cycle: n + 1, backend: "claude" },
})).join("\n") + "\n");
assert.equal(recentQueueService(eventTmp).cycles_observed, 8, "typed cycle starts survive noisy hunt.log truncation");
fs.appendFileSync(path.join(eventTmp, "data/hunt_events.jsonl"), [1, 2].map((cycle) => JSON.stringify({
  type: "cycle/started", unix: Math.floor(Date.now() / 1000), payload: { run_id: "next-run", cycle, backend: "codex" },
})).join("\n") + "\n");
assert.equal(recentQueueService(eventTmp).cycles_observed, 2, "prior run events do not inflate current starvation window");
assert.equal(service.by_kind["combined-vicinity"].count, 2);
assert.equal(service.by_kind["capability-opportunity"].count, 1);
assert.equal(service.by_kind["capability-opportunity"].cycles_since, 3);
assert.equal(service.by_kind["high-reward-lead"].count, 1);
assert.equal(service.by_kind["variant-diff"].count, 1);
assert.equal(service.by_target["capability-opportunity:artifact-to-impact-upgrade"].kind, "capability-opportunity");
assert.equal(service.by_target["capability-opportunity:artifact-to-impact-upgrade"].cycles_since, 3);
assert.equal(service.by_target["research-intel-browser-webcontent-sandbox-escape-reward-lane"].kind, "high-reward-lead");

const typedObservationTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-typed-observation-"));
fs.mkdirSync(path.join(typedObservationTmp, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(typedObservationTmp, "hunt.log"), [
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / file-read/traversal) =====",
  "[codex] cycle 1 breadth-forced (interleave 1/3) focus=file-read/traversal",
  "recorded feedback action id=finding-audit-test-action",
  "[cycle] ===== hunt cycle 2 (claude-sonnet-5 / race-toctou) =====",
  "[codex] cycle 2 breadth-forced (interleave 1/3) focus=race-toctou",
  "recorded feedback observation id=finding-audit-test-complete",
].join("\n") + "\n");
fs.writeFileSync(path.join(typedObservationTmp, "data", "learning", "feedback.jsonl"), [
  JSON.stringify({ id: "finding-audit-test-action", kind: "action", lead: "finding-audit:action-only", action_type: "finding-audit" }),
  JSON.stringify({ id: "finding-audit-test-complete", kind: "action", lead: "finding-audit:needs-audit-backlog", action_type: "finding-audit" }),
  JSON.stringify({ id: "finding-audit-test-complete", kind: "observation", lead: "finding-audit:needs-audit-backlog", outcome: "quarantined" }),
].join("\n") + "\n");
const typedObservationService = recentQueueService(typedObservationTmp);
assert.equal(typedObservationService.by_kind["finding-audit"].count, 1);
assert.equal(typedObservationService.by_kind["finding-audit"].cycles_since, 0);
assert.equal(typedObservationService.by_target["finding-audit:needs-audit-backlog"].kind, "finding-audit");
assert.equal(typedObservationService.by_target["finding-audit:action-only"], undefined);

const structuredIdentityTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-structured-identity-"));
const structuredIdentity = "App-Sandbox/WebContent -> AppleJPEGDriverUserClient (kernel JPEG codec) externalMethod:iokit-userclient-externalmethod-audit";
fs.writeFileSync(path.join(structuredIdentityTmp, "hunt.log"), [
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / type-confusion) =====",
  `[codex] cycle 1 YIELD lead_json=${JSON.stringify(structuredIdentity)} lead=${structuredIdentity} kind=conversion-pressure stage=sandbox-data-primitive model=gpt-5.6-sol reasoning=low`,
].join("\n") + "\n");
const structuredIdentityService = recentQueueService(structuredIdentityTmp);
assert.equal(structuredIdentityService.by_target[structuredIdentity].kind, "conversion-pressure");
assert.equal(structuredIdentityService.by_target[structuredIdentity].cycles_since, 0);
assert.deepEqual(queueStarvationAlerts({
  yield_queue: [{ kind: "conversion-pressure", target: structuredIdentity }],
  queue_service: structuredIdentityService,
}, { threshold_cycles: 1 }), []);

const directYieldTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-direct-yield-"));
const directYieldLead = "apple-cve-cve-2026-86897-macos-27-safe-browsing";
fs.writeFileSync(path.join(directYieldTmp, "hunt.log"), [
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / memory-safety-codec) =====",
  "[cycle] ===== hunt cycle 2 (claude-sonnet-5 / memory-safety-codec) =====",
  `[direct-yield] completed cycle=2 lead_json=${JSON.stringify(directYieldLead)} lead=${directYieldLead} kind=variant-diff execute_kind=apple-cve-variant-diff outcome=hold failure_class=format-gate next_action=modify artifact=work/variant-diff/leads/example.json status=needs-diff/changed-leaf-required`,
].join("\n") + "\n");
const directYieldService = recentQueueService(directYieldTmp, [{ kind: "variant-diff", target: directYieldLead }]);
assert.equal(directYieldService.by_kind["variant-diff"].cycles_since, 0, "direct deterministic yield execution must count as queue service");
assert.equal(directYieldService.by_target[directYieldLead].kind, "variant-diff");
assert.deepEqual(
  queueStarvationAlerts({ yield_queue: [{ kind: "variant-diff", target: directYieldLead }], queue_service: directYieldService }, { threshold_cycles: 1 }),
  [],
  "a directly executed yield row must not raise starvation",
);

// Deliberate yield-queue park counts as service (false-starvation fix). The lease loop reaching a
// rank-1 apple-cve variant-triage row and logging a typed "skip locally held" park every cycle is
// the OPPOSITE of starvation; the kind is resolved from the live queue row identity.
const parkLead = "apple-cve-cve-2026-65382-macos-27-launchservices";
const parkQueueRows = [{ kind: "variant-triage", target: parkLead }];
const parkTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-park-"));
fs.writeFileSync(path.join(parkTmp, "hunt.log"), [
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / sandbox-tcc-bypass) =====",
  "[cycle] ===== hunt cycle 2 (claude-sonnet-5 / sandbox-tcc-bypass) =====",
  "[cycle] ===== hunt cycle 3 (claude-sonnet-5 / sandbox-tcc-bypass) =====",
  "[cycle] ===== hunt cycle 4 (claude-sonnet-5 / sandbox-tcc-bypass) =====",
  "[cycle] ===== hunt cycle 5 (claude-sonnet-5 / sandbox-tcc-bypass) =====",
  "[cycle] ===== hunt cycle 6 (claude-sonnet-5 / sandbox-tcc-bypass) =====",
  `[yield-cache] skip locally held lead=${parkLead}; exact-build/anchor replay required before retry`,
].join("\n") + "\n");
const parkService = recentQueueService(parkTmp, parkQueueRows);
assert.equal(parkService.by_kind["variant-triage"].cycles_since, 0, "deliberate park is service for the row's kind");
assert.equal(parkService.by_target[parkLead].kind, "variant-triage", "park service resolves kind from the live queue-row identity");
assert.equal(parkService.by_target[parkLead].cycles_since, 0);
assert.deepEqual(
  queueStarvationAlerts({ yield_queue: parkQueueRows, queue_service: parkService }, { threshold_cycles: 5 }),
  [],
  "a reached-and-parked row must not raise a false starvation alert",
);

const parkChurnTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-park-churn-"));
fs.writeFileSync(path.join(parkChurnTmp, "hunt.log"), [
  ...Array.from({ length: 6 }, (_, i) => [
    `[cycle] ===== hunt cycle ${i + 1} (claude-sonnet-5 / sandbox-tcc-bypass) =====`,
    `[yield-cache] skip locally held lead=${parkLead}; exact-build/anchor replay required before retry`,
  ]).flat(),
].join("\n") + "\n");
const parkChurnService = recentQueueService(parkChurnTmp, parkQueueRows);
assert.equal(parkChurnService.by_target[parkLead].park_count, 6);
assert.equal(parkChurnService.by_target[parkLead].progress_count, 0);
assert.deepEqual(
  queueStarvationAlerts({ yield_queue: parkQueueRows, queue_service: parkChurnService }, { threshold_cycles: 5 }),
  [`queue park churn: variant-triage target=${JSON.stringify(parkLead)} reached and deliberately parked 6 time(s) with no progress service in 6 observed cycles`],
  "repeated park-only service must surface as no-progress churn instead of looking healthy",
);

const cooldownLead = "leak|lead:cooldown-probe";
const cooldownRows = [{ kind: "conversion-pressure", target: cooldownLead }];
const cooldownTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-cooldown-"));
const cooldownUntil = Math.floor(Date.now() / 1000) + 3600;
fs.writeFileSync(path.join(cooldownTmp, "hunt.log"), [
  ...Array.from({ length: 6 }, (_, i) => [
    `[cycle] ===== hunt cycle ${i + 1} (claude-sonnet-5 / sandbox-tcc-bypass) =====`,
    `[token-guard] skip cooled yield lead=${cooldownLead} kind=conversion-pressure until=${cooldownUntil} tokens=9281`,
  ]).flat(),
].join("\n") + "\n");
const activeCooldownService = recentQueueService(cooldownTmp, cooldownRows);
assert.deepEqual(
  queueStarvationAlerts({ yield_queue: cooldownRows, queue_service: activeCooldownService }, { threshold_cycles: 5 }),
  [],
  "an active typed cooldown should defer churn until its deadline",
);
const expiredCooldownService = structuredClone(activeCooldownService);
expiredCooldownService.by_target[cooldownLead].cooldown_until_unix = Math.floor(Date.now() / 1000) - 1;
assert.deepEqual(
  queueStarvationAlerts({ yield_queue: cooldownRows, queue_service: expiredCooldownService }, { threshold_cycles: 5 }),
  [`queue park churn: conversion-pressure target=${JSON.stringify(cooldownLead)} reached and deliberately parked 6 time(s) with no progress service in 6 observed cycles`],
  "an expired cooldown must expose unchanged park churn",
);

const lifecycleDeferredTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-lifecycle-deferred-"));
fs.writeFileSync(path.join(lifecycleDeferredTmp, "hunt.log"), [
  ...Array.from({ length: 6 }, (_, i) => [
    `[cycle] ===== hunt cycle ${i + 1} (claude-sonnet-5 / sandbox-tcc-bypass) =====`,
    `[yield-cache] skip re-parked apple-cve lead=${parkLead}; current apple-cves state is blocked/deferred`,
  ]).flat(),
].join("\n") + "\n");
const lifecycleDeferredService = recentQueueService(lifecycleDeferredTmp, parkQueueRows);
assert.equal(lifecycleDeferredService.by_target[parkLead].park_count, 6);
assert.equal(lifecycleDeferredService.by_target[parkLead].source, "lifecycle-deferred");
assert.deepEqual(
  queueStarvationAlerts({ yield_queue: parkQueueRows, queue_service: lifecycleDeferredService }, { threshold_cycles: 5 }),
  [],
  "current Apple-CVE lifecycle deferral must not become park-churn or starvation",
);

// Opposite edge (must-still-fail guard): the SAME queue row with NO park line and no other service
// must still starve, so the fix credits only deliberate parks and does not blanket-suppress the kind.
const noParkTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-nopark-"));
fs.writeFileSync(path.join(noParkTmp, "hunt.log"), Array.from({ length: 6 }, (_, i) =>
  `[cycle] ===== hunt cycle ${i + 1} (claude-sonnet-5 / sandbox-tcc-bypass) =====`).join("\n") + "\n");
const noParkService = recentQueueService(noParkTmp, parkQueueRows);
assert.equal(noParkService.by_target[parkLead], undefined, "no park line yields no service record for the row");
assert.deepEqual(
  queueStarvationAlerts({ yield_queue: parkQueueRows, queue_service: noParkService }, { threshold_cycles: 5 }),
  [`queue starvation: variant-triage target=${JSON.stringify(parkLead)} at top of yield queue; no service in 6 observed cycles`],
  "a genuinely unserviced top row must still starve",
);

// The escalation-queue cooldown is a different lane and must NOT credit a yield-queue row.
const escParkTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-escpark-"));
fs.writeFileSync(path.join(escParkTmp, "hunt.log"), [
  ...Array.from({ length: 6 }, (_, i) => `[cycle] ===== hunt cycle ${i + 1} (claude-sonnet-5 / sandbox-tcc-bypass) =====`),
  `[token-guard] skip cooled escalation lead=${parkLead} until=0 tokens=0`,
].join("\n") + "\n");
const escParkService = recentQueueService(escParkTmp, parkQueueRows);
assert.equal(escParkService.by_target[parkLead], undefined, "escalation cooldown is a different lane and must not credit a yield-queue row");

const feedbackLedgerTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-feedback-ledger-"));
fs.mkdirSync(path.join(feedbackLedgerTmp, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(feedbackLedgerTmp, "hunt.log"), Array.from({ length: 7 }, (_, i) => `[cycle] ===== hunt cycle ${i + 1} (claude-sonnet-5 / target-flag-conversion) =====`).join("\n") + "\n");
const liveConversionLead = "research-intel-xnu-uaf-primitive-conversion";
const liveConversionID = "research-intel-xnu-uaf-primitive-conversion-live";
const recentUnix = Math.floor(Date.now() / 1000);
fs.writeFileSync(path.join(feedbackLedgerTmp, "data", "learning", "feedback.jsonl"), [
  JSON.stringify({ unix: recentUnix - 1, id: liveConversionID, kind: "action", lead: liveConversionLead, action_type: "target-flag" }),
  JSON.stringify({ unix: recentUnix, id: liveConversionID, kind: "observation", lead: liveConversionLead, outcome: "wall", failure_class: "reachability-wall", next_action: "retry-later" }),
].join("\n") + "\n");
const feedbackLedgerService = recentQueueService(feedbackLedgerTmp, [{ kind: "conversion-pressure", lead_key: liveConversionLead }]);
assert.equal(feedbackLedgerService.by_target[liveConversionLead].kind, "conversion-pressure");
assert.equal(feedbackLedgerService.by_target[liveConversionLead].source, "feedback-ledger");
assert.deepEqual(queueStarvationAlerts({
  yield_queue: [{ kind: "conversion-pressure", lead_key: liveConversionLead }],
  queue_service: feedbackLedgerService,
}, { threshold_cycles: 5 }), []);

const staleFeedbackAfterReloadTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-feedback-reload-"));
fs.mkdirSync(path.join(staleFeedbackAfterReloadTmp, "data", "learning"), { recursive: true });
const runStartUnix = 1784509657;
fs.writeFileSync(path.join(staleFeedbackAfterReloadTmp, "hunt.log"), [
  "[runner up] run=20260720010737-43092-c14ac9 pid=43092 adaptive pool (<=3 workers, codex-timeout/stall=7200000/2700000ms, min-stall-runtime=1800000ms)",
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / target-flag-conversion) =====",
].join("\n") + "\n");
fs.writeFileSync(path.join(staleFeedbackAfterReloadTmp, "data", "learning", "feedback.jsonl"), [
  JSON.stringify({ unix: runStartUnix - 120, id: "pre-run-conversion", kind: "action", lead: liveConversionLead, action_type: "target-flag" }),
  JSON.stringify({ unix: runStartUnix - 60, id: "pre-run-conversion", kind: "observation", lead: liveConversionLead, outcome: "wall", failure_class: "reachability-wall", next_action: "retry-later" }),
].join("\n") + "\n");
const staleFeedbackAfterReloadService = recentQueueService(staleFeedbackAfterReloadTmp, [{ kind: "conversion-pressure", lead_key: liveConversionLead }]);
assert.equal(staleFeedbackAfterReloadService.cycles_observed, 1);
assert.equal(staleFeedbackAfterReloadService.by_target[liveConversionLead], undefined, "pre-run feedback ledger rows must not reset current-run queue service after hunter reload");

const restartedTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-restarted-"));
fs.writeFileSync(path.join(restartedTmp, "hunt.log"), [
  "[runner up] run=old-run pid=111 adaptive pool (<=3 workers, codex-timeout/stall=7200000/2700000ms, artifacts=x)",
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / file-read/traversal) =====",
  "[codex] cycle 1 YIELD lead=combined-vicinity:rapportd:rti kind=combined-vicinity stage=primitive model=gpt-5.6-sol reasoning=low",
  ...Array.from({ length: 8 }, (_, i) => `[cycle] ===== hunt cycle ${i + 2} (claude-sonnet-5 / file-read/traversal) =====`),
  "[runner up] run=20260713202624-73041-df94d3 pid=73041 adaptive pool (<=3 workers, codex-timeout/stall=7200000/2700000ms, artifacts=x)",
].join("\n") + "\n");
const restartedService = recentQueueService(restartedTmp);
assert.equal(restartedService.cycles_observed, 0);
assert.deepEqual(restartedService.by_kind, {});
assert.deepEqual(queueStarvationAlerts({
  yield_queue: [{ kind: "combined-vicinity", target: "combined-vicinity:rapportd:rti" }],
  queue_service: restartedService,
}, { threshold_cycles: 5 }), []);

const overseerTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-overseer-service-"));
fs.mkdirSync(path.join(overseerTmp, "logs"), { recursive: true });
fs.writeFileSync(path.join(overseerTmp, "hunt.log"), Array.from({ length: 7 }, (_, i) =>
  `[cycle] ===== hunt cycle ${i + 1} (claude-sonnet-5 / file-read/traversal) =====`
).join("\n") + "\n");
fs.writeFileSync(path.join(overseerTmp, "logs", "overseer.out"), [
  "[overseer] pipeline alerts: queue starvation: capability-opportunity queued #9 behind combined-vicinity; no service in 7 observed cycles",
  "Prompt asks about capability-opportunity:artifact-to-impact-upgrade but no action happened.",
].join("\n") + "\n");
const echoOnlyService = recentQueueService(overseerTmp);
assert.equal(echoOnlyService.by_kind["capability-opportunity"], undefined);
fs.appendFileSync(path.join(overseerTmp, "logs", "overseer.out"),
  "LOOP change + intervene recorded: capability-opportunity:memory-only-fake wrote a memory row saying the fix should be implemented later.\n[overseer] MEMORY-ONLY-CHANGE-REJECTED: final output claimed an APPLEWORM self-change/intervention, but no source commit, validated artifact, deterministic auto-repair, quarantine move, or exact external blocker was observed.\n"
);
const memoryOnlyService = recentQueueService(overseerTmp);
assert.equal(memoryOnlyService.by_kind["capability-opportunity"], undefined, "memory-only overseer self-changes must not service/cool capability-opportunity rows");
fs.appendFileSync(path.join(overseerTmp, "logs", "overseer.out"),
  "CHANGE: Added oracle-backed MLX replay. Paired feedback scoped intervention recorded under `capability-opportunity_mlx-pressure-batch-sizing-djwozbo9r6v4`. POST-CHANGE-VALIDATED: runner/adaptive-control.mjs passed 4 self-change check(s).\n"
);
fs.appendFileSync(path.join(overseerTmp, "logs", "overseer.out"),
  "NO-CHANGE: capability-opportunity:combo-false-negative-replay:model-capability:false-negative:local-llm:bounded-recon:file-read/traversal:mlx-fast+bounded-excerpts remains guarded by replay oracle; no new source change needed.\n"
);
const overseerService = recentQueueService(overseerTmp);
assert.equal(overseerService.by_kind["capability-opportunity"].overseer_count, 2);
assert.equal(overseerService.by_kind["capability-opportunity"].cycles_since, 0);
assert.equal(overseerService.by_target["capability-opportunity:mlx-pressure-batch-sizing-djwozbo9r6v4"].source, "overseer");
const exactComboTarget = "capability-opportunity:combo-false-negative-replay:model-capability:false-negative:local-llm:bounded-recon:file-read/traversal:mlx-fast+bounded-excerpts";
assert.equal(overseerService.by_target[exactComboTarget].source, "overseer");
assert.equal(overseerService.by_target[exactComboTarget].cycles_since, 0);
const capabilityServicedByOverseer = queueStarvationAlerts({
  yield_queue: [
    { kind: "capability-opportunity", target: "capability-opportunity:mlx-pressure-batch-sizing-djwozbo9r6v4" },
    { kind: "capability-opportunity", target: exactComboTarget },
  ],
  queue_service: overseerService,
}, { threshold_cycles: 5 });
assert.deepEqual(capabilityServicedByOverseer, []);

const servicedShape = queueShapeAlerts({
  yield_queue: [
    { kind: "stale-stage", target: "old-static-row" },
    { kind: "capability-opportunity", target: "capability-opportunity:mlx-pressure-batch-sizing-djwozbo9r6v4" },
  ],
  queue_service: {
    cycles_observed: 7,
    by_kind: { "capability-opportunity": { cycles_since: 0, source: "overseer" } },
  },
}, { threshold_cycles: 5 });
assert.equal(servicedShape.some((a) => a.includes("queue valuable work behind stale-stage")), false);

const unservicedShape = queueShapeAlerts({
	yield_queue: [
		{ kind: "stale-stage", target: "old-static-row" },
		{ kind: "capability-opportunity", target: "capability-opportunity:mlx-pressure-batch-sizing" },
  ],
  queue_service: {
    cycles_observed: 7,
    by_kind: { "capability-opportunity": { cycles_since: 7 } },
  },
}, { threshold_cycles: 5 });
assert.ok(unservicedShape.some((a) => a.includes("queue valuable work behind stale-stage")));

const actionableStaleShape = queueShapeAlerts({
	yield_queue: [
		{ kind: "stale-stage", priority: 110, target: "com.apple.cvmsServ:race-toctou-agentspawn-disasm", required_artifact: "stock target run" },
		{ kind: "new-surface-scout", priority: 72, target: "research-intel-app-sandbox-service-discovery-jhftss-method" },
		{ kind: "high-reward-lead", priority: 81, target: "research-intel-thumbnail-zero-click-victim-artifact-template", reward_ceiling_usd: 1000000, status: "cooled-no-progress" },
		{ kind: "high-reward-lead", priority: 74, target: "research-intel-task-port-entitlement-overgrant-process-memory", reward_ceiling_usd: 1000000, status: "cooled-no-progress" },
	],
	queue_service: {
		cycles_observed: 7,
		by_kind: { "high-reward-lead": { cycles_since: 7 } },
	},
}, { threshold_cycles: 5 });
assert.equal(
	actionableStaleShape.some((a) => a.includes("queue valuable work behind stale-stage")),
	false,
	"actionability-leading stale-stage row must not alert merely because cooled high-reward rows are behind it",
);

const deferredBehindStaleWithLaterGlobalLeader = queueShapeAlerts({
	yield_queue: [
		{ kind: "stale-stage", priority: 110, target: "stale-parser", required_artifact: "stock target run" },
		{ kind: "chain-upgrade", priority: 70, target: "blocked-chain", status: "routed-no-progress" },
		{ kind: "high-reward-lead", priority: 52, target: "cooled-cue", status: "cooled-no-progress" },
		{ kind: "capability-opportunity", priority: 200, target: "global-actionability-leader" },
	],
	queue_metrics: {
		front_window: 4,
		stale_stage_front_count: 1,
		stale_stage_front_limit: 2,
		stale_stage_leading_count: 1,
		valuable_behind_stale: [
			{ position: 2, kind: "chain-upgrade", target: "blocked-chain" },
			{ position: 3, kind: "high-reward-lead", target: "cooled-cue" },
		],
	},
	queue_service: {
		cycles_observed: 7,
		by_kind: {
			"chain-upgrade": { cycles_since: 7 },
			"high-reward-lead": { cycles_since: 7 },
		},
	},
}, { threshold_cycles: 5 });
assert.equal(
	deferredBehindStaleWithLaterGlobalLeader.some((a) => a.includes("queue valuable work behind stale-stage")),
	false,
	"deferred rows are not runnable valuable work even when another queue row is the global actionability leader",
);

const externalAdmissionBlockedBehindStale = queueShapeAlerts({
	yield_queue: [
		{ kind: "stale-stage", priority: 110, target: "stale-parser", required_artifact: "stock target run" },
		{ kind: "high-reward-lead", priority: 95, target: "external-blocked-cue", status: "external-admission-blocked" },
	],
	queue_metrics: {
		front_window: 2,
		stale_stage_front_count: 1,
		stale_stage_front_limit: 0,
		stale_stage_leading_count: 1,
		valuable_behind_stale: [
			{ position: 2, kind: "high-reward-lead", target: "external-blocked-cue" },
		],
	},
	queue_service: {
		cycles_observed: 7,
		by_kind: {
			"high-reward-lead": { cycles_since: 7 },
		},
	},
}, { threshold_cycles: 5 });
assert.equal(
	externalAdmissionBlockedBehindStale.some((a) => a.includes("queue valuable work behind stale-stage")),
	false,
	"external-admission-blocked rows are blocked producer work, not runnable valuable work behind stale-stage",
);

const terminalAliasesBehindStale = queueShapeAlerts({
	yield_queue: [
		{ kind: "stale-stage", priority: 110, target: "stale-parser", required_artifact: "stock target run" },
		{ kind: "package-upgrade", priority: 95, target: "ready-package", status: "submit-ready" },
		{ kind: "chain-upgrade", priority: 90, target: "closed-duplicate", status: "duplicate-submitted" },
	],
	queue_metrics: {
		front_window: 3,
		stale_stage_front_count: 1,
		stale_stage_front_limit: 2,
		stale_stage_leading_count: 1,
		valuable_behind_stale: [
			{ position: 2, kind: "package-upgrade", target: "ready-package" },
			{ position: 3, kind: "chain-upgrade", target: "closed-duplicate" },
		],
	},
	queue_service: {
		cycles_observed: 7,
		by_kind: {
			"package-upgrade": { cycles_since: 7 },
			"chain-upgrade": { cycles_since: 7 },
		},
	},
}, { threshold_cycles: 5 });
assert.equal(
	terminalAliasesBehindStale.some((a) => a.includes("queue valuable work behind stale-stage")),
	false,
	"canonical submit-ready/duplicate aliases behind stale-stage are terminal bookkeeping, not blocked valuable work",
);

const isolatedDeepStaleShape = queueShapeAlerts({
	yield_queue: [
		{ kind: "chain-upgrade", target: "front-conversion" },
		{ kind: "high-reward-lead", target: "front-browser" },
		{ kind: "stale-stage", target: "deep-stale-row" },
		{ kind: "high-reward-lead", target: "nearby-kernel" },
		{ kind: "high-reward-lead", target: "nearby-browser" },
	],
	queue_service: {
		cycles_observed: 7,
		by_kind: {
			"high-reward-lead": { cycles_since: 7 },
			"stale-stage": { cycles_since: 7 },
		},
	},
}, { threshold_cycles: 5 });
assert.equal(
	isolatedDeepStaleShape.some((a) => a.includes("queue valuable work behind stale-stage")),
	false,
	"isolated non-front stale-stage row must not alert as blocking valuable work",
);

const administrativeUnlockStarvation = queueStarvationAlerts({
	yield_queue: [
		{ kind: "blocker-unlock", target: "blocker-unlock:external-admission" },
		{ kind: "variant-triage", target: "apple-cve-cve-2026-43812-macos-26-6-pro-res" },
	],
	queue_service: {
		cycles_observed: 10,
		by_kind: {
			"blocker-unlock": { cycles_since: 10 },
			"variant-triage": { cycles_since: 10 },
		},
	},
}, { threshold_cycles: 5 });
assert.equal(
	administrativeUnlockStarvation.some((a) => a.startsWith("queue starvation: blocker-unlock")),
	false,
	"administrative blocker-unlock rows use a dedicated scheduler path and must not be reported as ordinary hunter starvation",
);
assert.equal(
	administrativeUnlockStarvation.some((a) => a.startsWith("queue starvation: variant-triage")),
	true,
	"suppressing administrative noise must preserve executable variant-triage starvation alerts",
);

const clusterServiceTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-queue-service-cluster-"));
fs.writeFileSync(path.join(clusterServiceTmp, "hunt.log"), [
  "[cycle] ===== hunt cycle 1 (claude-sonnet-5 / file-read/traversal) =====",
  "[codex] cycle 1 YIELD lead=quicklook-thumbnail kind=finding-audit stage=primitive model=gpt-5.6-sol reasoning=low",
].join("\n") + "\n");
const clusterService = recentQueueService(clusterServiceTmp, [
  { kind: "combined-vicinity", target: "combined-vicinity:quicklook", related_lead_keys: ["quicklook-thumbnail", "quicklook-ui"] },
]);
assert.equal(clusterService.by_kind["combined-vicinity"]?.count, 1, "servicing a related lead must mark the combined-vicinity kind served");
assert.equal(clusterService.by_target["combined-vicinity:quicklook"]?.cycles_since, 0, "servicing a related lead must mark the parent combined-vicinity target served");
assert.equal(clusterService.by_target["combined-vicinity:quicklook"]?.via_related_lead, "quicklook-thumbnail");
assert.deepEqual(queueStarvationAlerts({
  yield_queue: [
    { kind: "combined-vicinity", target: "combined-vicinity:quicklook", related_lead_keys: ["quicklook-thumbnail", "quicklook-ui"] },
  ],
  queue_service: clusterService,
}, { threshold_cycles: 5 }), [], "combined-vicinity cluster must not starve when a related lead was just serviced");

// --- starvation-derived capability rows must not re-enter starvation detection ---
// RED repro: a capability-opportunity row minted BY starvation detection sits in the queue
// unserviced. Before the provenance fix it raised its own starvation alert, which minted a
// second-generation `starved-lane:capability-opportunity:capability-opportunity:...` row and
// consumed alert/capability slots that belonged to real hunt lanes.
const derivedRows = capabilityOpportunityQueueRows([
  { kind: STARVATION_DERIVED_CAPABILITY_KIND, id: "starved-lane:static-lead:memunsafe-radar-ilmbimovieplugin", priority: 94, why: "static-lead starved", experiment: "x", oracle: "o", metric: "m" },
  { kind: "queue-kind-eval-seed", id: "queue-kind:firmware-static-lead", priority: 96, why: "unmeasured kind", experiment: "x", oracle: "o", metric: "m" },
]);
assert.equal(derivedRows.length, 2, "both capability opportunities must still be queued");
assert.equal(derivedRows[0].capability_kind, STARVATION_DERIVED_CAPABILITY_KIND, "queue row must carry the TYPED opportunity kind as structured provenance");
assert.equal(queueRowIsStarvationDerived(derivedRows[0]), true);
assert.equal(queueRowIsStarvationDerived(derivedRows[1]), false, "a non-starvation opportunity kind must not be treated as starvation-derived");

const derivedStarvation = queueStarvationAlerts({
  yield_queue: [
    { kind: "static-lead", target: "static-lead:memunsafe-radar-ilmbimovieplugin" },
    derivedRows[0],
  ],
  queue_service: { cycles_observed: 9, by_kind: {}, by_target: {} },
}, { threshold_cycles: 5 });
assert.equal(derivedStarvation.length, 1, "starvation-derived capability row must not raise its own alert: " + JSON.stringify(derivedStarvation));
assert.match(derivedStarvation[0], /queue starvation: static-lead /, "the real starved hunt lane must keep its alert slot");
assert.ok(
  !derivedStarvation.some((a) => /queue starvation: capability-opportunity target="capability-opportunity:starved-lane:/.test(a)),
  "second-generation starved-lane alert must be structurally impossible",
);

// OPPOSITE EDGE: a capability-opportunity row that was NOT minted by starvation detection is a
// genuine lane and must still starve-alert. Removing the whole kind would silently delete this.
const genuineCapabilityStarvation = queueStarvationAlerts({
  yield_queue: [derivedRows[1]],
  queue_service: { cycles_observed: 9, by_kind: {}, by_target: {} },
}, { threshold_cycles: 5 });
assert.equal(genuineCapabilityStarvation.length, 1, "non-derived capability-opportunity starvation must still be reported");
assert.match(genuineCapabilityStarvation[0], /queue starvation: capability-opportunity target="capability-opportunity:queue-kind:firmware-static-lead"/);

// OPPOSITE EDGE: a row with no capability_kind at all (legacy snapshot rows, hunt lanes) is never
// misclassified as starvation-derived.
assert.equal(queueRowIsStarvationDerived({ kind: "capability-opportunity", target: "capability-opportunity:starved-lane:static-lead:x" }), false, "provenance must come from the typed field, never the target string");
assert.equal(queueRowIsStarvationDerived({}), false);
assert.equal(queueRowIsStarvationDerived({ kind: "variant-diff" }), false);

console.log("ok: pipeline metrics queue starvation alerts");

#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { displayYieldQueueRows, huntRecommendations, huntTactics, pipelineQueueRowCount, queueDisplayMetrics, queueStarvationAlerts, renderPipelinePrompt, renderPipelineSlack, topHuntQueueRows, yieldQueueRows } from "./pipeline-metrics.mjs";

function promptMetrics(overrides = {}) {
	const variants = {
		statuses: {},
		products: {},
		macos_coverage: {},
		evidence: {},
		top: [],
		needs_diff_leads: [],
		diffed_leads: [],
		needs_diff_actionability: {},
		running: [],
		...(overrides.variants || {}),
	};
	const queueMetrics = {
		by_kind: {},
		expected_artifacts: [],
		package_blocker_reasons: {},
		...(overrides.queue_metrics || {}),
	};
	const submissions = {
		package_blockers: [],
		hardware_gated: [],
		dirs: 0,
		quarantine: 0,
		...(overrides.submissions || {}),
	};
	const recentMovedItems = {
		reviewed: [],
		candidates: 0,
		groups: [],
		symptoms: [],
		...(overrides.recent_moved_items || {}),
	};
	return {
		hunter: {},
		hunter_throughput: {},
		hunter_time_health: { threshold_warnings: [] },
		yield_queue: [],
		queue_metrics: queueMetrics,
		queue_consistency: { open_nodes: 0, missing_evidence_count: 0, walled_open_count: 0, missing_evidence: [], walled_open: [] },
		queue_service: { cycles_observed: 0, by_kind: {} },
		escalations: [],
		submissions,
		variants,
		feedback: {},
		mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0, detail: "" },
		model_capability: {},
		history: {},
		research_intel: {},
		token_usage: {},
		log_telemetry: { counts: {} },
		conversion: { window: 0, positive_rate: 1, by_outcome: {} },
		pipeline_trend: {},
		capability_opportunities: [],
		resource_posture: {},
		recent_moved_items: recentMovedItems,
		alerts: [],
		...overrides,
		variants,
		queue_metrics: queueMetrics,
		submissions,
		recent_moved_items: recentMovedItems,
	};
}

const queueRows = [
  {
    kind: "package-repair",
    target: "submissions/quarantine/billboard_oe110744778442",
    status: "unset",
  },
  {
    kind: "package-repair",
    target: "submissions/active-package",
    status: "unset",
  },
  {
    kind: "variant-triage",
    target: "apple-cve-cve-2026-64713-safari-26-6-webkit",
  },
  {
    kind: "chain-upgrade",
    target: "chain-upgrade:closed-sent-package",
    status: "sent",
    next: "already submitted",
  },
  {
    kind: "chain-lane-cluster",
    target: "chain-lane-cluster:closed-duplicate-package",
    status: "duplicate-submitted",
    required_artifact: "canonical package already owns it",
  },
  {
    kind: "blocker-unlock",
    target: "blocker-unlock:method-rotation:observer-denied",
    status: "open",
  },
  {
    kind: "variant-needs-diff",
    target: "apple-cve-cve-2026-20694-macos-26-4-migrationkit",
    status: "missing-version-cache",
  },
  {
    kind: "variant-needs-diff",
    target: "apple-cve-cve-2026-20632-macos-26-4-music",
    status: "needs-diff",
    status_substatus: "missing-version-cache",
  },
  {
    kind: "variant-needs-diff",
    target: "apple-cve-cve-2026-28827-macos-26-4-netfsframework",
    status: "needs-diff",
  },
];
const projected = topHuntQueueRows(queueRows);
assert.deepEqual(
  projected.map((row) => row.target),
  [
    "submissions/active-package",
    "apple-cve-cve-2026-64713-safari-26-6-webkit",
    "apple-cve-cve-2026-28827-macos-26-4-netfsframework",
  ],
  "top hunt steering must exclude quarantined administration and typed producer debt while retaining active package repair and executable hunt work",
);
assert.ok(
  queueRows.some((row) => row.target === "blocker-unlock:method-rotation:observer-denied"),
  "filtering hunt steering must not delete the administrative row from the general queue",
);

const tactics = huntTactics({ yield_queue: queueRows }, 10);
assert.ok(
  tactics.some((row) => row.lead === "apple-cve-cve-2026-28827-macos-26-4-netfsframework"),
  "runnable variant work must remain eligible for hunt tactics",
);
assert.ok(
  tactics.every((row) => !row.lead.includes("20694") && !row.lead.includes("20632")),
  "typed producer debt must not re-enter executable steering through hunt tactics",
);
assert.ok(
  tactics.every((row) => !row.lead.includes("closed-sent-package") && !row.lead.includes("closed-duplicate-package")),
  "terminal sent/duplicate rows must not re-enter executable steering through hunt tactics",
);
const rankPreservingTactics = huntTactics({
	yield_queue: [
		{ kind: "blocker-unlock", target: "blocker-unlock:verification-lab", blocker_class: "verification-lab" },
		{
			kind: "high-reward-lead",
			target: "reachable-parser:ranked-after-admin",
			reward_ceiling_usd: 500000,
			expected_value: 100000,
			required_artifact: "SIP-on distinct-victim conversion artifact",
		},
	],
}, 1);
assert.equal(rankPreservingTactics[0].lead, "reachable-parser:ranked-after-admin");
assert.equal(rankPreservingTactics[0].raw_queue_rank, 2, "hunt tactics must preserve original queue rank after filtering admin rows");

const submitReadyTargetFlagUpgrade = {
	kind: "target-flag-upgrade",
	target: "submissions/premature-submit-ready-needs-flag",
	status: "submit-ready",
	owner: "autonomous",
	blocker_class: "target-flag",
	required_artifact: "real Target Flag capture or complete FLAG_NOT_CAPTURED=hard_wall evidence",
};
const submitReadyImpactUpgrade = {
	kind: "impact-upgrade",
	target: "submissions/premature-submit-ready-needs-impact",
	status: "submission-ready",
	required_artifact: "protected bytes, protected-state mutation, or explicit lower-tier HOLD",
};
const holdTargetFlagUpgrade = {
	kind: "target-flag-upgrade",
	target: "submissions/hold-needs-flag",
	status: "hold",
	required_artifact: "real Target Flag capture or complete hard wall",
};
const holdImpactUpgrade = {
	kind: "impact-upgrade",
	target: "submissions/hold-needs-impact",
	status: "hold",
	required_artifact: "protected bytes or protected-state mutation",
};
assert.deepEqual(
	topHuntQueueRows([
		{ kind: "high-reward-lead", target: "plain-submit-ready-handoff", status: "submit-ready", next: "pending human portal upload" },
		submitReadyTargetFlagUpgrade,
		submitReadyImpactUpgrade,
		holdTargetFlagUpgrade,
		holdImpactUpgrade,
	]).map((row) => row.target),
	[
		"submissions/premature-submit-ready-needs-flag",
		"submissions/premature-submit-ready-needs-impact",
		"submissions/hold-needs-flag",
		"submissions/hold-needs-impact",
	],
	"plain submit-ready handoffs stay quiet, but conversion repair rows remain hunt-steering work",
);
assert.deepEqual(
	topHuntQueueRows([
		{ kind: "high-reward-lead", target: "operator-gated-review-handoff", status: "gated-review", owner: "operator" },
		{ kind: "high-reward-lead", target: "external-hold-handoff", status: "hold", owner: "external" },
		{ kind: "high-reward-lead", target: "runnable-parser", status: "open", required_artifact: "SIP-on victim artifact" },
	]).map((row) => row.target),
	["runnable-parser"],
	"operator/external review rows must not re-enter top hunt steering through non-package kinds",
);
assert.equal(
	huntTactics({ yield_queue: [submitReadyTargetFlagUpgrade] }, 1)[0]?.lead,
	"submissions/premature-submit-ready-needs-flag",
	"submit-ready Target Flag upgrade rows must remain eligible for tactical hunt steering",
);
assert.equal(
	huntTactics({ yield_queue: [submitReadyImpactUpgrade] }, 1)[0]?.lead,
	"submissions/premature-submit-ready-needs-impact",
	"submit-ready impact upgrade rows must remain eligible for tactical hunt steering",
);
assert.equal(
	huntTactics({ yield_queue: [holdTargetFlagUpgrade] }, 1)[0]?.lead,
	"submissions/hold-needs-flag",
	"hold Target Flag upgrade rows must remain eligible for tactical hunt steering",
);
assert.equal(
	huntTactics({ yield_queue: [holdImpactUpgrade] }, 1)[0]?.lead,
	"submissions/hold-needs-impact",
	"hold impact upgrade rows must remain eligible for tactical hunt steering",
);

const fullNextCommand = [
	"./bin/appleworm-mem workspace -search 'research-intel-obts-v9-utmpwn-username-command-sip-bypass'",
	"&& ./bin/appleworm-mem proof-note -lead 'research-intel-obts-v9-utmpwn-username-command-sip-bypass'",
	"&& ./bin/appleworm-mem yield-plan stage -lead 'research-intel-obts-v9-utmpwn-username-command-sip-bypass' -strategy privileged-sink-gap",
	"&& ./bin/appleworm-mem yield-plan lease -lead 'research-intel-obts-v9-utmpwn-username-command-sip-bypass' -ttl 1800",
].join(" ");
const normalizedCommandRows = yieldQueueRows([{
	kind: "high-reward-lead",
	priority: 210,
	lead_key: "research-intel-obts-v9-utmpwn-username-command-sip-bypass",
	lease_key: "research-intel-obts-v9-utmpwn-username-command-sip-bypass:current-cell",
	next_command: fullNextCommand,
	required_artifact: "complete producer/source/state repair proof",
}]);
assert.equal(normalizedCommandRows[0].next_command, fullNextCommand, "canonical yield_queue rows must preserve the executable command");
assert.equal(normalizedCommandRows[0].lease_key, "research-intel-obts-v9-utmpwn-username-command-sip-bypass:current-cell", "canonical yield_queue rows must preserve concrete lease keys");
assert.ok(normalizedCommandRows[0].next.endsWith("..."), "human display field can stay clipped while next_command remains executable");
assert.equal(normalizedCommandRows[0].next_truncated, true, "canonical rows must type clipped display text as non-executable");
assert.equal(
	queueDisplayMetrics({ yield_queue: normalizedCommandRows }).yield_queue_display[0].lease_key,
	"research-intel-obts-v9-utmpwn-username-command-sip-bypass:current-cell",
	"display queue projection must not drop concrete lease keys",
);
const commandTacticsRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-command-tactics-"));
const commandTactics = huntTactics({ yield_queue: normalizedCommandRows }, 1, { root: commandTacticsRoot });
const commandHeldLeadDir = path.join(commandTacticsRoot, "work", "leads", normalizedCommandRows[0].lead_key.replace(/[^A-Za-z0-9._-]+/g, "_"));
fs.mkdirSync(commandHeldLeadDir, { recursive: true });
fs.writeFileSync(path.join(commandHeldLeadDir, "manifest.json"), JSON.stringify({ status: "cooled-no-progress" }));
assert.equal(huntTactics({ yield_queue: normalizedCommandRows }, 1, { root: commandTacticsRoot }).length, 0,
  "a real local hold must still remove the row from tactical steering");
fs.rmSync(commandTacticsRoot, { recursive: true, force: true });
assert.equal(commandTactics[0].next_command, fullNextCommand, "hunt tactics must carry the full executable command alongside display text");
const commandRecommendations = huntRecommendations({ hunt_tactics: commandTactics }, 1);
assert.equal(commandRecommendations[0].next_command, fullNextCommand, "hunt recommendations must not overwrite next_command with clipped display text");
assert.equal(commandRecommendations[0].next_hunt_step, fullNextCommand, "next_hunt_step must remain executable for hunter steering");

const actionabilityQueue = [
	{
		kind: "zero-click-scout",
		priority: 250,
		target: "zero-click-scout:awdl-context",
		required_artifact: "bounded scout packet",
	},
	{
		kind: "high-reward-lead",
		priority: 180,
		target: "reachable-parser:quicklook-applejpeg",
		skill: "memory-safety-codec",
		reward_ceiling_usd: 500000,
		expected_value: 105000,
		why: "QuickLook thumbnails -> AppleJPEG near-term conversion",
		required_artifact: "SIP-on distinct-victim QuickLook thumbnail crash or exact conversion blocker",
	},
];
assert.equal(
	topHuntQueueRows(actionabilityQueue)[0].target,
	"zero-click-scout:awdl-context",
	"raw topHuntQueueRows must remain a filter, not mutate queue order",
);
const actionabilityDisplay = queueDisplayMetrics({ yield_queue: actionabilityQueue });
assert.equal(
	actionabilityDisplay.top_hunt_queue[0].target,
	"reachable-parser:quicklook-applejpeg",
	"display top_hunt_queue must rank concrete near-term conversion ahead of contextual scout steering",
);
assert.equal(actionabilityDisplay.top_hunt_queue[0].raw_queue_rank, 2, "ranked top_hunt_queue must preserve original queue rank");
assert.ok(Number(actionabilityDisplay.top_hunt_queue[0].actionability_score) > Number(actionabilityDisplay.top_hunt_queue[1].actionability_score), "ranked top_hunt_queue must expose actionability score for debugging");

const prompt = renderPipelinePrompt(promptMetrics({
yield_queue: [
    {
      kind: "combined-vicinity",
      priority: 122,
      target: "combined-vicinity:quicklook:fda-file-read",
      vicinity: "QuickLook FDA file-read",
      skill: "lead-combiner",
      reward_ceiling_usd: 100000,
      next: "./bin/appleworm-mem workspace -search 'QuickLook FDA file-read' && ./bin/appleworm-mem chain compose -search 'QuickLook FDA file-read' -json -n 20",
      why: "3 open leads share QuickLook FDA file-read vicinity; combine producer/trigger/observer and test one boundary",
      required_artifact: "one shared conversion plan, then a Gate-0 artifact or exact shared blocker",
      reject_if: "a child lead is retried alone without checking sibling primitives",
    },
  ],
  queue_metrics: {
    by_kind: { "combined-vicinity": 1 },
    expected_artifacts: [
      {
        kind: "combined-vicinity",
        target: "combined-vicinity:quicklook:fda-file-read",
        required_artifact: "one shared conversion plan",
      },
    ],
    package_blocker_reasons: {},
  },
  queue_consistency: { open_nodes: 0, missing_evidence_count: 0, walled_open_count: 0, missing_evidence: [], walled_open: [] },
  queue_service: { cycles_observed: 0, by_kind: {} },
  escalations: [],
  submissions: { package_blockers: [], hardware_gated: [], dirs: 0, quarantine: 0 },
  variants: {
    statuses: {},
    products: {},
    macos_coverage: {},
    evidence: {},
    top: [],
    needs_diff_leads: [],
    diffed_leads: [],
    needs_diff_actionability: {},
    running: [],
  },
  feedback: {},
  mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0, detail: "" },
  model_capability: {},
  history: {},
  research_intel: {},
  token_usage: {},
  log_telemetry: { counts: {} },
  conversion: { window: 0, positive_rate: 1, by_outcome: {} },
  pipeline_trend: {},
  capability_opportunities: [],
  resource_posture: {},
}));

assert.match(prompt, /Top hunt steering rows:/);
assert.match(prompt, /combined-vicinity:quicklook:fda-file-read/);
assert.match(prompt, /required_artifact=one shared conversion plan/);
assert.match(prompt, /reject_if=a child lead is retried alone/);
assert.match(prompt, /reward_ceiling_usd=100000/);

const localRuntimeRows = [
	{
		kind: "blocker-unlock",
		priority: 277,
		target: "blocker-unlock:verification-lab",
		lead_key: "blocker-unlock:verification-lab",
		blocker_class: "verification-lab",
	},
	{
		kind: "blocker-unlock",
		priority: 245,
		target: "blocker-unlock:external-admission",
		lead_key: "blocker-unlock:external-admission",
		blocker_class: "external-admission",
	},
	{
		kind: "blocker-unlock",
		priority: 225,
		target: "blocker-unlock:method-rotation",
		lead_key: "blocker-unlock:method-rotation",
		blocker_class: "method-rotation",
	},
	{
		kind: "zero-click-scout",
		priority: 190,
		target: "zero-click-scout:awdl",
		lead_key: "zero-click-scout:awdl",
		next: "write bounded scout packet",
		required_artifact: "bounded candidate packet",
	},
];

assert.deepEqual(
	displayYieldQueueRows({ local_disabled: true, yield_queue: localRuntimeRows }).map((row) => row.target),
	[
		"blocker-unlock:method-rotation",
		"zero-click-scout:awdl",
	],
	"local-disabled display must hide M2/runtime-host unlock rows without hiding local method or hunt work",
);
assert.deepEqual(
	displayYieldQueueRows({ local_disabled: false, yield_queue: localRuntimeRows }).map((row) => row.target),
	localRuntimeRows.map((row) => row.target),
	"runtime-host displays must preserve blocker-unlock rows for M2 service work",
);

const localQueueDisplay = queueDisplayMetrics({ local_disabled: true, yield_queue: localRuntimeRows });
assert.equal(localQueueDisplay.local_disabled_runtime_rows_hidden, 2);
assert.equal(localQueueDisplay.yield_queue_display_total, 2);
assert.equal(localQueueDisplay.yield_queue_display_omitted, 0);
assert.deepEqual(
	localQueueDisplay.yield_queue_display.map((row) => row.target),
	[
		"blocker-unlock:method-rotation",
		"zero-click-scout:awdl",
	],
	"JSON metrics must expose the same local-disabled display queue as the prompt",
);
assert.deepEqual(
	localQueueDisplay.top_hunt_queue.map((row) => row.target),
	["zero-click-scout:awdl"],
	"JSON metrics must expose concrete hunt steering rows without M2-only unlocks or admin rows",
);

const heldRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-local-hold-display-"));
const heldLeadDir = path.join(heldRoot, "work", "leads", "capability-opportunity_critical-output-stale");
fs.mkdirSync(heldLeadDir, { recursive: true });
fs.writeFileSync(path.join(heldLeadDir, "manifest.json"), JSON.stringify({
	status: "cooled-no-progress",
	lead_key: "capability-opportunity:critical-output-stale",
	consecutive_no_progress_holds: 2,
	last_outcome: "hold",
	recent: [{ outcome: "hold", note: "TARGET_TRIGGER_SENT=0; exact-build replay required" }],
}));
const heldQueueRows = [
	{
		kind: "capability-opportunity",
		priority: 214,
		lead_key: "capability-opportunity:critical-output-stale",
		next: "repair critical-output",
	},
	{
		kind: "high-reward-lead",
		priority: 195,
		lead_key: "reachable-parser:quicklook-rtfd",
		target: "reachable-parser:quicklook-rtfd",
		next: "run conversion",
		required_artifact: "Gate-0 artifact",
	},
];
const heldQueueDisplay = queueDisplayMetrics({ runtime_root: heldRoot, yield_queue: heldQueueRows });
assert.equal(heldQueueDisplay.local_hold_rows_hidden, 1, "display metrics must count locally held rows separately from local-disabled rows");
assert.equal(heldQueueDisplay.local_disabled_runtime_rows_hidden, 0, "locally held rows must not be reported as local-disabled runtime rows");
assert.deepEqual(
	heldQueueDisplay.yield_queue_display.map((row) => row.lead_key),
	["reachable-parser:quicklook-rtfd"],
	"operator display must skip rows the hunter will locally hold for exact-build/anchor replay",
);
assert.deepEqual(
	heldQueueDisplay.top_hunt_queue.map((row) => row.lead_key),
	["reachable-parser:quicklook-rtfd"],
	"top hunt queue must not advertise locally held work as the next actionable target",
);

const bulkyQueueDisplay = queueDisplayMetrics({
	yield_queue: [{
		kind: "high-reward-lead",
		priority: 195,
		target: "reachable-parser:afp",
		lead_key: "reachable-parser:afp",
		next: "run conversion",
		why: "A".repeat(1200),
		required_artifact: "B".repeat(1200),
		reject_if: "C".repeat(1200),
		blockers: Array.from({ length: 40 }, (_, i) => `blocker-${i}: ${"D".repeat(200)}`),
		oracle_contract: {
			kind: "required-artifact/reject-if",
			target: "reachable-parser:afp",
			required_artifact: "E".repeat(1200),
			reject_if: "F".repeat(1200),
			oracle: "G".repeat(1200),
			metric: "H".repeat(1200),
			satisfied_by: Array.from({ length: 40 }, (_, i) => `oversized-${i}`),
		},
		conversion_contract: {
			changed_leaf: "I".repeat(1200),
			trusted_field: "J".repeat(1200),
			consumer: "K".repeat(1200),
			input_shape: "L".repeat(1200),
			observer: "M".repeat(1200),
			reject_if: "N".repeat(1200),
		},
	}],
});
const bulkyDisplayRow = bulkyQueueDisplay.yield_queue_display[0];
assert.equal(bulkyDisplayRow.blockers, undefined, "display-only queue rows must not duplicate full blocker payloads");
assert.equal(bulkyDisplayRow.blocker_count, 40, "display-only queue rows must preserve blocker count");
assert.equal(bulkyDisplayRow.status, undefined, "display-only queue rows must omit empty/default fields");
assert.equal(bulkyDisplayRow.next_command, undefined, "display-only queue rows must omit next_command when it duplicates next");
assert.ok(bulkyDisplayRow.required_artifact.length < 400, "display-only required_artifact must be clipped");
assert.ok(bulkyDisplayRow.oracle_contract.required_artifact.length < 340, "display-only oracle contracts must be clipped");
assert.equal(bulkyDisplayRow.oracle_contract.satisfied_by, undefined, "display-only oracle contracts must drop bulky satisfied_by arrays");
assert.ok(bulkyQueueDisplay.top_hunt_queue[0].conversion_contract.trusted_field.length < 320, "top_hunt_queue conversion contracts must be clipped");

const distinctCommandDisplay = queueDisplayMetrics({
	yield_queue: [{
		kind: "high-reward-lead",
		priority: 190,
		target: "reachable-parser:distinct-command",
		next: "show operator-friendly next step",
		next_command: "./bin/appleworm-mem yield-plan -target distinct-command -json",
	}],
});
assert.equal(
	distinctCommandDisplay.yield_queue_display[0].next_command,
	"./bin/appleworm-mem yield-plan -target distinct-command -json",
	"display rows must preserve distinct deterministic next_command values",
);
const longDistinctCommandDisplay = queueDisplayMetrics({
	yield_queue: [{
		kind: "high-reward-lead",
		priority: 190,
		target: "reachable-parser:long-distinct-command",
		next: "show operator-friendly next step",
		next_command: fullNextCommand,
	}],
});
assert.equal(
	longDistinctCommandDisplay.yield_queue_display[0].next_command,
	undefined,
	"display rows must omit long next_command values rather than storing clipped executable-looking text",
);
assert.equal(
	longDistinctCommandDisplay.top_hunt_queue[0].next_command,
	undefined,
	"top_hunt_queue display rows must not expose clipped executable-looking next_command values",
);
assert.equal(
	longDistinctCommandDisplay.yield_queue_display[0].next_truncated,
	true,
	"display rows must retain a typed fragment marker when the executable command is withheld",
);
assert.equal(
	distinctCommandDisplay.yield_queue_display[0].next_truncated,
	undefined,
	"short complete commands must not be marked as fragments",
);

const loopStateRows = yieldQueueRows([{
	kind: "high-reward-lead",
	priority: 196,
	target: "reachable-parser:loop-state-preserved",
	next: "repair no-progress loop",
	required_artifact: "prompt row carries typed loop state",
	reject_if: "progress marker omitted from overseer prompt",
	stop_rule: "node runner/test-pipeline-metrics-hunt-queue.mjs includes loop state row fields",
	loop_kind: "proactive",
	loop_trigger: "feedback-row",
	progress_marker: "queue display row loop-state counter changes",
	resource_delta: true,
}]);
assert.equal(loopStateRows[0].loop_kind, "proactive", "yield queue normalization must preserve loop_kind");
assert.equal(loopStateRows[0].loop_trigger, "feedback-row", "yield queue normalization must preserve loop_trigger");
assert.equal(loopStateRows[0].progress_marker, "queue display row loop-state counter changes", "yield queue normalization must preserve progress_marker");
assert.equal(loopStateRows[0].resource_delta, true, "yield queue normalization must preserve resource_delta");
assert.match(loopStateRows[0].stop_rule, /test-pipeline-metrics-hunt-queue/, "yield queue normalization must preserve stop_rule");
const loopStateDisplay = queueDisplayMetrics({ yield_queue: loopStateRows });
assert.equal(loopStateDisplay.yield_queue_display[0].loop_kind, "proactive", "display rows must keep loop_kind");
assert.equal(loopStateDisplay.yield_queue_display[0].loop_trigger, "feedback-row", "display rows must keep loop_trigger");
assert.equal(loopStateDisplay.yield_queue_display[0].progress_marker, "queue display row loop-state counter changes", "display rows must keep progress_marker");
assert.equal(loopStateDisplay.yield_queue_display[0].resource_delta, true, "display rows must keep resource_delta");
const loopStatePrompt = renderPipelinePrompt(promptMetrics({
	yield_queue: loopStateRows,
	...loopStateDisplay,
	queue_metrics: { by_kind: { "high-reward-lead": 1 }, expected_artifacts: [], package_blocker_reasons: {} },
}));
assert.match(loopStatePrompt, /loop_kind=proactive/, "prompt rows must expose loop_kind for recurring loop routing");
assert.match(loopStatePrompt, /loop_trigger=feedback-row/, "prompt rows must expose loop_trigger for recurring loop routing");
assert.match(loopStatePrompt, /progress_marker=queue display row loop-state counter changes/, "prompt rows must expose progress_marker for no-progress decisions");
assert.match(loopStatePrompt, /stop_rule=node runner\/test-pipeline-metrics-hunt-queue\.mjs includes loop state row fields/, "prompt rows must expose objective stop_rule");
assert.match(loopStatePrompt, /resource_delta=true/, "prompt rows must expose resource_delta when present");

const longQueueDisplay = queueDisplayMetrics({
	yield_queue: Array.from({ length: 120 }, (_, i) => ({
		kind: "high-reward-lead",
		priority: 200 - i,
		target: `reachable-parser:long-${i}`,
		required_artifact: `artifact ${i}`,
	})),
});
assert.equal(longQueueDisplay.yield_queue_display.length, 80, "display-only queue projection must stay bounded for JSON/prompt token economy");
assert.equal(longQueueDisplay.yield_queue_display_total, 120, "bounded display projection must preserve total filtered row count");
assert.equal(longQueueDisplay.yield_queue_display_omitted, 40, "bounded display projection must report omitted rows");
assert.equal(longQueueDisplay.top_hunt_queue.length, 32, "derived top_hunt_queue must stay bounded for JSON/prompt token economy");
assert.equal(longQueueDisplay.top_hunt_queue[0].target, "reachable-parser:long-0");
assert.equal(longQueueDisplay.top_hunt_queue.at(-1).target, "reachable-parser:long-31");

assert.equal(
	pipelineQueueRowCount({ yield_queue: longQueueDisplay.yield_queue_display, yield_queue_full_count: 120 }),
	120,
	"renderers must preserve full queue counts when status snapshots compact yield_queue to display rows",
);
const compactStatusPrompt = renderPipelinePrompt(promptMetrics({
	yield_queue: undefined,
	yield_queue_display: longQueueDisplay.yield_queue_display,
	yield_queue_full_count: 120,
	...longQueueDisplay,
	queue_metrics: { by_kind: { "high-reward-lead": 120 }, expected_artifacts: [], package_blocker_reasons: {} },
}));
assert.match(compactStatusPrompt, /Queue display summary: raw_rows=120 display_rows=80\/120 display_omitted=40/, "prompt summary must report full queue count for compacted status snapshots");
assert.match(compactStatusPrompt, /Yield queue\/submissions: queue_rows=120 display_rows=80\/120 display_omitted=40/, "prompt queue line must not mistake compact display rows for full queue size");
assert.equal(
	displayYieldQueueRows({ yield_queue_display: longQueueDisplay.yield_queue_display, yield_queue_full_count: 120 }).length,
	80,
	"display helpers must accept compact status snapshots where yield_queue is omitted",
);
const compactStatusSlack = renderPipelineSlack(promptMetrics({
	yield_queue: undefined,
	yield_queue_display: longQueueDisplay.yield_queue_display,
	yield_queue_full_count: 120,
	...longQueueDisplay,
	queue_metrics: { by_kind: { "high-reward-lead": 120 }, expected_artifacts: [], package_blocker_reasons: {} },
}));
assert.match(compactStatusSlack, /Queue: rows=120/, "Slack renderer must preserve full queue count for compact status snapshots");
assert.match(compactStatusSlack, /Top queue:[\s\S]*reachable-parser:long-0/, "Slack renderer must display queue rows from yield_queue_display when raw yield_queue is omitted");

const huntRowBeyondDisplayCap = {
	kind: "high-reward-lead",
	priority: 110,
	target: "reachable-parser:hidden-after-display-cap",
	required_artifact: "distinct-victim Gate-0 artifact beyond display cap",
	reject_if: "prompt steering drops executable hunt rows behind admin backlog",
};
const adminHeavyQueue = [
	...Array.from({ length: 80 }, (_, i) => ({
		kind: "package-blocker",
		priority: 300 - i,
		target: `package-blocker:admin-${i}`,
		required_artifact: `package admin artifact ${i}`,
	})),
	huntRowBeyondDisplayCap,
];
const adminHeavyDisplay = queueDisplayMetrics({ yield_queue: adminHeavyQueue });
assert.equal(adminHeavyDisplay.yield_queue_display.length, 80, "display projection fixture must hide the executable row behind the cap");
assert.equal(
	adminHeavyDisplay.yield_queue_display.some((row) => row.target === huntRowBeyondDisplayCap.target),
	false,
	"bounded display projection must not contain the hidden executable row",
);
assert.equal(adminHeavyDisplay.top_hunt_queue[0].target, huntRowBeyondDisplayCap.target, "full-queue top_hunt_queue must preserve executable rows beyond display cap");
const adminHeavyPrompt = renderPipelinePrompt(promptMetrics({
	yield_queue: adminHeavyQueue,
	...adminHeavyDisplay,
	queue_metrics: {
		by_kind: { "package-blocker": 80, "high-reward-lead": 1 },
		expected_artifacts: [],
		package_blocker_reasons: {},
	},
}));
assert.match(
	adminHeavyPrompt,
	/Top hunt steering rows:[\s\S]*reachable-parser:hidden-after-display-cap[\s\S]*distinct-victim Gate-0 artifact beyond display cap/,
	"prompt steering must use full-queue top_hunt_queue, not recompute hunt rows from the bounded display projection",
);
const adminHeavySlack = renderPipelineSlack(promptMetrics({
	yield_queue: adminHeavyQueue,
	...adminHeavyDisplay,
	queue_metrics: {
		by_kind: { "package-blocker": 80, "high-reward-lead": 1 },
		expected_artifacts: [],
		package_blocker_reasons: {},
	},
}));
assert.match(
	adminHeavySlack,
	/Top hunt queue:[\s\S]*reachable-parser:hidden-after-display-cap/,
	"Slack/control-plane summary must surface full-queue top_hunt_queue before the raw display queue",
);

const localRuntimePrompt = renderPipelinePrompt(promptMetrics({
	local_disabled: true,
	yield_queue: localRuntimeRows,
	...localQueueDisplay,
	queue_metrics: {
		by_kind: { "blocker-unlock": 3, "zero-click-scout": 1 },
		expected_artifacts: [],
		package_blocker_reasons: {},
	},
}));

assert.doesNotMatch(localRuntimePrompt, /blocker-unlock:verification-lab/);
assert.doesNotMatch(localRuntimePrompt, /blocker-unlock:external-admission/);
assert.match(localRuntimePrompt, /local_disabled_runtime_rows_hidden=2/);
assert.match(localRuntimePrompt, /display_rows=2\/2 display_omitted=0/);
assert.match(localRuntimePrompt, /blocker-unlock:method-rotation/);
assert.match(localRuntimePrompt, /zero-click-scout:awdl/);

const longVariantSamples = Array.from({ length: 160 }, (_, i) => ({
	cve: `CVE-2099-${String(i).padStart(4, "0")}`,
	product: "macOS",
	component: `LongVariantComponent${i}`,
	status: "needs-run",
	status_substatus: "unclassified-taxonomy",
	category: "memory_corruption",
	vuln_class: "parser",
	impact: `long variant detail ${"x".repeat(160)}`,
	path: `work/very-long-missing-evidence-${i}.json`,
	priority: 100 + i,
}));
const clippedLocalRuntimePrompt = renderPipelinePrompt(promptMetrics({
	local_disabled: true,
	yield_queue: localRuntimeRows,
	queue_metrics: {
		by_kind: { "blocker-unlock": 3, "zero-click-scout": 1 },
		expected_artifacts: [],
		package_blocker_reasons: {},
	},
	variants: {
		unclassified_taxonomy: { total: longVariantSamples.length, samples: longVariantSamples },
		evidence: { missing_count: longVariantSamples.length, missing: longVariantSamples },
		macos_coverage: {
			target_count: 5,
			usable_inputs: 0,
			expected_pairs: 80,
			ready_pairs: 0,
			cached_pairs: 0,
			pairs: longVariantSamples.slice(0, 80).map((row, i) => ({
				old_version: `26.${i}`,
				old_build: `25G${i}`,
				new_version: `27.${i}`,
				new_build: `26A${i}`,
				ready: false,
				cached: false,
				kernel_ready: false,
				missing_inputs: [`${row.component}-${"y".repeat(120)}`],
				missing_kernel_inputs: [`${row.component}-kernel-${"z".repeat(120)}`],
			})),
		},
	},
}));

assert.match(clippedLocalRuntimePrompt, /truncated middle/);
assert.match(clippedLocalRuntimePrompt, /local_disabled_runtime_rows_hidden=2/);
assert.match(clippedLocalRuntimePrompt, /zero-click-scout:awdl/);
assert.doesNotMatch(clippedLocalRuntimePrompt, /blocker-unlock:verification-lab/);

const preconditionStarvationAlerts = queueStarvationAlerts({
	yield_queue: [{
		kind: "research-intel-precondition",
		status: "precondition-missing",
		target: "research-intel-thumbnail-zero-click-victim-artifact-template",
		priority: 500,
		reward_ceiling_usd: 2000000,
		required_artifact: "runtime precondition proof before CVE diff",
	}],
	queue_metrics: { by_kind: { "research-intel-precondition": 1 } },
	queue_service: {
		cycles_observed: 20,
		starvation_cycles: 6,
		by_kind: { "research-intel-precondition": { cycles_since: 20 } },
	},
}, { threshold_cycles: 6 });
assert.deepEqual(preconditionStarvationAlerts, [], "precondition-missing rows must not create runnable queue-starvation alerts");

console.log("ok - test-pipeline-metrics-hunt-queue");

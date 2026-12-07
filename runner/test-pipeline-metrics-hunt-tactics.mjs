import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { actionabilityOrderedYieldRows, huntActionabilityUrgency } from "./hunt-actionability.mjs";
import { activePackageBlocker, activeSubmissionPackageBlocker, huntRecommendations, huntTactics, packageBlockerReason, renderPipelinePrompt, renderPipelineSlack, topHuntQueueRows, yieldQueueRows } from "./pipeline-metrics.mjs";
import { PACKAGE_BLOCKER_KINDS, PACKAGE_READY_BLOCKING_KINDS, PIPELINE_ACTIONABLE_HUNT_KINDS, QUEUE_KIND } from "./queue-kinds.mjs";

const pipelineMetricsSource = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8");

const localHoldRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pipeline-hunt-hold-"));
try {
  const heldKey = "variant:held-lead";
  const heldDir = path.join(localHoldRoot, "work", "leads", "variant_held-lead");
  fs.mkdirSync(heldDir, { recursive: true });
  fs.writeFileSync(path.join(heldDir, "manifest.json"), JSON.stringify({ status: "cooled-no-progress", last_outcome: "hold" }));
  const rows = [
    { kind: "variant-diff", lead_key: heldKey, status: "open", priority: 200 },
    { kind: "variant-diff", lead_key: "variant:runnable-lead", status: "open", priority: 150 },
  ];
  assert.deepEqual(huntTactics({ yield_queue: rows }, 6, { root: localHoldRoot }).map((row) => row.lead),
    ["variant:runnable-lead"], "a locally held lead must not be recommended ahead of a runnable sibling");
} finally {
  fs.rmSync(localHoldRoot, { recursive: true, force: true });
}

const leafAttributionRow = {
	kind: "variant-diff",
	lead_key: "apple-cve-cve-2026-28904-safari-26-5-webkit",
	status: "changed-leaf-required",
	skill: "browser-sandbox-chain",
	reward_ceiling_usd: 50000,
	required_artifact: "CVE-specific changed leaf, semantic diff, trusted field, and runtime reach plan",
};
assert.equal(
	huntActionabilityUrgency(leafAttributionRow),
	"leaf-attribution",
	"pre-attribution WebKit variants must derive the changed leaf before Target Flag conversion",
);
assert.equal(
	huntActionabilityUrgency({
		...leafAttributionRow,
		status: "open",
		conversion_contract: {
			changed_leaf: "JSC::AssemblerBuffer::outOfLineGrow",
			trusted_field: "m_index",
			consumer: "stock Safari WebContent",
		},
	}),
	"target-flag-conversion",
	"an attributed WebKit variant with a concrete conversion contract must retain Target Flag routing",
);
assert.match(pipelineMetricsSource, /PIPELINE_YIELD_QUEUE_N[\s\S]*: 300/, "pipeline metrics must use a wide tactical window so deeper package repair/upgrade rows remain visible");
assert.match(pipelineMetricsSource, /String\(PIPELINE_YIELD_QUEUE_N\)/, "yield-plan metrics fetch must use the shared tactical window constant");
assert.match(pipelineMetricsSource, /"yield-plan", "next", "-json"[\s\S]*"-autonomous"/, "pipeline metrics must fetch autonomous yield queue, not human package handoffs");
assert.match(pipelineMetricsSource, /related_lead_keys[\s\S]*slice\(0, 32\)/, "pipeline metrics must preserve deep related_lead_keys for hardware synthesis coverage");
assert.match(pipelineMetricsSource, /audioaccessory\|\\bble\\b\|corebluetooth/, "pipeline hardware tactic routing must match BLE as a token, not inside ordinary words");
assert.match(pipelineMetricsSource, /blockers:\s+Array\.isArray\(r\.blockers\)/, "pipeline metrics must preserve structured package blockers");
assert.match(pipelineMetricsSource, /row\.blocker_reason = packageBlockerReason\(row\)/, "pipeline metrics must expose row-level structured package blocker reasons");
assert.match(pipelineMetricsSource, /chain_probability:\s+row\.chain_probability/, "pipeline metrics must preserve chain probability in display rows");
assert.match(pipelineMetricsSource, /confirmation_debt:\s+row\.confirmation_debt/, "pipeline metrics must preserve confirmation debt in display rows");
assert.match(pipelineMetricsSource, /QUEUE_DEFERRED_STATUSES[\s\S]*"missing-version-cache"/, "pipeline starvation/actionability routing must defer missing-version-cache rows");
assert.match(pipelineMetricsSource, /PACKAGE_BLOCKER_KINDS[\s\S]*"package-quarantine"/, "pipeline metrics must keep package-quarantine rows visible to overseer auto-triage");
assert.match(pipelineMetricsSource, /function packageBlockerReason\(row = \{\}\)/, "pipeline metrics must classify package blocker reasons from structured rows");
assert.match(pipelineMetricsSource, /function packageRowHasQuietStatus\(row = \{\}\)/, "pipeline metrics must centralize row-level quiet package status/substatus routing");
assert.match(pipelineMetricsSource, /function activePackageBlocker\(row = \{\}\)[\s\S]*!packageRowHasQuietStatus\(row\)/, "pipeline metrics must exclude quiet terminal package statuses and substatuses from active blocker accounting");
assert.match(pipelineMetricsSource, /function submitReadyHumanPackageHandoffRow\(row = \{\}\)[\s\S]*row\.status_substatus/, "pipeline metrics human package handoff predicate must check status_substatus");
assert.match(pipelineMetricsSource, /package_blockers: queue\.filter\(activeSubmissionPackageBlocker\)/, "submission blocker metrics must only expose package-provenanced active blockers");
assert.equal(packageBlockerReason({ why: "protected data more proof/impact" }), QUEUE_KIND.IMPACT_UPGRADE, "package blocker reason classifier must identify impact-upgrade work");
for (const kind of [QUEUE_KIND.IMPACT_UPGRADE, QUEUE_KIND.CHAIN_COMPONENT, QUEUE_KIND.TARGET_FLAG_UPGRADE]) {
	assert.ok(PACKAGE_BLOCKER_KINDS.has(kind), `queue taxonomy must make ${kind} a package blocker`);
}
for (const kind of [QUEUE_KIND.CHAIN_UPGRADE, QUEUE_KIND.CHAIN_LANE_CLUSTER, QUEUE_KIND.COMBINED_VICINITY, QUEUE_KIND.CONVERSION_PRESSURE, QUEUE_KIND.STALE_STAGE]) {
	assert.ok(PACKAGE_READY_BLOCKING_KINDS.has(kind), `queue taxonomy must make ${kind} block package-ready suppression`);
}
for (const kind of ["variant-mutation", "parser-audit-backlog", "finding-audit", "webkit-sanitizer-lead"]) {
	assert.ok(PIPELINE_ACTIONABLE_HUNT_KINDS.has(kind), `queue taxonomy must make ${kind} actionable pipeline hunt work`);
}
assert.equal(packageBlockerReason({ kind: QUEUE_KIND.TARGET_FLAG_UPGRADE, status: "triage-ready", blocker_class: "target-flag" }), "target-flag", "Target Flag package blockers must not collapse into generic status blockers");
assert.match(pipelineMetricsSource, /return "missing-zip"/, "package blocker reason classifier must identify missing ZIP work");
assert.equal(packageBlockerReason({ why: "protected data evidence" }), QUEUE_KIND.IMPACT_UPGRADE, "impact-upgrade package blockers must not collapse into generic evidence");
assert.equal(packageBlockerReason({ kind: QUEUE_KIND.PACKAGE_UPGRADE, required_artifact: "runtime evidence" }), "upgrade-review", "package-upgrade rows must not collapse into generic evidence repair");
assert.equal(packageBlockerReason({
  kind: "package-upgrade",
  status: "triage-ready",
  why: "PACKAGE_STATUS=triage-ready; needs red-team/maximality decision before submit-ready",
  required_artifact: "red-team maximality pass: best reachable tier attempted, then PACKAGE_STATUS set submit-ready, hold, or not-ready exact blocker",
  blockers: [
    "PACKAGE_STATUS=triage-ready",
    "required artifact: red-team maximality pass with runtime artifact and named evidence",
  ],
}), "upgrade-review", "triage-ready package-upgrade rows must not be collapsed into generic evidence repair");
assert.equal(packageBlockerReason({
  kind: "package-upgrade",
  status: "hold",
  why: "PACKAGE_STATUS=hold; analyst verdict preserved",
  required_artifact: "red-team maximality pass",
}), "status-hold", "held package-upgrade rows must not remain upgrade-review work");
assert.equal(packageBlockerReason({
  kind: "package-upgrade",
  status: "hold",
  blocker_reason: "lab-base-resolved",
  reason: "target-exact-vm-base-missing",
  blocker_class: "lab-base-absent",
  blockers: [
    "package_status_reason=target-exact-vm-base-missing",
    "package_status_blocker_class=lab-base-absent",
    "required_build=26A434",
  ],
}), "lab-base-resolved", "explicit resolved lab-base package holds must survive quiet hold normalization");
assert.equal(yieldQueueRows([{
  kind: "package-upgrade",
  target: "submissions/1790297205-com-apple-filesystems-udf-race-toctou-getstreamdir",
  status: "hold",
  blocker_reason: "lab-base-resolved",
  blocker_class: "lab-base-absent",
  blockers: [
    "package_status_reason=target-exact-vm-base-missing",
    "package_status_blocker_class=lab-base-absent",
    "required_build=26A434",
  ],
}])[0]?.blocker_reason, "lab-base-resolved", "yield queue normalization must preserve resolved lab-base blocker_reason before package blocker bucketing");
assert.equal(packageBlockerReason({
  kind: "package-quarantine",
  status: "draft",
  required_artifact: "do not package this claim; revive only with tier-changing protected bytes",
}), "chain-only", "package-quarantine rows must retain chain-only blocker reason for auto-triage");
assert.equal(packageBlockerReason({
	kind: "target-flag-upgrade",
	status: "gated-review",
	why: "target-flag: user-level privilege escalation/root code execution package marked not_applicable",
	required_artifact: "real Target Flag capture, or FLAG_NOT_CAPTURED=hard_wall primitive, target, failed conversion step, alternate shaping, root cause",
}), "target-flag", "Target Flag upgrade rows must keep precise blocker reason even with gated-review status");
assert.equal(packageBlockerReason({
	kind: "package-repair",
	blocker_reason: "report-template-placeholder",
	why: "apple/REPORT.md: contains EDIT placeholder",
	required_artifact: "filled impact/reproduction/platform fields tied to named raw evidence",
}), "report-template-placeholder", "explicit package blocker reason from yield queue must be preserved");
assert.match(pipelineMetricsSource, /Package blocker details:/, "pipeline prompt must render dedicated package blocker details");
assert.equal(activePackageBlocker({
	kind: "package-repair",
	target: "submissions/quarantine/1784000001-recoverable-package",
	status: "unset",
}), false, "recoverable quarantine backlog must not count as an active submission blocker");
assert.equal(activePackageBlocker({
	kind: "package-repair",
	lead_key: "submissions/1784000001-recoverable-package",
	package_dir: "submissions/quarantine/1784000001-recoverable-package",
	status: "draft",
}), false, "quarantine package_dir must outrank restored package lead_key in active blocker accounting");
assert.equal(activePackageBlocker({
	kind: "package-repair",
	target: "submissions/1784000001-active-package",
	status: "unset",
}), true, "active submission repair work must still count as a submission blocker");
assert.equal(activePackageBlocker({
	kind: "package-repair",
	target: "submissions/1784000002-operator-gated-package",
	status: "gated-review",
	owner: "operator",
}), false, "operator-gated review packages must not count as autonomous submission blockers");
assert.equal(activePackageBlocker({
	kind: "package-repair",
	target: "submissions/1784000003-autonomous-repair-package",
	status: "gated-review",
	owner: "autonomous",
	blocker_class: "repackage-needed",
}), true, "autonomous repackage-needed packages must remain active submission blockers");
assert.match(pipelineMetricsSource, /const TERMINAL_PACKAGE_STATUSES = new Set\(\[[^\]]*"duplicate-suppressed"/, "terminal package status family must include resolved duplicates, mirroring the Go control plane");
assert.equal(activePackageBlocker({
	kind: "package-upgrade",
	target: "submissions/1784000004-duplicate-suppressed-package",
	status: "duplicate-suppressed",
	owner: "operator",
}), false, "a package closed as a duplicate of a suppressed canonical must not count as an active submission blocker");
assert.equal(activePackageBlocker({
	kind: "package-upgrade",
	target: "submissions/1784000005-duplicate-sent-package",
	status: "duplicate-submitted",
}), false, "duplicate-submitted must canonicalize to the terminal duplicate-sent family");
assert.equal(activePackageBlocker({
	kind: "package-upgrade",
	target: "submissions/1784000005-duplicate-substatus-package",
	status: "open",
	status_substatus: "duplicate-submitted",
	owner: "autonomous",
	blocker_class: "package-lint",
}), false, "duplicate-submitted substatus must not reopen package blockers through stale autonomous repair metadata");
assert.equal(activePackageBlocker({
	kind: "package-repair",
	target: "submissions/1784000005-follow-up-package",
	status: "follow-up-evidence",
	owner: "autonomous",
	blocker_class: "package-lint",
}), false, "follow-up evidence packages must not count as active submission blockers");
assert.equal(activePackageBlocker({
	kind: "package-repair",
	target: "submissions/1784000005-follow-up-substatus-package",
	status: "open",
	status_substatus: "follow-up-evidence",
	owner: "autonomous",
	blocker_class: "package-lint",
}), false, "follow-up evidence substatus must not count as active submission blockers");
assert.equal(activePackageBlocker({
	kind: "package-upgrade",
	target: "submissions/1784000005-addendum-package",
	status: "addendum-ready",
	owner: "autonomous",
	blocker_class: "package-lint",
}), false, "addendum-ready packages must not count as active submission blockers");
assert.equal(activePackageBlocker({
	kind: "package-upgrade",
	target: "submissions/1784000005-quarantined-substatus-package",
	status: "open",
	status_substatus: "quarantined",
	owner: "autonomous",
	blocker_class: "package-lint",
}), false, "quarantined substatus must not count as an active submission blocker");
assert.equal(activePackageBlocker({
	kind: "package-upgrade",
	target: "submissions/1784000006-submit-ready-package",
	status: "submit-ready",
	blocker_reason: "upgrade-review",
	required_artifact: "pending human portal upload",
}), false, "plain submit-ready handoff package rows must not count as active submission blockers");
assert.equal(activePackageBlocker({
	kind: "impact-upgrade",
	lead_key: "submissions/1787574032-ColorSync-privileged-sink-gap",
	status: "hold",
	owner: "autonomous",
	blocker_class: "insufficient-impact",
}), true, "autonomous insufficient-impact hold must remain visible as active conversion work");
assert.equal(activeSubmissionPackageBlocker({
	kind: "impact-upgrade",
	lead_key: "submissions/1787574032-ColorSync-privileged-sink-gap",
	status: "hold",
	owner: "autonomous",
	blocker_class: "insufficient-impact",
}), true, "package-backed conversion work must remain visible in submission health");
assert.equal(activeSubmissionPackageBlocker({
	kind: "impact-upgrade",
	lead_key: "research-intel-launchservices-uti-handler-tcc-confusion",
	status: "open",
	required_artifact: "TCC Target Flag or a non-TCC chain impact",
}), false, "research conversion work without submissions path provenance must not become a submission package blocker");
assert.equal(packageBlockerReason({
	kind: "impact-upgrade",
	lead_key: "submissions/1787574032-ColorSync-privileged-sink-gap",
	status: "hold",
	owner: "autonomous",
	blocker_class: "insufficient-impact",
}), "insufficient-impact", "autonomous insufficient-impact hold must not collapse to generic status-hold");
assert.equal(activePackageBlocker({
	kind: "impact-upgrade",
	lead_key: "submissions/1787574032-ColorSync-privileged-sink-gap",
	status: "hold",
	owner: "operator",
	blocker_class: "insufficient-impact",
}), false, "operator held impact packages remain quiet");
assert.equal(activePackageBlocker({
	kind: "package-upgrade",
	target: "submissions/1784000006-draft-package",
	status: "draft",
}), true, "a genuinely draft package must still count as an active submission blocker");
assert.equal(activePackageBlocker({
	kind: "package-upgrade",
	target: "submissions/1784000007-autonomous-duplicate-package",
	status: "duplicate-suppressed",
	owner: "autonomous",
	blocker_class: "package-lint",
}), false, "terminal duplicate status outranks autonomous package-lint repair routing");
assert.deepEqual(topHuntQueueRows([
	{ kind: "high-reward-lead", lead_key: "follow-up-evidence-row", status: "follow-up-evidence", next: "same-ticket follow-up evidence", priority: 300 },
	{ kind: "chain-upgrade", lead_key: "addendum-ready-row", status: "addendum-ready", next: "same-ticket addendum", priority: 290 },
	{ kind: "chain-upgrade", lead_key: "fresh-row", status: "open", next: "real work", priority: 100 },
]).map((row) => row.lead_key), ["fresh-row"], "follow-up/addendum lifecycle rows must not appear as actionable hunt work");
assert.deepEqual(topHuntQueueRows([
	{ kind: "high-reward-lead", lead_key: "generic-held-row", status: "hold", next: "operator/package blocker", priority: 380 },
	{ kind: "high-reward-lead", lead_key: "quarantined-row", status: "quarantine", next: "quarantined package owns it", priority: 370 },
	{ kind: "high-reward-lead", lead_key: "blocked-row", status: "blocked", next: "blocked work", priority: 360 },
	{ kind: "high-reward-lead", lead_key: "triage-ready-row", status: "triage-ready", next: "pending human review", priority: 350 },
	{ kind: "high-reward-lead", lead_key: "review-ready-row", status: "review-ready", next: "pending human review", priority: 340 },
	{ kind: "high-reward-lead", lead_key: "gated-review-row", status: "gated-review", next: "pending human gate", priority: 330 },
	{ kind: "high-reward-lead", lead_key: "gated-row", status: "gated", next: "pending human gate", priority: 320 },
	{ kind: "high-reward-lead", lead_key: "not-ready-row", status: "not-ready", next: "closed package decision", priority: 310 },
	{ kind: "chain-upgrade", lead_key: "fresh-row", status: "open", next: "real work", priority: 100 },
]).map((row) => row.lead_key), ["fresh-row"], "hold, quarantined, review, gated, blocked, and not-ready lifecycle rows must not appear as actionable hunt work");
assert.deepEqual(topHuntQueueRows([
	{ kind: "high-reward-lead", lead_key: "submit-ready-substatus-handoff", status: "open", status_substatus: "submit-ready", next: "pending portal upload", priority: 320 },
	{ kind: "high-reward-lead", lead_key: "gated-review-substatus-handoff", status: "open", status_substatus: "gated-review", owner: "external", next: "pending human review", priority: 310 },
	{ kind: "high-reward-lead", lead_key: "fresh-row", status: "open", next: "real work", priority: 100 },
]).map((row) => row.lead_key), ["fresh-row"], "submit-ready/gated-review status_substatus handoffs must not appear as actionable hunt work");
assert.deepEqual(topHuntQueueRows([
	{ kind: "target-flag-upgrade", lead_key: "gated-review-target-flag-repair", status: "gated-review", owner: "autonomous", blocker_class: "target-flag", next: "capture real Target Flag", priority: 255 },
]).map((row) => row.lead_key), ["gated-review-target-flag-repair"], "autonomous gated-review Target Flag repair rows must remain actionable");
assert.deepEqual(topHuntQueueRows([
	{ kind: "target-flag-upgrade", lead_key: "submit-ready-substatus-target-flag", status: "open", status_substatus: "submit-ready", owner: "autonomous", blocker_class: "target-flag", next: "capture real Target Flag", priority: 250 },
]).map((row) => row.lead_key), ["submit-ready-substatus-target-flag"], "submit-ready status_substatus Target Flag repair rows must remain actionable");
assert.deepEqual(topHuntQueueRows([
	{ kind: "high-reward-lead", lead_key: "precondition-status-row", status: "precondition-missing", next: "wait for runtime precondition", priority: 410 },
	{ kind: "high-reward-lead", lead_key: "precondition-substatus-row", status: "open", status_substatus: "precondition-missing", next: "wait for runtime precondition", priority: 400 },
	{ kind: "chain-upgrade", lead_key: "duplicate-substatus-row", status: "open", status_substatus: "duplicate-submitted", next: "closed in submitted-surface ledger", priority: 390 },
	{ kind: "high-reward-lead", lead_key: "follow-up-substatus-row", status: "open", status_substatus: "follow-up-evidence", next: "same-ticket follow-up evidence", priority: 380 },
	{ kind: "variant-needs-diff", lead_key: "missing-cache-substatus-row", status: "needs-diff", status_substatus: "missing-version-cache", next: "stage version cache", priority: 370 },
	{ kind: "variant-needs-diff", lead_key: "queued-diff-substatus-row", status: "needs-diff", status_substatus: "queued-diff", next: "run semantic diff", priority: 360 },
	{ kind: "target-flag-upgrade", lead_key: "hold-conversion-row", status: "hold", owner: "autonomous", blocker_class: "target-flag", required_artifact: "real Target Flag capture", priority: 350 },
	{ kind: "target-flag-upgrade", lead_key: "hold-substatus-conversion-row", status: "open", status_substatus: "hold", owner: "autonomous", blocker_class: "target-flag", required_artifact: "real Target Flag capture", priority: 340 },
]).map((row) => row.lead_key), ["queued-diff-substatus-row", "hold-conversion-row", "hold-substatus-conversion-row"], "top hunt rows must honor deferred package substatuses without suppressing runnable diff or conversion repair work");

const queue = [
  {
    kind: "combined-vicinity",
    priority: 122,
    target: "combined-vicinity:rapportd:rti",
    lead_key: "combined-vicinity:rapportd:rti",
    vicinity: "rapportd RemoteTextInput/RTI",
    next: "live owned companion/Mirroring/UC or presenting AutoFill session delta",
    reward_ceiling_usd: 100000,
  },
  {
    kind: "combined-vicinity",
    priority: 122,
    target: "combined-vicinity:safari-webkit:browser-sandbox",
    lead_key: "combined-vicinity:safari-webkit:browser-sandbox",
    surface: "Safari / WebKit / JavaScriptCore / WebContent / GPU and broker services",
    vicinity: "Safari/WebKit browser sandbox",
    next: "obtain current-build stock Safari/WebContent producer",
    reward_ceiling_usd: 100000,
  },
  {
    kind: "combined-vicinity",
    priority: 116,
    target: "combined-vicinity:quicklook:fda-file-read",
    lead_key: "combined-vicinity:quicklook:fda-file-read",
    vicinity: "QuickLook FDA file-read",
    skill: "lead-combiner",
    next: "./bin/appleworm-mem chain compose -search 'QuickLook FDA file-read' -json -n 20",
    why: "3 open leads share QuickLook FDA file-read vicinity",
    required_artifact: "Gate-0 artifact or one exact shared blocker",
    reject_if: "child lead retried alone without checking sibling primitives",
    reward_ceiling_usd: 100000,
  },

  {
    kind: "target-flag-upgrade",
    priority: 122,
    target: "submissions/revisiond-target-flag",
    lead_key: "submissions/revisiond-target-flag",
    skill: "apple-target-flags",
    next: "./bin/appleworm-mem yield-plan flags -text 'revisiond Target Flag capture' && ./bin/appleworm-mem package-lint -dir submissions/revisiond-target-flag",
    required_artifact: "Target Flag capture, or FLAG_NOT_CAPTURED=hard_wall with primitive, target, failed conversion step, alternate shaping, and root cause",
    reject_if: "package marked submit-ready before FLAG_CAPTURED or complete FLAG_NOT_CAPTURED=hard_wall evidence",
    reward_ceiling_usd: 100000,
  },

  {
    kind: "capability-opportunity",
    priority: 95,
    target: "capability-opportunity:loop-fix",
    lead_key: "capability-opportunity:loop-fix",
  },
  {
    kind: "chain-upgrade",
    priority: 105,
    target: "backupd LimitedBackupdConnection (com.apple.backupd.sandbox.xpc):limitedbackupdconnection-fda-confused-deputy",
    lead_key: "backupd LimitedBackupdConnection (com.apple.backupd.sandbox.xpc):limitedbackupdconnection-fda-confused-deputy",
    next: "./bin/appleworm-mem yield-plan harness -lane reachability-harness-generator",
  },

  {
    kind: "stale-stage",
    priority: 110,
    target: "nehelper-CacheManager-VPN-config:package-lint",
    lead_key: "nehelper-CacheManager-VPN-config:package-lint",
    next: "./bin/appleworm-mem yield-plan stage -text 'nehelper package-lint sandbox-data-primitive hold'",
    reward_ceiling_usd: 100000,
  },

  {
    kind: "hardware-synthesis",
    priority: 97,
    target: "hardware-synthesis:bluetooth",
    lead_key: "hardware-synthesis:bluetooth",
    next: "Bluetooth peripheral/accessory blocker",
  },
];

function metricsFixture() {
  return {
    hunter: { cycles_window: 0, window_min: 60, run_total: 0, active: 0, providers: "" },
    hunter_throughput: { completed_cycles_per_hour: 0, focused_lead_starts_per_hour: 0, focused_lead_starts_window: 0, window_source: "test" },
    hunter_time_health: { window_source: "test", killed_cycles_window: 0, timeout_kills_window: 0, stall_kills_window: 0, early_kills_window: 0, stall_deferrals_window: 0, kill_rate_per_finished_cycle: 0, threshold_warnings: [] },
    resource_posture: { mode: "normal", pause: false, worker_cap: 1, counts: {}, sample: {}, reasons: [] },
    yield_queue: queue,
    hunt_tactics: huntTactics({ yield_queue: queue }),
    queue_metrics: { by_kind: { "combined-vicinity": 3, "hardware-synthesis": 1 }, front_by_kind: {}, front_window: 3, stale_stage_front_count: 0, combined_vicinity_count: 3, package_blocker_reasons: {}, expected_artifacts: [] },
    queue_consistency: { open_nodes: 0, walled_open_count: 0, missing_evidence_count: 0, walled_open: [], missing_evidence: [] },
    capability_gates: { rows: [], blocked: [] },
    escalations: [],
    submissions: { dirs: 0, quarantine: 0, package_blockers: [], hardware_gated: [] },
    variants: { rows: 0, products: {}, statuses: {}, macos_coverage: { pairs: [], targets: [] }, evidence: { missing: [], missing_count: 0 }, top: [], needs_diff_leads: [], diffed_leads: [], running: [], last_refresh_age: "none", last_refresh_line: "none", needs_diff_actionability: {} },
    feedback: { summary: "none", recurring_errors: { observations: 0, signatures: [] } },
    mlx: { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0, detail: "idle" },
    model_capability: { rows: 0, candidate: 0, review_required: 0, useful_unverified: 0 },
    history: { outcomes_total: 0, findings_total: 0, feedback_total: 0, outcomes_24h: 0, by_outcome_24h: {}, outcomes_7d: 0, by_class_7d: {}, by_method_7d: {}, reward_7d: {}, interventions_total: 0, interventions_by_tier: {}, recent_interventions: [], effect_summary: "none" },
    research_intel: { sources: 0, ledger_entries: 0, extracted_cues: 0, human_approved_ledger: 0, by_type: {}, by_trust: {}, by_refresh: {}, top_tags: {}, summary: "none" },
    token_usage: { total_tokens: 0, top_workflows: {} },
    log_telemetry: { counts: {}, signatures: {} },
    pipeline_trend: { rows: 0, deltas: {}, latest: {} },
    conversion: { window: 0, positive: 0, positive_rate: 0, novel: 0, converted: 0, artifacts: 0, by_outcome: {} },
    capability_opportunities: [],
    recent_moved_items: { reviewed: [], groups: [], symptoms: [], candidates: 0, limit: 10 },
    alerts: [],
  };
}

const tactics = huntTactics({ yield_queue: queue });
const recommendations = huntRecommendations({ yield_queue: queue, hunt_tactics: tactics });
const leaseOrder = actionabilityOrderedYieldRows(queue);
assert.ok(
  leaseOrder.findIndex((r) => r.lead_key.includes("fda-confused-deputy")) < leaseOrder.findIndex((r) => r.lead_key.includes("package-lint")),
  "scheduler ordering must prefer protected-data conversion over package hygiene",
);
assert.ok(
  leaseOrder.findIndex((r) => r.kind === "target-flag-upgrade") < leaseOrder.findIndex((r) => r.lead_key.includes("fda-confused-deputy")),
  "scheduler ordering must prefer Target Flag conversion over protected-data package upgrades",
);

const confirmationDebtLeaseOrder = actionabilityOrderedYieldRows([
  {
    kind: "chain-upgrade",
    lead_key: "speculative-chain-row",
    priority: 100,
    reward_ceiling_usd: 500000,
  },
  {
    kind: "chain-upgrade",
    lead_key: "package-near-under-confirmed-chain-row",
    priority: 100,
    reward_ceiling_usd: 500000,
    chain_probability: 0.34,
    confirmation_debt: 3,
  },
]);
assert.equal(
  confirmationDebtLeaseOrder[0].lead_key,
  "package-near-under-confirmed-chain-row",
  "typed confirmation debt must lift package-near chain confirmation above an equal speculative chain row",
);
assert.ok(confirmationDebtLeaseOrder[0].actionability_score > confirmationDebtLeaseOrder[1].actionability_score);

const routedLaneChildOrder = actionabilityOrderedYieldRows([
  {
    kind: "chain-upgrade",
    lead_key: "cluster-covered-chain-child",
    priority: 170,
    reward_ceiling_usd: 2000000,
    status: "routed-lane-cluster",
    chain_probability: 0.67,
    confirmation_debt: 3,
  },
  {
    kind: "impact-upgrade",
    lead_key: "runnable-impact-row",
    priority: 130,
    reward_ceiling_usd: 100000,
    required_artifact: "Target Flag capture",
  },
]);
assert.equal(
  routedLaneChildOrder[0].lead_key,
  "runnable-impact-row",
  "cluster-covered child chain rows must not outrank runnable conversion rows",
);

const auditLeaseOrder = actionabilityOrderedYieldRows([
  {
    kind: "high-reward-lead",
    lead_key: "generic-browser-million-dollar-lead",
    next: "yield-plan research -target browser",
    priority: 140,
    reward_ceiling_usd: 1000000,
    why: "Safari WebContent producer-gated public-intel lead",
  },
  {
    kind: "finding-audit",
    lead_key: "finding-audit:crash-corpus-reaudit",
    next: "./bin/appleworm-mem crash-audit -json",
    priority: 85,
    why: "raw crash corpus unresolved Apple victim signatures",
    oracle_contract: {
      kind: "llm-steered-deterministic-crash-audit",
      oracle: "LLM may steer replay order; deterministic IPS evidence decides",
      required_artifact: "crash_corpus_audit.jsonl disposition row",
      reject_if: "LLM-only crash validity decision",
      metric: "suspicious crash signatures decrease only with structured resolution",
    },
  },
]);
assert.equal(auditLeaseOrder[0].lead_key, "finding-audit:crash-corpus-reaudit", "deterministic crash audit must preempt generic high-reward exploration");
assert.equal(huntActionabilityUrgency(auditLeaseOrder[0]), "deterministic-audit");
assert.ok(auditLeaseOrder[0].actionability_score > auditLeaseOrder[1].actionability_score);

const blockedHardwareQueue = [
  {
    kind: "conversion-pressure",
    lead_key: "wireless-conversion-hardware-missing",
    next: "yield-plan harness -lane wireless-proximity-capture-rig",
    priority: 180,
    reward_ceiling_usd: 1000000,
    hardware_gated: true,
    required_artifact: "legal baseline exchange capture",
    why: "recent conversion pressure but owned peer/session is absent",
  },
  {
    kind: "impact-upgrade",
    lead_key: "runnable-tcc-target-flag-conversion",
    next: "yield-plan flags -text runnable-tcc",
    priority: 130,
    reward_ceiling_usd: 100000,
    required_artifact: "Target Flag capture, or FLAG_NOT_CAPTURED=hard_wall with primitive, target, failed conversion step, alternate shaping, root cause",
  },
];
const blockedHardwareTactics = huntTactics({ yield_queue: blockedHardwareQueue }, 2);
assert.equal(blockedHardwareTactics[0].lead, "runnable-tcc-target-flag-conversion", "pipeline recommendations must not rank hardware-gated conversion pressure above runnable conversion work");
assert.equal(blockedHardwareTactics[1].lead, "wireless-conversion-hardware-missing");
assert.equal(blockedHardwareTactics[1].hardware_gated, true);
assert.ok(blockedHardwareTactics[0].actionability_score > blockedHardwareTactics[1].actionability_score);

const deferredQueue = [
  {
    kind: "chain-bridge",
    priority: 144,
    target: "bridge-quicklook-repeat",
    lead_key: "bridge-quicklook-repeat",
    status: "routed-no-progress",
    next: "yield-plan bridge -target quicklook",
    reward_ceiling_usd: 500000,
    why: "QuickLook FDA protected bridge already tried without fresh state",
    required_artifact: "distinct victim protected readback",
    reject_if: "same-process source only",
  },
  {
    kind: "impact-upgrade",
    priority: 82,
    target: "fresh-tcc-impact",
    lead_key: "fresh-tcc-impact",
    next: "yield-plan research -target tcc",
    reward_ceiling_usd: 100000,
    expected_value: 7047,
    why: "TCC protected-data conversion with fresh stock-target oracle",
  },
];
const deferredTactics = huntTactics({ yield_queue: deferredQueue }, 2);
assert.equal(deferredTactics[0].lead, "fresh-tcc-impact");
assert.equal(deferredTactics[1].lead, "bridge-quicklook-repeat");
assert.equal(deferredTactics[1].status, "routed-no-progress");
const deferredRecommendations = huntRecommendations({ yield_queue: deferredQueue, hunt_tactics: deferredTactics }, 2);
assert.equal(deferredRecommendations[1].status, "routed-no-progress");
assert.match(deferredRecommendations[1].why_now, /status=routed-no-progress/);

const missingCacheQueue = [
  {
    kind: "variant-needs-diff",
    priority: 167,
    target: "apple-cve-missing-cache-tcc",
    lead_key: "apple-cve-missing-cache-tcc",
    status: "missing-version-cache",
    next: "bash scripts/macos-variant-stage.sh && ./bin/appleworm-mem apple-cves repair-cache -all",
    reward_ceiling_usd: 250000,
    why: "TCC sandbox escape row lacks exact old/new staged inputs",
    required_artifact: "durable CVE row repair with exact staged inputs or typed missing-cache blocker",
  },
  {
    kind: "impact-upgrade",
    priority: 82,
    target: "fresh-protected-data-conversion",
    lead_key: "fresh-protected-data-conversion",
    next: "yield-plan research -target tcc",
    reward_ceiling_usd: 100000,
    expected_value: 7047,
    why: "fresh stock-target protected-data oracle",
  },
];
const missingCacheTactics = huntTactics({ yield_queue: missingCacheQueue }, 2);
assert.equal(missingCacheTactics[0].lead, "fresh-protected-data-conversion", "typed missing-cache producer debt must not outrank a runnable protected-data experiment");
assert.equal(missingCacheTactics.length, 1, "typed missing-cache producer debt stays out of hunt tactics");
assert.equal(missingCacheTactics.some((t) => t.lead === "apple-cve-missing-cache-tcc"), false);

const variantMapQueue = [{
  kind: "variant-map",
  priority: 70,
  target: "apple-cve-cve-2025-43321-macos-26-appkit",
  lead_key: "apple-cve-cve-2025-43321-macos-26-appkit",
  reward_ceiling_usd: 100000,
  why: "AppKit privacy bypass may access protected user data",
  required_artifact: "needs-diff evidence names a concrete target image/binary/framework/kext/staged cache path",
}];
const variantMapTactics = huntTactics({ yield_queue: variantMapQueue }, 1);
assert.equal(variantMapTactics[0].urgency, "component-mapping");
assert.match(variantMapTactics[0].tactic, /map the advisory component to a concrete Apple carrier/);
assert.match(variantMapTactics[0].blocker_to_clear, /concrete target image/);

const contextualScoutQueue = [{
	kind: "zero-click-scout",
	status: "contextual-scout",
	priority: 139,
	target: "zero-click-scout:privacy-sensitive-data",
	lead_key: "zero-click-scout:privacy-sensitive-data",
	reward_ceiling_usd: 500000,
	why: "privacy-sensitive TCC research cue with current leads and submitted-surface context",
	required_artifact: "zero_click_scout.md with 2-4 concrete candidates; no verdict or package-ready claim",
	reject_if: "generic brainstorming or a runtime verdict before candidate derivation",
}];
const contextualScoutTactics = huntTactics({ yield_queue: contextualScoutQueue }, 1);
assert.equal(contextualScoutTactics[0].urgency, "candidate-derivation", "contextual scouts must honor their queue stage instead of inheriting protected-data conversion from cue prose");
assert.match(contextualScoutTactics[0].tactic, /derive 2-4 concrete candidates/);
assert.match(contextualScoutTactics[0].blocker_to_clear, /candidate packet/);
const contextualScoutRecommendations = huntRecommendations({ yield_queue: contextualScoutQueue, hunt_tactics: contextualScoutTactics }, 1);
assert.match(contextualScoutRecommendations[0].recommendation, /candidate packet/);
assert.match(contextualScoutRecommendations[0].artifact_to_get, /zero_click_scout\.md/);

const devicePackageTactics = huntTactics({ yield_queue: [{
	kind: "package-upgrade",
	priority: 177,
	target: "submissions/2026-08-18-thunderbolt-drom-getGenericEntry-oob",
	lead_key: "submissions/2026-08-18-thunderbolt-drom-getGenericEntry-oob",
	reward_ceiling_usd: 1000000,
	why: "Thunderbolt DROM getGenericEntry OOB read package needs device/SRD mapping",
	required_artifact: "map to SRD/device, Target Flag, Gatekeeper, wireless, browser, beta/Lockdown, PCC, or sensitive-data chain",
	reject_if: "generic brainstorming only",
}] }, 1);
assert.equal(devicePackageTactics[0].urgency, "near-term conversion");
assert.doesNotMatch(devicePackageTactics[0].tactic, /QuickLook|QLThumbnailGenerator/);
assert.match(devicePackageTactics[0].tactic, /device\/parser conversion path/);
assert.match(devicePackageTactics[0].blocker_to_clear, /non-attacker-supplied leaked bytes/);

const protectedDataOppositeEdge = huntTactics({ yield_queue: [{
	kind: "high-reward-lead",
	priority: 95,
	target: "research-intel-protected-data-readback",
	lead_key: "research-intel-protected-data-readback",
	reward_ceiling_usd: 100000,
	why: "TCC protected-data conversion with a concrete stock victim",
	required_artifact: "denied baseline plus protected-data readback",
}] }, 1);
assert.equal(protectedDataOppositeEdge[0].urgency, "protected-data-conversion", "real protected-data work must retain denied-baseline conversion routing");
assert.match(protectedDataOppositeEdge[0].tactic, /sandbox\/TCC denied-baseline differential/);

const laneChildDeferredQueue = [
  {
    kind: "chain-upgrade",
    priority: 140,
    target: "lane-child-before-preflight",
    lead_key: "lane-child-before-preflight",
    status: "routed-lane-cluster",
    next: "yield-plan harness -lane child",
    reward_ceiling_usd: 1000000,
    why: "covered by chain-lane-cluster; lease cluster first",
  },
  {
    kind: "impact-upgrade",
    priority: 82,
    target: "fresh-tcc-impact-2",
    lead_key: "fresh-tcc-impact-2",
    next: "yield-plan research -target tcc",
    reward_ceiling_usd: 100000,
    expected_value: 7047,
    why: "TCC protected-data conversion with fresh stock-target oracle",
  },
];
const laneChildDeferredTactics = huntTactics({ yield_queue: laneChildDeferredQueue }, 2);
assert.equal(laneChildDeferredTactics[0].lead, "fresh-tcc-impact-2");
assert.equal(laneChildDeferredTactics[1].status, "routed-lane-cluster");

assert.equal(tactics.length, 6);
assert.equal(tactics[0].lead, "combined-vicinity:quicklook:fda-file-read");
assert.equal(leaseOrder[0].lead_key, tactics[0].lead, "metrics top tactic must match scheduler lease ordering");
assert.equal(tactics[0].rank, 1);
assert.equal(tactics[0].raw_queue_rank, 3);
assert.equal(tactics[0].urgency, "near-term conversion");
assert.ok(tactics[0].actionability_score > tactics[1].actionability_score);
assert.match(tactics[0].tactic, /QuickLook producer/);
assert.match(tactics[0].blocker_to_clear, /SIP-on VM capability/);
assert.equal(tactics[1].lead, "submissions/revisiond-target-flag");
assert.equal(tactics[1].urgency, "target-flag-conversion");
assert.match(tactics[1].blocker_to_clear, /Target Flag capture/);
assert.ok(tactics[1].actionability_score > tactics.find((t) => t.urgency === "protected-data-conversion").actionability_score);
assert.equal(tactics[2].lead, "backupd LimitedBackupdConnection (com.apple.backupd.sandbox.xpc):limitedbackupdconnection-fda-confused-deputy");
assert.equal(tactics[2].urgency, "protected-data-conversion");
assert.match(tactics[2].blocker_to_clear, /denied baseline/);
assert.equal(tactics.find((t) => t.urgency === "package-hygiene"), undefined, "top tactics should drop package hygiene when Target Flag conversion is leaseable");
assert.equal(tactics[3].urgency, "high ceiling, producer-gated");
assert.match(tactics[3].blocker_to_clear, /stock WebContent producer/);
assert.equal(tactics.find((t) => t.urgency === "hardware-synthesis").urgency, "hardware-synthesis");
assert.match(tactics.find((t) => t.urgency === "hardware-synthesis").tactic, /Bluetooth synthesis audit/);
assert.equal(recommendations[0].lead, tactics[0].lead);
assert.equal(recommendations[0].lead_key, tactics[0].lead);
assert.equal(recommendations[0].target, tactics[0].lead);
assert.equal(recommendations[0].kind, tactics[0].kind);
assert.equal(recommendations[0].priority, tactics[0].priority);
assert.equal(recommendations[0].next, tactics[0].next);
assert.equal(recommendations[0].next_command, tactics[0].next);
assert.equal(recommendations[0].required_artifact, recommendations[0].artifact_to_get);
assert.match(recommendations[0].why, /QuickLook FDA file-read/);
assert.match(recommendations[0].recommendation, /producer\/boundary conversion/);
assert.match(recommendations[0].artifact_to_get, /Gate-0 artifact/);
assert.match(recommendations.find((r) => r.urgency === "hardware-synthesis").recommendation, /synthetic\/local producer/);
assert.equal(recommendations.find((r) => r.urgency === "hardware-synthesis").kind, "hardware-synthesis");

const slack = renderPipelineSlack(metricsFixture());
assert.match(slack, /Lead recommendations/);
assert.match(slack, /next=/);
assert.match(slack, /artifact=/);
assert.match(slack, /Top hunt tactics/);
assert.match(slack, /score=/);
assert.match(slack, /near-term conversion/);

for (const kind of ["chain-upgrade", "chain-lane-cluster", "combined-vicinity", "conversion-pressure", "stale-stage"]) {
  assert.equal(activeSubmissionPackageBlocker({
    kind,
    target: `submissions/1784000008-${kind}`,
    status: "open",
  }), true, `${kind} rows with a submissions path must remain visible as submission blockers`);
  assert.equal(yieldQueueRows([{
    kind,
    target: `submissions/1784000008-${kind}`,
    status: "open",
    required_artifact: "real Target Flag capture",
  }])[0]?.blocker_reason, "target-flag", `${kind} submission blockers must carry visible blocker_reason`);
  assert.equal(activeSubmissionPackageBlocker({
    kind,
    target: `${kind}:not-a-package`,
    status: "open",
  }), false, `${kind} rows without a submissions path must not count as submission blockers`);
}
const normalizedDuplicateSubstatusRows = yieldQueueRows([{
  kind: "chain-upgrade",
  target: "submissions/1784000009-duplicate-substatus-chain",
  status: "open",
  status_substatus: "duplicate-submitted",
  required_artifact: "canonical package owns this",
}]);
assert.equal(normalizedDuplicateSubstatusRows[0]?.status_substatus, "duplicate-submitted", "yield queue normalization must preserve status_substatus");
assert.equal(activeSubmissionPackageBlocker(normalizedDuplicateSubstatusRows[0]), false, "normalized terminal duplicate substatus rows must not count as submission blockers");
assert.deepEqual(topHuntQueueRows(normalizedDuplicateSubstatusRows), [], "normalized terminal duplicate substatus rows must not appear as executable hunt work");
const normalizedPackageDirRows = yieldQueueRows([{
  kind: "chain-upgrade",
  lead_key: "chain-upgrade:needs-package-followup",
  package_dir: "submissions/1784000011-needs-package-followup",
  status: "open",
  required_artifact: "real Target Flag capture",
}]);
assert.equal(normalizedPackageDirRows[0]?.package_dir, "submissions/1784000011-needs-package-followup", "yield queue normalization must preserve package_dir");
assert.equal(activeSubmissionPackageBlocker(normalizedPackageDirRows[0]), true, "normalized package_dir-backed chain rows must remain visible submission blockers");
assert.equal(normalizedPackageDirRows[0]?.blocker_reason, "target-flag", "normalized package_dir-backed chain rows must carry blocker_reason");

const prompt = renderPipelinePrompt(metricsFixture());
assert.match(prompt, /Lead recommendations/);
assert.match(prompt, /artifact_to_get=/);
assert.match(prompt, /Top hunt tactics/);
assert.match(prompt, /actionability_score=/);
assert.match(prompt, /blocker_to_clear=stale Tart\/lock-root blocker/);

console.log("ok - test-pipeline-metrics-hunt-tactics");

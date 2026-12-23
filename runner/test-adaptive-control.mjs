#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  capabilityOpportunities,
  classifyLogSignature,
  collectModelBenchmarkMetrics,
  collectModelCapabilityMetrics,
  compactPipelineSnapshot,
  parseTartRunningVMs,
  renderCapabilityOpportunities,
  renderModelCapabilityPrompt,
  renderResourcePosture,
  resourcePosture,
  tartTransientProvisioningBlocker,
  tartTransientProvisioningKind,
  tartDurableProvisioningBlocker,
  TART_DURABLE_PROVISIONING_BLOCKER_CLASSES,
  STARVATION_DERIVED_CAPABILITY_KIND,
} from "./adaptive-control.mjs";

const adaptiveSource = fs.readFileSync(new URL("./adaptive-control.mjs", import.meta.url), "utf8");
assert.match(adaptiveSource, /package_blocker_rows:[\s\S]*"blockers"[\s\S]*"required_artifact"/, "adaptive control must preserve structured package blocker fields");
assert.match(adaptiveSource, /use structured status\/blockers/, "package hygiene opportunity must direct overseer to use structured blockers");
assert.match(adaptiveSource, /producer-materialization-required/, "adaptive control must keep producer-materialization-required in deferred queue status routing");
assert.match(adaptiveSource, /DEFERRED_QUEUE_STATUSES[\s\S]*"missing-version-cache"/, "adaptive control must keep missing-version-cache in deferred queue status routing");
assert.match(adaptiveSource, /DEFERRED_QUEUE_STATUSES[\s\S]*"precondition-missing"/, "adaptive control must keep precondition-missing in deferred queue status routing");

const warnOpportunity = capabilityOpportunities({
  self_audit: { available: true, stale: false, warnings: [
    { key: "spotlight-importer-coverage", level: "WARN", detail: "117 uncovered facets" },
    { key: "quicklook-handler-coverage", level: "WARN", detail: "188 uncovered facets" },
  ] },
});
assert.deepEqual(
  warnOpportunity.filter((row) => row.kind === "self-audit-warning").map((row) => row.id).sort(),
  ["self-audit-warning:quicklook-handler-coverage", "self-audit-warning:spotlight-importer-coverage"],
  "each structured health WARN needs a stable capability queue identity",
);
assert.equal(capabilityOpportunities({ self_audit: { available: true, stale: false, warnings: [] } }).filter((row) => row.kind === "self-audit-warning").length, 0);
assert.equal(capabilityOpportunities({ self_audit: { available: true, stale: true, warnings: [{ key: "stale", level: "WARN" }] } }).filter((row) => row.kind === "self-audit-warning").length, 0);
const criticalSelfAuditOpportunity = capabilityOpportunities({
  self_audit: {
    available: true,
    stale: false,
    blocking: [
      { key: "frame", level: "CRIT", detail: "no new finding in 56h" },
      { key: "variant-demand-missing-builds", level: "FAIL", detail: "48 builds missing" },
    ],
    warnings: [],
  },
});
const nonactionableRows = capabilityOpportunities({
  self_audit: {
    available: true, stale: false, nonactionable_crit_keys: ["frame", "coverage"],
    blocking: [
      { key: "frame", level: "CRIT", detail: "finding age" },
      { key: "variant-demand-missing-builds", level: "CRIT", detail: "x" },
      { key: "coverage", level: "FAIL", detail: "FAIL level stays actionable" },
    ],
    warnings: [],
  },
}).filter((row) => row.kind === "self-audit-critical").map((row) => row.id).sort();
assert.deepEqual(nonactionableRows, ["self-audit-critical:coverage", "self-audit-critical:variant-demand-missing-builds"],
  "CRIT keys exported as nonactionable must not be re-leased; other CRITs and FAIL levels stay actionable");
const cooldownHealthRows = capabilityOpportunities({
  self_audit: { available: true, stale: false, blocking: [{ key: "variant-demand-missing-builds", level: "CRIT" }] },
  queue_service: { cycles_observed: 2, by_target: { "capability-opportunity:self-audit-critical:variant-demand-missing-builds": { cycles_since: 1, latest: "AUTO-COMMIT-OK" } } },
});
assert.equal(cooldownHealthRows.some((row) => row.id === "self-audit-critical:variant-demand-missing-builds"), true,
  "unresolved critical health work must remain visible even after recent service");
assert.deepEqual(
  criticalSelfAuditOpportunity.filter((row) => row.kind === "self-audit-critical").map((row) => row.id).sort(),
  ["self-audit-critical:frame", "self-audit-critical:variant-demand-missing-builds"],
  "self-audit CRIT/FAIL rows must become overseer-owned capability opportunities, not only Slack alerts",
);
assert.ok(
  criticalSelfAuditOpportunity.filter((row) => row.kind === "self-audit-critical").every((row) => row.priority > 90),
  "self-audit CRIT/FAIL opportunities must outrank advisory hygiene",
);
assert.equal(
  capabilityOpportunities({ self_audit: { available: true, stale: true, blocking: [{ key: "stale", level: "CRIT" }] } }).filter((row) => row.kind === "self-audit-critical").length,
  0,
  "stale self-audit summaries must not mint critical capability work from untrusted rows",
);
const staleOutputOpps = capabilityOpportunities({
  submissions: {
    package_status_counts: { sent: 1 },
    submit_ready_status_count: 0,
    last_output_status: {
      status: "sent",
      target: "old-critical-package",
      updated_unix: Math.floor(Date.now() / 1000) - 9 * 24 * 3600,
    },
  },
});
	assert.equal(
		staleOutputOpps.filter((row) => row.kind === "critical-output-stale").length,
		1,
		"stale critical-output absence must become an overseer-owned capability opportunity",
	);
	assert.equal(
		staleOutputOpps.find((row) => row.kind === "critical-output-stale").priority,
		124,
		"stale critical-output priority must escalate with days over budget",
	);
	assert.equal(
  capabilityOpportunities({
    submissions: {
      package_status_counts: { "submit-ready": 1 },
      submit_ready_status_count: 1,
      last_output_status: {
        status: "sent",
        target: "old-critical-package",
        updated_unix: Math.floor(Date.now() / 1000) - 9 * 24 * 3600,
      },
    },
  }).filter((row) => row.kind === "critical-output-stale").length,
  0,
  "active submit-ready output must suppress stale-output capability work",
);

const crossTrainOnlyGapOpps = capabilityOpportunities({
  variants: {
    macos_coverage: {
      target_count: 5,
      usable_inputs: 4,
      kernel_inputs: 4,
      actionable_target_count: 4,
      actionable_usable_inputs: 4,
      actionable_kernel_inputs: 4,
      expected_pairs: 3,
      ready_pairs: 3,
      cached_pairs: 3,
      kernel_ready_pairs: 3,
    },
  },
});
assert.ok(
  !crossTrainOnlyGapOpps.some((o) => o.kind === "variant-input-staging" || o.kind === "kernel-input-staging"),
  "a cross-train-only missing target must not mint an impossible staging capability opportunity",
);

const sameTrainGapOpps = capabilityOpportunities({
  variants: {
    macos_coverage: {
      target_count: 5,
      usable_inputs: 4,
      kernel_inputs: 4,
      actionable_target_count: 5,
      actionable_usable_inputs: 4,
      actionable_kernel_inputs: 4,
      expected_pairs: 4,
      ready_pairs: 2,
      cached_pairs: 4,
      kernel_ready_pairs: 2,
    },
  },
});
assert.ok(sameTrainGapOpps.some((o) => o.kind === "variant-input-staging"));
assert.ok(sameTrainGapOpps.some((o) => o.kind === "kernel-input-staging"));

const queueContractMissingOpps = capabilityOpportunities({
  yield_queue: [{
    kind: "high-reward-lead",
    target: "research-intel-browser-webcontent-sandbox-escape-reward-lane",
    required_artifact: "Safari/WebContent victim artifact",
    reject_if: "prose-only public research cue",
  }],
});
assert.ok(queueContractMissingOpps.some((o) => o.kind === "queue-row-oracle-contract"), "prose-only artifact/reject rows must surface oracle-contract capability work");

const queueContractCoveredOpps = capabilityOpportunities({
  yield_queue: [{
    kind: "high-reward-lead",
    target: "research-intel-browser-webcontent-sandbox-escape-reward-lane",
    required_artifact: "Safari/WebContent victim artifact",
    reject_if: "prose-only public research cue",
    oracle_contract: {
      required_artifact: "Safari/WebContent victim artifact",
      reject_if: "prose-only public research cue",
      oracle: "deterministic artifact assertion",
      metric: "row advances or exits with complete hard-wall fields",
    },
  }],
});
assert.ok(!queueContractCoveredOpps.some((o) => o.kind === "queue-row-oracle-contract"), "typed oracle-contract rows should not keep emitting the same capability gap");

const researchCueCoverageOpps = capabilityOpportunities({
  research_intel: {
    sources: 12,
    extracted_cues: 80,
    high_priority_approved_cues: 10,
    queued_high_priority_approved_cues: 6,
    unqueued_high_priority_approved_cues: 4,
    unqueued_high_priority_sample: [
      { id: "spotlight-importer-tcc-content-exfil", priority: 98 },
      { id: "coreaudiod-mach-message-type-confusion", priority: 97 },
    ],
  },
  queue_metrics: { by_kind: { "high-reward-lead": 4, "chain-upgrade": 1 } },
  yield_queue: [{ kind: "high-reward-lead", target: "research-intel-browser-webcontent-sandbox-escape-reward-lane" }],
});
const cueQueueOpp = researchCueCoverageOpps.find((o) => o.kind === "research-cue-to-queue-prototype");
assert.ok(cueQueueOpp, "research cue coverage gap should surface cue-to-queue work");
assert.equal(cueQueueOpp.priority, 69);
assert.match(cueQueueOpp.why, /high-priority queued=6\/10/);
assert.match(cueQueueOpp.why, /sample=spotlight-importer-tcc-content-exfil,coreaudiod-mach-message-type-confusion/);
assert.match(cueQueueOpp.experiment, /spotlight-importer-tcc-content-exfil/);

const modelNow = Math.floor(Date.now() / 1000);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-adaptive-control-"));
fs.mkdirSync(path.join(tmp, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(tmp, "data", "learning", "model_task_outcomes.jsonl"), [
  JSON.stringify({
    unix: modelNow - 4,
    backend: "local-llm",
    model: "mlx-fast",
    task_class: "leadgen",
    combo: "mlx-fast+leadgen",
    correct: false,
    false_negative: true,
    oracle: "known finding backtest",
  }),
  JSON.stringify({
    unix: modelNow - 3,
    backend: "local-llm",
    model: "mlx-fast",
    task_class: "summarize",
    combo: "mlx-fast+bounded-excerpts",
    correct: true,
    oracle: "deterministic excerpt diff",
  }),
  JSON.stringify({
    unix: modelNow - 2,
    backend: "local-llm",
    model: "mlx-fast",
    task_class: "summarize",
    combo: "mlx-fast+bounded-excerpts",
    correct: true,
    oracle: "deterministic excerpt diff",
  }),
  JSON.stringify({
    unix: modelNow - 1,
    backend: "local-llm",
    model: "mlx-fast",
    task_class: "summarize",
    combo: "mlx-fast+bounded-excerpts",
    correct: true,
    oracle: "deterministic excerpt diff",
  }),
].join("\n") + "\n");

const metrics = collectModelCapabilityMetrics(tmp);
assert.equal(metrics.rows, 4);
assert.equal(metrics.review_required, 1);
assert.equal(metrics.candidate, 1);
assert.match(renderModelCapabilityPrompt(metrics), /review-required/);
assert.match(renderModelCapabilityPrompt(metrics), /unmeasured or useful-unverified combinations may draft\/advisory only/);

const legacyQueueContractTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-adaptive-control-legacy-queue-contract-"));
fs.mkdirSync(path.join(legacyQueueContractTmp, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(legacyQueueContractTmp, "data", "learning", "model_task_outcomes.jsonl"), JSON.stringify({
  unix: modelNow - 2,
  backend: "deterministic-reviewer",
  model: "ledger-contract-v1",
  task_class: "queue-kind:high-reward-lead",
  combo: "deterministic-reviewer+known-finding-backtest",
  correct: true,
  false_negative: false,
  oracle: "queue-kind contract artifact with required_artifact/reject_if review for high-reward-lead",
  artifact: "work/overseer_high_reward_lead_queue_eval_20260821.md",
  note: "Auto-measured queue-kind eval seed. Advisory queue-contract review only.",
}) + "\n");
const legacyQueueContractMetrics = collectModelCapabilityMetrics(legacyQueueContractTmp);
assert.equal(
  legacyQueueContractMetrics.groups[0]?.combo,
  "deterministic-reviewer+queue-contract-audit",
  "legacy queue-kind contract rows must not keep masquerading as known-finding backtests",
);

const staleTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-adaptive-control-stale-model-"));
fs.mkdirSync(path.join(staleTmp, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(staleTmp, "data", "learning", "model_task_outcomes.jsonl"), JSON.stringify({
  unix: modelNow - 10 * 86400,
  backend: "local-llm",
  model: "mlx-fast",
  task_class: "leadgen",
  combo: "mlx-fast+leadgen",
  correct: false,
  false_negative: true,
  oracle: "known finding backtest",
}) + "\n");
const staleMetrics = collectModelCapabilityMetrics(staleTmp);
assert.equal(staleMetrics.rows, 0, "stale explicit model-task outcomes must age out of active routing metrics");
assert.equal(staleMetrics.review_required, 0, "old false negatives must not permanently poison model routing");

const leadgenEvalTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-adaptive-control-leadgen-eval-"));
const leadgenEvalDir = path.join(leadgenEvalTmp, "data", "learning", "leadgen-eval");
fs.mkdirSync(leadgenEvalDir, { recursive: true });
fs.writeFileSync(path.join(leadgenEvalDir, `${modelNow - 10 * 86400}-backtest.json`), JSON.stringify({
  cmd: "backtest",
  results: [
    { local_surfaced_it: false },
    { local_surfaced_it: false },
    { local_surfaced_it: false },
  ],
}) + "\n");
fs.writeFileSync(path.join(leadgenEvalDir, `${modelNow - 60}-backtest.json`), JSON.stringify({
  cmd: "backtest",
  results: [
    { local_surfaced_it: true },
    { local_surfaced_it: true },
    { local_surfaced_it: true },
  ],
}) + "\n");
const leadgenEvalMetrics = collectModelCapabilityMetrics(leadgenEvalTmp);
assert.equal(leadgenEvalMetrics.rows, 3, "stale leadgen-eval reports must not enter active model capability rows");
assert.equal(leadgenEvalMetrics.candidate, 1, "fresh oracle-backed leadgen-eval reports still promote measured candidate combos");
assert.equal(leadgenEvalMetrics.review_required, 0, "stale leadgen-eval misses must not create review-required routing");

const guardedTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-adaptive-control-guarded-"));
fs.mkdirSync(path.join(guardedTmp, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(guardedTmp, "data", "learning", "model_task_outcomes.jsonl"), [
  JSON.stringify({
    unix: modelNow - 3,
    backend: "local-llm",
    model: "mlx-fast",
    task_class: "bounded-recon:file-read/traversal",
    combo: "mlx-fast+bounded-excerpts",
    correct: false,
    false_negative: true,
    oracle: "deterministic missed-input comparison",
  }),
  JSON.stringify({
    unix: modelNow - 2,
    backend: "local-llm",
    model: "mlx-fast",
    task_class: "bounded-recon:file-read/traversal",
    combo: "mlx-fast+bounded-excerpts",
    outcome: "correct-replay-guarded",
    correct: true,
    false_negative: false,
    oracle: "stronger scoped replay",
  }),
].join("\n") + "\n");
const guardedMetrics = collectModelCapabilityMetrics(guardedTmp);
assert.equal(guardedMetrics.review_required, 0);
assert.equal(guardedMetrics.guarded_false_negative, 1);
assert.equal(guardedMetrics.unresolved_false_negatives, 0);
assert.equal(guardedMetrics.groups[0].trust, "guarded");
const guardedOpps = capabilityOpportunities({ model_capability: guardedMetrics });
assert.equal(guardedOpps.some((o) => o.kind === "false-negative-audit"), false);
assert.equal(guardedOpps.some((o) => o.kind === "combo-false-negative-replay"), false);
assert.equal(guardedOpps.some((o) => o.kind === "guarded-combo-scope-isolation"), false);
assert.ok(guardedOpps.some((o) => o.kind === "guarded-combo-watch"));
assert.ok(guardedOpps.some((o) => o.kind === "guarded-false-negative-followup"));

fs.appendFileSync(path.join(guardedTmp, "data", "learning", "model_task_outcomes.jsonl"), JSON.stringify({
  unix: modelNow - 1,
  backend: "local-llm",
  model: "mlx-fast",
  task_class: "bounded-recon:file-read/traversal",
  combo: "mlx-fast+bounded-excerpts",
  correct: false,
  false_negative: true,
  oracle: "fresh deterministic miss",
}) + "\n");
const reopenedMetrics = collectModelCapabilityMetrics(guardedTmp);
assert.equal(reopenedMetrics.review_required, 1);
assert.equal(reopenedMetrics.unresolved_false_negatives, 1);
const reopenedOpps = capabilityOpportunities({ model_capability: reopenedMetrics });
assert.ok(reopenedOpps.some((o) => o.kind === "false-negative-audit" && o.priority === 100));
assert.ok(reopenedOpps.some((o) => o.kind === "combo-false-negative-replay"));

const sipOnGuiRecurringOpps = capabilityOpportunities({
  feedback: {
    recurring_errors: {
      signatures: [{
        signature: "lane-precondition:sip-on-gui-producer-unavailable:build=25f84",
        count: 4,
        lead_count: 2,
      }],
    },
  },
});
const sipOnGuiRecurring = sipOnGuiRecurringOpps.find((o) => o.kind === "recurring-feedback-error");
assert.ok(sipOnGuiRecurring);
assert.match(sipOnGuiRecurring.id, /sip-on-gui-producer-unavailable.*25f84/);
assert.doesNotMatch(sipOnGuiRecurring.id, /^recurring-feedback-error:recurring-feedback-error:/);
assert.match(sipOnGuiRecurring.experiment, /shared SIP-on GUI producer lane/);
assert.match(sipOnGuiRecurring.experiment, /do not retry child leads alone/);
assert.match(sipOnGuiRecurring.oracle, /producer\/delivery\/victim counters/);
assert.match(sipOnGuiRecurring.metric, /shared lane artifact/);
assert.ok(sipOnGuiRecurring.priority >= 190);

const routedRecurringOpps = capabilityOpportunities({
  feedback: {
    recurring_errors: {
      signatures: [{
        signature: "method-blocker:verify-gate-sip-disabled:lead=bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conver#2faeda04:build=25f84",
        count: 10,
        lead_count: 1,
        sample_leads: ["bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conversion-quicklook-hydrarenderingservice-fda-file-read-shared-sandbox"],
      }],
    },
  },
  yield_queue: [{
    kind: "chain-bridge",
    priority: 134,
    lead_key: "bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conversion-quicklook-hydrarenderingservice-fda-file-read-shared-sandbox",
    why: "LLM bridge clipped before the cooldown note",
    next: "./bin/appleworm-mem workspace -lead bridge-quicklook",
    status: "routed-no-progress",
    status_note: "recent bridge-level no-progress (transient-infra); require fresh SIP-on/external-state delta",
  }],
}, { includeSuppressed: true });
assert.equal(routedRecurringOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(routedRecurringOpps.suppressed.some((o) => o.kind === "recurring-feedback-error" && /already routed by yield queue/.test(o.suppressed_reason || "")), true);

const routedClusterRecurringOpps = capabilityOpportunities({
  feedback: {
    recurring_errors: {
      signatures: [{
        signature: "method-blocker:verify-gate-sip-disabled:lead=chain-child-owned-by-cluster:build=25f84",
        count: 10,
        lead_count: 1,
        sample_leads: ["chain-child-owned-by-cluster"],
      }],
    },
  },
  yield_queue: [{
    kind: "chain-upgrade",
    priority: 170,
    lead_key: "chain-child-owned-by-cluster",
    why: "cluster parent owns this child",
    status: "routed-lane-cluster",
    status_note: "chain-lane-cluster owns child preflight",
  }],
}, { includeSuppressed: true });
assert.equal(routedClusterRecurringOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(routedClusterRecurringOpps.suppressed.some((o) => o.kind === "recurring-feedback-error" && /already routed by yield queue/.test(o.suppressed_reason || "")), true);

const unresolvedQueuedRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conver#2faeda04:build=25f84",
        count: 10,
        lead_count: 1,
        sample_leads: ["bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conversion-quicklook-hydrarenderingservice-fda-file-read-shared-sandbox"],
      }],
    },
  },
  yield_queue: [{
    kind: "chain-bridge",
    priority: 189,
    lead_key: "bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conversion-quicklook-hydrarenderingservice-fda-file-read-shared-sandbox",
    why: "LLM bridge still needs direct probe",
    next_command: "run hydra bridge probe",
  }],
});
assert.equal(unresolvedQueuedRecurringOpps.some((o) => o.kind === "recurring-feedback-error"), true);

const tartBlockedSipRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "softwareupdate-host-refresh-failed",
			host_build: "25F84",
			reason: "MobileSoftwareUpdateErrorDomain 1256 Failed find SFR recovery volume",
			next_action: "PreflightPersonalize failed because fallback VM has no SFR recovery volume; publish host-exact guest-agent source or implement first-boot IPSW Guest Agent provisioning",
		},
	},
}, { includeSuppressed: true });
assert.equal(tartBlockedSipRecurringOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(tartBlockedSipRecurringOpps.suppressed.some((o) => o.kind === "recurring-feedback-error" && /Tart refresh blocker/.test(o.suppressed_reason || "")), true);

const unavailableHostBuildRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "softwareupdate-host-build-unavailable",
			host_build: "25F84",
			reason: "softwareupdate catalog did not offer 26.5.2/25F84",
			next_action: "implement automated first-boot IPSW Guest Agent provisioning or publish an immutable host-exact guest-agent source",
		},
	},
}, { includeSuppressed: true });
assert.equal(unavailableHostBuildRecurringOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(unavailableHostBuildRecurringOpps.suppressed.some((o) => o.kind === "recurring-feedback-error" && /Tart refresh blocker/.test(o.suppressed_reason || "")), true);

// Exhausted SIP-on provisioning ladder: the deepest rung (staged-IPSW Packer)
// failing is a durable provisioning blocker, so recurring SIP-disabled feedback
// must stay suppressed instead of resurfacing as an unroutable meta-evolve loop.
const packerExhaustedRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "sipon-ipsw-packer-failed",
			host_build: "25F84",
			rungs_attempted: "registry,softwareupdate,ipsw-packer",
			reason: "SIP-on IPSW Packer build failed; packer_rc=1",
			next_action: "inspect the Setup Assistant Packer log and repair the boot_command or guest-agent provisioning",
		},
	},
}, { includeSuppressed: true });
assert.equal(packerExhaustedRecurringOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(packerExhaustedRecurringOpps.suppressed.some((o) => o.kind === "recurring-feedback-error" && /Tart refresh blocker/.test(o.suppressed_reason || "")), true);

// An externally cancelled packer build (`*-interrupted`) is host contention, not
// a template defect. It must still cover the recurring Tart-dependent feedback
// for this cycle -- the relaunch is warranted by runner/overseer.mjs -- but the
// suppression reason must say retry, not blocker, so the overseer/operator is
// not sent to edit a Packer template that never ran.
const packerInterruptedRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "sipon-ipsw-packer-interrupted",
			host_build: "25F84",
			rungs_attempted: "registry,softwareupdate,ipsw-packer",
			reason: "SIP-on IPSW Packer build failed; packer_rc=1",
			next_action: "retry this packer rung; the build was cancelled by an external terminate/interrupt",
		},
	},
}, { includeSuppressed: true });

const setupDriftRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "sipon-ipsw-setup-screen-drift",
			host_build: "25F84",
			rungs_attempted: "registry,softwareupdate,ipsw-packer",
			reason: "SIP-on IPSW Packer build failed; packer_rc=1",
			next_action: "retry this packer rung; the build was cancelled by an external terminate/interrupt",
		},
	},
}, { includeSuppressed: true });
assert.equal(setupDriftRecurringOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(
	setupDriftRecurringOpps.suppressed.some((o) => o.kind === "recurring-feedback-error" && /Tart refresh blocker/.test(o.suppressed_reason || "")),
	true,
	"a setup-screen-drift rung is a durable template defect and must be covered as a blocker",
);

const vncStallRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "sipon-ipsw-vnc-stall",
			host_build: "25F84",
			rungs_attempted: "registry,softwareupdate,ipsw-packer",
			reason: "SIP-on IPSW Packer build failed; packer_rc=1",
			next_action: "retry this packer rung; the build was cancelled by an external terminate/interrupt",
		},
	},
}, { includeSuppressed: true });
assert.equal(vncStallRecurringOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(
	vncStallRecurringOpps.suppressed.some((o) => o.kind === "recurring-feedback-error" && /in-flight Tart refresh retry/.test(o.suppressed_reason || "")),
	true,
	"a vnc-stall rung is host-side and must be covered as an in-flight retry",
);

assert.equal(packerInterruptedRecurringOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(
	packerInterruptedRecurringOpps.suppressed.some(
		(o) => o.kind === "recurring-feedback-error" && /in-flight Tart refresh retry/.test(o.suppressed_reason || ""),
	),
	true,
	"an interrupted packer build must be covered as an in-flight retry, not as a durable blocker",
);
assert.equal(tartTransientProvisioningBlocker("sipon-ipsw-packer-interrupted"), true);
assert.equal(tartTransientProvisioningBlocker("sipoff-recovery-packer-interrupted"), true);
// Opposite edge: the durable class and a class that merely mentions interruption
// must not be treated as transient.
assert.equal(tartTransientProvisioningBlocker("sipon-ipsw-packer-failed"), false);
assert.equal(tartTransientProvisioningBlocker("interrupted-source-verify-failed"), false);
assert.equal(tartTransientProvisioningBlocker(""), false);
// tart-base-refresh.sh packer_failure_class also emits `-vnc-stall` (the VZ VNC server stopped delivering
// frames: host-side, retry) and `-setup-screen-drift` (the Setup Assistant flow drifted from the template:
// a version-flow edit, durable). Both fell through the router as unroutable meta-evolve feedback.
assert.equal(tartTransientProvisioningBlocker("sipon-ipsw-vnc-stall"), true);
assert.equal(tartTransientProvisioningKind("sipon-ipsw-vnc-stall"), "vnc-stall");
assert.equal(tartTransientProvisioningKind("sipon-ipsw-packer-interrupted"), "interrupted");
assert.equal(tartTransientProvisioningKind("sipon-ipsw-packer-failed"), "");
assert.equal(tartTransientProvisioningBlocker("sipon-ipsw-setup-screen-drift"), false);
assert.equal(tartDurableProvisioningBlocker("sipon-ipsw-setup-screen-drift"), true);
assert.equal(tartDurableProvisioningBlocker("sipon-ipsw-packer-failed"), true);
assert.equal(tartDurableProvisioningBlocker("sipon-ipsw-vnc-stall"), false);
assert.equal(tartDurableProvisioningBlocker("setup-screen-drift-note"), false);
assert.equal(
	TART_DURABLE_PROVISIONING_BLOCKER_CLASSES.has("sipon-ipsw-packer-template-invalid"),
	true,
	"syntax-preflight failures must route as durable source defects instead of retry loops",
);
assert.equal(
	TART_DURABLE_PROVISIONING_BLOCKER_CLASSES.has("host-exact-restore-ipsw-missing"),
	true,
	"restore-stage producer failures must route as durable Tart provisioning blockers instead of recurring SIP-disabled feedback",
);

// Opposite edge: a recoverable rung failure must NOT suppress the feedback, so a
// retryable host problem still surfaces as a capability opportunity.
const diskExpandRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "disk-expand-failed",
			host_build: "25F84",
			reason: "APFS container could not grow to fill the virtual disk",
			next_action: "ensure sgdisk is installed and the disk image is not in use",
		},
	},
});
assert.equal(diskExpandRecurringOpps.some((o) => o.kind === "recurring-feedback-error"), true);

const transientSoftwareUpdateRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "softwareupdate-host-refresh-failed",
			host_build: "25F84",
			reason: "softwareupdate network timeout",
			next_action: "retry refresh",
		},
	},
});
assert.equal(transientSoftwareUpdateRecurringOpps.some((o) => o.kind === "recurring-feedback-error"), true);

const companionRecurringOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
      signatures: [{
        signature: "hardware-blocker:companion-device-unavailable:lead=hardware-synthesis-companion-25f84",
        count: 9,
        lead_count: 1,
      }],
    },
  },
});
const companionRecurring = companionRecurringOpps.find((o) => o.kind === "recurring-feedback-error");
assert.ok(companionRecurring);
assert.match(companionRecurring.id, /^recurring-feedback-error:companion-device-unavailable:hardware-synthesis-companion-25f84/);
assert.match(companionRecurring.experiment, /shared companion-device availability lane/);
assert.match(companionRecurring.experiment, /do not retry child leads alone/);
assert.match(companionRecurring.oracle, /USB\/ioreg\/devicectl\/idevice_id\/CoreDevice/);
assert.match(companionRecurring.metric, /shared hardware-synthesis lane/);
assert.ok(companionRecurring.priority >= 190);
assert.ok(companionRecurring.priority > 189, "shared companion lane must outrank current high-priority chain rows until the blocker is resolved");

const servicedCompanionRecurringOpps = capabilityOpportunities({
  feedback: {
    recurring_errors: {
      signatures: [{
        signature: "hardware-blocker:companion-device-unavailable:lead=hardware-synthesis-companion-25f84",
        count: 9,
        lead_count: 1,
      }],
    },
  },
  queue_service: {
    cycles_observed: 3,
    starvation_cycles: 6,
    by_target: {
      "capability-opportunity:recurring-feedback-error:companion-device-unavailable:hardware-synthesis-companion-25f84": {
        cycles_since: 0,
        source: "overseer",
        latest: "NO-CHANGE: `capability-opportunity:recurring-feedback-error:companion-device-unavailable:hardware-synthesis-companion-25f84` remains externally blocked. no CoreDevice peer, no active session, no faithful substitute",
      },
    },
  },
}, { includeSuppressed: true });
assert.equal(servicedCompanionRecurringOpps.active.some((o) => o.id === companionRecurring.id), false);
assert.equal(servicedCompanionRecurringOpps.suppressed.some((o) => o.id === companionRecurring.id && /shared-lane blocker service/.test(o.suppressed_reason)), true);

const resourceAbsenceSignature = "feedback-text:lead=bluetooth-producer:failure=transient-infra:outcome=hold:action=static-audit:target=bluetooth-backend:subtype=producer-absent";
const resourceAbsenceRecurringOpps = capabilityOpportunities({
  feedback: {
    recurring_errors: {
      signatures: [{
        signature: resourceAbsenceSignature,
        count: 6,
        lead_count: 1,
      }],
    },
  },
});
const resourceAbsenceRecurring = resourceAbsenceRecurringOpps.find((o) => o.kind === "recurring-feedback-error");
assert.ok(resourceAbsenceRecurring);
assert.equal(resourceAbsenceRecurring.id, "recurring-feedback-error:resource-absence:producer-absent:bluetooth-producer");
assert.match(resourceAbsenceRecurring.experiment, /materialize the missing producer/);
const servicedResourceAbsenceRecurringOpps = capabilityOpportunities({
  feedback: {
    recurring_errors: {
      signatures: [{
        signature: resourceAbsenceSignature,
        count: 6,
        lead_count: 1,
      }],
    },
  },
  queue_service: {
    cycles_observed: 3,
    starvation_cycles: 6,
    by_target: {
      [`capability-opportunity:${resourceAbsenceRecurring.id}`]: {
        cycles_since: 0,
        source: "overseer",
        latest: "NO-CHANGE: `capability-opportunity:recurring-feedback-error:resource-absence:producer-absent:bluetooth-producer` remains externally blocked. missing required standalone /usr/libexec/cups/backend/bluetooth sha256=045f; next_action=stage exact producer-materialize input",
      },
    },
  },
}, { includeSuppressed: true });
assert.equal(servicedResourceAbsenceRecurringOpps.active.some((o) => o.id === resourceAbsenceRecurring.id), false);
assert.equal(servicedResourceAbsenceRecurringOpps.suppressed.some((o) => o.id === resourceAbsenceRecurring.id && /resource-absence blocker service/.test(o.suppressed_reason)), true);
const vagueResourceAbsenceRecurringOpps = capabilityOpportunities({
  feedback: {
    recurring_errors: {
      signatures: [{
        signature: resourceAbsenceSignature,
        count: 6,
        lead_count: 1,
      }],
    },
  },
  queue_service: {
    cycles_observed: 3,
    starvation_cycles: 6,
    by_target: {
      [`capability-opportunity:${resourceAbsenceRecurring.id}`]: {
        cycles_since: 0,
        source: "overseer",
        latest: "NO-CHANGE: recurring feedback reviewed recently",
      },
    },
  },
}, { includeSuppressed: true });
assert.equal(vagueResourceAbsenceRecurringOpps.active.some((o) => o.id === resourceAbsenceRecurring.id), true);
assert.equal(vagueResourceAbsenceRecurringOpps.suppressed.some((o) => o.id === resourceAbsenceRecurring.id), false);

const genericRecurringOpps = capabilityOpportunities({
  feedback: {
    recurring_errors: {
      signatures: [{
        signature: "method-blocker:launchservices-no-executable-before-app-main:lead=foo",
        count: 3,
        lead_count: 1,
      }],
    },
  },
});
const genericRecurring = genericRecurringOpps.find((o) => o.kind === "recurring-feedback-error");
assert.ok(genericRecurring);
assert.match(genericRecurring.id, /^recurring-feedback-error:method-blocker:launchservices-no-executable-before-app-main/);
assert.doesNotMatch(genericRecurring.id, /^recurring-feedback-error:recurring-feedback-error:/);
assert.match(genericRecurring.experiment, /root-cause the producer\/tool\/oracle/);
assert.ok(genericRecurring.priority >= 118);

const heavy = resourcePosture(
  { ncpu: 10, load1: 4, freeGB: 40, diskFreeGB: 100 },
  {
    processText: "afl-fuzz -i seeds\n/opt/homebrew/bin/tart run appleworm-vm-123\n",
    maxWorkers: 4,
    memPerWorkerGB: 3,
  },
);
assert.equal(heavy.pause, false);
// MLX not loaded: heavy work scales dynamically with free memory (40GB / 3GB = 13, capped to maxWorkers=4).
assert.equal(heavy.worker_cap, 4);
assert.equal(heavy.counts.fuzzing, 1);
assert.equal(heavy.counts.verify_vm, 1);
assert.match(renderResourcePosture(heavy), /mode=vm-heavy/);

assert.deepEqual(parseTartRunningVMs(`[
  {"Name":"iogpu-uaf-25f71","State":"running"},
  {"Name":"macos-26.5.2-25f84-sipon","State":"stopped"},
  {"name":"test-registry","state":"running"}
]`), ["iogpu-uaf-25f71", "test-registry"]);
assert.deepEqual(parseTartRunningVMs(`Source Name Disk Size Accessed State
local iogpu-uaf-25f71 50 33 8 minutes ago running
local macos-26.5.2-25f84-sipon 50 31 3 minutes ago stopped
local test-registry 50 33 7 minutes ago running`), ["iogpu-uaf-25f71", "test-registry"]);

const tartSlotSaturated = resourcePosture(
  { ncpu: 12, load1: 5, freeGB: 22, diskFreeGB: 100 },
  {
    processText: "",
    maxWorkers: 8,
    memPerWorkerGB: 3,
    tartRunningVMs: ["iogpu-uaf-25f71", "test-registry"],
    tartMaxRunning: 2,
  },
);
assert.equal(tartSlotSaturated.pause, false);
assert.equal(tartSlotSaturated.worker_cap, 1);
assert.equal(tartSlotSaturated.mode, "tart-slot-saturated");
assert.equal(tartSlotSaturated.counts.verify_vm, 2);
assert.equal(tartSlotSaturated.counts.tart_running, 2);
assert.deepEqual(tartSlotSaturated.tart.running_vms, ["iogpu-uaf-25f71", "test-registry"]);
assert.match(renderResourcePosture(tartSlotSaturated), /tart=2\/2/);

const heavyWithMlx = resourcePosture(
  { ncpu: 10, load1: 4, freeGB: 40, diskFreeGB: 100 },
  {
    processText: "afl-fuzz -i seeds\n/opt/homebrew/bin/tart run appleworm-vm-123\npython -m mlx_lm.server --model qwen\n",
    maxWorkers: 4,
    memPerWorkerGB: 3,
  },
);
assert.equal(heavyWithMlx.pause, false);
assert.equal(heavyWithMlx.counts.mlx, 1);
// MLX loaded: heavy work stays capped at 1 to preserve local-LLM memory.
assert.equal(heavyWithMlx.worker_cap, 1);

const heavyMlxIdleTightMemory = resourcePosture(
  { ncpu: 12, load1: 6, freeGB: 13.2, diskFreeGB: 100 },
  {
    processText: "afl-fuzz -i seeds\n/opt/homebrew/bin/tart run appleworm-vm-123\n/opt/homebrew/bin/tart run appleworm-vm-456\n",
    maxWorkers: 8,
    memPerWorkerGB: 3,
  },
);
assert.equal(heavyMlxIdleTightMemory.pause, false);
assert.equal(heavyMlxIdleTightMemory.counts.mlx, 0);
assert.equal(heavyMlxIdleTightMemory.counts.verify_vm, 2);
// MLX idle: lower per-hunter memory reservation so the queue keeps moving
// while verify-vm/fuzzing jobs coexist (13.2GB / 2GB per hunter = 6, capped to 8).
assert.equal(heavyMlxIdleTightMemory.worker_cap, 6, `expected cap=6, got ${heavyMlxIdleTightMemory.worker_cap}`);

const heavyBatchLoadMlxIdle = resourcePosture(
  { ncpu: 12, load1: 19.04, freeGB: 12.7, diskFreeGB: 30 },
  {
    processText: "afl-fuzz -i seeds\n/opt/homebrew/bin/tart run appleworm-vm-123\n/opt/homebrew/bin/tart run appleworm-vm-456\nclang -c foo.c\ngo test ./...\n",
    maxWorkers: 8,
    memPerWorkerGB: 3,
  },
);
assert.equal(heavyBatchLoadMlxIdle.pause, false);
assert.equal(heavyBatchLoadMlxIdle.counts.mlx, 0);
assert.equal(heavyBatchLoadMlxIdle.counts.verify_vm, 2);
assert.equal(heavyBatchLoadMlxIdle.counts.fuzzing, 1);
assert.equal(heavyBatchLoadMlxIdle.counts.build, 2);
// MLX is paused: background batch work should reserve only one hunter slot, not starve the queue.
// freeGB=12.7 / memPerWorkerGB=3 = 4 hunters possible; reserve 1 for batch -> cap=3.
assert.equal(heavyBatchLoadMlxIdle.worker_cap, 3, `expected cap=3, got ${heavyBatchLoadMlxIdle.worker_cap}`);
assert.match(renderResourcePosture(heavyBatchLoadMlxIdle), /mode=vm-heavy/);
assert.match(renderResourcePosture(heavyBatchLoadMlxIdle), /batch=5/);

const idleMlxController = resourcePosture(
  { ncpu: 10, load1: 1, freeGB: 40, diskFreeGB: 100 },
  {
    processText: "lockf -s -k -t 0 logs/mlx-ondemand.lock /bin/zsh scripts/run-mlx-ondemand.sh\nnode runner/mlx-ondemand.mjs\n",
    maxWorkers: 4,
  },
);
assert.equal(idleMlxController.counts.mlx, 0);
const activeMlxStatus = resourcePosture(
  { ncpu: 10, load1: 1, freeGB: 40, diskFreeGB: 100 },
  { processText: "node runner/mlx-ondemand.mjs\n", maxWorkers: 4, mlxActive: true },
);
assert.equal(activeMlxStatus.counts.mlx, 1);
const activeMlxServer = resourcePosture(
  { ncpu: 10, load1: 1, freeGB: 40, diskFreeGB: 100 },
  { processText: "python -m mlx_lm.server --model qwen\n", maxWorkers: 4 },
);
assert.equal(activeMlxServer.counts.mlx, 1);

const down = resourcePosture(
  { ncpu: 10, load1: 1, freeGB: 40, diskFreeGB: 100 },
  { processText: "mlx_lm.server --model qwen\n", maxWorkers: 4, providersDown: true, mlxEnabled: true },
);
assert.equal(down.pause, true);
assert.equal(down.worker_cap, 0);
assert.equal(down.mode, "mlx-only-advisory");

const mlxOnlyLoadPressure = resourcePosture(
  { ncpu: 12, load1: 17.3, freeGB: 12.7, diskFreeGB: 100 },
  { processText: "python -m mlx_lm.server --model qwen\n", maxWorkers: 8, memPerWorkerGB: 3 },
);
assert.equal(mlxOnlyLoadPressure.pause, false);
assert.equal(mlxOnlyLoadPressure.counts.mlx, 1);
assert.equal(mlxOnlyLoadPressure.worker_cap, 3, `expected mlx-only cap=3, got ${mlxOnlyLoadPressure.worker_cap}`);
assert.match(renderResourcePosture(mlxOnlyLoadPressure), /mode=mlx-load-advisory/);
assert.match(renderResourcePosture(mlxOnlyLoadPressure), /mlx-only/);

const wide = compactPipelineSnapshot({
  generated_at: "2026-07-11T00:00:00Z",
  alerts: ["a1", "a2"],
  hunter: { cycles_window: 3, window_min: 60, run_total: 9, active: 1, launched: 4, providers: "providers claude:capped/codex:ok/mlx:advisory" },
  yield_queue: [{ kind: "variant-map", priority: 100, target: "CVE-x", skill: "kernel-groom-matrix", why: "needs mapping", next: "map", required_artifact: "mapped binary", reject_if: "no victim" }],
  queue_metrics: { by_kind: { "variant-map": 1 }, package_blocker_reasons: { evidence: 2 }, expected_artifacts: [{ kind: "variant-map", target: "CVE-x", required_artifact: "mapped binary" }] },
  queue_service: { cycles_observed: 7, starvation_cycles: 5, by_kind: { "variant-map": { cycles_since: 7 } } },
  variant_service: { cycles_since_variant: 7 },
  conversion: { window: 20, positive: 1, positive_rate: 0.05, artifact_rate: 0.1, converted: 0, artifacts: 2, novel: 1, by_outcome: { parsed: 19, leaked: 1 } },
  variants: {
    rows: 10,
    statuses: { "needs-diff": 4 },
    products: { macOS: 5 },
    running: [],
    top: [{ cve: "CVE-x", product: "macOS", component: "Kernel", status: "needs-diff", priority: 100 }],
    needs_diff_leads: [{ cve: "CVE-x" }],
    diffed_leads: [],
    evidence: { missing_count: 1, missing: [{ cve: "CVE-x", product: "macOS", component: "Kernel", status: "needs-diff", priority: 100, path: "missing.diff" }] },
    macos_coverage: {
      target_count: 5,
      usable_inputs: 3,
      kernel_inputs: 1,
      kernel_present_inputs: 1,
      kernel_invalid_inputs: 0,
      expected_pairs: 4,
      ready_pairs: 2,
      cached_pairs: 1,
      kernel_ready_pairs: 0,
      pairs: [{ old_version: "15.4", new_version: "15.5", ready: false, cached: true, kernel_ready: false, missing_inputs: ["new"], missing_kernel_inputs: ["old"] }],
      targets: [{ version: "15.5", build: "24F", usable: true, kernel_input_present: true, kernel_arch_valid: true }],
    },
  },
  resource_posture: { mode: "fuzzing", pause: false, worker_cap: 1, reasons: ["heavy=1"], counts: { fuzzing: 1, verify_vm: 0, mlx: 1 }, sample: { ncpu: 8, load1: 5.5, freeGB: 12.3, diskFreeGB: 21.5 } },
  model_capability: metrics,
  history: { outcomes_24h: 1, outcomes_7d: 8, outcomes_total: 9, findings_total: 2, feedback_total: 3, interventions_total: 1, reward_7d: { positive: 0 }, by_class_7d: { kernel: 8 }, by_method_7d: { "disasm-diff": 2 }, interventions_by_tier: { loop: 1 }, recent_interventions: [{ unix: 1, tier: "loop", scope: "mlx", change: "tune" }], feedback_7d: { by_kind: { action: 1 }, by_failure_class: { timeout: 2 } } },
  feedback: { unpaired_actions: 1, unpaired_observations: 0, missing_memory_write: 0, abandoned_actions: 1 },
  submissions: { dirs: 1, quarantine: 2, package_blockers: [{ path: "submissions/x" }], latest: [{ name: "x", path: "submissions/x" }] },
  mlx: { attempts_1h: 2, useful_notes_1h: 0, errors_1h: 1, detail: "down" },
  fuzz_steering: {
    managed_campaigns: 2,
    active_campaigns: 1,
    llm_disasm_required: 2,
    missing_llm_disasm: 1,
    challenged_decisions: 3,
    unchallenged_decisions: 1,
    stale_active_campaigns: 1,
    light_dead_verdicts: 1,
    active_methods: [{ method: "parser-jackalope", campaign: "imageio-afl", pid: 123, age: "10h", status: "active" }],
    campaigns: [{ id: "imageio-afl", active: true, llm_disasm: true, challenge_required: true, planner_profile: "heavy", monitor_profile: "light", reviewer_profile: "heavy", execs_done: 100, edges_found: 10 }],
  },
  research_intel: { sources: 3, ledger_entries: 2, extracted_cues: 1, human_approved_ledger: 1, by_type: { "public-research": 2 }, by_trust: { primary: 1 }, by_refresh: { stable: 2 }, top_tags: { sandbox: 2 }, summary: "cue" },
  token_usage: { total_tokens: 100, days: 1, total_cost_eur: 0, top_workflows: { "hunt:escalation": 100 }, top_activities: { prompt: 100 }, last_day: { date: "2026-07-11", total_tokens: 100 }, last_updated: "now" },
  log_telemetry: { counts: { errors: 12, stalls: 6, caps: 1, content_flags: 1, resource: 2, source_patch_pending: 1 }, signatures: { "error x": 12 } },
  capability_opportunities: [{ kind: "model-eval-seed", priority: 95, why: "no rows" }],
});
assert.equal(wide.queue.rows, 1);
assert.equal(wide.variants.evidence_missing, 1);
assert.equal(wide.model_capability.review_required, 1);
assert.equal(wide.model_capability.trust_buckets["review-required"], 1);
assert.equal(wide.queue.starved_kinds[0].kind, "variant-map");
assert.equal(wide.queue.starved_targets[0].target, "CVE-x");
assert.equal(wide.resource_posture.mode, "fuzzing");
assert.equal(wide.research_intel.approval_rate, 0.5);
assert.deepEqual(wide.research_intel.tag_counts, {});
assert.equal(wide.feedback.unpaired_actions, 1);
assert.equal(wide.conversion.upgradeable_artifacts, 0, "compact snapshots must preserve the typed upgradeable-artifact count even when it is zero");
assert.equal(wide.fuzz_steering.missing_llm_disasm, 1);
assert.equal(wide.fuzz_steering.light_dead_verdicts, 1);
assert.equal(wide.fuzz_steering.campaigns[0].planner_profile, "heavy");
assert.equal(wide.logs.source_patch_pending, 1);
assert.equal(wide.logs.signatures["error x"], 12);

const noPrimitiveCrashOpps = capabilityOpportunities({
  conversion: { artifacts: 213, upgradeable_artifacts: 0, converted: 0 },
});
assert.ok(
  !noPrimitiveCrashOpps.some((o) => o.kind === "artifact-to-impact-upgrade"),
  "raw DoS/rotated crash evidence must not create conversion work when no artifact is upgradeable",
);
const controlledCrashOpps = capabilityOpportunities({
  conversion: { artifacts: 213, upgradeable_artifacts: 1, converted: 0 },
});
assert.ok(
  controlledCrashOpps.some((o) => o.kind === "artifact-to-impact-upgrade" && /1 upgradeable artifact/.test(o.why)),
  "a neighboring controlled/OOB-read artifact must still create conversion work",
);

const opps = capabilityOpportunities({
  ...wide,
  alerts: ["a"],
  yield_queue: [{ kind: "variant-map", target: "CVE-x", required_artifact: "mapped binary", reject_if: "no victim" }],
  queue_metrics: { by_kind: { "variant-map": 1 }, package_blocker_reasons: { "target-flag": 1 } },
  queue_service: { cycles_observed: 10, starvation_cycles: 5, by_kind: { "variant-map": { cycles_since: 10 } } },
  hunter_time_health: {
    killed_cycles_window: 2,
    timeout_kills_window: 1,
    stall_kills_window: 1,
    early_kills_window: 1,
    stall_deferrals_window: 1,
    threshold_warnings: ["timing-kill-before-min-runtime", "stall-kill-deferred-for-progress-or-min-runtime"],
  },
  resource_posture: {
    mode: "fuzzing",
    pause: false,
    worker_cap: 1,
    reasons: ["heavy=1"],
    counts: { fuzzing: 1, mlx: 1 },
    sample: { diskFreeGB: 21 },
    open_deleted: {
      total_gb: 12.5,
      top: [{ command: "Python", pid: "59288", size_gb: 12.5 }],
      reapable_max_gb: 12.5,
      reapable_top: [{ command: "Python", pid: "59288", size_gb: 12.5 }],
    },
  },
  fuzz_steering: {
    missing_llm_disasm: 1,
    unchallenged_decisions: 1,
    stale_active_campaigns: 1,
    light_dead_verdicts: 1,
  },
  model_capability: {
    rows: 4,
    review_required: 1,
    useful_unverified: 1,
    candidate: 1,
    groups: [
      { backend: "local-llm", model: "mlx-fast", task: "variant-map", combo: "mlx-fast+variant-map", trust: "review-required", attempts: 2, false_negatives: 1 },
      { backend: "local-llm", model: "mlx-fast", task: "summarize", combo: "mlx-fast+bounded-excerpts", trust: "candidate", attempts: 3 },
      { backend: "local-llm", model: "mlx-fast", task: "research-cue", combo: "mlx-fast+research-cue", trust: "useful-unverified", attempts: 1 },
      { backend: "local-llm", model: "mlx-fast", task: "research-cue", combo: "mlx-fast+research-cue", trust: "useful-unverified", attempts: 1 },
      { backend: "local-llm", model: "mlx-fast", task: "triage", combo: "mlx-fast+triage", trust: "useful-unverified", attempts: 1 },
    ],
  },
  variants: { macos_coverage: { target_count: 5, usable_inputs: 3, kernel_inputs: 1, expected_pairs: 4, cached_pairs: 1, kernel_ready_pairs: 0 } },
  pipeline_trend: { deltas: { model_review_required: 1, variant_evidence_missing: 1, log_errors: 1 } },
  log_telemetry: { counts: { errors: 12, stalls: 6, caps: 1, content_flags: 1, resource: 1, source_patch_pending: 1 }, signatures: { "error x": 12 } },
});
assert.ok(opps.some((o) => o.kind === "false-negative-audit"));
assert.ok(opps.some((o) => o.kind === "combo-false-negative-replay"));
assert.ok(opps.some((o) => o.kind === "resource-posture-policy-audit"));
assert.ok(opps.some((o) => o.kind === "queue-row-oracle-contract"));
assert.ok(opps.some((o) => o.kind === "target-flag-source-gap"));
assert.ok(opps.some((o) => o.kind === "open-deleted-space-reaper"));
assert.ok(opps.some((o) => o.kind === "trend-review-required-regression"));
assert.ok(opps.some((o) => o.kind === "proven-patch-source-landing"));
assert.ok(opps.some((o) => o.kind === "hunter-timeout-stall-policy-audit" && o.id.includes("timing-kill-before-min-runtime")));
assert.equal(
  opps.filter((o) => o.kind === "useful-combo-oracle-gap" && o.why.startsWith("mlx-fast+research-cue ")).length,
  1,
);
assert.equal(opps.filter((o) => o.kind === "useful-combo-oracle-gap").length, 2);
assert.equal(opps.filter((o) => o.kind === "queue-kind-eval-seed").length, 0);
assert.equal(opps.every((o) => String(o.id || "").trim()), true, JSON.stringify(opps.filter((o) => !String(o.id || "").trim())));
assert.ok(opps.some((o) => o.kind === "false-negative-audit" && o.id === "false-negative-audit"));
assert.ok(opps.some((o) => o.kind === "combo-false-negative-replay" && o.id.includes("mlx-fast+variant-map")));
assert.ok(opps.some((o) => o.kind === "candidate-combo-routing-probe" && o.id.includes("mlx-fast+bounded-excerpts")));
assert.ok(opps.some((o) => o.kind === "top-log-signature-classifier" && o.id.includes("error-x")));
assert.match(renderCapabilityOpportunities(opps), /id=combo-false-negative-replay:model-capability:false-negative:local-llm:mlx-fast:variant-map:mlx-fast\+variant-map/);

const tartRefreshOpps = capabilityOpportunities({
  lab_health: {
    refresh_needed: true,
    exact_ipsw_present: false,
    host: { version: "26.5.2", build: "25F84" },
    configured_bases: [
      { name: "macos-26.5-25f71-sipon", role: "sip-on", reasons: ["build=25F71-host-25F84"] },
      { name: "macos-26.5-25f71-sipoff", role: "sip-off", reasons: ["build=25F71-host-25F84"] },
    ],
  },
});
const tartRefresh = tartRefreshOpps.find((o) => o.kind === "tart-base-refresh");
assert.ok(tartRefresh, "Tart lab drift must become an autonomous capability opportunity");
assert.equal(tartRefresh.priority, 93);
assert.match(tartRefresh.why, /25F84/);
assert.match(tartRefresh.experiment, /verify-vm once per SIP mode/);

// Prune-only drift: host-exact pair is healthy (refresh_needed=false) but an extra unselected/stale
// managed SIP base is present. This must STILL schedule the refresh, because end-of-refresh
// delete_stale_managed_bases is the only actuator that prunes it; without this the doctor Tart FAIL
// sits in unactuated RED limbo (the 26b5101f-sipon deadlock).
const staleOnlyOpps = capabilityOpportunities({
  lab_health: {
    refresh_needed: false,
    exact_ipsw_present: true,
    host: { version: "27.0.1", build: "26A434" },
    stale_managed_bases: ["macos-27.2-26b5101f-sipon"],
    configured_bases: [
      { name: "macos-27.0.1-26a434-sipon", role: "sip-on", reasons: [] },
      { name: "macos-27.0.1-26a434-sipoff", role: "sip-off", reasons: [] },
    ],
  },
});
const staleOnlyRefresh = staleOnlyOpps.find((o) => o.kind === "tart-base-refresh");
assert.ok(staleOnlyRefresh, "an unselected/stale managed SIP base must schedule the prune actuator even when refresh_needed=false");
assert.match(staleOnlyRefresh.why, /26b5101f/, "drift description must name the stale base so the actuator is auditable");

// Negative edge: a fully clean host-exact pair with no stale base must NOT schedule a refresh.
const cleanLabOpps = capabilityOpportunities({
  lab_health: {
    refresh_needed: false,
    exact_ipsw_present: true,
    host: { version: "27.0.1", build: "26A434" },
    stale_managed_bases: [],
    configured_bases: [
      { name: "macos-27.0.1-26a434-sipon", role: "sip-on", reasons: [] },
      { name: "macos-27.0.1-26a434-sipoff", role: "sip-off", reasons: [] },
    ],
  },
});
assert.equal(
  cleanLabOpps.some((o) => o.kind === "tart-base-refresh"),
  false,
  "a clean host-exact base pair with no stale drift must not schedule a Tart refresh",
);

const localDisabledRuntimeOpps = capabilityOpportunities({
  local_disabled: true,
  lab_health: {
    refresh_needed: true,
    exact_ipsw_present: false,
    host: { version: "26.5.2", build: "25F84" },
    configured_bases: [
      { name: "macos-26.5-25f71-sipon", role: "sip-on", reasons: ["build=25F71-host-25F84"] },
      { name: "macos-26.5-25f71-sipoff", role: "sip-off", reasons: ["build=25F71-host-25F84"] },
    ],
  },
  variants: {
    macos_coverage: {
      target_count: 5,
      usable_inputs: 0,
      expected_pairs: 4,
      cached_pairs: 0,
      kernel_inputs: 0,
      kernel_ready_pairs: 0,
    },
  },
}, { includeSuppressed: true });
assert.equal(
  localDisabledRuntimeOpps.active.some((o) => ["tart-base-refresh", "variant-diff-throughput", "variant-input-staging", "kernel-input-staging"].includes(o.kind)),
  false,
  "local-disabled checkouts must not expose runtime-host capability opportunities as active model work",
);
assert.ok(
  localDisabledRuntimeOpps.suppressed.some((o) => o.kind === "tart-base-refresh" && /runtime-host capability belongs on M2/.test(o.suppressed_reason)),
  "local-disabled runtime capability opportunities must remain visible as suppressed context",
);
assert.ok(
  localDisabledRuntimeOpps.suppressed.some((o) => o.kind === "kernel-input-staging"),
  "kernel staging is runtime-host work and must be suppressed locally",
);

const tartRuntimeRepairOpps = capabilityOpportunities({
  lab_health: {
    refresh_needed: false,
    refresh_blocked: true,
    exact_ipsw_present: true,
    exact_ipsw_path: "/tmp/UniversalMac_26.5.2_25F84_Restore.ipsw",
    host: { version: "26.5.2", build: "25F84" },
    configured_bases: [
      { name: "macos-26.5.2-25f84-sipon", role: "sip-on", reasons: [] },
      { name: "macos-26.5.2-25f84-sipoff", role: "sip-off", reasons: [] },
    ],
    refresh_blocker: {
      class: "host-exact-guest-agent-source-verify-failed",
      reason: "configured source failed Guest Agent verification",
      next_action: "implement first-boot IPSW Guest Agent provisioning",
    },
  },
  capability_gates: {
    rows: [
      { key: "sip-on-tart", latest_state: "healthy", fresh: true },
      { key: "verify-vm-tart", latest_state: "stalled", fresh: false },
    ],
  },
});
const tartRuntimeRepair = tartRuntimeRepairOpps.find((o) => o.kind === "tart-base-refresh");
assert.ok(tartRuntimeRepair, "a stalled configured Tart gate must remain serviceable even when inventory metadata is exact");
assert.match(tartRuntimeRepair.why, /verify-vm-tart.*stalled/);

const sipoffRuntimeRepairOpps = capabilityOpportunities({
  lab_health: {
    refresh_needed: false,
    refresh_blocked: true,
    exact_ipsw_present: true,
    host: { version: "26.5.2", build: "25F84" },
    configured_bases: [
      { name: "macos-26.5.2-25f84-sipon", role: "sip-on", reasons: [] },
      { name: "macos-26.5.2-25f84-sipoff", role: "sip-off", reasons: [] },
    ],
    refresh_blocker: {
      class: "sipoff-guest-agent-verify-failed",
      reason: "SIP-off candidate cloned from verified SIP-on base failed Guest Agent proof",
      next_action: "repair SIP-off boot policy while preserving the Guest Agent",
    },
  },
  capability_gates: {
    rows: [
      { key: "sip-on-tart", latest_state: "healthy", fresh: true },
      { key: "verify-vm-tart", latest_state: "stalled", fresh: false },
    ],
  },
});
const sipoffRuntimeRepair = sipoffRuntimeRepairOpps.find((o) => o.kind === "tart-base-refresh");
assert.ok(sipoffRuntimeRepair);
assert.match(sipoffRuntimeRepair.experiment, /repair SIP-off derivation/);
assert.doesNotMatch(sipoffRuntimeRepair.experiment, /first-boot IPSW Guest Agent provisioning/);

const targetFlagTaggedResearchOpps = capabilityOpportunities({
  research_intel: {
    sources: 2,
    ledger_entries: 2,
    extracted_cues: 1,
    human_approved_ledger: 2,
    top_tags: { sandbox: 2 },
    tag_counts: { sandbox: 2, "target-flag": 1 },
  },
});
assert.equal(targetFlagTaggedResearchOpps.some((o) => o.kind === "target-flag-source-gap"), false);

const packageReviewOpps = capabilityOpportunities({
  submissions: {
    package_blockers: [{
      kind: "package-upgrade",
      target: "submissions/revisiond-documentrevisions",
      blocker_reason: "upgrade-review",
      status: "triage-ready",
      status_note: "Gate-4 content complete; package-lint clean; human red-team remains",
      required_artifact: "red-team maximality pass: best reachable tier attempted, then PACKAGE_STATUS set to submit-ready, hold, or not-ready with exact blocker",
      blockers: ["PACKAGE_STATUS=triage-ready", "required artifact: red-team maximality pass"],
    }],
  },
  queue_metrics: { package_blocker_reasons: { "upgrade-review": 1 } },
});
const packageReview = packageReviewOpps.find((o) => o.kind === "package-upgrade-review-finalizer");
assert.ok(packageReview, "upgrade-review package blockers need a specific autonomous finalizer lane");
assert.match(packageReview.id, /submissions\/revisiond-documentrevisions/);
assert.match(packageReview.experiment, /PACKAGE_STATUS to submit-ready, hold, or not-ready/);
assert.match(packageReview.oracle, /package-lint JSON clean/);
assert.match(renderCapabilityOpportunities(packageReviewOpps), /package-upgrade-review-finalizer/);

const packageReviewRankingOpps = capabilityOpportunities({
  submissions: {
    package_blockers: [
      { kind: "package-upgrade", target: "submissions/skip-a", blocker_reason: "upgrade-review", status: "submit-ready", priority: 200 },
      { kind: "package-upgrade", target: "submissions/skip-b", blocker_reason: "upgrade-review", status: "submit-ready", priority: 199 },
      { kind: "package-upgrade", target: "submissions/skip-c", blocker_reason: "upgrade-review", status: "submit-ready", priority: 198 },
      { kind: "package-upgrade", target: "submissions/fixable-unset", blocker_reason: "upgrade-review", status: "unset", priority: 100 },
    ],
  },
});
assert.ok(
  packageReviewRankingOpps.some((o) => o.kind === "package-upgrade-review-finalizer" && /fixable-unset/.test(o.id)),
  "plain submit-ready review rows must not hide later unset packages that the finalizer can deterministically gate",
);

const quarantineSchemaOpps = capabilityOpportunities({
  submissions: {
    dirs: 1,
    quarantine: 4,
    package_blockers: [],
    quarantine_causes: {
      missing_meta: 3,
      invalid_meta: 1,
      cause_counts: { "unstructured-reason": 3, "invalid-meta": 1 },
      cause_samples: { "unstructured-reason": ["submissions/quarantine/legacy-a"] },
    },
  },
});
const quarantineSchema = quarantineSchemaOpps.find((o) => o.kind === "quarantine-reason-schema-backfill");
assert.ok(quarantineSchema, "quarantine count pressure must first route missing structured metadata");
assert.match(quarantineSchema.experiment, /QUARANTINE_META\.json/);
assert.match(quarantineSchema.experiment, /not route new filters from free-text reason prose/);
assert.equal(quarantineSchemaOpps.some((o) => o.kind === "quarantine-pattern-audit"), false);

const quarantineCauseOpps = capabilityOpportunities({
  submissions: {
    dirs: 1,
    quarantine: 5,
    package_blockers: [],
    quarantine_causes: {
      missing_meta: 0,
      invalid_meta: 0,
      cause_counts: { "bijective-evidence-mapping": 5, "package-lint-blocker": 1 },
      cause_samples: { "bijective-evidence-mapping": ["submissions/quarantine/off-surface-a"] },
    },
  },
});
const quarantineCause = quarantineCauseOpps.find((o) => o.kind === "quarantine-cause-filter");
assert.ok(quarantineCause, "structured quarantine cause clusters must become cause-specific cheap-filter work");
assert.match(quarantineCause.why, /cause=bijective-evidence-mapping/);
assert.match(quarantineCause.experiment, /broad strategy\/work glob attachments/);
assert.match(quarantineCause.metric, /bijective-evidence-mapping quarantine count drops/);

const quarantineRuleCauseOpps = capabilityOpportunities({
	submissions: {
		dirs: 1,
		quarantine: 5,
		package_blockers: [],
		quarantine_causes: {
			missing_meta: 0,
			invalid_meta: 0,
			cause_counts: { "package-lint-blocker": 5 },
			cause_samples: { "package-lint-blocker": ["submissions/quarantine/lint-a"] },
			cause_rule_counts: { "package-lint-blocker:rule-4": 5 },
			cause_rule_samples: { "package-lint-blocker:rule-4": ["submissions/quarantine/lint-a"] },
		},
	},
});
const quarantineRuleCause = quarantineRuleCauseOpps.find((o) => o.kind === "quarantine-cause-filter");
assert.ok(quarantineRuleCause, "structured quarantine cause-rule clusters must become rule-specific cheap-filter work");
assert.match(quarantineRuleCause.why, /cause_rule=package-lint-blocker:rule-4/);
assert.match(quarantineRuleCause.experiment, /report-template placeholders/);
assert.match(quarantineRuleCause.oracle, /blocker_reason=report-template-placeholder/);
assert.match(quarantineRuleCause.metric, /package-lint-blocker:rule-4/);

const activeQuarantineRuleCauseOpps = capabilityOpportunities({
	submissions: {
		dirs: 1,
		quarantine: 5,
		package_blockers: [],
		quarantine_causes: {
			missing_meta: 0,
			invalid_meta: 0,
			cause_counts: { "package-lint-blocker": 5 },
			cause_rule_counts: { "package-lint-blocker:rule-4": 5 },
			cause_rule_samples: { "package-lint-blocker:rule-4": ["submissions/quarantine/lint-a"] },
		},
	},
	queue_metrics: { package_blocker_reasons: { "report-template-placeholder": 2 } },
});
assert.equal(activeQuarantineRuleCauseOpps.some((o) => o.kind === "quarantine-cause-filter"), true, "active report-template-placeholder package blockers must keep Rule-4 repair visible");

const servicedQuarantineRuleCauseOpps = capabilityOpportunities({
	submissions: {
		dirs: 1,
		quarantine: 5,
		package_blockers: [],
		quarantine_causes: {
			missing_meta: 0,
			invalid_meta: 0,
			cause_counts: { "package-lint-blocker": 5 },
			cause_rule_counts: { "package-lint-blocker:rule-4": 5 },
			cause_rule_samples: { "package-lint-blocker:rule-4": ["submissions/quarantine/lint-a"] },
		},
	},
	queue_metrics: { package_blocker_reasons: {} },
}, { includeSuppressed: true });
assert.equal(servicedQuarantineRuleCauseOpps.active.some((o) => o.kind === "quarantine-cause-filter"), false, "resolved historical Rule-4 quarantine rows must not keep monopolizing active capability work");
assert.equal(servicedQuarantineRuleCauseOpps.suppressed.some((o) => o.kind === "quarantine-cause-filter" && /historical package-lint Rule-4/.test(o.suppressed_reason || "")), true, "resolved historical Rule-4 quarantine should remain visible under suppressed diagnostics");

const quarantineOtherOpps = capabilityOpportunities({
	submissions: {
		dirs: 1,
		quarantine: 5,
    package_blockers: [],
    quarantine_causes: {
      missing_meta: 0,
      invalid_meta: 0,
      cause_counts: { other: 5 },
      cause_samples: { other: ["submissions/quarantine/legacy-a"] },
    },
  },
});
assert.equal(quarantineOtherOpps.some((o) => o.kind === "quarantine-cause-filter"), false, "legacy cause=other backfill must not create fake cause-specific filter work");
assert.ok(quarantineOtherOpps.some((o) => o.kind === "quarantine-pattern-audit"), "legacy cause=other backfill should fall back to low-priority audit");

const stalePackageCooldownOpps = capabilityOpportunities({
  submissions: {
    package_blockers: [{
      target: "submissions/1783718139-PackageKit-installd-PKCoreShove-com-apple-installd",
      blocker_reason: "upgrade-review",
      status: "gated-review",
    }],
  },
  yield_queue: [{
    kind: "package-upgrade",
    target: "submissions/1783718139-PackageKit-installd-PKCoreShove-com-apple-installd",
    status: "gated-review",
    status_note: "target_flag_audit=captured-commpage-user-codeexec status=hold reason=human-provenance-boundary-audit",
  }],
  queue_service: {
    cycles_observed: 12,
    starvation_cycles: 6,
    by_target: {
      "capability-opportunity:package-hygiene-burn-down": {
        cycles_since: 0,
        source: "overseer",
        latest: "NO-CHANGE: `capability-opportunity:package-hygiene-burn-down` — PackageKit remains correctly gated pending a real `commpage-user` Target Flag capture.",
      },
    },
  },
}, { includeSuppressed: true });
assert.equal(stalePackageCooldownOpps.active.some((o) => o.kind === "package-hygiene-burn-down"), true, "stale PackageKit flag-capture cooldown must not suppress current package hygiene opportunity");
assert.equal(stalePackageCooldownOpps.suppressed.some((o) => o.kind === "package-hygiene-burn-down"), false, "stale PackageKit flag-capture cooldown must be ignored once current queue records captured flag");

const capOnlyLogOpps = capabilityOpportunities({
  log_telemetry: {
    counts: { caps: 3 },
    signatures: { "cap:[codex] cycle # ESCALATE lead=quicklook stage=primitive model=gpt-5 (Claude capped; codex escalation enabled)": 3 },
  },
});
assert.equal(capOnlyLogOpps.some((o) => o.kind === "top-log-signature-classifier"), false);
assert.equal(capOnlyLogOpps.some((o) => o.kind === "provider-cap-budgeting"), true);

const singleProviderCapOpps = capabilityOpportunities({
  hunter: { providers: "providers=claude:capped/codex:ok" },
});
const singleProviderCap = singleProviderCapOpps.find((o) => o.kind === "cloud-cap-mode-shaping");
assert.equal(singleProviderCap?.priority, 64);
assert.match(singleProviderCap?.why || "", /Codex is healthy/);

const dualProviderCapOpps = capabilityOpportunities({
  hunter: { providers: "providers=claude:capped/codex:capped" },
});
assert.equal(dualProviderCapOpps.find((o) => o.kind === "cloud-cap-mode-shaping")?.priority, 88);

const cleanDoctorHistoryOpps = capabilityOpportunities({
	appleworm_mem: { ok: true },
	feedback: {
		issues_clean: true,
		unpaired_actions: 0,
		unpaired_observations: 0,
		missing_memory_write: 0,
		abandoned_actions: 0,
	},
	history: { feedback_7d: { by_failure_class: { "doctor-health": 24 } } },
});
assert.equal(
	cleanDoctorHistoryOpps.some((o) => o.kind === "feedback-failure-class-remediation"),
	false,
	"resolved doctor-health history must not consume capability backlog when current feedback issues and appleworm-mem health are clean",
);
const dirtyDoctorHistoryOpps = capabilityOpportunities({
	appleworm_mem: { ok: true },
	feedback: { issues_clean: false },
	history: { feedback_7d: { by_failure_class: { "doctor-health": 24 } } },
});
assert.ok(
	dirtyDoctorHistoryOpps.some((o) => o.kind === "feedback-failure-class-remediation" && /doctor-health/.test(o.why)),
	"active doctor-health issues must still surface remediation work",
);
const nonDoctorFailureHistoryOpps = capabilityOpportunities({
	appleworm_mem: { ok: true },
	feedback: { issues_clean: true },
	history: { feedback_7d: { by_failure_class: { "transient-infra": 4 } } },
});
assert.ok(
	nonDoctorFailureHistoryOpps.some((o) => o.kind === "feedback-failure-class-remediation" && /transient-infra/.test(o.why)),
	"current-clean doctor guard must not suppress non-doctor failure-class remediation",
);
const healthyFrontierResourceOpps = capabilityOpportunities({
	resource_posture: {
		mode: "frontier",
		pause: false,
		worker_cap: 8,
		reasons: [],
		counts: { fuzzing: 0, verify_vm: 0, tart_running: 0, mlx: 0, build: 0 },
	},
});
assert.equal(
	healthyFrontierResourceOpps.some((o) => o.kind === "resource-posture-policy-audit"),
	false,
	"healthy frontier posture must not consume a capability slot just because mode is labelled",
);
const lowCapFrontierResourceOpps = capabilityOpportunities({
	resource_posture: {
		mode: "frontier",
		pause: false,
		worker_cap: 1,
		reasons: [],
		counts: { fuzzing: 0, verify_vm: 0, tart_running: 0, mlx: 0, build: 0 },
	},
});
assert.ok(
	lowCapFrontierResourceOpps.some((o) => o.kind === "resource-posture-policy-audit"),
	"frontier posture with an unexpectedly low worker cap must still surface policy audit work",
);

const invalidCommandOpps = capabilityOpportunities({
  recent_moved_items: {
    reviewed: [{
      key: "race-toctou-coremidi-sendpacketlist-25f84",
      group_key: "race-toctou-coremidi-sendpacketlist-25f84",
      outcome: "invalid",
      failure_class: "invalid-command",
      next_action: "modify",
      summary: "clang rejected MIDIDestinationCreateWithProtocol: current SDK block API expects 5 arguments, harness supplied legacy callback shape; no target run",
      unix: 200,
    }],
  },
  model_capability: { groups: [] },
  log_telemetry: { counts: {}, signatures: {} },
  queue_metrics: { by_kind: {} },
  queue_service: {},
});
assert.ok(invalidCommandOpps.some((o) => o.kind === "harness-invalid-command-repair" && o.id.includes("race-toctou-coremidi-sendpacketlist-25f84")));
assert.match(renderCapabilityOpportunities(invalidCommandOpps), /harness-invalid-command-repair/);

const quicklookInvalidCommandOpps = capabilityOpportunities({
	recent_moved_items: {
		reviewed: [{
			key: "crashwatch-usdcat",
			group_key: "crashwatch-usdcat",
			outcome: "invalid",
			failure_class: "invalid-command",
			next_action: "modify",
			summary: "SIP-on 25F84 alternate qlmanage runner returned run_error after SHA/file preflight and before QL_WINDOW_COMPLETE; no target inference",
			unix: 220,
		}],
	},
	model_capability: { groups: [] },
	log_telemetry: { counts: {}, signatures: {} },
	queue_metrics: { by_kind: {} },
	queue_service: {},
});
const quicklookInvalidCommand = quicklookInvalidCommandOpps.find((o) => o.kind === "harness-invalid-command-repair" && o.id.includes("crashwatch-usdcat"));
assert.ok(quicklookInvalidCommand, "QuickLook invalid-command moved item should stay visible as a repair row");
assert.match(quicklookInvalidCommand.experiment, /QLThumbnailGenerator API producer/);
assert.match(quicklookInvalidCommand.oracle, /not retried unless the row explicitly requires CLI parity/);

const selfRecoveredQuicklookInvalidCommandOpps = capabilityOpportunities({
	recent_moved_items: {
		reviewed: [{
			key: "crashwatch-usdcat",
			group_key: "crashwatch-usdcat",
			outcome: "invalid",
			failure_class: "invalid-command",
			next_action: "modify",
			summary: "SIP-on 25F84 alternate qlmanage runner returned run_error after SHA/file preflight and before QL_WINDOW_COMPLETE; no target inference",
			memory_write: "FLAG_NOT_CAPTURED=temporary: API delivery reached Hydra cleanly; alternate qlmanage invalid-command",
			unix: 221,
		}],
	},
	model_capability: { groups: [] },
	log_telemetry: { counts: {}, signatures: {} },
	queue_metrics: { by_kind: {} },
	queue_service: {},
});
assert.equal(selfRecoveredQuicklookInvalidCommandOpps.some((o) => o.kind === "harness-invalid-command-repair" && o.id.includes("crashwatch-usdcat")), false, "self-described API delivery should suppress qlmanage alternate invalid-command");

const recoveredQuicklookInvalidCommandOpps = capabilityOpportunities({
	recent_moved_items: {
		reviewed: [
			{
				key: "crashwatch-usdcat",
				group_key: "crashwatch-usdcat",
				outcome: "parsed",
				failure_class: "none",
				next_action: "modify",
				summary: "SIP-on 25F84 public QLThumbnailGenerator reached ThumbnailsAgent, HydraQLThumbnailExtension, and HydraRenderingService; completed_no_crash; no fresh IPS",
				unix: 219,
			},
			{
				key: "crashwatch-usdcat",
				group_key: "crashwatch-usdcat",
				outcome: "invalid",
				failure_class: "invalid-command",
				next_action: "modify",
				summary: "SIP-on 25F84 alternate qlmanage runner returned run_error after SHA/file preflight and before QL_WINDOW_COMPLETE; no target inference",
				unix: 220,
			},
		],
	},
	model_capability: { groups: [] },
	log_telemetry: { counts: {}, signatures: {} },
	queue_metrics: { by_kind: {} },
	queue_service: {},
});
assert.equal(recoveredQuicklookInvalidCommandOpps.some((o) => o.kind === "harness-invalid-command-repair" && o.id.includes("crashwatch-usdcat")), false, "same-lead QLThumbnailGenerator recovery should suppress later qlmanage alternate invalid-command");

const runnableInvalidCommandOpps = capabilityOpportunities({
	recent_moved_items: {
		reviewed: [{
 key: "race-toctou-cvmserv-shmem-elementcreate",
 group_key: "race-toctou-cvmserv-shmem-elementcreate",
 outcome: "runnable",
 failure_class: "invalid-command",
 next_action: "modify",
 artifact: "work/leads/race-toctou-cvmserv-shmem-elementcreate/runs/current/tmp/compiler_shmem.log",
 summary: "CVMCompiler pid=34656 activated and harness returned 540x4, but LLDB armed after the first build dispatch; zero xpc_shmem_map/create hits",
 unix: 500,
 }],
 },
 model_capability: { groups: [] },
 log_telemetry: { counts: {}, signatures: {} },
 queue_metrics: { by_kind: {} },
 queue_service: {},
});
assert.equal(runnableInvalidCommandOpps.some((o) => o.kind === "harness-invalid-command-repair" && o.id.includes("race-toctou-cvmserv-shmem-elementcreate")), false);

const recoveredInvalidCommandOpps = capabilityOpportunities({
	recent_moved_items: {
		reviewed: [
			{
				key: "yield:audioformat-caf-channelmap:privileged-consumer-conversion-lane-quicktime-default-consumer",
				group_key: "audioformat-caf-channelmap:privileged-consumer-conversion-lane-quicktime-default-consumer",
				outcome: "invalid",
				failure_class: "invalid-command",
				next_action: "modify",
				summary: "avconvert rejected benign CAF before parsing; PresetAppleM4A returned 205; no target run",
				unix: 400,
			},
			{
				key: "yield:audioformat-caf-channelmap:privileged-consumer-conversion-lane-quicktime-default-consumer",
				group_key: "audioformat-caf-channelmap:privileged-consumer-conversion-lane-quicktime-default-consumer",
				outcome: "parsed",
				failure_class: "none",
				next_action: "modify",
				artifact: "work/leads/yield_audioformat-caf-channelmap_privileged-consumer-conversion-lane-quicktime-default-consumer/evidence/run-afclip/afclip_run.txt",
				summary: "afclip decoded benign and crafted CAFs; no IPS and no remap artifact",
				unix: 401,
			},
		],
	},
	model_capability: { groups: [] },
	log_telemetry: { counts: {}, signatures: {} },
	queue_metrics: { by_kind: {} },
	queue_service: {},
});
assert.equal(recoveredInvalidCommandOpps.some((o) => o.kind === "harness-invalid-command-repair" && o.id.includes("audioformat-caf-channelmap")), false);

const verifierChildRecoveredInvalidCommandOpps = capabilityOpportunities({
  recent_moved_items: {
    reviewed: [
      {
        key: "crashwatch-usdcat",
        group_key: "crashwatch-usdcat",
        outcome: "invalid",
        failure_class: "invalid-command",
        next_action: "modify",
        summary: "SIP-on 25F84 exact seed hash/type passed; execution stopped at qlmanage before QL_WINDOW_COMPLETE, no fresh IPS/crash signal",
        unix: 600,
      },
      {
        key: "verify-vm:macos-26.5.2-25f84-sipon",
        group_key: "crashwatch-usdcat",
        outcome: "completed_no_crash",
        failure_class: "none",
        next_action: "continue mutation",
        summary: "verify-vm status=completed_no_crash vm=appleworm-vm-4312 evidence=<nil> SIP enabled control base=macos-26.5.2-25f84-sipon csrutil=enabled",
        unix: 601,
      },
    ],
  },
  model_capability: { groups: [] },
  log_telemetry: { counts: {}, signatures: {} },
  queue_metrics: { by_kind: {} },
  queue_service: {},
});
assert.equal(verifierChildRecoveredInvalidCommandOpps.some((o) => o.kind === "harness-invalid-command-repair" && o.id.includes("crashwatch-usdcat")), false);

const invalidCommandHintOpps = capabilityOpportunities({
	recent_moved_items: {
		reviewed: [
      {
        key: "shared-memory-xpc-shmem-double-fetch:allowlist-ungated-shmem-scan",
        group_key: "shared-memory-xpc-shmem-double-fetch:allowlist-ungated-shmem-scan",
        outcome: "invalid",
        failure_class: "invalid-command",
        summary: "clang link failed: missing CoreGraphics symbols CGDataProviderCopyData/CGImageGetDataProvider/CGImageRelease; target not executed",
        unix: 300,
      },
      {
        key: "rapportd-user-rti:hardware-gated-pivot",
        group_key: "rapportd-user-rti:hardware-gated-pivot",
        outcome: "invalid",
        failure_class: "invalid-command",
        summary: "open -a Safari failed before target: Unable to find application named Safari",
        unix: 301,
      },
    ],
  },
  model_capability: { groups: [] },
  log_telemetry: { counts: {}, signatures: {} },
  queue_metrics: { by_kind: {} },
  queue_service: {},
});
const renderedInvalidHints = renderCapabilityOpportunities(invalidCommandHintOpps);
assert.match(renderedInvalidHints, /CoreGraphics framework link flags/);
assert.match(renderedInvalidHints, /CGDataProviderCopyData\/CGImageGetDataProvider\/CGImageRelease resolved/);
assert.match(renderedInvalidHints, /explicit Safari\.app discovery/);
assert.match(renderedInvalidHints, /AutoFill\/RTI inactivity is recorded separately as a non-tool blocker/);

const invalidCommandPlistHintOpps = capabilityOpportunities({
  recent_moved_items: {
    reviewed: [
      {
        key: "app-sandbox-iohidresourcedeviceuserclient-externalmethod",
        group_key: "app-sandbox-iohidresourcedeviceuserclient-externalmethod",
        outcome: "invalid",
        failure_class: "invalid-command",
        summary: "25F84 SIP-off guest booted; build failed before PoC: plutil Key path not found dotted entitlement key",
        unix: 303,
      },
    ],
  },
  model_capability: { groups: [] },
  log_telemetry: { counts: {}, signatures: {} },
  queue_metrics: { by_kind: {} },
  queue_service: {},
});
const renderedPlistHint = renderCapabilityOpportunities(invalidCommandPlistHintOpps);
assert.match(renderedPlistHint, /PlistBuddy literal-key/);
assert.match(renderedPlistHint, /codesign -d --entitlements prints the literal dotted entitlement key/);

const invalidCommandVerifyVMHintOpps = capabilityOpportunities({
  recent_moved_items: {
    reviewed: [
      {
        key: "app-sandbox-iohidresourcedeviceuserclient-externalmethod",
        group_key: "app-sandbox-iohidresourcedeviceuserclient-externalmethod",
        outcome: "invalid",
        failure_class: "invalid-command",
        summary: "verify-vm rejected -boot 150s before clone: flag requires integer seconds",
        unix: 304,
      },
    ],
  },
  model_capability: { groups: [] },
  log_telemetry: { counts: {}, signatures: {} },
  queue_metrics: { by_kind: {} },
  queue_service: {},
});
const renderedVerifyVMHint = renderCapabilityOpportunities(invalidCommandVerifyVMHintOpps);
assert.match(renderedVerifyVMHint, /bare integer seconds/);
assert.match(renderedVerifyVMHint, /verify-vm accepts integer duration flags/);

const invalidCommandRootHintOpps = capabilityOpportunities({
  recent_moved_items: {
    reviewed: [
      {
        key: "race-toctou-cvmserv-shmem-elementcreate",
        group_key: "race-toctou-cvmserv-shmem-elementcreate",
        outcome: "invalid",
        failure_class: "invalid-command",
        summary: "launchctl debug rejected before target run: This subcommand requires root privileges; CVMCompiler did not spawn",
        unix: 302,
      },
    ],
  },
  model_capability: { groups: [] },
  log_telemetry: { counts: {}, signatures: {} },
  queue_metrics: { by_kind: {} },
  queue_service: {},
});
const renderedRootInvalidHints = renderCapabilityOpportunities(invalidCommandRootHintOpps);
assert.match(renderedRootInvalidHints, /root-instrumentation preflight/);
assert.match(renderedRootInvalidHints, /target result recorded separately from instrumentation privilege failure/);

const watchdogNotInvalidCommandOpps = capabilityOpportunities({
  recent_moved_items: {
    reviewed: [
      {
        key: "useractivityd-nsuseractivity-handoff-typeconf",
        group_key: "useractivityd-nsuseractivity-handoff-typeconf",
        outcome: "invalid",
        failure_class: "transient-infra",
        next_action: "retry-later",
        summary: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 30m17s without matching observation; original oracle=./bin/appleworm-mem verify-gate -- bounded build/open/log collection",
        unix: 302,
      },
    ],
  },
  model_capability: { groups: [] },
  log_telemetry: { counts: {}, signatures: {} },
  queue_metrics: { by_kind: {} },
  queue_service: {},
});
assert.equal(
  watchdogNotInvalidCommandOpps.some((o) => o.kind === "harness-invalid-command-repair" && o.id.includes("useractivityd-nsuseractivity-handoff-typeconf")),
  false,
  "feedback watchdog stale-action rows must not be misrouted as invalid-command repairs",
);

const targetScopedStarvationOpps = capabilityOpportunities({
	yield_queue: [
		{ kind: "high-reward-lead", target: "browser-webcontent" },
		{ kind: "stale-stage", target: "quicktime-consumer" },
		{ kind: "high-reward-lead", target: "cooled-webkit", status: "cooled-no-progress" },
		{ kind: "high-reward-lead", target: "precondition-substatus", status: "open", status_substatus: "precondition-missing" },
		{ kind: "chain-upgrade", target: "duplicate-status", status: "duplicate-submitted" },
		{ kind: "chain-upgrade", target: "duplicate-substatus", status: "open", status_substatus: "duplicate-submitted" },
		{ kind: "high-reward-lead", target: "follow-up-substatus", status: "open", status_substatus: "follow-up-evidence" },
	],
  queue_metrics: { by_kind: { "high-reward-lead": 1, "stale-stage": 1, "chain-upgrade": 1 } },
  queue_service: {
    cycles_observed: 11,
    starvation_cycles: 5,
    by_kind: {
      "high-reward-lead": { cycles_since: 11 },
      "stale-stage": { cycles_since: 9 },
      "chain-upgrade": { cycles_since: 10 },
    },
		by_target: {
			"browser-webcontent": { kind: "high-reward-lead", cycles_since: 11 },
			"quicktime-consumer": { kind: "stale-stage", cycles_since: 9 },
			"cooled-webkit": { kind: "high-reward-lead", cycles_since: 11 },
			"precondition-substatus": { kind: "high-reward-lead", cycles_since: 11 },
			"duplicate-status": { kind: "chain-upgrade", cycles_since: 10 },
			"duplicate-substatus": { kind: "chain-upgrade", cycles_since: 10 },
			"follow-up-substatus": { kind: "high-reward-lead", cycles_since: 11 },
		},
	},
});
const scopedStarved = targetScopedStarvationOpps.filter((o) => o.kind === "starved-lane-combination-test");
assert.deepEqual(scopedStarved.map((o) => o.id), [
  "starved-lane:high-reward-lead:browser-webcontent",
  "starved-lane:stale-stage:quicktime-consumer",
]);
const conversionRepairStarvationOpps = capabilityOpportunities({
	yield_queue: [
		{ kind: "target-flag-upgrade", target: "hold-needs-flag", status: "hold", owner: "autonomous", blocker_class: "target-flag", required_artifact: "real Target Flag capture" },
	],
  queue_metrics: { by_kind: { "target-flag-upgrade": 1 } },
  queue_service: {
    cycles_observed: 10,
    starvation_cycles: 5,
    by_kind: { "target-flag-upgrade": { cycles_since: 8 } },
		by_target: {
			"hold-needs-flag": { kind: "target-flag-upgrade", cycles_since: 8 },
		},
	},
});
assert.deepEqual(
	conversionRepairStarvationOpps.filter((o) => o.kind === "starved-lane-combination-test").map((o) => o.id),
	["starved-lane:target-flag-upgrade:hold-needs-flag"],
	"active Target Flag repair rows must remain eligible for starvation capability routing",
);

// A capability row minted BY starvation detection must not itself mint a second-generation
// starvation opportunity. Observed 2026-09-11 in the live snapshot:
//   capability-opportunity:starved-lane:static-lead:static-lead:memunsafe-radar-ilmbimovieplugin
// Provenance is the TYPED capability_kind carried on the queue row, never the target string.
const selfDerivedStarvationOpps = capabilityOpportunities({
  yield_queue: [
    {
      kind: "capability-opportunity",
      capability_kind: STARVATION_DERIVED_CAPABILITY_KIND,
      target: "capability-opportunity:starved-lane:static-lead:ilmbimovieplugin",
    },
    {
      kind: "capability-opportunity",
      capability_kind: "queue-kind-eval-seed",
      target: "capability-opportunity:queue-kind:firmware-static-lead",
    },
    { kind: "static-lead", target: "static-lead:memunsafe-radar-ilmbimovieplugin" },
  ],
  queue_metrics: { by_kind: { "capability-opportunity": 2, "static-lead": 1 } },
  queue_service: {
    cycles_observed: 12,
    starvation_cycles: 5,
    by_kind: { "capability-opportunity": { cycles_since: 12 }, "static-lead": { cycles_since: 12 } },
    by_target: {
      "capability-opportunity:starved-lane:static-lead:ilmbimovieplugin": { kind: "capability-opportunity", cycles_since: 12 },
      "capability-opportunity:queue-kind:firmware-static-lead": { kind: "capability-opportunity", cycles_since: 12 },
      "static-lead:memunsafe-radar-ilmbimovieplugin": { kind: "static-lead", cycles_since: 12 },
    },
  },
});
const selfDerivedStarved = selfDerivedStarvationOpps.filter((o) => o.kind === STARVATION_DERIVED_CAPABILITY_KIND);
assert.equal(
  selfDerivedStarved.some((o) => o.id === "starved-lane:capability-opportunity:capability-opportunity:starved-lane:static-lead:ilmbimovieplugin"),
  false,
  "starvation detection must not mint a second-generation opportunity from its own queue row: " + JSON.stringify(selfDerivedStarved.map((o) => o.id)),
);
assert.equal(
  selfDerivedStarved.some((o) => o.id === "starved-lane:static-lead:static-lead:memunsafe-radar-ilmbimovieplugin"),
  true,
  "suppressing self-derived rows must preserve the real starved hunt lane: " + JSON.stringify(selfDerivedStarved.map((o) => o.id)),
);
assert.equal(
  selfDerivedStarved.some((o) => o.id === "starved-lane:capability-opportunity:capability-opportunity:queue-kind:firmware-static-lead"),
  true,
  "a capability row starvation detection did NOT mint must still be eligible: " + JSON.stringify(selfDerivedStarved.map((o) => o.id)),
);

const administrativeStarvationOpps = capabilityOpportunities({
	yield_queue: [
		{ kind: "blocker-unlock", target: "blocker-unlock:external-admission" },
		{ kind: "variant-triage", target: "apple-cve-cve-2026-43812-macos-26-6-pro-res" },
	],
	queue_metrics: { by_kind: { "blocker-unlock": 1, "variant-triage": 1 } },
	queue_service: {
		cycles_observed: 10,
		starvation_cycles: 5,
		by_kind: {
			"blocker-unlock": { cycles_since: 10 },
			"variant-triage": { cycles_since: 10 },
		},
		by_target: {
			"blocker-unlock:external-admission": { kind: "blocker-unlock", cycles_since: 10 },
			"apple-cve-cve-2026-43812-macos-26-6-pro-res": { kind: "variant-triage", cycles_since: 10 },
		},
	},
});
const administrativeStarved = administrativeStarvationOpps.filter((o) => o.kind === "starved-lane-combination-test");
assert.equal(
	administrativeStarved.some((o) => o.id.includes("blocker-unlock")),
	false,
	"administrative blocker-unlock rows must not mint ordinary hunter starvation opportunities",
);
assert.equal(
	administrativeStarved.some((o) => o.id === "starved-lane:variant-triage:apple-cve-cve-2026-43812-macos-26-6-pro-res"),
	true,
	"excluding administrative starvation must preserve an actionable neighboring hunt lane",
);
assert.ok(opps.some((o) => o.kind === "fuzz-llm-disasm-contract"));
assert.ok(opps.some((o) => o.kind === "fuzz-decision-challenge"));
assert.ok(opps.some((o) => o.kind === "fuzz-stagnation-rotation"));
assert.equal(
  opps.some((o) => o.kind === "variant-map-capability"),
  false,
  "generic variant-map capability work must not duplicate an already measured exact queue-kind combo",
);
assert.ok(opps.some((o) => o.kind === "kernel-input-staging"));

const lossyQueueOpps = capabilityOpportunities({
  queue_metrics: { by_kind: { "variant-map": 1 } },
  queue_service: {
    cycles_observed: 4,
    by_kind: { "variant-map": { count: 1, cycles_since: 0 } },
  },
  yield_queue: [{
    kind: "variant-map",
    target: "apple-cve-test",
    required_artifact: "concrete target image and evidence path",
    reject_if: "generic mapping only",
  }],
  model_capability: {
    rows: 1,
    groups: [
      { backend: "local-llm", model: "mlx-fast", task: "variant-map-extra", combo: "mlx-fast+variant-map-extra", trust: "candidate", attempts: 3 },
    ],
  },
});
assert.ok(lossyQueueOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("variant-map ")));
assert.equal(
  lossyQueueOpps.some((o) => o.kind === "variant-map-capability"),
  false,
  "an actively serviced unmeasured variant-map row must use the exact queue-kind eval contract, not duplicate generic p90 capability work",
);
const zeroModelQueueOpps = capabilityOpportunities({
  queue_metrics: { by_kind: { "high-reward-lead": 1 } },
  yield_queue: [
    {
      kind: "high-reward-lead",
      target: "reachable-parser:afp_mount_server_reply",
      required_artifact: "trusted length field and byte offset",
      reject_if: "generic brainstorming only",
    },
  ],
  model_capability: { rows: 0, groups: [] },
});
const zeroModelQueueSeed = zeroModelQueueOpps.find((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("high-reward-lead "));
assert.equal(zeroModelQueueSeed?.priority, 96);
assert.equal(
  zeroModelQueueOpps.some((o) => o.kind === "model-eval-seed"),
  false,
  "exact runnable queue-kind eval seed must retire the generic no-model-measurement seed",
);
assert.equal(
  zeroModelQueueOpps[0].kind,
  "queue-kind-eval-seed",
  "when no model measurements exist, exact deterministic queue-kind seed must be serviced before generic eval/backtest prompts",
);
const countOnlyModelEvalFallbackOpps = capabilityOpportunities({
  queue_metrics: { by_kind: { "high-reward-lead": 1 } },
  model_capability: { rows: 0, groups: [] },
});
assert.ok(
  countOnlyModelEvalFallbackOpps.some((o) => o.kind === "model-eval-seed"),
  "generic no-model-measurement seed must remain when metrics have no exact runnable queue sample",
);
const adminQueueKindOpps = capabilityOpportunities({
  queue_metrics: { by_kind: { "blocker-unlock": 4, "high-reward-lead": 1 } },
  yield_queue: [
    {
      kind: "blocker-unlock",
      target: "blocker-unlock:verification-lab",
      required_artifact: "fresh verify-vm readiness artifact",
      reject_if: "prose-only unblock",
    },
    {
      kind: "high-reward-lead",
      target: "reachable-parser:afp_mount_server_reply",
      required_artifact: "trusted length field and byte offset",
      reject_if: "generic brainstorming only",
    },
  ],
  model_capability: { rows: 0, groups: [] },
});
assert.equal(
  adminQueueKindOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("blocker-unlock ")),
  false,
  "administrative blocker-unlock rows must not consume queue-kind model-eval seeding slots",
);
assert.ok(
  adminQueueKindOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("high-reward-lead ")),
  "filtering administrative queue kinds must preserve concrete hunt-lane measurement",
);
const highPriorityLowCountQueueOpps = capabilityOpportunities({
  queue_metrics: {
    by_kind: {
      "high-reward-lead": 200,
      "impact-upgrade": 100,
      "research-intel-precondition": 90,
      "chain-upgrade": 80,
      "package-upgrade": 70,
      "new-surface-scout": 60,
      "bonus-multiplier": 50,
      "zero-click-scout": 3,
    },
  },
  yield_queue: [
    {
      kind: "zero-click-scout",
      priority: 190,
      target: "zero-click-scout:wireless-proximity-awdl-airdrop",
      required_artifact: "2-4 concrete zero-click candidates with intel cross-check",
      reject_if: "generic brainstorming only",
    },
    {
      kind: "capability-opportunity",
      priority: 250,
      target: "capability-opportunity:model-eval-seed",
    },
    {
      kind: "high-reward-lead",
      priority: 90,
      target: "reachable-parser:afp_mount_server_reply",
      required_artifact: "trusted length field and byte offset",
      reject_if: "generic brainstorming only",
    },
  ],
  model_capability: { rows: 0, groups: [] },
});
const highPriorityQueueSeeds = highPriorityLowCountQueueOpps.filter((o) => o.kind === "queue-kind-eval-seed");
assert.equal(
  highPriorityQueueSeeds[0]?.why.startsWith("zero-click-scout "),
  true,
  "front high-priority queue kinds must seed model measurement even when aggregate kind count is low",
);
assert.equal(
  highPriorityQueueSeeds.some((o) => o.why.startsWith("capability-opportunity ")),
  false,
  "injected capability rows must not recursively seed queue-kind model evals",
);
const deterministicPreflightQueueOpps = capabilityOpportunities({
  queue_metrics: { by_kind: { "package-upgrade": 4, "pcc-asset-preflight": 1, "zero-click-scout": 1 } },
  yield_queue: [
    {
      kind: "package-upgrade",
      priority: 230,
      target: "submissions/2026-08-18-thunderbolt-drom-getGenericEntry-oob",
      required_artifact: "package-lint plus maximality review",
      reject_if: "submit-ready before blockers are resolved",
    },
    {
      kind: "pcc-asset-preflight",
      priority: 220,
      target: "research-intel-pcc-darwin-init-cryptex-provisioning-path-traversal",
      required_artifact: "PCC VRE affected/fixed asset cache manifest",
      reject_if: "lead leased before assets are downloaded and hashed",
    },
    {
      kind: "zero-click-scout",
      priority: 190,
      target: "zero-click-scout:wireless-proximity-awdl-airdrop",
      required_artifact: "2-4 concrete zero-click candidates with intel cross-check",
      reject_if: "generic brainstorming only",
    },
  ],
  model_capability: { rows: 0, groups: [] },
});
assert.equal(
  deterministicPreflightQueueOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("pcc-asset-preflight ")),
  false,
  "deterministic preflight lanes must not burn model-eval seed slots",
);
assert.equal(
  deterministicPreflightQueueOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("package-upgrade ")),
  false,
  "package upgrade lanes already have deterministic package finalizers and must not burn model-eval seed slots",
);
assert.ok(
	deterministicPreflightQueueOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("zero-click-scout ")),
	"skipping deterministic preflight lanes must preserve adjacent model-routable scout lanes",
);
const nonExecutableQueueKindOpps = capabilityOpportunities({
	queue_metrics: {
		by_kind: {
			"research-intel-precondition": 5,
			"chain-upgrade": 4,
			"stale-stage": 3,
			"high-reward-lead": 1,
		},
	},
	yield_queue: [
		{
			kind: "research-intel-precondition",
			priority: 240,
			status: "precondition-missing",
			target: "research-intel-thumbnail-zero-click-victim-artifact-template",
			required_artifact: "runtime precondition proof before CVE diff",
			reject_if: "public intel only",
		},
		{
			kind: "chain-upgrade",
			priority: 230,
			hardware_gated: true,
			target: "rce|lead:ios-imessage-capability-targeted-exploit-routing",
			required_artifact: "owned iOS device delivery proof",
			reject_if: "simulator-only artifact",
		},
		{
			kind: "stale-stage",
			priority: 220,
			status: "prerequisite-gated",
			target: "leak|lead:ios-quickstart-awdl-backup-exfil",
			required_artifact: "fresh trigger primitive",
			reject_if: "same stale artifact",
		},
		{
			kind: "high-reward-lead",
			priority: 90,
			status: "open",
			target: "reachable-parser:afp_mount_server_reply",
			required_artifact: "trusted length field and byte offset",
			reject_if: "generic brainstorming only",
		},
	],
	model_capability: { rows: 0, groups: [] },
});
const nonExecutableQueueSeeds = nonExecutableQueueKindOpps.filter((o) => o.kind === "queue-kind-eval-seed");
assert.equal(
	nonExecutableQueueSeeds.some((o) => o.why.startsWith("research-intel-precondition ")),
	false,
	"precondition-missing rows must not burn model-eval seed slots",
);
assert.equal(
	nonExecutableQueueSeeds.some((o) => o.why.startsWith("chain-upgrade ")),
	false,
	"hardware-gated rows must not burn model-eval seed slots",
);
assert.equal(
	nonExecutableQueueSeeds.some((o) => o.why.startsWith("stale-stage ")),
	false,
	"prerequisite-gated rows must not burn model-eval seed slots",
);
assert.equal(
	nonExecutableQueueSeeds[0]?.why.startsWith("high-reward-lead "),
	true,
	"blocked front rows must fall through to the first runnable high-payout queue kind",
);
const quietPackageStatusQueueOpps = capabilityOpportunities({
	queue_metrics: {
		by_kind: {
			"high-reward-lead": 3,
			"chain-upgrade": 2,
			"target-flag-upgrade": 1,
		},
	},
	yield_queue: [
		{ kind: "high-reward-lead", priority: 250, status: "sent", target: "already-sent", required_artifact: "none", reject_if: "closed package" },
		{ kind: "high-reward-lead", priority: 240, status: "submit-ready-followup", target: "follow-up-ready", required_artifact: "none", reject_if: "human follow-up" },
		{ kind: "chain-upgrade", priority: 230, status: "quarantine", target: "quarantined-chain", required_artifact: "none", reject_if: "quarantined" },
		{ kind: "chain-upgrade", priority: 220, status: "hold", target: "held-chain", required_artifact: "none", reject_if: "operator hold" },
		{ kind: "high-reward-lead", priority: 210, status_substatus: "duplicate-submitted", target: "duplicate-submitted", required_artifact: "none", reject_if: "duplicate" },
	],
	model_capability: { rows: 0, groups: [] },
});
const quietPackageStatusQueueSeeds = quietPackageStatusQueueOpps.filter((o) => o.kind === "queue-kind-eval-seed");
assert.deepEqual(quietPackageStatusQueueSeeds, [], "terminal/package-handoff statuses must not burn queue-kind model-eval seed slots");
assert.ok(
	quietPackageStatusQueueOpps.some((o) => o.kind === "model-eval-seed"),
	"when only quiet package-status rows remain, adaptive control may fall back to generic eval seeding",
);
const activeConversionRepairQueueOpps = capabilityOpportunities({
	queue_metrics: { by_kind: { "target-flag-upgrade": 1 } },
	yield_queue: [{
		kind: "target-flag-upgrade",
		priority: 230,
		status: "hold",
		owner: "autonomous",
		blocker_class: "target-flag",
		target: "pkg-needs-real-flag",
		required_artifact: "Target Flag capture or hard wall",
		reject_if: "submit-ready without FLAG_CAPTURED provenance",
	}],
	model_capability: { rows: 0, groups: [] },
});
assert.ok(
	activeConversionRepairQueueOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("target-flag-upgrade ")),
	"autonomous hold conversion repair rows must remain model-eval eligible",
);
const measuredVariantMapOpps = capabilityOpportunities({
  queue_metrics: { by_kind: { "variant-map": 1 } },
  queue_service: { cycles_observed: 3 },
  model_capability: {
    rows: 1,
    groups: [
      {
        backend: "deterministic-reviewer",
        model: "ledger-contract-v1",
        task: "queue-kind:variant-map",
        combo: "deterministic-reviewer+queue-contract-audit",
        trust: "advisory-only",
        attempts: 1,
        oracle_backed: 1,
      },
    ],
  },
});
assert.equal(
  measuredVariantMapOpps.some((o) => o.kind === "variant-map-capability"),
  false,
  "an exact measured variant-map queue-kind combo must retire the generic mapper capability opportunity",
);
const colonScopedQueueOpps = capabilityOpportunities({
  queue_metrics: { by_kind: { "impact-upgrade": 1, "high-reward-lead": 1 } },
  yield_queue: [
    { kind: "impact-upgrade", target: "pkg-impact", required_artifact: "protected bytes", reject_if: "metadata only" },
    { kind: "high-reward-lead", target: "browser-lane", required_artifact: "victim artifact", reject_if: "public cue only" },
  ],
  model_capability: {
    rows: 1,
    groups: [
      { backend: "local-llm", model: "mlx-fast", task: "bounded-recon:impact-upgrade", combo: "mlx-fast+bounded-excerpts", trust: "guarded", attempts: 2 },
    ],
  },
});
assert.equal(colonScopedQueueOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("impact-upgrade ")), false);
assert.ok(colonScopedQueueOpps.some((o) => o.kind === "queue-kind-eval-seed" && o.why.startsWith("high-reward-lead ")));

const taskScopedUsefulOpps = capabilityOpportunities({
  model_capability: {
    rows: 2,
    useful_unverified: 2,
    groups: [
      { backend: "local-llm", model: "mlx-fast", task: "bounded-recon:one", combo: "mlx-fast+bounded-excerpts", trust: "useful-unverified", attempts: 1 },
      { backend: "local-llm", model: "mlx-fast", task: "bounded-recon:two", combo: "mlx-fast+bounded-excerpts", trust: "useful-unverified", attempts: 1 },
    ],
  },
});
const taskScopedUseful = taskScopedUsefulOpps.filter((o) => o.kind === "useful-combo-oracle-gap");
assert.equal(taskScopedUseful.length, 2);
assert.ok(taskScopedUseful.some((o) => o.why.includes("task=bounded-recon:one ")));
assert.ok(taskScopedUseful.some((o) => o.why.includes("task=bounded-recon:two ")));

const recentlyServicedResourceQueue = {
  cycles_observed: 12,
  starvation_cycles: 6,
  by_target: {
    "capability-opportunity:heavy-job-coexistence-profile": {
      cycles_since: 0,
      source: "overseer",
      latest: "NO-CHANGE: `capability-opportunity:heavy-job-coexistence-profile` functioning correctly; verified guard artifact=work/heavy_job_coexistence_profile.md; scoped intervention recorded.",
    },
  },
};
const recentlyServicedOpps = capabilityOpportunities({
  resource_posture: { mode: "fuzzing", pause: false, worker_cap: 1, reasons: ["heavy=3"], counts: { fuzzing: 3, verify_vm: 0, mlx: 2 } },
  queue_service: recentlyServicedResourceQueue,
}, { includeSuppressed: true });
assert.equal(recentlyServicedOpps.active.some((o) => o.kind === "heavy-job-coexistence-profile"), false);
assert.equal(recentlyServicedOpps.suppressed.some((o) => o.kind === "heavy-job-coexistence-profile" && /recent overseer service/.test(o.suppressed_reason)), true);
assert.equal(recentlyServicedOpps.active.some((o) => o.kind === "resource-posture-policy-audit"), false, "fresh concrete resource service should cover generic non-paused resource audit");
assert.equal(recentlyServicedOpps.active.some((o) => o.kind === "mlx-pressure-batch-sizing"), true);

const memoryOnlyResourceQueue = {
  cycles_observed: 12,
  starvation_cycles: 6,
  by_target: {
    "capability-opportunity:heavy-job-coexistence-profile": {
      cycles_since: 0,
      source: "overseer",
      latest: "LOOP change + intervene recorded: wrote memory note for capability-opportunity:heavy-job-coexistence-profile. MEMORY-ONLY-CHANGE-REJECTED: no implementation artifact.",
    },
  },
};
const memoryOnlyResourceOpps = capabilityOpportunities({
  resource_posture: { mode: "fuzzing", pause: false, worker_cap: 1, reasons: ["heavy=3"], counts: { fuzzing: 3, verify_vm: 0, mlx: 2 } },
  queue_service: memoryOnlyResourceQueue,
}, { includeSuppressed: true });
assert.equal(memoryOnlyResourceOpps.active.some((o) => o.kind === "heavy-job-coexistence-profile"), true, "memory-only overseer service must not suppress the concrete resource capability row");

const pausedResourceOpps = capabilityOpportunities({
  resource_posture: { mode: "disk-paused", pause: true, worker_cap: 0, reasons: ["disk 8GB"], counts: { fuzzing: 3, verify_vm: 0, mlx: 2 } },
  queue_service: recentlyServicedResourceQueue,
});
assert.equal(pausedResourceOpps.some((o) => o.kind === "resource-posture-policy-audit"), true, "paused resource posture must still emit generic audit even after concrete service");

const criticalUnresolvedOpps = capabilityOpportunities({
  model_capability: {
    rows: 1,
    groups: [{ backend: "local-llm", model: "mlx-fast", task: "variant-map", combo: "mlx-fast+variant-map", trust: "review-required", false_negatives: 1 }],
  },
  queue_service: {
    cycles_observed: 12,
    starvation_cycles: 6,
    by_target: {
      "capability-opportunity:false-negative-audit": {
        cycles_since: 0,
        source: "overseer",
        latest: "CHANGE: `capability-opportunity:false-negative-audit` serviced but replay still unresolved.",
      },
    },
  },
});
assert.equal(criticalUnresolvedOpps.some((o) => o.kind === "false-negative-audit" && o.priority === 100), true);

const staleEffectOpps = capabilityOpportunities({
  history: {
    effect_summary: "old archive -> NO-HELP (+0.12 over 5000 in-scope, scope=global)",
    effect_recent: { window: 10, recent_checked: 10, no_help_hurt: 0, helped: 0, pending: 10 },
  },
});
assert.equal(staleEffectOpps.some((o) => o.kind === "intervention-effect-audit"), false);

const recentBadEffectOpps = capabilityOpportunities({
  history: {
    effect_summary: "old archive -> NO-HELP (+0.12 over 5000 in-scope, scope=global)",
    effect_recent: { window: 10, recent_checked: 10, no_help_hurt: 2, helped: 0, pending: 8 },
  },
});
assert.ok(recentBadEffectOpps.some((o) => o.kind === "intervention-effect-audit" && o.why.includes("2/10")));

// --- STRUCTURAL GUARD: SIP-on rung verify-failure classes must be routed ------
// A verify failure means that rung produced no usable base, so the SIP-on ladder
// is exhausted for this host build and the Tart-dependent feedback IS covered by
// the blocker. A rung class missing from the durable set resurfaces that feedback
// as an unroutable meta-evolve loop. Derive the classes from the shell source so
// a rung added there cannot ship without routing here.
const refreshSource = fs.readFileSync(
  new URL("../scripts/tart-base-refresh.sh", import.meta.url),
  "utf8",
);
const verifyFailureFn = refreshSource.match(
  /sipon_rung_verify_failure\(\) \{[\s\S]*?\n\}\n/,
);
assert.ok(verifyFailureFn, "could not read sipon_rung_verify_failure() from scripts/tart-base-refresh.sh");
const rungVerifyClasses = [...verifyFailureFn[0].matchAll(/record_sipon_rung_failure "([a-z][a-z0-9-]*)"/g)]
  .map((m) => m[1]);
assert.ok(rungVerifyClasses.length >= 3, `expected several literal rung verify classes, got ${rungVerifyClasses.join(",")}`);
for (const klass of rungVerifyClasses) {
  assert.ok(
    TART_DURABLE_PROVISIONING_BLOCKER_CLASSES.has(klass) || tartTransientProvisioningBlocker(klass),
    `SIP-on rung verify class ${klass} is recorded by scripts/tart-base-refresh.sh but routed nowhere: add it to TART_DURABLE_PROVISIONING_BLOCKER_CLASSES`,
  );
}
// Opposite edge: the guard must not accept a class that is merely mentioned in
// the file, and a deliberately recoverable class must stay unrouted.
assert.equal(TART_DURABLE_PROVISIONING_BLOCKER_CLASSES.has("disk-expand-failed"), false);
assert.equal(TART_DURABLE_PROVISIONING_BLOCKER_CLASSES.has("sipon-guest-bootstrap-missing"), false);

// A packer build that SUCCEEDED and then failed verification must be covered as a
// durable blocker, and its remediation must not send the reader to re-implement
// first-boot IPSW provisioning that the packer rung already performs.
const packerVerifyFailedOpps = capabilityOpportunities({
	feedback: {
		recurring_errors: {
			signatures: [{
				signature: "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84",
				count: 10,
				lead_count: 1,
			}],
		},
	},
	lab_health: {
		refresh_needed: true,
		refresh_blocked: true,
		host: { build: "25F84" },
		refresh_blocker: {
			class: "sipon-ipsw-packer-verify-failed",
			host_build: "25F84",
			rungs_attempted: "registry,ipsw-packer",
			reason: "SIP-on IPSW Packer build completed but the candidate did not verify",
			next_action: "repair scripts/tart-guest-bootstrap.sh",
		},
	},
}, { includeSuppressed: true });
assert.equal(packerVerifyFailedOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.equal(
	packerVerifyFailedOpps.suppressed.some(
		(o) => o.kind === "recurring-feedback-error" && /Tart refresh blocker/.test(o.suppressed_reason || ""),
	),
	true,
	"a packer verify failure exhausts the ladder and must cover the Tart-dependent feedback",
);
assert.equal(tartTransientProvisioningBlocker("sipon-ipsw-packer-verify-failed"), false);

const forcedBreadthTokenOpps = capabilityOpportunities({
	token_usage: {
		total_tokens: 1000,
		top_workflows: {
			"hunt:breadth-forced": 570,
			"hunt:yield-escalation": 320,
			"hunt:escalation": 110,
		},
	},
});
const forcedBreadthTokenOpp = forcedBreadthTokenOpps.find((o) => o.kind === "token-workflow-concentration");
assert.ok(forcedBreadthTokenOpp, "dominant breadth-forced spend must create a token concentration optimization lane");
assert.match(forcedBreadthTokenOpp.why, /hunt:breadth-forced \(57%\)/);

const balancedTokenOpps = capabilityOpportunities({
	token_usage: {
		total_tokens: 1000,
		top_workflows: {
			"hunt:breadth-forced": 440,
			"hunt:yield-escalation": 340,
			"hunt:escalation": 220,
		},
	},
});
assert.equal(
	balancedTokenOpps.some((o) => o.kind === "token-workflow-concentration"),
	false,
	"balanced token spend must not create a concentration optimization lane",
);
const rtkZeroTokenOpps = capabilityOpportunities({
	token_usage: {
		total_tokens: 2000000,
		total_rtk_savings: 0,
		rtk_used_tokens: 0,
		top_workflows: { "hunt:yield-escalation": 800000, "hunt:escalation": 700000 },
	},
});
const rtkZeroTokenOpp = rtkZeroTokenOpps.find((o) => o.kind === "token-rtk-savings-zero");
assert.ok(rtkZeroTokenOpp, "zero RTK savings on high token volume must create optimization lane");
assert.match(rtkZeroTokenOpp.why, /0 saved token/);
const rtkMeasuredTokenOpps = capabilityOpportunities({
	token_usage: {
		total_tokens: 2000000,
		total_rtk_savings: 1000,
		rtk_used_tokens: 5000,
		top_workflows: { "hunt:yield-escalation": 800000, "hunt:escalation": 700000 },
	},
});
assert.equal(
	rtkMeasuredTokenOpps.some((o) => o.kind === "token-rtk-savings-zero"),
	false,
	"measured RTK usage must not create zero-savings lane",
);
const effortSkewTokenOpps = capabilityOpportunities({
	token_usage: {
		total_tokens: 100000,
		effort_tokens: { max: 70000, medium: 30000, low: 0 },
	},
});
const effortSkewTokenOpp = effortSkewTokenOpps.find((o) => o.kind === "token-effort-tier-skew");
assert.ok(effortSkewTokenOpp, "no low-effort usage on high prompt spend must create optimization lane");
assert.match(effortSkewTokenOpp.why, /low=0/);
const effortBalancedTokenOpps = capabilityOpportunities({
	token_usage: {
		total_tokens: 100000,
		effort_tokens: { max: 70000, medium: 25000, low: 5000 },
	},
});
assert.equal(
	effortBalancedTokenOpps.some((o) => o.kind === "token-effort-tier-skew"),
	false,
	"nonzero low-effort usage must not create effort-skew lane",
);

const noProgressTokenOpps = capabilityOpportunities({
	token_efficiency: {
		rows_24h: 4,
		action_no_progress_rate_24h: 0.5,
		action_no_progress_tokens_24h: 72000,
		cooled_now: 1,
		by_mode_24h: [{ mode: "yield-escalation", executions: 4, tokens: 90000, action_no_progress: 2, action_no_progress_tokens: 72000 }],
		top_action_no_progress_leads_24h: [{ lead_key: "critical-lead", queue_kind: "high-reward-lead", mode: "yield-escalation", tokens: 72000, no_progress: 2 }],
	},
});
const noProgressTokenOpp = noProgressTokenOpps.find((o) => o.kind === "token-no-progress-cooldown-audit");
assert.ok(noProgressTokenOpp, "high no-progress model spend must create token efficiency optimization lane");
assert.match(noProgressTokenOpp.why, /critical-lead/);

const providerOnlyNoProgressTokenOpps = capabilityOpportunities({
	token_efficiency: {
		rows_24h: 4,
		no_progress_rate_24h: 0.5,
		no_progress_tokens_24h: 72000,
		action_no_progress_rate_24h: 0,
		action_no_progress_tokens_24h: 0,
		provider_no_work_tokens_24h: 72000,
		provider_no_work_rate_24h: 0.8,
		by_mode_24h: [{ mode: "breadth-forced", executions: 4, tokens: 90000, no_progress: 2, no_progress_tokens: 72000, action_no_progress: 0, action_no_progress_tokens: 0, provider_no_work: 2, provider_no_work_tokens: 72000 }],
		top_no_progress_leads_24h: [{ lead_key: "provider-capped-lead", queue_kind: "high-reward-lead", mode: "breadth-forced", tokens: 72000, no_progress: 2 }],
		top_provider_no_work_leads_24h: [{ lead_key: "provider-capped-lead", queue_kind: "high-reward-lead", mode: "breadth-forced", tokens: 72000, provider_no_work: 2 }],
	},
});
assert.equal(
	providerOnlyNoProgressTokenOpps.some((o) => o.kind === "token-no-progress-cooldown-audit"),
	false,
	"provider-no-work spend must not be misrouted to the no-progress cooldown audit lane",
);
assert.ok(
	providerOnlyNoProgressTokenOpps.some((o) => o.kind === "token-provider-no-work-audit"),
	"provider-only loss should still route to provider gating",
);

const providerNoWorkTokenOpps = capabilityOpportunities({
	token_efficiency: {
		rows_24h: 3,
		tokens_24h: 100000,
		provider_no_work_tokens_24h: 30000,
		provider_no_work_rate_24h: 0.3,
		by_mode_24h: [{ mode: "breadth-forced", executions: 3, tokens: 100000, provider_no_work: 1, provider_no_work_tokens: 30000 }],
		top_provider_no_work_leads_24h: [{ lead_key: "provider-capped-lead", queue_kind: "high-reward-lead", mode: "breadth-forced", tokens: 30000, provider_no_work: 1 }],
	},
});
const providerNoWorkTokenOpp = providerNoWorkTokenOpps.find((o) => o.kind === "token-provider-no-work-audit");
assert.ok(providerNoWorkTokenOpp, "provider-no-work token waste must create a targeted optimization lane");
assert.match(providerNoWorkTokenOpp.why, /provider-capped-lead/);

fs.rmSync(tmp, { recursive: true, force: true });
console.log("ok - adaptive-control");

// --- concurrent-contention classifier (overseer 2026-10-02) ---------------
// Root cause: contended diffs/verify-vm run-slots were recorded as the generic
// prerequisite-missing bucket (long cooldown) or fell to the forbidden `unknown`
// fallback. A sibling job holding a resource is a short re-queue, not a missing
// prerequisite. These assertions pin the typed classification both ways.
for (const sig of [
  "verify-vm run-slot contention: no slot available",
  "scoped diff: Both exact caches exist; concurrent broad diff held same pair; interrupted exit 130",
  "verify-vm runtime VM lock contention: pair busy",
  "variant diff contention on 26A5425a__26A428",
]) {
  const c = classifyLogSignature(sig);
  assert.equal(c.failure_class, "transient-infra", `contention class for: ${sig}`);
  assert.equal(c.failure_subtype, "concurrent-contention", `contention subtype for: ${sig}`);
}
// Opposite edges: neighboring classes must NOT be swallowed by the new pattern,
// and a genuinely unrelated signature must still fall through to `unknown`.
assert.equal(classifyLogSignature("no calendar process; producer.absent").failure_subtype, "producer-absent", "producer-absent not swallowed");
assert.equal(classifyLogSignature("tart clone utimes eperm").failure_subtype, "tart-vm", "tart-vm not swallowed");
assert.equal(classifyLogSignature("some entirely novel signature with no keyword").failure_subtype, "unknown", "unrelated still unknown");
assert.equal(classifyLogSignature(""), null, "empty signature returns null");

const benchTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-model-bench-"));
fs.mkdirSync(path.join(benchTmp, "data", "learning"), { recursive: true });
const benchNow = Math.floor(Date.now() / 1000);
fs.writeFileSync(path.join(benchTmp, "data", "model_bench_runs.json"), JSON.stringify({
  schema: "appleworm.model_bench_runs/v1",
  runs: [
    { started_unix: benchNow - 3, run_id: "bench-a", bench_id: "known-cves", case_id: "case-1", run_index: 1, backend: "codex", model: "gpt-test", task_class: "queue-kind:high-reward-lead", combo: "codex+gpt-test+high-reward", outcome: "miss", false_negative: true, total_tool_calls: 6, repeated_tool_calls: 2, cost_usd_est: 0.25, candidate_findings: 1, prerequisite_overclaim: true },
    { started_unix: benchNow - 2, run_id: "bench-a", bench_id: "known-cves", case_id: "case-1", run_index: 2, backend: "codex", model: "gpt-test", task_class: "queue-kind:high-reward-lead", combo: "codex+gpt-test+high-reward", outcome: "verified", correct: true, accepted_findings: 1, verified_artifacts: 1, total_tool_calls: 4, repeated_tool_calls: 0, cost_usd_est: 0.20, candidate_findings: 1 },
    { started_unix: benchNow - 1, run_id: "bench-a", bench_id: "known-cves", case_id: "case-2", run_index: 1, backend: "codex", model: "gpt-test", task_class: "queue-kind:high-reward-lead", combo: "codex+gpt-test+high-reward", outcome: "verified", correct: true, accepted_findings: 1, verified_artifacts: 1, cost_usd_est: 0.15, candidate_findings: 1 },
  ],
}) + "\n");
const benchMetrics = collectModelBenchmarkMetrics(benchTmp);
assert.equal(benchMetrics.rows, 3);
assert.equal(benchMetrics.review_required, 1);
assert.equal(benchMetrics.false_negatives, 1);
assert.equal(benchMetrics.overclaims, 1);
assert.equal(benchMetrics.groups[0].pass_at_3, 1);
assert.equal(benchMetrics.groups[0].duplicate_tool_call_rate, 0.2);
const benchCapMetrics = collectModelCapabilityMetrics(benchTmp);
assert.equal(benchCapMetrics.review_required, 1, "model bench false negative/overclaim must influence model capability routing");
assert.equal(benchCapMetrics.sources["model-bench"], 3);
const benchOpps = capabilityOpportunities({ model_benchmark: benchMetrics, model_capability: benchCapMetrics, yield_queue: [{ kind: "high-reward-lead", priority: 90, target: "bench sample" }] }, { nowUnix: benchNow });
assert.ok(benchOpps.some((o) => o.kind === "model-benchmark-review"), "review-required benchmark combos must create overseer capability work");
assert.ok(benchOpps.some((o) => o.kind === "model-tool-repeat-waste"), "repeated tool calls must create overseer waste work");
console.log("ok: classifyLogSignature concurrent-contention paired assertions");

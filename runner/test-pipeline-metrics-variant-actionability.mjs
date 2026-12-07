#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { classifyVariantNeedsDiff, classifyVariantUnclassified, classifyVariantUnmapped, collectPipelineMetrics, pipelineAlertFeedbackFingerprint, pipelineAlerts, renderPipelinePrompt, variantDemandCapabilityOpportunities, variantMatrixLimit, variantWorkerProcessLine } from "./pipeline-metrics.mjs";

const pipelineSource = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8");
const admissionTimeoutDefault = pipelineSource.match(/PIPELINE_QUEUE_ADMISSION_TIMEOUT_MS[\s\S]*?:\s*(\d+)\s*;\n\}\)\(\);/);
assert.ok(admissionTimeoutDefault, "queue-admission metrics producer must expose a bounded default timeout");
assert.ok(Number(admissionTimeoutDefault[1]) >= 180000,
  "queue-admission metrics producer must cover the contended healthy producer path");
assert.doesNotMatch(pipelineSource, /queue-admission[\s\S]{0,120}timeout:\s*300000/,
  "queue-admission must not block pipeline metrics for five minutes");

assert.equal(variantMatrixLimit({ rows: 3297 }), 3297, "variant metrics must read the complete matrix, not a fixed 1000-row prefix");
assert.equal(variantMatrixLimit({ rows: "invalid" }), 1000, "invalid summaries must retain the safe legacy floor");

const rows = [
  {
    cve_id: "CVE-2026-1",
    product: "macOS",
    version: "26.5.2",
    component: "WebKit",
    impact: "Processing web content may lead to a sandbox escape",
    status: "needs-diff",
    target_images: ["/System/Library/Frameworks/WebKit.framework/WebKit"],
  },
  {
    cve_id: "CVE-2026-2",
    product: "macOS",
    version: "26.5.2",
    component: "App Intents",
    status: "needs-diff",
    target_images: [],
    diff_evidence: "",
  },
  {
    cve_id: "CVE-2026-3",
    product: "macOS",
    version: "26.5.2",
    component: "Kernel",
    status: "needs-diff",
    target_images: [],
    diff_evidence: "blocked on missing kernelcache input",
  },
  {
    cve_id: "CVE-2026-4",
    product: "macOS",
    version: "15.7.7",
    component: "Wi-Fi",
    impact: "An app may be able to execute arbitrary code with kernel privileges",
    status: "needs-diff",
    target_images: ["/System/Library/Extensions/IO80211Family.kext"],
  },
  {
    cve_id: "CVE-2026-5",
    product: "macOS",
    version: "26.5.2",
    component: "mDNSResponder",
    impact: "An attacker may be able to cause a denial-of-service",
    status: "needs-diff",
    target_images: ["/usr/sbin/mDNSResponder"],
  },
  {
    cve_id: "CVE-2026-6",
    product: "macOS",
    version: "26.5.2",
    component: "PDFKit",
    status: "diffed",
  },
  {
    cve_id: "CVE-2026-7",
    product: "macOS",
    version: "26.5.2",
    component: "Web Extensions",
    impact: "A malicious web extension may be able to cause an unexpected process crash",
    description: "A use-after-free issue was addressed with improved memory management.",
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit",
  },
  {
    cve_id: "CVE-2026-7",
    product: "Safari",
    version: "26.5.2",
    component: "Web Extensions",
    impact: "A malicious web extension may be able to cause an unexpected process crash",
    description: "A use-after-free issue was addressed with improved memory management.",
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit",
  },
  {
    cve_id: "CVE-2026-8",
    product: "macOS",
    version: "26.5.2",
    component: "Web Extensions",
    status: "diffed",
  },
  {
    cve_id: "CVE-2026-8",
    product: "Safari",
    version: "26.5.2",
    component: "Web Extensions",
    impact: "A malicious web extension may be able to cause an unexpected process crash",
    description: "A use-after-free issue was addressed with improved memory management.",
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit",
  },
  {
    cve_id: "CVE-2026-8",
    product: "macOS",
    version: "26.5.2",
    component: "Web Extensions",
    impact: "A malicious web extension may be able to cause an unexpected process crash",
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit",
  },
];

const coverage = { targets: [{ version: "26.5.2" }] };
const actionability = classifyVariantNeedsDiff(rows, rows.slice(0, 2), coverage);
assert.deepEqual(actionability, {
  total: 8,
  emitted_leads: 2,
  mapped: 6,
  queue_ready_mapped: 4,
  missing_version_cache: 1,
  missing_version_cache_samples: [{
    cve: "CVE-2026-4",
    lead: "",
    product: "macOS 15.7.7",
    version: "15.7.7",
    component: "Wi-Fi",
    priority: 0,
    status_substatus: "",
  }],
  routed_missing_version_cache: 0,
  low_value_mapped: 1,
  missing_location: 1,
  blocked_evidence: 1,
});

const unmappedActionability = classifyVariantUnmapped([
  {
    cve_id: "CVE-2026-20",
    product: "macOS",
    version: "26.6",
    component: "Printing",
    priority: 120,
    impact: "A remote user may be able to execute arbitrary code",
    status: "unmapped",
  },
  {
    cve_id: "CVE-2026-21",
    product: "Safari",
    version: "26.6",
    component: "WebKit",
    priority: 100,
    impact: "Processing malicious web content may lead to memory corruption",
    status: "unmapped",
  },
  {
    cve_id: "CVE-2026-22",
    product: "iOS",
    version: "26.6",
    component: "Baseband",
    priority: 100,
    status: "unmapped",
  },
  {
    cve_id: "CVE-2026-20",
    product: "macOS",
    version: "26.6",
    component: "Printing",
    priority: 120,
    status: "unmapped",
  },
]);
assert.deepEqual(unmappedActionability, {
  total: 3,
  actionable: 2,
  host_product: 1,
  cross_platform: 1,
  high_value: 2,
  non_actionable: 1,
});

const unclassifiedTaxonomy = classifyVariantUnclassified([
  {
    cve_id: "CVE-2026-30",
    product: "macOS",
    version: "26.6",
    component: "WebKit",
    category: "other",
    vuln_class: "unknown",
    status: "needs-diff",
    status_substatus: "unclassified-taxonomy",
    impact: "Processing malicious web content may lead to memory corruption",
  },
  {
    cve_id: "CVE-2026-31",
    product: "macOS",
    version: "26.6",
    component: "Kernel",
    category: "privilege_escalation",
    vuln_class: "kernel",
    status: "needs-diff",
  },
]);
assert.deepEqual(unclassifiedTaxonomy, {
  total: 1,
  stale_substatus: 0,
  stale_substatus_samples: [],
  samples: [{
    cve: "CVE-2026-30",
    lead: "",
    product: "macOS 26.6",
    component: "WebKit",
    category: "other",
    vuln_class: "unknown",
    status: "needs-diff",
    status_substatus: "unclassified-taxonomy",
    impact: "Processing malicious web content may lead to memory corruption",
  }],
});

// Paired adversarial case: a row whose structured taxonomy has been resolved
// must leave the unclassified repair queue even though its derived substatus is
// still stamped unclassified-taxonomy (terminal statuses never recompute it).
// The drift must still be visible as stale_substatus, and a row that is BOTH
// stamped and genuinely unresolved must stay unclassified and not be counted as
// stale.
const repairedTaxonomy = classifyVariantUnclassified([
  {
    cve_id: "CVE-2026-43721",
    lead_key: "apple-cve-cve-2026-43721-macos-26-5-2-webkit-storage",
    product: "macOS",
    version: "26.5.2",
    component: "WebKit Storage",
    category: "privacy_bypass",
    vuln_class: "protected data access",
    status: "covered",
    status_substatus: "unclassified-taxonomy",
  },
  {
    cve_id: "CVE-2026-64713",
    lead_key: "apple-cve-cve-2026-64713-macos-26-6-webkit",
    product: "macOS",
    version: "26.6",
    component: "WebKit",
    category: "other",
    vuln_class: "unknown",
    status: "covered",
    status_substatus: "unclassified-taxonomy",
    impact: "",
  },
]);
assert.equal(repairedTaxonomy.total, 1, "only the genuinely unresolved row stays unclassified");
assert.equal(repairedTaxonomy.samples[0].cve, "CVE-2026-64713");
assert.equal(repairedTaxonomy.stale_substatus, 1, "repaired row is reported as stale substatus drift");
assert.equal(repairedTaxonomy.stale_substatus_samples[0].cve, "CVE-2026-43721");

const baseAlertMetrics = {
  hunter: {},
  variants: {
    statuses: { unmapped: 386 },
    products: {},
    evidence: { missing_count: 0, missing: [] },
    macos_coverage: { target_count: 5, usable_inputs: 5, kernel_inputs: 5, expected_pairs: 0, pairs: [] },
    ios_coverage: { pairs: [] },
    ipados_coverage: { pairs: [] },
    running: [],
    last_refresh_unix: Math.floor(Date.now() / 1000),
    unmapped_actionability: unmappedActionability,
    needs_diff_actionability: {},
    needs_diff_leads: [],
    diffed_leads: [],
    terminal_sibling_drift: [],
    top: [],
  },
  yield_queue: [],
  queue_metrics: { by_kind: { "variant-map": 1 }, package_blocker_reasons: {}, expected_artifacts: [] },
  queue_consistency: {},
  submissions: { package_blockers: [] },
  escalations: [],
  capability_gates: {},
  feedback: {},
  mlx: {},
  model_capability: {},
  research_intel: { sources: 1 },
  history: {},
  log_telemetry: { counts: {} },
  conversion: { window: 0, positive_rate: 0 },
};

const fullInstallerDemand = {
  version: "26.7",
  build: "25G229",
  rows: 4,
  max_priority: 118,
  source_kind: "full-installer",
};
const fullInstallerOpportunities = variantDemandCapabilityOpportunities({
  variants: { variant_demand: { missing_builds: [fullInstallerDemand] } },
});
assert.equal(fullInstallerOpportunities.length, 1, "full-installer-only variant demand must create an overseer-owned capability row");
assert.equal(fullInstallerOpportunities[0].kind, "variant-full-installer-staging");
assert.match(fullInstallerOpportunities[0].oracle, /variant-demand -json/, "full-installer materializer row must have a deterministic retirement oracle");
const fullInstallerAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    variant_demand: { missing_builds: [fullInstallerDemand] },
  },
  capability_opportunities: fullInstallerOpportunities,
});
assert.ok(
  fullInstallerAlerts.some((line) => /capability opportunity variant-full-installer-staging/.test(line)),
  "full-installer demand must be visible to overseer as a capability opportunity, not only prose action text",
);
const blockedFullInstallerOpportunities = variantDemandCapabilityOpportunities({
  variants: {
    variant_demand: {
      missing_builds: [fullInstallerDemand],
      full_installer_blocked_builds: [{ build: fullInstallerDemand.build, reason: "softwareupdate-fetch" }],
    },
  },
});
assert.equal(
  blockedFullInstallerOpportunities.length,
  0,
  "full-installer demand with an exact source blocker marker must not keep re-queueing the same staging action",
);
const expiredFullInstallerOpportunities = variantDemandCapabilityOpportunities({
  variants: {
    variant_demand: {
      missing_builds: [fullInstallerDemand],
      full_installer_blocked_builds: [{ build: fullInstallerDemand.build, reason: "softwareupdate-fetch", observed_unix: Math.floor(Date.now() / 1000) - 7 * 3600 }],
    },
  },
});
assert.equal(expiredFullInstallerOpportunities.length, 1, "expired per-build source blockers must restore staging demand");

assert.equal(
  variantWorkerProcessLine("22667 00:00 zsh -c cd /Users/example/appleworm && tail logs/variant-autostage.log"),
  false,
  "variant worker detector must ignore diagnostic shell payload text",
);
assert.equal(
  variantWorkerProcessLine("64286 07:28:29 scripts/variant-autostage.sh --force"),
  true,
  "variant worker detector must accept real ps lines for active autostage",
);
assert.equal(
  variantWorkerProcessLine("54689 02:47:46 /Users/example/appleworm/scripts/variant-refresh.sh --platform ipados"),
  true,
  "variant worker detector must accept real ps lines for active refresh",
);
assert.equal(
  variantWorkerProcessLine("87003 00:00 /opt/homebrew/bin/ipsw work/variant-diff/old/25E253__Mac14,5/dyld_shared_cache_arm64e --json --quiet --vaddr 0x1a3c04294"),
  false,
  "variant worker detector must not accept ipsw child commands only because an argument contains variant-diff",
);
const activeVariantDemandAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    running: ["64286 07:28:29 scripts/variant-autostage.sh --force"],
    variant_demand: { missing_builds: [fullInstallerDemand] },
  },
});
assert.equal(
  activeVariantDemandAlerts.some((line) => /variant demand missing/.test(line)),
  false,
  "active variant staging worker must suppress duplicate missing-demand operator alert",
);
const inactiveVariantDemandAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    running: [],
    variant_demand: { missing_builds: [fullInstallerDemand] },
  },
});
assert.ok(
  inactiveVariantDemandAlerts.some((line) => /variant demand missing/.test(line)),
  "missing-demand operator alert must still fire when no variant worker is active",
);

const advisoryCapability = [{ kind: "queue-kind-eval-seed", priority: 100, id: "queue-kind:variant-needs-diff" }];
const runnableNeedsDiffAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  yield_queue: [{
    kind: "variant-needs-diff",
    status: "needs-diff",
    status_substatus: "queued-diff",
    next: "run semantic diff",
    required_artifact: "changed leaf diff",
  }],
  queue_metrics: { ...baseAlertMetrics.queue_metrics, by_kind: { "variant-needs-diff": 1 } },
  capability_opportunities: advisoryCapability,
});
assert.equal(
  runnableNeedsDiffAlerts.some((line) => /capability opportunity queue-kind-eval-seed/.test(line)),
  false,
  "runnable variant-needs-diff rows must count as concrete hunt work and suppress advisory capability churn",
);
const producerBlockedNeedsDiffAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  yield_queue: [{
    kind: "variant-needs-diff",
    status: "needs-diff",
    status_substatus: "missing-version-cache",
    next: "stage version cache",
    required_artifact: "staged old/new cache",
  }],
  queue_metrics: { ...baseAlertMetrics.queue_metrics, by_kind: { "variant-needs-diff": 1 } },
  capability_opportunities: advisoryCapability,
});
assert.ok(
  producerBlockedNeedsDiffAlerts.some((line) => /capability opportunity queue-kind-eval-seed/.test(line)),
  "producer-blocked variant-needs-diff rows must not suppress capability/self-improvement work",
);

assert.equal(
  pipelineAlerts(baseAlertMetrics).some((line) => /variant actionable unmapped not queued/.test(line)),
  false,
  "actionable unmapped rows must not alert while variant-map queue coverage exists",
);
const unmappedStarvedAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  queue_metrics: { ...baseAlertMetrics.queue_metrics, by_kind: {} },
});
assert.ok(
  unmappedStarvedAlerts.some((line) => line === "variant actionable unmapped not queued 2"),
  "actionable unmapped rows should alert when no variant-map row is queued",
);

// --- bounded display window must not masquerade as an absence oracle -------------
// Repro of the 2026-08-31 26A5421a false alert: the snapshot observes the composed
// queue with `yield-plan next -n 20`, so variant-map rows ranked 21-40 vanish from
// by_kind/source_by_kind while the producer's structured stage admission recorded
// queued=3. The starvation predicate must trust the typed producer count.
const windowTruncatedButProducedAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    queue_admission: {
      stages: {
        "variant-map": { stage: "variant-map", ready: 2, queued: 2, parked: 0, leased: 0, admissible: 2 },
      },
    },
  },
  queue_metrics: { ...baseAlertMetrics.queue_metrics, by_kind: {}, source_by_kind: {} },
});
assert.equal(
  windowTruncatedButProducedAlerts.some((line) => /variant actionable unmapped not queued/.test(line)),
  false,
  "a lane the producer structurally reports as queued must not alert merely because it ranks below the bounded display window",
);

// Opposite edge: the structured record is the authority in BOTH directions. A producer
// that emitted nothing for the stage still starves, so the fix cannot become a blanket
// mute for every kind that happens to carry an admission record.
const structuredZeroQueuedAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    queue_admission: {
      stages: {
        "variant-map": { stage: "variant-map", ready: 2, queued: 0, parked: 0, leased: 0, admissible: 2 },
      },
    },
  },
  queue_metrics: { ...baseAlertMetrics.queue_metrics, by_kind: {}, source_by_kind: {} },
});
assert.ok(
  structuredZeroQueuedAlerts.some((line) => line === "variant actionable unmapped not queued 2"),
  "structured admission reporting queued=0 must still raise the starvation alert",
);

// Must-still-fail guard: no structured record at all falls back to the window counts,
// so a kind with no admission producer keeps its original absence semantics.
const noAdmissionRecordAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: { ...baseAlertMetrics.variants, queue_admission: { stages: {} } },
  queue_metrics: { ...baseAlertMetrics.queue_metrics, by_kind: {}, source_by_kind: {} },
});
assert.ok(
  noAdmissionRecordAlerts.some((line) => line === "variant actionable unmapped not queued 2"),
  "absent structured admission must fall back to the observed window counts, not mute the alert",
);

// The structured count must not overrule POSITIVE window evidence either: max(), not
// replace, so an injected/observed row still clears the alert when the admission
// producer under-reports.
const windowPositiveStructuredZeroAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    queue_admission: {
      stages: {
        "variant-map": { stage: "variant-map", ready: 2, queued: 0, parked: 0, leased: 0, admissible: 2 },
      },
    },
  },
  queue_metrics: { ...baseAlertMetrics.queue_metrics, by_kind: { "variant-map": 1 }, source_by_kind: { "variant-map": 1 } },
});
assert.equal(
  windowPositiveStructuredZeroAlerts.some((line) => /variant actionable unmapped not queued/.test(line)),
  false,
  "observed queue coverage must still clear the alert when the structured admission count lags",
);
const displacedButProducedMetrics = {
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    miss_review_required: 4,
    diffed_leads: [{ lead_key: "apple-cve-diffed" }],
  },
  queue_metrics: {
    ...baseAlertMetrics.queue_metrics,
    by_kind: { "high-reward-lead": 10 },
    source_by_kind: { "variant-map": 2, "cve-miss-review": 1, "variant-triage": 1 },
  },
};
const displacedButProducedAlerts = pipelineAlerts(displacedButProducedMetrics);
assert.equal(
  displacedButProducedAlerts.some((line) => /not queued|yield queue has no cve-miss-review|yield queue has no variant-triage/.test(line)),
  false,
  "producer-wide queue coverage must survive higher-EV rows displacing variant work from the bounded display window",
);
const dereferencedAuditAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    lifecycle_audit: { blocked_needs_diff: 12, empty_locations: 0 },
  },
});
assert.ok(
  dereferencedAuditAlerts.some((line) => line === "variant audit blocked needs-diff 12"),
  "dereferenced apple-cves audit blockers must reach the overseer even when inline evidence metrics stay clean",
);
assert.equal(
  dereferencedAuditAlerts.some((line) => /uncertified diffed rows/.test(line)),
  false,
  "an audit payload without uncertified rows must not fabricate an uncertified-diff alert",
);

const uncertifiedAuditAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    lifecycle_audit: { blocked_needs_diff: 0, empty_locations: 0, uncertified_diffs: 42 },
  },
});
assert.ok(
  uncertifiedAuditAlerts.some((line) => /^variant audit uncertified diffed rows 42:/.test(line) && /-fix-uncertified/.test(line)),
  "diffed rows whose artifact no longer backs the certification read as COVERED, so the overseer must see the count and the repair command",
);
assert.equal(
  uncertifiedAuditAlerts.some((line) => /variant audit blocked needs-diff/.test(line)),
  false,
  "the uncertified-diff alert must not displace or duplicate the blocked needs-diff alert when there are no blocked rows",
);

const zeroUncertifiedAlerts = pipelineAlerts({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    lifecycle_audit: { blocked_needs_diff: 12, empty_locations: 3, uncertified_diffs: 0 },
  },
});
assert.equal(
  zeroUncertifiedAlerts.some((line) => /uncertified diffed rows/.test(line)),
  false,
  "a clean certification audit must stay silent even while other lifecycle-audit alerts fire",
);
assert.ok(
  zeroUncertifiedAlerts.some((line) => line === "variant audit blocked needs-diff 12"),
  "neighbouring lifecycle-audit alerts must survive the new certification alert",
);
assert.equal(
  pipelineAlertFeedbackFingerprint("variant actionable unmapped not queued 386"),
  "variant:actionable-unmapped-not-queued",
);

const prompt = renderPipelinePrompt({
  hunter: {},
  variants: {
    rows: 11,
    statuses: { "needs-diff": 9, diffed: 2 },
    products: { macOS: 9, Safari: 2 },
    evidence: { missing_count: 0, missing: [] },
    macos_coverage: coverage,
    running: [],
    last_refresh_age: "fresh",
    last_refresh_line: "",
    unclassified_taxonomy: unclassifiedTaxonomy,
    unmapped_actionability: unmappedActionability,
    needs_diff_actionability: actionability,
    top: [],
    needs_diff_leads: [],
    diffed_leads: [],
  },
  yield_queue: [],
  submissions: { package_blockers: [], dirs: 0, quarantine: 0 },
  escalations: [],
  queue_metrics: { by_kind: {}, package_blocker_reasons: {}, expected_artifacts: [] },
  conversion: { window: 0, positive: 0, novel: 0, artifacts: 0, outcomes: {} },
  token_usage: {},
  log_telemetry: { counts: {}, signatures: [] },
  pipeline_trend: { rows: 0 },
  capability_opportunities: [],
  history: { outcomes_total: 0, findings_total: 0, feedback_total: 0 },
  resource_posture: {},
  research_intel: { sources: 0, ledger_entries: 0, extracted_cues: 0, human_approved_ledger: 0 },
  alerts: [
    "variant high-value mapped needs-diff not queued 4",
    "variant high-value needs-diff missing version cache 1",
    "variant needs-diff missing target mappings 1",
    "variant needs-diff blocked by evidence 1",
  ],
  feedback: {},
  mlx: {},
});

assert.match(prompt, /Variant unmapped actionability=\{"total":3,"actionable":2,"host_product":1,"cross_platform":1,"high_value":2,"non_actionable":1\}; queued-map=0/);
assert.match(prompt, /Variant unclassified taxonomy=1; overseer LLM repair queue: \.\/bin\/appleworm-mem research-intel leads -tag unclassified-taxonomy -status needs-run -n 20/);
assert.match(prompt, /CVE-2026-30 macOS 26\.6 WebKit status=needs-diff\/unclassified-taxonomy category=other vuln_class=unknown/);
assert.match(prompt, /Variant needs-diff actionability=\{"total":8,"emitted_leads":2,"mapped":6,"queue_ready_mapped":4,"missing_version_cache":1,"missing_version_cache_samples":\[\{"cve":"CVE-2026-4".*?\}\],"routed_missing_version_cache":0,"low_value_mapped":1,"missing_location":1,"blocked_evidence":1\}/);
assert.match(prompt, /variant needs-diff missing target mappings 1/);

const largeMatrixRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-large-cve-matrix-"));
const fakeMem = path.join(largeMatrixRoot, "fake-appleworm-mem.mjs");
fs.writeFileSync(fakeMem, `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args[0] === "apple-cves" && args[1] === "summary") {
  console.log(JSON.stringify({ rows: 1400, statuses: { "needs-diff": 1400 }, products: { macOS: 1400 } }));
} else if (args[0] === "apple-cves" && args[1] === "matrix") {
  const filler = "Processing malicious content may lead to memory corruption. ".repeat(20);
  console.log(JSON.stringify(Array.from({ length: 1400 }, (_, i) => ({
    cve_id: "CVE-2026-" + String(90000 + i),
    product: "macOS",
    version: "26.6",
    component: "WebKit",
    impact: filler + i,
    category: "other",
    vuln_class: "unknown",
    status: "needs-diff",
    status_substatus: "unclassified-taxonomy",
    priority: 90,
    target_images: ["/System/Library/Frameworks/WebKit.framework/WebKit"],
    lead_key: "apple-cve-large-" + i
  }))));
} else if (args[0] === "apple-cves" && args[1] === "leads") {
  console.log("[]");
} else if (args[0] === "yield-plan" && args[1] === "next") {
  console.log("[]");
} else if (args[0] === "escalate-list") {
  console.log("[]");
} else if (args[0] === "bounty-rank" && args[1] === "leads") {
  console.log("[]");
} else if (args[0] === "lab-resources") {
  console.log("{}");
} else if (args[0] === "feedback" && args[1] === "summary") {
  console.log("");
} else {
  console.log("[]");
}
`, { mode: 0o755 });
try {
  const largeMatrixMetrics = await collectPipelineMetrics({ root: largeMatrixRoot, mem: fakeMem });
  assert.equal(largeMatrixMetrics.variants.rows, 1400);
  assert.equal(largeMatrixMetrics.variants.unclassified_taxonomy.total, 1400, "large Apple CVE matrix must not collapse to empty on Node's default 1MB exec buffer");
  assert.equal(largeMatrixMetrics.variants.top.length, 8);
} finally {
  fs.rmSync(largeMatrixRoot, { recursive: true, force: true });
}

const emittedWithoutCoverage = classifyVariantNeedsDiff([
  {
    lead_key: "apple-cve-cve-2026-1-macos-26-4-webkit",
    cve_id: "CVE-2026-1",
    product: "macOS",
    version: "26.4",
    component: "WebKit",
    priority: 100,
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/WebKit.framework/WebKit",
  },
], [
  { lead_key: "apple-cve-cve-2026-1-macos-26-4-webkit" },
], coverage);
assert.equal(emittedWithoutCoverage.queue_ready_mapped, 0);
assert.equal(emittedWithoutCoverage.missing_version_cache, 1);

const fullEmissionSet = Array.from({ length: 9 }, (_, index) => ({
  lead_key: `apple-cve-cve-2026-${index + 1}-macos-26-4-webkit`,
}));
const emittedBeyondDisplayLimit = classifyVariantNeedsDiff([
  {
    lead_key: "apple-cve-cve-2026-9-macos-26-4-webkit",
    cve_id: "CVE-2026-9",
    product: "macOS",
    version: "26.4",
    component: "WebKit",
    priority: 100,
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/WebKit.framework/WebKit",
  },
], fullEmissionSet, coverage);
assert.equal(emittedBeyondDisplayLimit.queue_ready_mapped, 0);
assert.equal(emittedBeyondDisplayLimit.missing_version_cache, 1);

const evidenceDir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-variant-actionability-"));
const evidencePath = path.join(evidenceDir, "printing-target-map.txt");
fs.writeFileSync(evidencePath, "mapped target=/usr/sbin/cupsd\n", "utf8");
try {
  const indirectMappedTarget = classifyVariantNeedsDiff([
    {
      lead_key: "apple-cve-cve-2026-64731-macos-15-7-8-printing",
      cve_id: "CVE-2026-64731",
      product: "macOS",
      version: "15.7.8",
      component: "Printing",
      priority: 120,
      status: "needs-diff",
      diff_evidence: evidencePath,
    },
  ], [
    { lead_key: "apple-cve-cve-2026-64731-macos-15-7-8-printing" },
  ], coverage);
  assert.equal(indirectMappedTarget.mapped, 1);
  assert.equal(indirectMappedTarget.missing_location, 0);
  assert.equal(indirectMappedTarget.queue_ready_mapped, 0);
  assert.equal(indirectMappedTarget.missing_version_cache, 1);
} finally {
  fs.rmSync(evidenceDir, { recursive: true, force: true });
}

const evidenceDir2 = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-variant-actionability-"));
const siriEvidencePath = path.join(evidenceDir2, "siri-target-map.md");
fs.writeFileSync(
  siriEvidencePath,
  "# CVE-2025-30435 variant-map\n\n" +
  "Primary targets:\n" +
  "1. /System/Library/PrivateFrameworks/SiriInstrumentation.framework/Versions/A/SiriInstrumentation\n" +
  "2. /System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/AssistantServices\n" +
  "\n" +
  "NOTE: 15.4-era (24Dxx/24E248) inputs are NOT staged; the 25F84->25G72 pair is ready.\n",
  "utf8"
);
try {
  const siriMappedDespiteHistoricalNotStagedNote = classifyVariantNeedsDiff([
    {
      lead_key: "apple-cve-cve-2025-30435-macos-15-4-siri",
      cve_id: "CVE-2025-30435",
      product: "macOS",
      version: "26.5.2",
      component: "Siri",
      priority: 100,
      status: "needs-diff",
      diff_evidence: siriEvidencePath,
    },
  ], [], coverage);
  assert.equal(siriMappedDespiteHistoricalNotStagedNote.mapped, 1, "Siri row with named /System targets and ready primary pair must be mapped");
  assert.equal(siriMappedDespiteHistoricalNotStagedNote.missing_location, 0, "historical 'NOT staged' note about a secondary pair must not false-positive as missing target mapping");
  assert.equal(siriMappedDespiteHistoricalNotStagedNote.blocked_evidence, 0, "historical 'NOT staged' note must not be treated as a diff blocker");
} finally {
  fs.rmSync(evidenceDir2, { recursive: true, force: true });
}

const evidenceDirBlockedPair = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-variant-actionability-"));
const mappedCarrierBlockedPairPath = path.join(evidenceDirBlockedPair, "vim-current-carrier.txt");
fs.writeFileSync(
  mappedCarrierBlockedPairPath,
  "target_image=/usr/bin/vim\n" +
  "next_required_artifact=exact vulnerable/fixed build-pair semantic diff\n",
  "utf8"
);
try {
  const mappedCarrierWithBlockedPair = classifyVariantNeedsDiff([
    {
      lead_key: "apple-cve-cve-2024-45306-macos-14-7-2-vim",
      cve_id: "CVE-2024-45306",
      product: "macOS",
      version: "14.7.2",
      component: "Vim",
      priority: 65,
      status: "needs-diff",
      status_substatus: "missing-version-cache",
      diff_evidence: mappedCarrierBlockedPairPath,
    },
  ], [], coverage);
  assert.equal(mappedCarrierWithBlockedPair.mapped, 1, "a concrete carrier remains mapped when its separate historical diff pair is blocked");
  assert.equal(mappedCarrierWithBlockedPair.missing_location, 0, "diff-input blocker prose inside a carrier artifact must not erase its target mapping");
} finally {
  fs.rmSync(evidenceDirBlockedPair, { recursive: true, force: true });
}

const evidenceDir3 = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-variant-actionability-"));
const crossVersionEvidencePath = path.join(evidenceDir3, "file-bookmark-target-map.md");
const crossVersionCoverage = {
  targets: [{ version: "26.5.2" }, { version: "26.6" }],
  pairs: [
    { old_version: "26.5.2", old_build: "25F84", new_version: "26.6", new_build: "25G72", ready: true, cached: true, kernel_ready: true },
  ],
};

const stagedPairOutsideDisplayWindow = classifyVariantNeedsDiff([
  {
    lead_key: "apple-cve-cve-2026-28961-macos-26-5-network-extensions",
    cve_id: "CVE-2026-28961",
    product: "macOS",
    version: "26.5",
    component: "Network Extensions",
    priority: 60,
    impact: "An attacker may view sensitive user information",
    status: "needs-diff",
    status_substatus: "queued-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension",
  },
], [], {
  targets: [{ version: "26.5.1" }, { version: "26.5.2" }, { version: "26.6" }],
  pairs: [],
  actionability_targets: [{ version: "26.5" }, { version: "26.4.1" }],
  actionability_pairs: [
    { old_version: "26.4.1", old_build: "25E253", new_version: "26.5", new_build: "25F71", ready: true, cached: true },
  ],
});
assert.equal(stagedPairOutsideDisplayWindow.missing_version_cache, 0, "a staged pair outside the five-release display window must not emit a false missing-cache alert");
assert.equal(stagedPairOutsideDisplayWindow.queue_ready_mapped, 1, "a staged pair outside the display window remains actionable");

const majorOnlyReleaseCoveredByDotZero = classifyVariantNeedsDiff([
  {
    lead_key: "apple-cve-cve-2026-43719-macos-27-smb",
    cve_id: "CVE-2026-43719",
    product: "macOS",
    version: "27",
    component: "SMB",
    priority: 100,
    impact: "An attacker may cause memory corruption",
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Filesystems/smbfs.fs/Contents/Resources/mount_smbfs",
  },
], [], {
  actionability_targets: [{ version: "27.0" }],
  actionability_pairs: [],
});
assert.equal(majorOnlyReleaseCoveredByDotZero.missing_version_cache, 0, "major-only initial-release advisory rows must accept staged .0 caches");
assert.equal(majorOnlyReleaseCoveredByDotZero.queue_ready_mapped, 1, "major-only initial-release rows remain actionable when .0 cache is staged");

const dotZeroNotCoveredByPatchRelease = classifyVariantNeedsDiff([
  {
    lead_key: "apple-cve-cve-2026-43720-macos-27-0-smb",
    cve_id: "CVE-2026-43720",
    product: "macOS",
    version: "27.0",
    component: "SMB",
    priority: 100,
    impact: "An attacker may cause memory corruption",
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Filesystems/smbfs.fs/Contents/Resources/mount_smbfs",
  },
], [], {
  actionability_targets: [{ version: "27.0.1" }],
  actionability_pairs: [],
});
assert.equal(dotZeroNotCoveredByPatchRelease.missing_version_cache, 1, "patch-release caches must not substitute for an exact .0 advisory row");
assert.equal(dotZeroNotCoveredByPatchRelease.queue_ready_mapped, 0, "exact .0 row remains blocked when only .0.1 is staged");

fs.writeFileSync(
  crossVersionEvidencePath,
  "# CVE-2025-43261 variant-map\n\n" +
  "Advisory version: macOS 15.6\n" +
  "In-repo diff pair: 25F84 -> 25G72\n" +
  "Old cache: work/variant-diff/old/25F84__MacOS/dyld_shared_cache_arm64e\n" +
  "New cache: /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e (build 25G72)\n" +
  "Target: /System/Library/PrivateFrameworks/CoreServicesInternal.framework/Versions/A/CoreServicesInternal\n",
  "utf8"
);
try {
  const olderAdvisoryMappedToAvailablePair = classifyVariantNeedsDiff([
    {
      lead_key: "apple-cve-cve-2025-43261-macos-15-6-file-bookmark",
      cve_id: "CVE-2025-43261",
      product: "macOS",
      version: "15.6",
      component: "File Bookmark",
      priority: 85,
      status: "needs-diff",
      diff_evidence: crossVersionEvidencePath,
    },
  ], [], crossVersionCoverage);
  assert.equal(olderAdvisoryMappedToAvailablePair.mapped, 1, "row naming a concrete target image is mapped");
  assert.equal(olderAdvisoryMappedToAvailablePair.missing_version_cache, 0, "older advisory row mapped to an available in-repo 25F84->25G72 pair must not alert as missing version cache");
  assert.equal(olderAdvisoryMappedToAvailablePair.queue_ready_mapped, 1, "older advisory row with available pair is queue-ready");
} finally {
  fs.rmSync(evidenceDir3, { recursive: true, force: true });
}

const evidenceDir4 = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-variant-actionability-"));
const genuinelyMissingEvidencePath = path.join(evidenceDir4, "packagekit-target-map.md");
fs.writeFileSync(
  genuinelyMissingEvidencePath,
  "# CVE-2025-43247 variant-map\n\n" +
  "Advisory version: macOS 15.6\n" +
  "Historical pair: macOS 15.5 build 24F74 -> macOS 15.6 build 24G84\n" +
  "Neither exact staged cache is present in work/variant-diff; N-1/N attribution deferred.\n" +
  "Target: /System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/PackageKit\n",
  "utf8"
);
try {
  const genuinelyMissingVersionCache = classifyVariantNeedsDiff([
    {
      lead_key: "apple-cve-cve-2025-43247-macos-15-6-packagekit",
      cve_id: "CVE-2025-43247",
      product: "macOS",
      version: "15.6",
      component: "PackageKit",
      priority: 85,
      status: "needs-diff",
      diff_evidence: genuinelyMissingEvidencePath,
    },
  ], [], crossVersionCoverage);
  assert.equal(genuinelyMissingVersionCache.mapped, 1, "row naming a concrete target image is mapped");
  assert.equal(genuinelyMissingVersionCache.missing_version_cache, 1, "older advisory row with NO available in-repo pair must still alert as missing version cache");
  assert.equal(genuinelyMissingVersionCache.queue_ready_mapped, 0, "row without available pair is not queue-ready");

  const routedMissingVersionCache = classifyVariantNeedsDiff([
    {
      lead_key: "apple-cve-cve-2025-43247-macos-15-6-packagekit",
      cve_id: "CVE-2025-43247",
      product: "macOS",
      version: "15.6",
      component: "PackageKit",
      priority: 85,
      status: "needs-diff",
      status_substatus: "missing-version-cache",
      status_reason: "exact 24F74 -> 24G84 pair is not staged",
      diff_evidence: genuinelyMissingEvidencePath,
    },
  ], [], crossVersionCoverage);
  assert.equal(routedMissingVersionCache.missing_version_cache, 0, "typed readiness blocker must not remain an unrouted pipeline alert");
  assert.equal(routedMissingVersionCache.routed_missing_version_cache, 1, "typed readiness blocker remains visible as routed debt");
  assert.equal(routedMissingVersionCache.queue_ready_mapped, 0, "routed blocker must not become queue-ready");

  const producerAdmittedQueuedDiff = classifyVariantNeedsDiff([
    {
      lead_key: "apple-cve-cve-2026-20680-macos-26-3-spotlight",
      cve_id: "CVE-2026-20680",
      product: "macOS",
      version: "26.3",
      component: "Spotlight",
      priority: 85,
      status: "needs-diff",
      status_substatus: "queued-diff",
      status_reason: "exact staged variant inputs are cache-ready",
      diff_evidence: genuinelyMissingEvidencePath,
    },
  ], [], crossVersionCoverage);
  assert.equal(producerAdmittedQueuedDiff.missing_version_cache, 0, "typed producer admission must not be contradicted by the display-version coverage set");
  assert.equal(producerAdmittedQueuedDiff.queue_ready_mapped, 1, "queued-diff row remains actionable for the variant worker");
} finally {
  fs.rmSync(evidenceDir4, { recursive: true, force: true });
}

// Queue-admission gating for the "yield queue has no <kind>" alerts.
// `ready` rows the lifecycle queue deliberately parks (typed resource blocker
// for that stage, or an active lease) are NOT starvation: no hunter action can
// clear them, so alerting on them is a permanent, self-inflicted attention sink.
// Only the queue's own structured `admissible` count may back the alert.
const stageAdmissionMetrics = (stage, admission, extraVariants = {}) => ({
  ...baseAlertMetrics,
  variants: {
    ...baseAlertMetrics.variants,
    diffed_leads: [{ lead_key: "apple-cve-diffed-a" }, { lead_key: "apple-cve-diffed-b" }],
    ...extraVariants,
    queue_admission: admission === undefined ? null : { stages: { [stage]: admission } },
  },
  queue_metrics: { ...baseAlertMetrics.queue_metrics, by_kind: {}, source_by_kind: { "high-reward-lead": 3 } },
});

// Exact failure repro: 2 diffed artifacts, zero variant-triage rows queued, and
// the queue reports every ready row parked on a typed resource blocker.
const parkedTriageAlerts = pipelineAlerts(
  stageAdmissionMetrics("variant-triage", { stage: "variant-triage", ready: 2, queued: 0, parked: 2, leased: 0, admissible: 0, parked_leads: ["apple-cve-diffed-a", "apple-cve-diffed-b"] }),
);
assert.equal(
  parkedTriageAlerts.some((line) => /yield queue has no variant-triage/.test(line)),
  false,
  "fully parked diffed rows are queue-suppressed, not starved: the alert would be unclearable by any hunter action",
);

// Opposite edge: one row still admissible means the queue really is starving
// work, and the alert MUST still fire.
const admissibleTriageAlerts = pipelineAlerts(
  stageAdmissionMetrics("variant-triage", { stage: "variant-triage", ready: 2, queued: 0, parked: 1, leased: 0, admissible: 1, parked_leads: ["apple-cve-diffed-a"] }),
);
assert.ok(
  admissibleTriageAlerts.some((line) => /yield queue has no variant-triage/.test(line)),
  "an admissible diffed row with no queued variant-triage must still alert",
);

// A lease is in-flight work, not a defect: leased-only rows stay silent.
const leasedTriageAlerts = pipelineAlerts(
  stageAdmissionMetrics("variant-triage", { stage: "variant-triage", ready: 2, queued: 0, parked: 0, leased: 2, admissible: 0, parked_leads: [] }),
);
assert.equal(
  leasedTriageAlerts.some((line) => /yield queue has no variant-triage/.test(line)),
  false,
  "rows already leased to a hunter are in flight, not starved",
);

// Fail OPEN: an unavailable or malformed admission producer must never hide a
// genuine backlog.
const rawAdmissionMetrics = (queueAdmission) => {
  const metrics = stageAdmissionMetrics("variant-triage", undefined);
  return { ...metrics, variants: { ...metrics.variants, queue_admission: queueAdmission } };
};
for (const [label, queueAdmission] of [
  ["absent producer", null],
  ["empty snapshot", {}],
  ["stage absent from snapshot", { stages: { "variant-map": { stage: "variant-map", ready: 2, queued: 0, parked: 2, leased: 0, admissible: 0, parked_leads: [] } } }],
  ["non-numeric admissible", { stages: { "variant-triage": { stage: "variant-triage", ready: 2, queued: 0, parked: 2, leased: 0, admissible: "unknown", parked_leads: [] } } }],
]) {
  const alerts = pipelineAlerts(rawAdmissionMetrics(queueAdmission));
  assert.ok(
    alerts.some((line) => /yield queue has no variant-triage/.test(line)),
    `queue-admission must fail open (${label}): a genuine triage backlog stays visible`,
  );
}

// Sibling stages consume the same predicate: variant-map parked stays silent,
// variant-map admissible still alerts.
const parkedMapAlerts = pipelineAlerts(
  stageAdmissionMetrics("variant-map", { stage: "variant-map", ready: 2, queued: 0, parked: 2, leased: 0, admissible: 0, parked_leads: [] }),
);
assert.equal(
  parkedMapAlerts.some((line) => /variant actionable unmapped not queued/.test(line)),
  false,
  "fully parked unmapped rows are queue-suppressed, not starved",
);
const admissibleMapAlerts = pipelineAlerts(
  stageAdmissionMetrics("variant-map", { stage: "variant-map", ready: 2, queued: 0, parked: 0, leased: 0, admissible: 2, parked_leads: [] }),
);
assert.ok(
  admissibleMapAlerts.some((line) => /variant actionable unmapped not queued/.test(line)),
  "admissible unmapped rows with no variant-map coverage must still alert",
);

// Apple advisories name the initial .0 release major-only ("macOS 27"), while
// the staged cache targets it as "27.0". A major-only row must match a "27.0"
// cache and route to queue_ready_mapped, not manufacture missing-version-cache
// debt (the apple-cve-cve-2026-84533-macos-27-heimdal false alert).
const majorOnlyReleaseMatchesDotZeroCache = classifyVariantNeedsDiff([
  {
    lead_key: "apple-cve-cve-2026-84533-macos-27-heimdal",
    cve_id: "CVE-2026-84533",
    product: "macOS",
    version: "27",
    component: "Heimdal",
    priority: 100,
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/Kerberos.framework/Kerberos",
  },
], [], { targets: [{ version: "27.0" }] });
assert.equal(majorOnlyReleaseMatchesDotZeroCache.missing_version_cache, 0, "major-only advisory version must match the staged .0 release cache");
assert.equal(majorOnlyReleaseMatchesDotZeroCache.queue_ready_mapped, 1, "a major-only row covered by the .0 cache is actionable, not cache debt");

// Must-still-fail edge: a PATCH release is exact. A "27.0.1" row must not be
// satisfied by a "27.0" cache, and a "27" major-only row must not pass when no
// "27.0" cache exists. Both stay missing-version-cache.
const patchReleaseStaysExact = classifyVariantNeedsDiff([
  {
    lead_key: "apple-cve-cve-2026-99991-macos-27-0-1-heimdal",
    cve_id: "CVE-2026-99991",
    product: "macOS",
    version: "27.0.1",
    component: "Heimdal",
    priority: 100,
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/Kerberos.framework/Kerberos",
  },
], [], { targets: [{ version: "27.0" }] });
assert.equal(patchReleaseStaysExact.missing_version_cache, 1, "a 27.0.1 patch row must not be substituted by a 27.0 cache");

const majorOnlyWithoutDotZeroCacheStaysMissing = classifyVariantNeedsDiff([
  {
    lead_key: "apple-cve-cve-2026-99992-macos-27-heimdal",
    cve_id: "CVE-2026-99992",
    product: "macOS",
    version: "27",
    component: "Heimdal",
    priority: 100,
    status: "needs-diff",
    diff_evidence: "mapped target=/System/Library/Frameworks/Kerberos.framework/Kerberos",
  },
], [], { targets: [{ version: "26.5.2" }] });
assert.equal(majorOnlyWithoutDotZeroCacheStaysMissing.missing_version_cache, 1, "major-only match requires the exact .0 cache; an unrelated cache must not substitute");

console.log("ok: variant needs-diff actionability classified");

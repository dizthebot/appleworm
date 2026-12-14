// Central queue/capability taxonomy for runner control-plane consumers.
// Producers still own row emission; consumers derive routing roles here.

const q = (roles = [], discovery = []) => Object.freeze({
  roles: Object.freeze([...roles]),
  discovery: Object.freeze([...discovery]),
});

export const QUEUE_KIND_ROLES = Object.freeze({
  HUNTABLE: "huntable",
  PIPELINE_ACTIONABLE: "pipelineActionable",
  VARIANT_YIELD: "variantYield",
  CAP_SAFE_YIELD: "capSafeYield",
  HIGH_REWARD_PREEMPT: "highRewardPreempt",
  PACKAGE_BLOCKER: "packageBlocker",
  PACKAGE_READY_BLOCKING: "packageReadyBlocking",
  PACKAGE_REPAIR_YIELD: "packageRepairYield",
  PACKAGE_REPAIR_OR_BLOCKER: "packageRepairOrBlocker",
  PACKAGE_STALE_HOLD_FINALIZER: "packageStaleHoldFinalizer",
  PACKAGE_LAB_BASE_RESOLVED_FINALIZER: "packageLabBaseResolvedFinalizer",
  BLOCKER_UNLOCK_YIELD: "blockerUnlockYield",
  HUNTER_PREEMPT_ADMIN_SKIP: "hunterPreemptAdminSkip",
  STARVATION_ADMIN: "starvationAdmin",
  MODEL_EVAL_SKIP: "modelEvalSkip",
  MODEL_EVAL_CONVERSION_REPAIR: "modelEvalConversionRepair",
  QUEUE_SERVICE_YIELD_WORK: "queueServiceYieldWork",
  CHAIN_ADVISORY: "chainAdvisory",
});

// Package statuses that mean "a human upload is the next action". The status digest surfaces every one of
// them exactly like submit-ready: an addendum-ready package is a NEW package extending an already-sent
// ticket (PACKAGE_STATUS base_package) and must reach the operator before Apple sets the award.
export const OPERATOR_READY_PACKAGE_STATUSES = Object.freeze(new Set(["submit-ready", "addendum-ready"]));

const R = QUEUE_KIND_ROLES;

export const DISCOVERY_METHOD_DEFS = Object.freeze({
  "yield-queue-hunting": Object.freeze({
    label: "High-EV bounty yield queue direct hunt execution",
    source_files: Object.freeze(["cmd/appleworm-mem/yield_next.go", "cmd/appleworm-mem/yield_execute.go", "runner/hunt.mjs", "runner/hunt-orchestrator.mjs", "runner/hunt-codex.mjs"]),
  }),
  "threat-model-chain-synthesis": Object.freeze({
    label: "Threat-model, vicinity, chain synthesis, impact-upgrade hunting",
    source_files: Object.freeze(["cmd/appleworm-mem/chain_synthesize.go", "cmd/appleworm-mem/yield_chain_synthesis.go", "cmd/appleworm-mem/chain.go", "skills/lead-combiner/SKILL.md", "skills/sideeffect-to-impact-upgrade/SKILL.md"]),
  }),
  "apple-cve-diff": Object.freeze({
    label: "Apple CVE mapping, changed-leaf diff, miss-review, variant triage",
    source_files: Object.freeze(["cmd/appleworm-mem/apple_cves.go", "cmd/appleworm-mem/apple_cves_variant_demand.go", "cmd/appleworm-mem/diff.go", "scripts/sync_variant_targets_from_advisories.py", "scripts/kernel-func-diff.py"]),
  }),
  "variant-analysis": Object.freeze({
    label: "Cross-build variant analysis, kernel/dyld staging, transactional rollback, patch-bypass search",
    source_files: Object.freeze(["scripts/variant-refresh.sh", "scripts/macos-variant-stage.sh", "scripts/variant-kernel-stage.sh", "scripts/variant-transactional-rollback-leads.py", "skills/appleworm-cross-build-variant-scan/SKILL.md", "skills/hardening-bypass-hunter/SKILL.md"]),
  }),
  "public-research-intel": Object.freeze({
    label: "Public research, advisory intel, conference material, proof-note extraction",
    source_files: Object.freeze(["cmd/appleworm-mem/research_intel.go", "cmd/appleworm-mem/research_intel_feed.go", "cmd/appleworm-mem/apple_cve_research_feed.go", "skills/appleworm-external-research-synthesis/SKILL.md"]),
  }),
  "fuzzing-corpus-campaigns": Object.freeze({
    label: "LLM-steered exploit-pattern crash-corpus and parser audit campaigns",
    source_files: Object.freeze(["internal/runners/fuzzrunner/fuzzrunner_test.go", "internal/runners/fuzzrunner/gate_anchor.go", "scripts/validate-campaigns.py", "config/campaigns/coretext-font-afl.json", "config/campaigns/imageio-afl.json", "runner/exploit-pattern-eval.mjs"]),
  }),
  "static-and-firmware-leads": Object.freeze({
    label: "Static, firmware, sanitizer, and bootrom lead generation",
    source_files: Object.freeze(["cmd/appleworm-mem/static_lead.go", "scripts/firmware-static-lead-generator.py", "scripts/variant-firmware-static-leads.sh", "scripts/variant-bootrom-pattern-replay.sh", "skills/firmware-static-leads/SKILL.md", "skills/signature-scan/SKILL.md"]),
  }),
  "package-feedback-retackle": Object.freeze({
    label: "Submission/package target-flag wrong-negative retackle",
    source_files: Object.freeze(["cmd/appleworm-mem/package_status.go", "cmd/appleworm-mem/bounty.go", "cmd/appleworm-mem/yield_next_ledger_index.go", "skills/high-reward-recovery/SKILL.md", "skills/confirmed-lead-push/SKILL.md", "skills/apple-target-flags/SKILL.md"]),
  }),
  "surface-skill-methods": Object.freeze({
    label: "Per-surface attack-surface methods and scout rows",
    source_files: Object.freeze(["skills/attack-surface-map/SKILL.md", "skills/memory-unsafe-radar/SKILL.md", "skills/xpc-entitlement-audit/SKILL.md", "skills/sandbox-tcc-bypass/SKILL.md", "skills/device-served-parser/SKILL.md", "skills/network-daemon-parser/SKILL.md"]),
  }),
});

const HUNT = [R.HUNTABLE, R.PIPELINE_ACTIONABLE];
const HUNT_HIGH = [...HUNT, R.HIGH_REWARD_PREEMPT];
const VARIANT = [...HUNT_HIGH, R.VARIANT_YIELD, R.CAP_SAFE_YIELD];
const PKG_BLOCK = [R.PACKAGE_BLOCKER, R.PACKAGE_READY_BLOCKING];
const SERVICE = [R.QUEUE_SERVICE_YIELD_WORK];

export const QUEUE_KIND_DEFS = Object.freeze({
  "high-reward-lead": q([...HUNT_HIGH, ...SERVICE], ["yield-queue-hunting"]),
  "high-reward-recovery": q(HUNT, ["yield-queue-hunting"]),
  "high-reward-retackle": q(HUNT_HIGH, ["yield-queue-hunting", "package-feedback-retackle"]),
  "zero-click-scout": q(HUNT, ["yield-queue-hunting", "surface-skill-methods"]),
  "memunsafe-radar-refresh": q(HUNT, ["fuzzing-corpus-campaigns", "surface-skill-methods"]),
  "cve-miss-review": q([...HUNT_HIGH, R.CAP_SAFE_YIELD], ["apple-cve-diff"]),
  "chain-upgrade": q([...HUNT_HIGH, ...SERVICE, R.PACKAGE_READY_BLOCKING, R.CHAIN_ADVISORY], ["threat-model-chain-synthesis"]),
  "target-flag-upgrade": q([...HUNT_HIGH, R.PACKAGE_BLOCKER, R.PACKAGE_READY_BLOCKING, R.MODEL_EVAL_CONVERSION_REPAIR, R.PACKAGE_STALE_HOLD_FINALIZER], ["package-feedback-retackle"]),
  "impact-upgrade": q([...HUNT_HIGH, R.PACKAGE_BLOCKER, R.PACKAGE_READY_BLOCKING, R.MODEL_EVAL_CONVERSION_REPAIR, R.PACKAGE_STALE_HOLD_FINALIZER], ["threat-model-chain-synthesis"]),
  "new-surface-scout": q(HUNT_HIGH, ["yield-queue-hunting", "surface-skill-methods"]),
  "combined-vicinity": q([...HUNT, R.PACKAGE_READY_BLOCKING, ...SERVICE], ["threat-model-chain-synthesis"]),
  "chain-lane-cluster": q([...HUNT_HIGH, R.PACKAGE_READY_BLOCKING, R.CHAIN_ADVISORY], ["threat-model-chain-synthesis"]),
  "chain-synthesis": q([...HUNT_HIGH, ...SERVICE], ["threat-model-chain-synthesis"]),
  "conversion-pressure": q([...HUNT_HIGH, R.PACKAGE_READY_BLOCKING, R.CHAIN_ADVISORY], ["variant-analysis"]),
  "stale-stage": q([...HUNT, R.PACKAGE_READY_BLOCKING], ["variant-analysis"]),
  "crash-corpus-audit": q([...HUNT_HIGH, R.CAP_SAFE_YIELD], ["fuzzing-corpus-campaigns"]),
  "finding-audit": q([...HUNT_HIGH, R.CAP_SAFE_YIELD], ["static-and-firmware-leads"]),
  "parser-audit-backlog": q([...HUNT_HIGH, R.CAP_SAFE_YIELD], ["fuzzing-corpus-campaigns"]),
  "variant-map": q([...VARIANT, ...SERVICE], ["apple-cve-diff"]),
  "variant-diff": q([...VARIANT, ...SERVICE], ["apple-cve-diff"]),
  "variant-needs-diff": q(VARIANT, ["apple-cve-diff"]),
  "variant-miss-review": q(VARIANT, ["apple-cve-diff"]),
  "variant-triage": q([...VARIANT, ...SERVICE], ["apple-cve-diff"]),
  "variant-mutation": q(VARIANT, ["variant-analysis"]),
  "variant-transactional-rollback": q([...HUNT, R.VARIANT_YIELD, R.CAP_SAFE_YIELD], ["variant-analysis"]),
  "webkit-pattern-seed": q(HUNT_HIGH, ["public-research-intel"]),
  "webkit-sanitizer-lead": q([...HUNT_HIGH, R.CAP_SAFE_YIELD], ["static-and-firmware-leads"]),
  "static-lead": q([...HUNT_HIGH, R.CAP_SAFE_YIELD, ...SERVICE], ["fuzzing-corpus-campaigns", "static-and-firmware-leads"]),
  "firmware-static-lead": q([...HUNT, R.CAP_SAFE_YIELD, ...SERVICE], ["static-and-firmware-leads"]),
  "gamekit-xpc-path-traversal": q([...HUNT, R.CAP_SAFE_YIELD], ["surface-skill-methods"]),
  "bootrom-pattern-replay": q([...HUNT, ...SERVICE], ["static-and-firmware-leads"]),
  "parser-audit": q([], ["fuzzing-corpus-campaigns"]),
  "research-intel": q([], ["public-research-intel"]),
  "research-cue": q([], ["public-research-intel"]),

  "package-blocker": q([...PKG_BLOCK, R.PACKAGE_REPAIR_YIELD, R.PACKAGE_REPAIR_OR_BLOCKER, R.PACKAGE_STALE_HOLD_FINALIZER, R.HUNTER_PREEMPT_ADMIN_SKIP, R.CAP_SAFE_YIELD]),
  "package-repair": q([...PKG_BLOCK, R.PACKAGE_REPAIR_YIELD, R.PACKAGE_REPAIR_OR_BLOCKER, R.PACKAGE_STALE_HOLD_FINALIZER, R.PACKAGE_LAB_BASE_RESOLVED_FINALIZER, R.HUNTER_PREEMPT_ADMIN_SKIP, R.CAP_SAFE_YIELD, ...SERVICE]),
  "package-upgrade": q([...PKG_BLOCK, R.PACKAGE_REPAIR_YIELD, R.PACKAGE_STALE_HOLD_FINALIZER, R.PACKAGE_LAB_BASE_RESOLVED_FINALIZER, R.HUNTER_PREEMPT_ADMIN_SKIP, R.CAP_SAFE_YIELD, R.MODEL_EVAL_SKIP, ...SERVICE], ["package-feedback-retackle"]),
  "package-quarantine": q([...PKG_BLOCK, R.PACKAGE_STALE_HOLD_FINALIZER]),
  "package-ready": q([R.HUNTER_PREEMPT_ADMIN_SKIP]),
  "chain-component": q(PKG_BLOCK),
  "blocker-unlock": q([R.BLOCKER_UNLOCK_YIELD, R.HUNTER_PREEMPT_ADMIN_SKIP, R.STARVATION_ADMIN, R.CAP_SAFE_YIELD]),
  "capability-opportunity": q([R.HUNTER_PREEMPT_ADMIN_SKIP, R.MODEL_EVAL_SKIP, ...SERVICE]),
  "hardware-synthesis": q([R.HUNTER_PREEMPT_ADMIN_SKIP]),
  "known-wall": q([R.HUNTER_PREEMPT_ADMIN_SKIP]),
  "queue-kind-eval-seed": q([R.HUNTER_PREEMPT_ADMIN_SKIP, R.CAP_SAFE_YIELD]),
  "queue-row-oracle-contract": q([R.HUNTER_PREEMPT_ADMIN_SKIP, R.CAP_SAFE_YIELD]),
  "research-intel-precondition": q([R.HUNTER_PREEMPT_ADMIN_SKIP]),
  "pcc-asset-preflight": q([R.MODEL_EVAL_SKIP]),
  "bonus-multiplier": q(SERVICE),
  "chain-bridge": q([...SERVICE, R.CHAIN_ADVISORY]),
  "chain-admission": q([R.CHAIN_ADVISORY]),
});

const constNameForToken = (token = "") => String(token || "")
  .trim()
  .toUpperCase()
  .replace(/[^A-Z0-9]+/g, "_")
  .replace(/^_+|_+$/g, "");

export const QUEUE_KIND = Object.freeze(Object.fromEntries(
  Object.keys(QUEUE_KIND_DEFS).map((kind) => [constNameForToken(kind), kind]),
));

export const FEEDBACK_ACTION_TYPE = Object.freeze({
  DIFF: "diff",
  HARNESS_BUILD: "harness-build",
  META_EVOLVE: "meta-evolve",
  MUTATION: "mutation",
  PACKAGE: "package",
  SOURCE_REVIEW: "source-review",
  STATIC_AUDIT: "static-audit",
  TARGET_FLAG: "target-flag",
  VERIFY: "verify",
});

export function normalizedQueueKind(kind = "") {
  return String(kind || "").trim().toLowerCase();
}

export function queueKindEquals(kind = "", expected = "") {
  return normalizedQueueKind(kind) === normalizedQueueKind(expected);
}

export function queueKindIn(kind = "", kinds = new Set()) {
  return kinds.has(normalizedQueueKind(kind));
}

export function queueRowIsBlockerUnlock(row = {}) {
  const kind = normalizedQueueKind(row?.kind);
  const status = normalizedQueueKind(row?.status);
  const target = normalizedQueueKind(row?.target || row?.lead_key || row?.lead);
  return kind === QUEUE_KIND.BLOCKER_UNLOCK
    || status === "unlock-task"
    || target.startsWith(`${QUEUE_KIND.BLOCKER_UNLOCK}:`);
}

export function queueKindAutonomousConversionBlocker(kind = "", blockerClass = "") {
  const k = normalizedQueueKind(kind);
  const blocker = normalizedQueueKind(blockerClass);
  return (k === QUEUE_KIND.IMPACT_UPGRADE && blocker === "insufficient-impact")
    || (k === QUEUE_KIND.TARGET_FLAG_UPGRADE && blocker === "target-flag");
}

export function queueKindHasRole(kind = "", role = "") {
  const def = QUEUE_KIND_DEFS[normalizedQueueKind(kind)];
  return Boolean(def && def.roles.includes(role));
}

export function queueKindsWithRole(role = "") {
  return new Set(Object.entries(QUEUE_KIND_DEFS)
    .filter(([, def]) => def.roles.includes(role))
    .map(([kind]) => kind));
}

function discoveryQueueKinds(methodId = "") {
  return Object.entries(QUEUE_KIND_DEFS)
    .filter(([, def]) => def.discovery.includes(methodId))
    .map(([kind]) => kind);
}

export const DISCOVERY_METHODS = Object.freeze(Object.entries(DISCOVERY_METHOD_DEFS).map(([id, def]) => Object.freeze({
  id,
  label: def.label,
  source_files: [...def.source_files],
  queue_kinds: Object.freeze(discoveryQueueKinds(id)),
})));

export const HUNTABLE_QUEUE_KINDS = queueKindsWithRole(R.HUNTABLE);
export const PIPELINE_ACTIONABLE_HUNT_KINDS = queueKindsWithRole(R.PIPELINE_ACTIONABLE);
export const VARIANT_YIELD_KINDS = queueKindsWithRole(R.VARIANT_YIELD);
export const CAP_SAFE_YIELD_KINDS = queueKindsWithRole(R.CAP_SAFE_YIELD);
export const HIGH_REWARD_YIELD_PREEMPT_KINDS = queueKindsWithRole(R.HIGH_REWARD_PREEMPT);
export const PACKAGE_BLOCKER_KINDS = queueKindsWithRole(R.PACKAGE_BLOCKER);
export const PACKAGE_READY_BLOCKING_KINDS = queueKindsWithRole(R.PACKAGE_READY_BLOCKING);
export const PACKAGE_REPAIR_YIELD_KINDS = queueKindsWithRole(R.PACKAGE_REPAIR_YIELD);
export const PACKAGE_REPAIR_OR_BLOCKER_KINDS = queueKindsWithRole(R.PACKAGE_REPAIR_OR_BLOCKER);
export const PACKAGE_STALE_HOLD_FINALIZER_KINDS = queueKindsWithRole(R.PACKAGE_STALE_HOLD_FINALIZER);
export const PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS = queueKindsWithRole(R.PACKAGE_LAB_BASE_RESOLVED_FINALIZER);
export const BLOCKER_UNLOCK_YIELD_KINDS = queueKindsWithRole(R.BLOCKER_UNLOCK_YIELD);
export const HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS = queueKindsWithRole(R.HUNTER_PREEMPT_ADMIN_SKIP);
export const HUNTER_STARVED_YIELD_SKIP_KINDS = HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS;
export const HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS = HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS;
export const HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS = new Set([
  ...HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS,
  "zero-click-scout",
]);
export const HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS = queueKindsWithRole(R.MODEL_EVAL_CONVERSION_REPAIR);
export const PACKAGE_CONVERSION_REPAIR_KINDS = HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS;
export const QUEUE_KIND_MODEL_EVAL_SKIP_KINDS = queueKindsWithRole(R.MODEL_EVAL_SKIP);
export const QUEUE_KIND_MODEL_EVAL_CONVERSION_REPAIR_KINDS = queueKindsWithRole(R.MODEL_EVAL_CONVERSION_REPAIR);
export const QUEUE_STARVATION_ADMIN_KINDS = queueKindsWithRole(R.STARVATION_ADMIN);
export const QUEUE_SERVICE_YIELD_WORK_KINDS = queueKindsWithRole(R.QUEUE_SERVICE_YIELD_WORK);
export const CHAIN_ADVISORY_KINDS = queueKindsWithRole(R.CHAIN_ADVISORY);
export const PATCH_BYPASS_QUEUE_KINDS = Object.freeze(new Set([
  ...VARIANT_YIELD_KINDS,
]));
export const CVE_PATCH_LEARNING_QUEUE_KINDS = Object.freeze(new Set([
  QUEUE_KIND.CVE_MISS_REVIEW,
  QUEUE_KIND.VARIANT_MISS_REVIEW,
  QUEUE_KIND.VARIANT_NEEDS_DIFF,
  QUEUE_KIND.VARIANT_DIFF,
  QUEUE_KIND.VARIANT_TRIAGE,
  QUEUE_KIND.VARIANT_MUTATION,
]));

export const QUEUE_KIND_BY_FEEDBACK_ACTION_TYPE = Object.freeze(new Map([
  [FEEDBACK_ACTION_TYPE.DIFF, QUEUE_KIND.VARIANT_DIFF],
]));

export function queueKindFromFeedbackActionType(actionType = "") {
  return QUEUE_KIND_BY_FEEDBACK_ACTION_TYPE.get(normalizedQueueKind(actionType)) || "";
}

export const QUEUE_SERVICE_NAMESPACE_PREFIXES = Object.freeze([
  Object.freeze({ prefix: "finding-audit:", kind: "finding-audit" }),
  Object.freeze({ prefix: "high-reward-recovery:", kind: "high-reward-recovery" }),
  Object.freeze({ prefix: "conversion-pressure:", kind: "conversion-pressure" }),
  Object.freeze({ prefix: "combined-vicinity:", kind: "combined-vicinity" }),
  Object.freeze({ prefix: "chain-synthesis:", kind: "chain-synthesis" }),
  Object.freeze({ prefix: "chain-bridge:", kind: "chain-bridge" }),
  Object.freeze({ prefix: "bridge-", kind: "chain-bridge" }),
  Object.freeze({ prefix: "chain-upgrade:", kind: "chain-upgrade" }),
  Object.freeze({ prefix: "package-repair:", kind: "package-repair" }),
  Object.freeze({ prefix: "package-upgrade:", kind: "package-upgrade" }),
  Object.freeze({ prefix: "hardware-synthesis:", kind: "hardware-synthesis" }),
  Object.freeze({ prefix: "capability-opportunity:", kind: "capability-opportunity" }),
]);

export function queueKindFromLeadNamespace(lead = "", stage = "") {
  const key = normalizedQueueKind(String(lead || "").replace(/^yield:/, ""));
  const st = normalizedQueueKind(stage);
  for (const row of QUEUE_SERVICE_NAMESPACE_PREFIXES) {
    if (key.startsWith(row.prefix)) return row.kind;
  }
  if (key.startsWith("research-intel-") && /(?:^|-)primitive-conversion$/i.test(key)) return QUEUE_KIND.CONVERSION_PRESSURE;
  if (key.startsWith("fsl_")) return QUEUE_KIND.FIRMWARE_STATIC_LEAD;
  if (key.startsWith("brp_")) return QUEUE_KIND.BOOTROM_PATTERN_REPLAY;
  if (st === QUEUE_KIND.FIRMWARE_STATIC_LEAD) return QUEUE_KIND.FIRMWARE_STATIC_LEAD;
  if (st === QUEUE_KIND.BOOTROM_PATTERN_REPLAY) return QUEUE_KIND.BOOTROM_PATTERN_REPLAY;
  if (key.startsWith("apple-cve-")) {
    if (st === "diffed") return QUEUE_KIND.VARIANT_TRIAGE;
    if (st === "needs-diff") return QUEUE_KIND.VARIANT_DIFF;
  }
  return "";
}

export function queueKindFromLeadPrefixGuess(lead = "") {
  const key = normalizedQueueKind(String(lead || "").replace(/^yield:/, ""));
  if (key.startsWith("research-intel-")) return QUEUE_KIND.HIGH_REWARD_LEAD;
  if (key.startsWith("apple-cve-")) return QUEUE_KIND.VARIANT_MAP;
  return "";
}

export const DIRECT_YIELD_EXECUTE_KINDS = Object.freeze(new Set([
  "apple-cve-variant-diff",
  "apple-cve-variant-triage",
  "apple-cve-variant-mutation",
]));

const c = (roles = []) => Object.freeze({ roles: Object.freeze([...roles]) });

export const CAPABILITY_KIND_ROLES = Object.freeze({
  STRUCTURAL_QUEUE: "structuralQueue",
  ALERT_ADVISORY_WHEN_HUNT_READY: "alertAdvisoryWhenHuntReady",
  ALERT_LOCAL_RUNTIME: "alertLocalRuntime",
  LOCAL_DISABLED_RUNTIME: "localDisabledRuntime",
});

const C = CAPABILITY_KIND_ROLES;

export const CAPABILITY_KIND_DEFS = Object.freeze({
  "provider-cap-budgeting": c([C.STRUCTURAL_QUEUE]),
  "queue-kind-eval-seed": c([C.STRUCTURAL_QUEUE, C.ALERT_ADVISORY_WHEN_HUNT_READY]),
  "queue-row-oracle-contract": c([C.STRUCTURAL_QUEUE]),
  "variant-full-installer-staging": c([C.STRUCTURAL_QUEUE, C.ALERT_LOCAL_RUNTIME]),
  "model-eval-seed": c([C.ALERT_ADVISORY_WHEN_HUNT_READY]),
  "kernel-input-staging": c([C.ALERT_LOCAL_RUNTIME, C.LOCAL_DISABLED_RUNTIME]),
  "tart-base-refresh": c([C.ALERT_LOCAL_RUNTIME, C.LOCAL_DISABLED_RUNTIME]),
  "variant-diff-throughput": c([C.ALERT_LOCAL_RUNTIME, C.LOCAL_DISABLED_RUNTIME]),
  "variant-input-staging": c([C.ALERT_LOCAL_RUNTIME, C.LOCAL_DISABLED_RUNTIME]),
});

export function normalizedCapabilityKind(kind = "") {
  return String(kind || "").trim().toLowerCase();
}

export function capabilityKindsWithRole(role = "") {
  return new Set(Object.entries(CAPABILITY_KIND_DEFS)
    .filter(([, def]) => def.roles.includes(role))
    .map(([kind]) => kind));
}

export const CAPABILITY_QUEUE_STRUCTURAL_KINDS = capabilityKindsWithRole(C.STRUCTURAL_QUEUE);
export const CAPABILITY_ALERT_ADVISORY_WHEN_HUNT_READY = capabilityKindsWithRole(C.ALERT_ADVISORY_WHEN_HUNT_READY);
export const CAPABILITY_ALERT_LOCAL_RUNTIME_KINDS = capabilityKindsWithRole(C.ALERT_LOCAL_RUNTIME);
export const LOCAL_DISABLED_RUNTIME_CAPABILITY_KINDS = capabilityKindsWithRole(C.LOCAL_DISABLED_RUNTIME);

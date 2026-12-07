#!/usr/bin/env node
import assert from "node:assert/strict";
import { actionabilityOrderedYieldRows, huntActionabilityChainAdvisoryScore, huntActionabilityUrgency, huntActionabilityScore, HUNT_URGENCY_SCORES } from "./hunt-actionability.mjs";

// High-reward iOS WebKit variant-diff must reach the actionability-preempt
// queue instead of languishing in the starved queue behind conversion lanes.
{
  const item = {
    kind: "variant-diff",
    skill: "browser-sandbox-chain",
    lead_key: "apple-cve-cve-2026-43715-ios-26-5-2-webkit",
    reward_ceiling_usd: 100000,
    priority: 191,
    why: "Apple CVE still needs variant diff: iOS 26.5.2 WebKit memory safety",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "target-flag-conversion", "high-reward WebKit variant-diff should get target-flag-conversion urgency");
  const score = huntActionabilityScore(item, 1);
  assert.ok(score >= 930, `expected score >= 930, got ${score}`);
}

// High-reward firmware-static-lead with key material must also preempt.
{
  const item = {
    kind: "firmware-static-lead",
    lead_key: "fsl_ios_23E246_35e22ea6f459_encrypted-pkcs-12-key-material-in-ios-23e246-firmware",
    reward_ceiling_usd: 250000,
    priority: 95,
    why: "Concrete firmware-derived lead: encrypted-key-material in iOS 23E246 firmware",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "target-flag-conversion", "$250K encrypted-key firmware lead should get target-flag-conversion urgency");
  const score = huntActionabilityScore(item, 1);
  assert.ok(score >= 930, `expected score >= 930, got ${score}`);
}

// $50K WebKit variant-diff now reaches the actionability-preempt queue too.
{
  const item = {
    kind: "variant-diff",
    skill: "browser-sandbox-chain",
    lead_key: "apple-cve-cve-2026-43663-ios-26-5-2-webkit",
    reward_ceiling_usd: 50000,
    priority: 180,
    why: "Apple CVE still needs variant diff: iOS 26.5.2 WebKit",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "target-flag-conversion", "$50K WebKit variant-diff should get target-flag-conversion urgency");
  const score = huntActionabilityScore(item, 1);
  assert.ok(score >= 930, `expected score >= 930, got ${score}`);
}

// Low-reward variant-diff keeps its existing classification.
{
  const item = {
    kind: "variant-diff",
    skill: "browser-sandbox-chain",
    reward_ceiling_usd: 25000,
    priority: 120,
    why: "WebKit variant diff low confidence",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "high ceiling, producer-gated", "low-reward variant-diff stays producer-gated");
}

// $100K firmware-static-lead gets boundary-conversion but not the $250K tier.
{
  const item = {
    kind: "firmware-static-lead",
    lead_key: "fsl_ios_23E246_xxxx_encrypted-pkcs-12-key-material",
    reward_ceiling_usd: 100000,
    priority: 95,
    why: "Concrete firmware-derived lead: encrypted-key-material",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "boundary-conversion", "$100K encrypted-key firmware lead gets boundary-conversion urgency");
}

// M2 regression 2026-08-27: the BlastDoor reachable-parser row used a
// structured high-reward lead key, but "plist_archive" tripped the generic
// archive/disk producer rule and fell behind lower-EV firmware static rows.
{
  const blastdoor = {
    kind: "high-reward-lead",
    lead_key: "reachable-parser:blastdoor__imessage_0-click_-nskeyedunarchiver_object_graph-plist_archive",
    stage: "reachable-parser-hot-target",
    skill: "type-confusion-deserialize",
    reward_ceiling_usd: 500000,
    expected_value: 105000,
    priority: 195,
    raw_queue_rank: 4,
    status: "open",
    required_artifact: "bounded reachable-parser conversion artifact with stock Apple victim evidence",
    reject_if: "same-process harness/self-corruption proof",
  };
  const firmware = {
    kind: "firmware-static-lead",
    lead_key: "fsl_macos_25G72_51454635885c_firmware-static-lead-in-macos-25g72",
    reward_ceiling_usd: 100000,
    expected_value: 0,
    priority: 95,
    raw_queue_rank: 234,
    why: "Concrete firmware-derived lead: key material in iBoot/SPTM/TXM",
  };
  assert.equal(huntActionabilityUrgency(blastdoor), "boundary-conversion");
  assert.ok(
    huntActionabilityScore(blastdoor, blastdoor.raw_queue_rank) > huntActionabilityScore(firmware, firmware.raw_queue_rank),
    "high-EV reachable parser must not be demoted below lower-EV firmware static work",
  );
  assert.equal(actionabilityOrderedYieldRows([firmware, blastdoor])[0].lead_key, blastdoor.lead_key);
}

// Opposite edge: non-parser archive/external-volume rows still require producer work first.
{
  const item = {
    kind: "high-reward-lead",
    lead_key: "archive-utility-disk-image-parser",
    reward_ceiling_usd: 100000,
    priority: 95,
    why: "AppleArchive disk image mounted from external removable volume",
  };
  assert.equal(huntActionabilityUrgency(item), "producer-gated", "generic archive/disk leads stay producer-gated");
}

// APPLEWORM static-lead rows are runnable boundary-conversion work, but not proof.
{
  const item = {
    kind: "static-lead",
    lead_key: "static-lead:function-16f4e:abc123",
    reward_ceiling_usd: 100000,
    priority: 92,
    required_artifact: "distinct Apple victim crash/log/readback",
    reject_if: "static lead treated as proof; same-process harness constructs fake context",
    conversion_contract: {
      pattern_kind: "trusted-length-index",
      trusted_field: "sink_arg_2:trunc:%10",
      consumer: "QuickLookThumbnailsAgent consuming attacker-supplied image",
    },
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "boundary-conversion", "static leads must route to boundary conversion");
  assert.ok(huntActionabilityScore(item, 1) >= 880, `expected score >= 880, got ${huntActionabilityScore(item, 1)}`);
}

// A non-WebKit memory-safety variant needs a real victim boundary artifact,
// not a sandbox/TCC protected-data differential.
{
  const item = {
    kind: "variant-diff",
    skill: "apple-verify-memsafety",
    reward_ceiling_usd: 100000,
    priority: 150,
    why: "CoreText variant diff",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "boundary-conversion", "non-browser memory-safety variant-diff gets boundary-conversion");
}

// Opposite edge: a structured TCC row must retain protected-data routing.
{
  const item = {
    kind: "impact-upgrade",
    skill: "sandbox-tcc-bypass",
    reward_ceiling_usd: 100000,
    priority: 150,
    why: "TCC denied baseline needs protected bytes from a privileged consumer",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "protected-data-conversion", "real TCC row keeps protected-data-conversion");
}

// Mapping is a prerequisite stage. Advisory impact prose must not route an
// unmapped CVE into a runtime protected-data experiment before the concrete
// Apple carrier has been identified.
{
  const item = {
    kind: "variant-map",
    lead_key: "apple-cve-cve-2025-43321-macos-26-appkit",
    reward_ceiling_usd: 100000,
    priority: 70,
    why: "AppKit privacy bypass may access protected user data",
    required_artifact: "needs-diff evidence names a concrete target image/binary/framework/kext/staged cache path",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "component-mapping", "variant-map must map the Apple carrier before protected-data conversion");
}

// Research-intel preconditions are not executable conversion work yet. High
// reward and privacy prose must not let them outrank concrete victim leads.
{
  const precondition = {
    kind: "research-intel-precondition",
    status: "precondition-missing",
    lead_key: "research-intel-findmy-offline-finding-privacy-state",
    reward_ceiling_usd: 1000000,
    expected_value: 250000,
    priority: 300,
    why: "privacy TCC protected-data cue gated until a runtime precondition exists",
    required_artifact: "Apple CVE diff cache, promoted artifact, or component build-diff evidence",
  };
  const concreteLead = {
    kind: "high-reward-lead",
    lead_key: "reachable-parser:quicklook_thumbnails-applejpeg-jpeg_jfif",
    reward_ceiling_usd: 100000,
    expected_value: 50000,
    priority: 90,
    why: "QuickLook thumbnail file-read FDA protected-data parser with concrete victim",
  };

  assert.equal(huntActionabilityUrgency(precondition), "candidate-derivation", "research-intel precondition should not route to protected-data conversion");
  const ordered = actionabilityOrderedYieldRows([precondition, concreteLead]);
  assert.equal(ordered[0].lead_key, concreteLead.lead_key, "concrete near-term victim lead should outrank unresolved research precondition");
}

// Deferred chain rows may stay visible for context, but advisory confirmation
// fields must not make them look more actionable than runnable conversion work.
for (const status of ["blocked", "hold", "triage-ready", "review-ready", "gated-review", "gated", "submit-ready", "submission-ready", "not-ready", "precondition-missing", "external-admission-blocked"]) {
  const deferred = {
    kind: "chain-upgrade",
    lead_key: `deferred-chain-${status}`,
    priority: 500,
    reward_ceiling_usd: 2000000,
    status,
    chain_probability: 0.67,
    confirmation_debt: 5,
  };
  const noDebt = { ...deferred, confirmation_debt: 0 };
  const runnable = {
    kind: "target-flag-upgrade",
    lead_key: "runnable-target-flag-row",
    priority: 130,
    reward_ceiling_usd: 100000,
    required_artifact: "Target Flag capture",
  };
  assert.equal(
    huntActionabilityChainAdvisoryScore(deferred),
    huntActionabilityChainAdvisoryScore(noDebt),
    `confirmation debt must not boost deferred ${status} chain rows`,
  );
  assert.equal(
    actionabilityOrderedYieldRows([deferred, runnable])[0].lead_key,
    runnable.lead_key,
    `deferred ${status} chain row must not outrank runnable conversion work`,
  );
}

for (const statusSubstatus of ["hold", "triage-ready", "review-ready", "gated-review", "gated", "submit-ready", "submission-ready", "not-ready", "precondition-missing", "external-admission-blocked", "duplicate-submitted", "follow-up-evidence", "quarantined", "routed-lane-cluster"]) {
  const deferred = {
    kind: "chain-upgrade",
    lead_key: `deferred-chain-substatus-${statusSubstatus}`,
    priority: 500,
    reward_ceiling_usd: 2000000,
    status: "open",
    status_substatus: statusSubstatus,
    chain_probability: 0.67,
    confirmation_debt: 5,
  };
  const noDebt = { ...deferred, confirmation_debt: 0 };
  const runnable = {
    kind: "target-flag-upgrade",
    lead_key: "runnable-target-flag-row-substatus",
    priority: 130,
    reward_ceiling_usd: 100000,
    required_artifact: "Target Flag capture",
  };
  assert.equal(
    huntActionabilityChainAdvisoryScore(deferred),
    huntActionabilityChainAdvisoryScore(noDebt),
    `confirmation debt must not boost deferred ${statusSubstatus} chain substatus rows`,
  );
  assert.equal(
    actionabilityOrderedYieldRows([deferred, runnable])[0].lead_key,
    runnable.lead_key,
    `deferred ${statusSubstatus} chain substatus row must not outrank runnable conversion work`,
  );
}

{
  const activeRepair = {
    kind: "target-flag-upgrade",
    lead_key: "active-gated-review-target-flag-repair",
    status: "gated-review",
    owner: "autonomous",
    blocker_class: "target-flag",
    priority: 130,
    reward_ceiling_usd: 100000,
    required_artifact: "Target Flag capture",
  };
  const closedReview = {
    kind: "chain-upgrade",
    lead_key: "closed-review-chain",
    status: "gated-review",
    priority: 500,
    reward_ceiling_usd: 2000000,
    chain_probability: 0.67,
    confirmation_debt: 5,
  };
  assert.equal(
    actionabilityOrderedYieldRows([closedReview, activeRepair])[0].lead_key,
    activeRepair.lead_key,
    "autonomous conversion repairs must stay above closed review-state chain advisories",
  );
}

// The fallback hardware classifier must not match "ble" inside ordinary words
// such as "runnable"; otherwise neutral rows get misrouted as BLE work.
{
  const item = {
    kind: "high-reward-lead",
    lead_key: "runnable-neutral-parser-row",
    priority: 100,
    reward_ceiling_usd: 100000,
    next_command: "yield-plan harness -target neutral-parser",
  };
  assert.notEqual(huntActionabilityUrgency(item), "hardware-synthesis", "neutral runnable rows must not be classified as BLE hardware work");
}

// Contextual zero-click scouts are useful bounded planning work, but they do
// not yet have the victim/field/oracle needed to preempt concrete conversion.
{
  const scout = {
    kind: "zero-click-scout",
    status: "contextual-scout",
    lead_key: "zero-click-scout:researchintelwebkitgpuprocessipcsandboxhop",
    reward_ceiling_usd: 1000000,
    expected_value: 250000,
    priority: 300,
    why: "plain-LLM contextual scout for messages-blastdoor before concrete victim and field",
  };
  const concreteLead = {
    kind: "impact-upgrade",
    skill: "sandbox-tcc-bypass",
    lead_key: "research-intel-obts-v9-macos-exploit-mixtape-root-tcc-sip",
    reward_ceiling_usd: 100000,
    expected_value: 10000,
    priority: 90,
    why: "TCC Target Flag or TCC.db mutation from a stock Apple victim",
  };

  assert.equal(huntActionabilityUrgency(scout), "candidate-derivation", "contextual scout keeps candidate-derivation urgency");
  assert.ok(huntActionabilityScore(scout, 4) < 850, "contextual scout must not enter the actionability preempt tier by reward ceiling alone");
  const ordered = actionabilityOrderedYieldRows([scout, concreteLead]);
  assert.equal(ordered[0].lead_key, concreteLead.lead_key, "concrete conversion row should outrank contextual LLM scout");
}

// $1M chain-lane-cluster must reach the actionability-preempt queue instead of
// being buried under WebKit variant-diff rows.
{
  const item = {
    kind: "chain-lane-cluster",
    lead_key: "chain-lane-cluster:browser-chain-lane",
    reward_ceiling_usd: 1000000,
    priority: 178,
    why: "Browser chain lane cluster synthesis",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "target-flag-conversion", "$1M chain-lane-cluster should get target-flag-conversion urgency");
  const score = huntActionabilityScore(item, 1);
  assert.ok(score >= 1000, `expected score >= 1000, got ${score}`);
}

// $2M chain-upgrade must also preempt.
{
  const item = {
    kind: "chain-upgrade",
    lead_key: "chain-upgrade:browser-chain-stock-safari-reachability",
    reward_ceiling_usd: 2000000,
    priority: 105,
    why: "Safari reachability chain upgrade",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "target-flag-conversion", "$2M chain-upgrade should get target-flag-conversion urgency");
  const score = huntActionabilityScore(item, 1);
  assert.ok(score >= 1000, `expected score >= 1000, got ${score}`);
}

// Low-reward chain lanes stay in the preempt queue but at protected-data tier.
{
  const item = {
    kind: "chain-upgrade",
    lead_key: "chain-upgrade:local-vre-stock-target-availability",
    reward_ceiling_usd: 100000,
    priority: 70,
    why: "Low-confidence chain upgrade",
  };
  const urgency = huntActionabilityUrgency(item);
  assert.equal(urgency, "protected-data-conversion", "$100K chain-upgrade gets protected-data-conversion");
}

// Clean audit spot-checks are maintenance. They must not preempt fresh high-ceiling
// Target Flag / memory-safety conversion rows.
{
  const cleanSpotcheck = {
    kind: "finding-audit",
    lead_key: "finding-audit:crash-corpus-spotcheck",
    reward_ceiling_usd: 0,
    priority: 75,
    status: "clean-spotcheck",
    oracle_contract: {
      kind: "llm-steered-deterministic-crash-audit-spotcheck",
    },
  };
  const freshHighPayout = {
    kind: "chain-upgrade",
    lead_key: "chain-upgrade:fresh-target-flag-conversion",
    reward_ceiling_usd: 1000000,
    priority: 120,
    required_artifact: "Target Flag capture from a distinct Apple victim",
  };
  const unresolvedAudit = {
    kind: "finding-audit",
    lead_key: "finding-audit:crash-corpus-reaudit",
    reward_ceiling_usd: 0,
    priority: 120,
    status: "crash-corpus-reaudit",
    oracle_contract: {
      kind: "llm-steered-deterministic-crash-audit",
    },
  };

  assert.equal(huntActionabilityUrgency(cleanSpotcheck), "package-hygiene", "clean audit spot-check should be maintenance urgency");
  assert.equal(huntActionabilityUrgency(unresolvedAudit), "deterministic-audit", "unresolved audit work remains deterministic-audit");
  const ordered = actionabilityOrderedYieldRows([cleanSpotcheck, freshHighPayout]);
  assert.equal(ordered[0].lead_key, freshHighPayout.lead_key, "fresh high-payout conversion row should outrank clean audit maintenance");
}

// Blocker-unlock rows are runnable repair tasks, but they should not outrank a
// fresh Target Flag/high-payout conversion row in actionability ordering.
{
  const unlock = {
    kind: "blocker-unlock",
    lead_key: "blocker-unlock:producer-materialization",
    reward_ceiling_usd: 1000000,
    priority: 380,
    blocker_class: "producer-materialization",
    missing_artifact: "build-matched producer/consumer trigger command",
    unlock_condition: "materialize a concrete producer before retrying related rows",
    next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:producer-materialization",
  };
  const freshHighPayout = {
    kind: "chain-upgrade",
    lead_key: "chain-upgrade:fresh-target-flag-conversion",
    reward_ceiling_usd: 1000000,
    priority: 120,
    required_artifact: "Target Flag capture from a distinct Apple victim",
  };
  const score = huntActionabilityScore(unlock, 1);
  // Blocker-unlock rows are intentionally treated as package-hygiene maintenance
  // (not high-urgency hunts) so they cannot float above real conversion work.
  // The important invariant is ordering below a fresh high-payout conversion row.
  assert.ok(score > 0, `expected unlock row to have a positive actionability score, got ${score}`);
  const ordered = actionabilityOrderedYieldRows([unlock, freshHighPayout]);
  assert.equal(ordered[0].lead_key, freshHighPayout.lead_key, "fresh high-payout conversion row should outrank blocker-unlock maintenance");
}

// Device-served kernel OOB reads with userspace exfil must never be downgraded.
{
  const billboardLead = {
    kind: "research-intel",
    skill: "device-served-parser",
    lead_key: "usb-billboard-altmode-oob-read",
    priority: 50,
    reward_ceiling_usd: 50000,
    conversion_contract: {
      pattern_kind: "count-vs-blength",
      consumer: "ioreg:UsbBillboardSupportedModes",
    },
    why: "AppleUSBHostBillboardDevice alt-mode array read OOB, leaked via IORegistry",
  };
  const legacyProseLead = {
    kind: "research-intel",
    skill: "device-served-parser",
    lead_key: "usb-dext-kernel-info-leak",
    priority: 40,
    reward_ceiling_usd: 50000,
    required_artifact: "ioreg readback of leaked kernel heap bytes",
    why: "device-served kernel oob read reaches userspace via ioreg",
  };
  assert.equal(huntActionabilityUrgency(billboardLead), "near-term conversion", "device-served kernel info-leak with structured fields must be P0/P1");
  assert.equal(huntActionabilityUrgency(legacyProseLead), "near-term conversion", "device-served kernel info-leak prose row must still be P0/P1");
  assert.ok(huntActionabilityScore(billboardLead, 1) >= 1000, `expected score >= 1000, got ${huntActionabilityScore(billboardLead, 1)}`);
}

// Producer-typed non-diagnostic cstring variant rows (UUID literal) must not win focus
// on inherited ceiling; the same row with status open keeps its score.
{
  const base = {
    kind: "variant-diff",
    lead_key: "ipsw-cross-version-diff:macos:string-guard-libsandbox-1-dylib-6b1d2775",
    skill: "sandbox-mount-trashes",
    priority: 36,
    reward_ceiling_usd: 500000,
  };
  const low = { ...base, status: "low-signal-literal" };
  const open = { ...base, status: "open" };
  const conversion = { kind: "variant-triage", lead_key: "apple-cve-x", priority: 120, reward_ceiling_usd: 100000, status: "needs-reach" };
  assert.ok(huntActionabilityScore(low, 26) <= huntActionabilityScore(open, 26) - 600, "low-signal-literal must carry the cooldown-tier penalty");
  const ordered = actionabilityOrderedYieldRows([low, conversion]);
  assert.equal(ordered[0].lead_key, "apple-cve-x", "real conversion row must outrank a non-diagnostic literal row");
}

// DECISION 2026-10-22 (structured-signals inversion, not an invariant worth keeping): the realized Apple
// verdict ledger (32 dispositions) holds 0 accepted / 2 rejected Target Flag submissions (both fabricated
// loopback captures), while protected-data-conversion and boundary-conversion classes hold the realized
// A/B/C/D wins. "target-flag-conversion" (930) used to outrank both (900/880), so a FRESH/unconfirmed lead
// that merely mentioned "target flag" anywhere in its text out-steered leads with denied-baseline or
// boundary-reach evidence already in hand. The fix is narrow: only genuinely flag-SPECIFIC fresh-capture
// signals move; the high-ceiling preempt routing for WebKit/firmware/chain rows (which reuses the
// "target-flag-conversion" label as a generic top-tier band, unrelated to Target Flags) is untouched, and
// so is kind=target-flag-upgrade (an ALREADY-REPRODUCED primitive that only needs the flag captured to
// finish packaging -- near-landing work, not a fresh speculative lead).
assert.ok(
  HUNT_URGENCY_SCORES["target-flag-fresh-capture"] < HUNT_URGENCY_SCORES["boundary-conversion"],
  "a fresh/unconfirmed Target-Flag-mention lead must rank below boundary-conversion",
);
assert.ok(
  HUNT_URGENCY_SCORES["target-flag-fresh-capture"] < HUNT_URGENCY_SCORES["protected-data-conversion"],
  "a fresh/unconfirmed Target-Flag-mention lead must rank below protected-data-conversion",
);
assert.ok(HUNT_URGENCY_SCORES["target-flag-fresh-capture"] > 0, "it must still be a positive, huntable urgency, never an avoidance");

{
  // A STATIC_LEAD whose required_artifact merely NAMES a Target Flag, with no reproduced primitive behind
  // it yet, is the fresh-capture case.
  const staticLeadFlagMention = {
    kind: "static-lead",
    lead_key: "static-lead-flag-mention",
    reward_ceiling_usd: 100000,
    priority: 50,
    required_artifact: "Target Flag capture (commpage-user register) once the primitive reaches the victim",
  };
  assert.equal(huntActionabilityUrgency(staticLeadFlagMention), "target-flag-fresh-capture", "a fresh static-lead that only names a Target Flag must not get the top-tier label");

  // A generic high-reward-lead whose evidence prose mentions FLAG_CAPTURED/FLAG_NOT_CAPTURED boilerplate
  // (every submission mentions this per GATE 0b) must not be bumped to the top tier by that mention alone.
  const genericFlagMention = {
    kind: "high-reward-lead",
    lead_key: "generic-flag-mention",
    reward_ceiling_usd: 100000,
    priority: 50,
    required_artifact: "FLAG_NOT_CAPTURED=hard_wall with primitive, target, failed step, alternate shaping, root cause, or FLAG_CAPTURED evidence",
  };
  assert.equal(huntActionabilityUrgency(genericFlagMention), "target-flag-fresh-capture", "a required_artifact mentioning flag_captured/flag_not_captured boilerplate must not alone reach the top tier");

  const skillOnlyMention = {
    kind: "high-reward-lead",
    lead_key: "skill-only-mention",
    reward_ceiling_usd: 100000,
    priority: 50,
    skill: "apple-target-flags",
  };
  assert.equal(huntActionabilityUrgency(skillOnlyMention), "target-flag-fresh-capture", "skill=apple-target-flags alone (no target-flag-upgrade kind) must not alone reach the top tier");

  // A matched protected-data-conversion row (same ceiling/priority) must now outrank all three.
  const protectedData = {
    kind: "high-reward-lead",
    lead_key: "matched-protected-data",
    reward_ceiling_usd: 100000,
    priority: 50,
    required_artifact: "denied baseline plus protected-data readback",
  };
  assert.equal(huntActionabilityUrgency(protectedData), "protected-data-conversion");
  for (const fresh of [staticLeadFlagMention, genericFlagMention, skillOnlyMention]) {
    assert.ok(
      huntActionabilityScore(protectedData, 1) > huntActionabilityScore(fresh, 1),
      `protected-data-conversion must outscore fresh Target-Flag mention row ${fresh.lead_key}`,
    );
  }

  // kind=target-flag-upgrade is UNCHANGED: still the top-tier label, still outranks protected-data-conversion
  // at matched ceiling/priority -- this is near-landing work (primitive already reproduced), not speculative.
  const flagUpgrade = {
    kind: "target-flag-upgrade",
    lead_key: "matched-flag-upgrade",
    reward_ceiling_usd: 100000,
    priority: 50,
    skill: "apple-target-flags",
    required_artifact: "Target Flag capture, or FLAG_NOT_CAPTURED=hard_wall with primitive, target, failed step, alternate shaping, root cause",
  };
  assert.equal(huntActionabilityUrgency(flagUpgrade), "target-flag-conversion", "target-flag-upgrade kind must keep its top-tier label");
  assert.ok(
    huntActionabilityScore(flagUpgrade, 1) > huntActionabilityScore(protectedData, 1),
    "target-flag-upgrade (already-reproduced, near-landing) must still outrank protected-data-conversion",
  );
}

console.log("ok");

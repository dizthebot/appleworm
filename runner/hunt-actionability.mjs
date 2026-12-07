import { CHAIN_ADVISORY_KINDS, QUEUE_KIND } from "./queue-kinds.mjs";

// Keep tactical recommendations and the hunter's lease gate on the same
// workspace hold decision. Queue status alone can remain open after a local
// pre-target hold has cooled the lead.
export function leadManifestBlocksLease(manifest = null) {
  const status = String(manifest?.status || "").trim().toLowerCase();
  if (status === "cooled-no-progress") return true;
  const noProgressHolds = Number(manifest?.consecutive_no_progress_holds || 0);
  if (noProgressHolds >= 2 && String(manifest?.last_outcome || "").trim().toLowerCase() === "hold") return true;
  if (String(manifest?.last_outcome || "").toLowerCase() !== "hold") return false;
  const recent = Array.isArray(manifest?.recent) ? manifest.recent : [];
  const text = [
    manifest.last_note,
    manifest.next_mutation,
    ...recent.slice(-5).flatMap((row) => [row?.outcome, row?.note]),
  ].filter(Boolean).join("\n").toLowerCase();
  if (!/\btarget_trigger_sent\s*=\s*0\b/.test(text)) return false;
  return /(exact[- ]build|wrong build|build differs|runtime host|stale promoted|historical base|base(?:s)? absent|lab inventory|control build[^;\n]*absent|base resource delta|resource[- ]state delta|typed aqua verification|aqua_verified\s*=\s*false|gui(?:[- ]session)?(?:[- ]| )unverified|source-only|gate[- ]?0 absent|not verified|unproven|disasm anchor|leaf\/field|no exact leaf|no leaf\/field|trusted field|field\/offset|review[- ](?:lane[- ])?packet|progress[- ]marker|source\/build|replay on exact build)/.test(text);
}

export const HUNT_URGENCY_SCORES = {
  "near-term conversion": 1000,
  "deterministic-audit": 975,
  "target-flag-conversion": 930,
  "protected-data-conversion": 900,
  "boundary-conversion": 880,
  "leaf-attribution": 820,
  "component-mapping": 800,
  // target-flag-fresh-capture: a lead whose ONLY flag signal is a fresh/speculative mention (a
  // static-lead's required_artifact naming a Target Flag, or the generic FLAG_CAPTURED/FLAG_NOT_CAPTURED
  // boilerplate every submission carries per GATE 0b) with no reproduced primitive behind it yet. Realized
  // Apple ledger (32 dispositions, 2026-10-22): Target Flag submissions are 0 accepted / 2 rejected (both
  // fabricated loopback captures), while protected-data-conversion and boundary-conversion hold the
  // realized wins, so this band sits BELOW both -- below leaf-attribution too, since attribution is at
  // least a step closer to a bound artifact than a bare flag mention. It stays positive and ABOVE
  // candidate-derivation/hunt: a fresh flag-adjacent lead is still huntable, never avoided. This is
  // DISTINCT from "target-flag-conversion" (kept at 930), which stays the label for (a) kind
  // target-flag-upgrade -- an ALREADY-REPRODUCED primitive that only needs the flag captured to finish
  // packaging, near-landing work -- and (b) the high-ceiling WebKit/firmware/chain-lane routing below,
  // which reuses that name as a generic top-tier preempt band unrelated to Target Flags.
  "target-flag-fresh-capture": 790,
  "candidate-derivation": 780,
  hunt: 760,
  "safe-upgrade": 620,
  "high ceiling, producer-gated": 560,
  "producer-gated": 500,
  "session-gated": 360,
  "hardware-synthesis": 280,
  "package-hygiene": 240,
};

const CHAIN_ADVISORY_NO_PROGRESS_STATUSES = new Set([
  "blocked",
  "hold",
  "triage-ready",
  "gated-review",
  "submit-ready",
  "not-ready",
  "external-admission-blocked",
  "routed-no-progress",
  "routed-lane-cluster",
  "cooled-no-progress",
  "cooldown",
  "precondition-missing",
  "prerequisite-gated",
  "verification-lab-blocked",
  "producer-materialization-required",
  "build-frozen-wall",
  "sent",
  "suppressed",
  "duplicate-sent",
  "duplicate-submitted",
  "duplicate-suppressed",
  "follow-up",
  "followup",
  "follow-up-evidence",
  "addendum",
  "addendum-ready",
  "quarantine",
  "quarantined",
]);

function normalizedActionabilityStatus(status = "") {
  return String(status || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
}

function canonicalActionabilityStatus(status = "") {
  const s = normalizedActionabilityStatus(status);
  switch (s) {
    case "submit":
    case "submit-ready":
    case "submission-ready":
    case "ready-to-submit":
    case "submit-ready-followup":
    case "submit-ready-follow-up":
    case "followup-ready":
    case "follow-up-ready":
      return "submit-ready";
    case "review-ready":
      return "triage-ready";
    case "gated":
      return "gated-review";
    case "submitted":
    case "apple-submitted":
      return "sent";
    case "duplicate-submitted":
      return "duplicate-sent";
    case "followup":
    case "follow-up":
      return "follow-up-evidence";
    case "addendum":
      return "addendum-ready";
    case "quarantine":
      return "quarantined";
    default:
      return s;
  }
}

export function finiteActionabilityNumber(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export function huntActionabilityHaystack(item = {}) {
  return [
    item.kind,
    item.lead_key,
    item.target,
    item.lead,
    item.surface,
    item.vicinity,
    item.skill,
    item.next,
    item.next_command,
    item.why,
    item.required_artifact,
    item.reject_if,
    item.failure_class,
    item.failure_subtype,
    item.next_action,
    item.status,
    item.status_substatus,
    item.blocker_class,
    item.missing_artifact,
    item.unlock_condition,
    item.last_failed_step,
    item.next_unblock_command,
    item.oracle_contract?.kind,
    item.oracle_contract?.target,
    item.oracle_contract?.required_artifact,
    item.oracle_contract?.reject_if,
    item.oracle_contract?.oracle,
    item.oracle_contract?.metric,
    item.conversion_contract?.changed_leaf,
    item.conversion_contract?.pattern_kind,
    item.conversion_contract?.trusted_field,
    item.conversion_contract?.variant_scope,
    item.conversion_contract?.consumer,
    item.conversion_contract?.input_shape,
    item.conversion_contract?.trigger_command,
    item.conversion_contract?.observer,
    item.conversion_contract?.reject_if,
  ].filter(Boolean).join(" ").toLowerCase();
}

export function isDeviceServedKernelInfoLeak(item = {}, hay = "") {
  // Structured signal first (no substring matching for the gate itself).
  const skill = String(item.skill || "").toLowerCase();
  const pattern = String(item.conversion_contract?.pattern_kind || "").toLowerCase();
  const consumer = String(item.conversion_contract?.consumer || "").toLowerCase();
  const tags = Array.isArray(item.tags) ? item.tags.map((t) => String(t).toLowerCase()) : [];
  if (skill === "device-served-parser" || tags.includes("device-served-parser")) {
    if (
      /count-vs-(blength|wtotallength|length)|array-count|billboard|device-served-kernel-info-leak/.test(pattern) ||
      tags.includes("device-served-kernel-info-leak") ||
      tags.includes("count-vs-blength") ||
      /ioreg|usbbillboardsupportedmodes|kernel heap leak/.test(consumer)
    ) {
      return true;
    }
  }
  // Fallback for legacy rows that only carry prose.
  if (
    /device.served|dext|usb.*host|billboard/.test(hay) &&
    /kernel|kaslr|info.leak|oob read|out.of.bounds read|memory disclosure/.test(hay) &&
    /ioreg|registry|userspace|exfil|leaked.*bytes/.test(hay)
  ) {
    return true;
  }
  return false;
}

export function huntActionabilityUrgency(item = {}) {
  const hay = huntActionabilityHaystack(item);
  const kind = String(item.kind || "").toLowerCase();
  const leadKey = String(item.lead_key || "").toLowerCase();
  const skill = String(item.skill || "").toLowerCase();
  const stage = String(item.stage || "").trim().toLowerCase();
  const next = String(item.next || item.next_command || "").toLowerCase();
  const flagArtifact = [item.required_artifact, item.reject_if].filter(Boolean).join(" ").toLowerCase();
  const oracleKind = String(item.oracle_contract?.kind || "").toLowerCase();
  const status = canonicalActionabilityStatus(item.status);
  const substatus = canonicalActionabilityStatus(item.status_substatus);
  const ceiling = finiteActionabilityNumber(item.reward_ceiling_usd, 0);

  // Device-served kernel OOB reads that reach unprivileged userspace are
  // submission-tier KASLR-defeat primitives. Treat them as P0/P1 regardless
  // of sweep-narrative labels like "residual" or "info-leak-w/o-chain".
  if (isDeviceServedKernelInfoLeak(item, hay)) return "near-term conversion";
  // (b) Finishing-lane rows (Go yieldNextFromFinishingLane) are reached-primitive drains; keep them
  // near the top so this re-sort can't bury them below breadth. A finish-me row that names its distinct
  // victim rides the device-served-leak tier; one without still rides boundary-conversion.
  if (item.finish_me) return String(item.finish_victim || "").trim() ? "near-term conversion" : "boundary-conversion";

  // Blocker-unlock rows are queue-maintenance service actions, not hunts.
  // Give them the same urgency as package-hygiene so they cannot float above
  // real high-reward leads purely because their priority field is high.
  if (kind === QUEUE_KIND.BLOCKER_UNLOCK) return "package-hygiene";

  // Contextual scouts produce a bounded candidate packet; they do not yet
  // possess the primitive, victim, or denied baseline required for runtime
  // conversion. Keep the typed queue stage ahead of privacy/TCC prose so a
  // research cue cannot be presented as an executable protected-data test.
  if (kind === QUEUE_KIND.ZERO_CLICK_SCOUT) return "candidate-derivation";

  // Variant-map rows have not identified the concrete Apple carrier yet.
  // Advisory prose such as "privacy" or "protected user data" describes the
  // eventual impact, not the current executable stage. Keep mapping ahead of
  // generic surface/impact keyword routing so hunters cannot start a runtime
  // conversion experiment without a binary, framework, daemon, or kext.
  if (kind === QUEUE_KIND.VARIANT_MAP) return "component-mapping";
  if (kind === QUEUE_KIND.VARIANT_MUTATION) return "near-term conversion";
  if (kind === QUEUE_KIND.VARIANT_TRIAGE) return "boundary-conversion";

  // Public-intel precondition rows are setup work until a concrete runtime
  // artifact exists. Let typed precondition state win over privacy/TCC/GPU
  // impact prose so the status digest does not present blocked research cues
  // as runnable conversion hunts.
  if (kind === QUEUE_KIND.RESEARCH_INTEL_PRECONDITION || status === "precondition-missing" || substatus === "precondition-missing") return "candidate-derivation";
  if (status === "external-admission-blocked" || substatus === "external-admission-blocked") return "producer-gated";
  if (status === "routed-lane-cluster" || substatus === "routed-lane-cluster") return "package-hygiene";

  // A typed cache-readiness blocker is producer work, even when the advisory
  // itself is TCC/privacy or WebKit.  Letting component keywords win here
  // misroutes a pre-diff row into a denied-baseline/runtime tactic that cannot
  // satisfy its own required artifact.
  if (status === "missing-version-cache" || substatus === "missing-version-cache") return "producer-gated";

  // Reachable-parser hot targets already carry a bounded artifact contract for
  // a stock Apple consumer. Generic payload words such as "archive" must not
  // demote them into disk/external-volume producer work.
  if (kind === QUEUE_KIND.HIGH_REWARD_LEAD && (leadKey.startsWith("reachable-parser:") || stage === "reachable-parser-hot-target")) {
    return "boundary-conversion";
  }

  // A variant that explicitly says its changed leaf is still unknown cannot
  // truthfully enter conversion.  Deriving the binary:function and trusted
  // field is the prerequisite that makes a later Target Flag or boundary
  // experiment non-blind.  Keep attributed neighbors on the conversion path.
  if (kind === QUEUE_KIND.VARIANT_DIFF && status === "changed-leaf-required") return "leaf-attribution";

  // High-reward static-diff and firmware leads are currently starved behind
  // conversion lanes because their urgency was "high ceiling, producer-gated"
  // or "hardware-synthesis". Elevate them to the actionability-preempt queue
  // so they compete fairly with chain lanes instead of waiting for the starved
  // queue that actionability items never let through.
  // WebKit/Safari/browser variant-diffs are high surface-area and frequently
  // pay well above $50k; kernel/GPU/IOKit variant-diffs are boundary bugs.
  // Lower the bar so these rows can preempt instead of rotting behind
  // actionability-preempt rows that keep regenerating.
  if (kind === QUEUE_KIND.VARIANT_DIFF && ceiling >= 50000) {
    if (/safari|webkit|webcontent|browser/.test(hay)) return "target-flag-conversion";
    if (/iosurface|gpu|iokit|userclient|kernel/.test(hay)) return "boundary-conversion";
    return "boundary-conversion";
  }
  if (kind === QUEUE_KIND.WEBKIT_PATTERN_SEED && ceiling >= 50000) {
    return "hunt";
  }
  if ((kind === QUEUE_KIND.FIRMWARE_STATIC_LEAD || kind === QUEUE_KIND.BOOTROM_PATTERN_REPLAY) && ceiling >= 100000) {
    if (ceiling >= 250000) return "target-flag-conversion";
    if (/key|cert|trust|encrypted|sep|iboot|sptm|txm/.test(hay)) return "boundary-conversion";
    return "protected-data-conversion";
  }
  if (kind === QUEUE_KIND.STATIC_LEAD && ceiling >= 50000) {
    // Naming a Target Flag in the required artifact is a FRESH/speculative signal here -- no primitive
    // has been reproduced yet -- so it must not outrank boundary-conversion's realized track record.
    if (/target flag|flag_captured|flag_not_captured/.test(flagArtifact)) return "target-flag-fresh-capture";
    return "boundary-conversion";
  }

  // Chain-lane synthesis and upgrade lanes are the highest-ceiling structured
  // opportunities; don't let them rot behind variant-diff rows just because
  // they lack a per-lead actionability score.
  if ((kind === QUEUE_KIND.CHAIN_LANE_CLUSTER || kind === QUEUE_KIND.CHAIN_UPGRADE) && ceiling >= 500000) return "target-flag-conversion";
  if (kind === QUEUE_KIND.CHAIN_LANE_CLUSTER || kind === QUEUE_KIND.CHAIN_UPGRADE) return "protected-data-conversion";
  if (kind === QUEUE_KIND.CHAIN_SYNTHESIS && ceiling >= 500000) return "target-flag-conversion";
  if (kind === QUEUE_KIND.CHAIN_SYNTHESIS) return "protected-data-conversion";

  // kind=target-flag-upgrade is an ALREADY-REPRODUCED primitive that only needs the flag captured to
  // finish packaging (near-landing work): it keeps the top-tier label and rank unconditionally. Any OTHER
  // row that merely carries a flag-adjacent signal (skill, "yield-plan flags" in next, or
  // FLAG_CAPTURED/FLAG_NOT_CAPTURED boilerplate in required_artifact/reject_if) is a fresh/speculative
  // mention, not a reproduced primitive, so it gets the lower fresh-capture band instead.
  if (kind === QUEUE_KIND.TARGET_FLAG_UPGRADE) return "target-flag-conversion";
  if (skill === "apple-target-flags" || /yield-plan flags/.test(next) || /flag_captured|flag_not_captured/.test(flagArtifact)) return "target-flag-fresh-capture";
  if (kind === QUEUE_KIND.FINDING_AUDIT) {
    if (status === "clean-spotcheck" || oracleKind.endsWith("-spotcheck") || leadKey.endsWith("-spotcheck")) return "package-hygiene";
    if ([
      "llm-steered-deterministic-audit",
      "llm-steered-deterministic-crash-audit",
    ].includes(oracleKind) || [
      "finding-audit:needs-audit-backlog",
      "finding-audit:ignored-submission-reaudit",
      "finding-audit:crash-corpus-reaudit",
    ].includes(leadKey)) return "deterministic-audit";
  }
  if (/llm-steered-deterministic|deterministic-audit|crash-audit|ignored/.test(oracleKind)) return "deterministic-audit";
  if ((kind === QUEUE_KIND.PACKAGE_BLOCKER || kind === QUEUE_KIND.PACKAGE_REPAIR || kind === QUEUE_KIND.PACKAGE_UPGRADE) && ceiling >= 500000) return "near-term conversion";
  if (/package-lint|package lint|package-blocker|package-repair|package-upgrade|submission-lint/.test(hay)) return "package-hygiene";
  if (/quicklook/.test(hay) && /fda|file-read|protected|thumbnail/.test(hay)) return "near-term conversion";
  if (/safari|webkit|webcontent|browser/.test(hay)) return "high ceiling, producer-gated";
  if (/\bfda\b|full disk access|tcc|confused-deputy|sandbox-data|protected-data|privacy|limitedbackupd|backupd/.test(hay)) return "protected-data-conversion";
  if (/iosurface|gpu|iokit|userclient|scsitaskuserclient/.test(hay)) return "boundary-conversion";
  if (/pcc|vre/.test(hay)) return "safe-upgrade";
  if (/archive|applearchive|disk|external|removable|volume/.test(hay)) return "producer-gated";
  if (/rapportd|remotetextinput|\brti\b|continuity|airdrop|sharingd/.test(hay)) return "session-gated";
  if (/bluetooth|audioaccessory|\bble\b|corebluetooth|companion|iphone|ipad|handoff|mirroring|universal control|smb|netauth/.test(hay)) return "hardware-synthesis";
  return "hunt";
}

export function rawQueueRank(item = {}, index = 0) {
  const rank = finiteActionabilityNumber(item.raw_queue_rank, 0);
  return rank > 0 ? rank : index + 1;
}

export function huntActionabilityStatusPenalty(item = {}) {
  if (item.hardware_gated) return 900;
  return Math.max(
    huntActionabilitySingleStatusPenalty(item.status, item),
    huntActionabilitySingleStatusPenalty(item.status_substatus, item),
  );
}

function actionabilityConversionRepairRow(item = {}) {
  const status = canonicalActionabilityStatus(item.status);
  const substatus = canonicalActionabilityStatus(item.status_substatus);
  if (["sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "follow-up-evidence", "addendum-ready", "quarantined", "not-ready"].includes(status)) return false;
  if (["sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "follow-up-evidence", "addendum-ready", "quarantined", "not-ready"].includes(substatus)) return false;
  const owner = String(item.owner || "").trim().toLowerCase();
  if (owner === "operator" || owner === "external") return false;
  const kind = String(item.kind || "").trim().toLowerCase();
  return kind === QUEUE_KIND.TARGET_FLAG_UPGRADE || kind === QUEUE_KIND.IMPACT_UPGRADE;
}

function huntActionabilitySingleStatusPenalty(status = "", item = {}) {
  status = canonicalActionabilityStatus(status);
  if (["hold", "submit-ready", "gated-review"].includes(status) && actionabilityConversionRepairRow(item)) return 0;
  switch (status) {
    case "contextual-scout":
      return 320;
    case "hold":
    case "triage-ready":
    case "gated-review":
    case "submit-ready":
    case "not-ready":
      return 760;
    case "sent":
    case "suppressed":
    case "duplicate-sent":
    case "duplicate-suppressed":
    case "follow-up-evidence":
    case "addendum-ready":
    case "quarantined":
      return 760;
    case "blocked":
    case "routed-no-progress":
    case "routed-lane-cluster":
    case "cooled-no-progress":
    case "cooldown":
    // Producer-typed non-diagnostic cstring variant lead (UUID, resource blob,
    // plain added literal): names no guarded expression, so it must never
    // outrank real conversion work on its inherited payout ceiling.
    case "low-signal-literal":
      return 620;
    case "precondition-missing":
    case "external-admission-blocked":
    case "prerequisite-gated":
    case "verification-lab-blocked":
    case "producer-materialization-required":
    case "missing-version-cache":
      return 700;
    case "build-frozen-wall":
      return 760;
    default:
      return 0;
  }
}

export function huntActionabilityChainAdvisoryScore(item = {}) {
  const kind = String(item.kind || "").trim().toLowerCase();
  if (!CHAIN_ADVISORY_KINDS.has(kind)) return 0;
  const probability = Math.min(1, Math.max(0, finiteActionabilityNumber(item.chain_probability, 0)));
  const debt = Math.max(0, Math.trunc(finiteActionabilityNumber(item.confirmation_debt, 0)));
  const ceiling = finiteActionabilityNumber(item.reward_ceiling_usd, 0);
  const status = canonicalActionabilityStatus(item.status);
  const substatus = canonicalActionabilityStatus(item.status_substatus);
  let score = 0;
  if (probability > 0) score += probability * 24;
  if (debt > 0 && !CHAIN_ADVISORY_NO_PROGRESS_STATUSES.has(status) && !CHAIN_ADVISORY_NO_PROGRESS_STATUSES.has(substatus)) {
    if (ceiling >= 250000) score += Math.min(24, debt * 8);
    else if (ceiling >= 100000) score += Math.min(12, debt * 4);
  }
  if (debt === 0 && probability >= 0.85) score += 8;
  if (probability > 0 && probability < 0.05) score -= 8;
  return score;
}

export function huntActionabilityScore(item = {}, rawRank = 1) {
  const urgency = item.urgency || huntActionabilityUrgency(item);
  const urgencyScore = HUNT_URGENCY_SCORES[urgency] ?? 500;
  const ev = finiteActionabilityNumber(item.expected_value ?? item.ev ?? item.score, 0);
  const ceiling = finiteActionabilityNumber(item.reward_ceiling_usd, 0);
  const evScore = Math.min(180, ev / 1000);
  // Reward ceiling matters: a $250K firmware-static-lead should outrank a $100K
  // chain-lane-cluster once both are in the actionability-preempt queue. The
  // previous cap of 90 under-weighted absolute ceiling; raise it so high-reward
  // starved lanes can float above conversion lanes.
  const ceilingScore = Math.min(140, ceiling / 5000);
  const priorityScore = Math.min(50, finiteActionabilityNumber(item.priority, 0) / 3);
  const queuePenalty = Math.min(40, Math.max(0, finiteActionabilityNumber(rawRank, 1) - 1) * 4);
  // #3 distinct-victim ENTRY term: a lead that names a typed distinct victim across a real boundary
  // (candidate_victim + boundary_kind, from candidateVictimFamily) gets an additive lift — the property
  // every realized Apple win shares — so it outranks a victimless lead of equal reward WITHOUT flooding
  // a whole urgency band. Mirrors the Go yieldNextCandidateVictimBonus. Absent signal = no lift, no penalty.
  const victimBonus = (String(item.candidate_victim || "").trim() && String(item.boundary_kind || "").trim()) ? 60 : 0;
  return Math.round(urgencyScore + evScore + ceilingScore + priorityScore + huntActionabilityChainAdvisoryScore(item) + victimBonus - queuePenalty - huntActionabilityStatusPenalty(item));
}

export function actionabilityOrderedYieldRows(rows = []) {
  return (Array.isArray(rows) ? rows : [])
    .map((item, index) => {
      const rank = rawQueueRank(item, index);
      return {
        item,
        index,
        raw_queue_rank: rank,
        actionability_score: huntActionabilityScore(item, rank),
      };
    })
    .sort((a, b) => (
      b.actionability_score - a.actionability_score
      || finiteActionabilityNumber(b.item?.expected_value ?? b.item?.ev ?? b.item?.score, 0) - finiteActionabilityNumber(a.item?.expected_value ?? a.item?.ev ?? a.item?.score, 0)
      || a.index - b.index
    ))
    .map(({ item, raw_queue_rank, actionability_score }) => ({ ...item, raw_queue_rank, actionability_score }));
}

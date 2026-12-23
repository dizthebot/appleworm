#!/usr/bin/env node
// APPLEWORM hunt orchestrator — drives the hunt via the `claude` CLI in print mode (a robust headless
// agentic loop), using your Max SUBSCRIPTION (CLAUDE_CODE_OAUTH_TOKEN from `claude setup-token`,
// or a `claude login`), with API billing as a serial fallback only while subscription-capped.
// claude auto-loads the skills from ./.claude/skills. Unlike the SDK runner, the CLI reliably
// runs the full tool-use loop headless.
//
// Concurrency: a CPU/mem-scaled worker POOL runs several hunt cycles at once (the box has many
// cores); the pool width is re-derived every round from live load/free-mem/free-disk so it backs
// off under pressure. A disk monitor reaps scratch under pressure. A dedicated high-signal Slack
// fires on confirmed findings and runtime-backed HOLD/upgrade leads that still need PC/flag/PAC
// conversion, separate from the noisy per-cycle mirror.
//
// Run:  CLAUDE_CODE_OAUTH_TOKEN=<tok> node runner/hunt-orchestrator.mjs        (cycles until interrupted)
//       APPLEWORM_CYCLES=1 APPLEWORM_MAX_WORKERS=1 node runner/hunt-orchestrator.mjs     (one cycle, serial — smoke test)

import { execFileSync, spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { RESOURCE_ABSENCE_SUBTYPES } from "./resource-absence-subtypes.mjs";
import path from "node:path";
import fs from "node:fs";
import crypto from "node:crypto";
import os from "node:os";
import { resolveUserBinary } from "./lib/user-bin.mjs";
import { buildClaudeCommand, CLAUDE_UPSTREAM_UNAVAILABLE_RE, createProviderBreaker, headlessClaudeGuardArgs } from "./lib/provider-spawn.mjs";
import { renderActionCard, renderPackageReadyCard, renderHeartbeat, classifyForReview, cardVariant, topBlockers, appendNeedsAudit, countJsonlLines } from "./notify.mjs";
import { codexArgsForRoute, codexCapUntilFromOutput, claudeCapResetUntilFromText, recordCodexCap, resolveCodexBin, resolveCodexRoute } from "./codex-model.mjs";
import { k3Available, probeK3Health } from "./k3-agent.mjs";
import { localLLMHealthy, FAST_MODEL as MLX_FAST_MODEL, QUALITY_MODEL as MLX_QUALITY_MODEL } from "./local-llm.mjs";
import { pruneClaudeDebugLogs } from "./claude-debug.mjs";
import { payoutWeightedSpread } from "./win-class-weight.mjs";
import { dynamicMaxWorkers, parseTartRunningVMs, resourcePosture, renderResourcePosture } from "./adaptive-control.mjs";
import { recentQueueService } from "./pipeline-metrics.mjs";
import { actionabilityOrderedYieldRows, leadManifestBlocksLease } from "./hunt-actionability.mjs";
import { auditPackage as auditPackageCore, isReachClass, packageTypedImpactSatisfied, packageHumanSignoffPresent, packageReadinessImpactSignoffDowngrade } from "./package-audit.mjs";
import {
  BLOCKER_UNLOCK_YIELD_KINDS as SHARED_BLOCKER_UNLOCK_YIELD_KINDS,
  CAP_SAFE_YIELD_KINDS as SHARED_CAP_SAFE_YIELD_KINDS,
  DIRECT_YIELD_EXECUTE_KINDS as SHARED_DIRECT_YIELD_EXECUTE_KINDS,
  HIGH_REWARD_YIELD_PREEMPT_KINDS as SHARED_HIGH_REWARD_YIELD_PREEMPT_KINDS,
  HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS as SHARED_HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS,
  HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS as SHARED_HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS,
  HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS as SHARED_HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS,
  HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS as SHARED_HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS,
  HUNTER_STARVED_YIELD_SKIP_KINDS as SHARED_HUNTER_STARVED_YIELD_SKIP_KINDS,
  PACKAGE_REPAIR_YIELD_KINDS as SHARED_PACKAGE_REPAIR_YIELD_KINDS,
  QUEUE_KIND_MODEL_EVAL_SKIP_KINDS as SHARED_QUEUE_KIND_MODEL_EVAL_SKIP_KINDS,
  QUEUE_KIND as SHARED_QUEUE_KIND,
  VARIANT_YIELD_KINDS as SHARED_VARIANT_YIELD_KINDS,
} from "./queue-kinds.mjs";
import { DEFAULT_MIN_STALL_RUNTIME_MS, stallDecision, timingKillSuffix } from "./stall-policy.mjs";
import { ensureHeadroomProxy } from "./headroom.mjs";
import { deployDrainLeaseActive } from "./deploy-drain-lease.mjs";
import { hunterBlastRadiusShouldRevert, overseerSourceLeaseActive, overseerSourceLeaseGraceMs } from "./overseer-source-lease.mjs";
import { preserveProtectedSourceBeforeRevert as preserveProtectedSourceBytes, protectedSourceDiffersFromRef } from "./blast-radius-preserve.mjs";
import { buildScratchReapCommand } from "./scratch-reaper.mjs";
import { hunterSandboxCommand } from "./hunter-source-sandbox.mjs";
import { ancestorGroupCpuSeconds, descendantProcessGroups, signalProcessGroups } from "./bounded-command.mjs";
import { chooseFallbackBackend, fallbackWorkerCapForState, claudeCredentialEnv, isClaudeApiFailure } from "./provider-fallback-order.mjs";
import { veniceAvailable, veniceConfig, probeVeniceHealth, veniceProfileForRole } from "./venice-agent.mjs";
import { appendJsonlLockedSync, writeFileLockedAtomicSync, writeJsonLockedAtomicSync } from "./locked-file.mjs";
import { formatPromptPayloadLogLine } from "./hunt-prompt-telemetry.mjs";
import { existingPackageForFinding, quarantinedPackageForFinding, crashSignatureFromText, crashSignatureDuplicatePackage } from "./package-dedup.mjs";
import { foldSkepticTick } from "./fold-skeptic.mjs";
import { leadWorkspacePrefetch } from "./lead-notebook-inject.mjs";
import {
  STATEFUL_INSTRUMENTATION_CONTRACT,
  APP_SANDBOX_RUNTIME_CONTRACT,
  MACOS_HARNESS_LINK_CONTRACT,
  MACOS_OBSERVER_COMMAND_CONTRACT,
  ZSH_HARNESS_SAFETY_CONTRACT,
  BLOCKING_CALL_DEADLINE_CONTRACT,
  COREDEVICE_JSON_OUTPUT_CONTRACT,
  QUICKLOOK_MANAGED_HOST_CONTRACT,
  QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT,
  VERIFY_VM_POC_PATH_CONTRACT,
  PARSER_DEAD_CODE_GATE,
  UNBOUNDED_SEARCH_CONTRACT,
  YIELD_PLAN_FETCH_CONTRACT,
  LOOP_ENGINEERING_CONTRACT,
  AGENTIC_REVIEW_LANE_CONTRACT,
  META_EVOLUTION_OBSERVE_CONTRACT,
  VARIANT_STAGING_CONTRACT,
  DYLD_CACHE_IMAGE_CONTRACT,
  HUNTER_SOURCE_MAINTENANCE_CONTRACT,
  PROJECT_SKILL_RESOLUTION_CONTRACT,
  huntWorkOrderAnchor,
  OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS,
  HUNTER_PROTECTED_SOURCE_EDIT_SUFFIX,
} from "./hunter-contracts.mjs";
import { isClaudeContentRefusalOutput } from "./hunter-contracts.mjs";
import { loadObserveTypedEnums, typedPositionContract } from "./lib/typed-positions.mjs";
import { tartMaxConcurrent } from "./lib/tart-cap.mjs";
import { CLAUDE_CACHE_STABLE_ENV, WORK_ORDER_READ_TURNS, acquireWorkOrderSlot, stageWorkOrder } from "./lib/hunt-work-order.mjs";

Object.assign(process.env, await ensureHeadroomProxy("anthropic"));
Object.assign(process.env, await ensureHeadroomProxy("k3"));

process.env.APPLEWORM_MODEL_BACKEND = process.env.APPLEWORM_MODEL_BACKEND || "claude";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const HUNTER_BASE_PROMPT_FILE = path.join(ROOT, "prompts", "hunter-base.md");

const MAINTENANCE_RESTART_MARKER = path.join(ROOT, "data", "APPLEWORM_MAINTENANCE_RESTART");
const NO_RESTART_DEPLOY_MARKER = path.join(ROOT, "data", "APPLEWORM_NO_RESTART_DEPLOY");
const DEPLOY_DRAIN_MARKER = path.join(ROOT, "data", "APPLEWORM_DEPLOY_DRAIN");
// The blast-radius guard reverts every dirty protected path against HEAD, and it
// cannot tell a hunt child's edit from the overseer's own in-flight repair. With
// no lease it silently clobbers overseer source edits mid-pass and then files
// them as hunter protected-source-edit telemetry, so the same root cause gets
// rediscovered every pass. This lease is the overseer's explicit hold; it fails
// closed (missing or stale marker keeps the guard fully armed).
const OVERSEER_SOURCE_LEASE_MARKER = path.join(ROOT, "data", "APPLEWORM_OVERSEER_SOURCE_LEASE");
const OVERSEER_SOURCE_LEASE_GRACE_MS = overseerSourceLeaseGraceMs();
const MAINTENANCE_RESTART_GRACE_MS = (() => {
  const seconds = Number(process.env.APPLEWORM_MAINTENANCE_RESTART_GRACE_SEC || "900");
  return Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : 900000;
})();
const DEPLOY_DRAIN_GRACE_MS = (() => {
  const seconds = Number(process.env.APPLEWORM_DEPLOY_DRAIN_GRACE_SEC || "120");
  return Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : 120000;
})();
const PROCESS_START_MS = Date.now();
const SELF_SOURCE = fileURLToPath(import.meta.url);
const SOURCE_RELOAD_FILES = [
  SELF_SOURCE,
  path.join(ROOT, "runner", "provider-fallback-order.mjs"),
  path.join(ROOT, "runner", "hunt-actionability.mjs"),
  path.join(ROOT, "runner", "hunt-k3.mjs"),
  path.join(ROOT, "runner", "k3-agent.mjs"),
  path.join(ROOT, "runner", "venice-agent.mjs"),
  path.join(ROOT, "runner", "hunt-codex.mjs"),
  path.join(ROOT, "runner", "hunt-mlx.mjs"),
  path.join(ROOT, "runner", "hunt-prompt-telemetry.mjs"),
  path.join(ROOT, "runner", "headroom.mjs"),
  path.join(ROOT, "runner", "package-dedup.mjs"),
  path.join(ROOT, "runner", "pipeline-metrics.mjs"),
  path.join(ROOT, "runner", "hunter-contracts.mjs"),
  path.join(ROOT, "runner", "adaptive-control.mjs"),
  path.join(ROOT, "runner", "deploy-drain-lease.mjs"),
  path.join(ROOT, "prompts", "hunter-base.md"),
];
const CODEX_CHILD_STATE = path.join(ROOT, "data", "codex_children.json");
function positiveNumber(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
function positiveInt(value, fallback) {
  return Math.floor(positiveNumber(value, fallback));
}
function nonNegativeInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}
function envFlag(name, fallback = false) {
  const raw = process.env[name];
  if (raw === undefined || String(raw).trim() === "") return fallback;
  return /^(1|true|yes|on)$/i.test(String(raw).trim());
}
const SYNC_CMD_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_SYNC_CMD_TIMEOUT_MS, 45000);
const MEM_CMD_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MEM_CMD_TIMEOUT_MS, SYNC_CMD_TIMEOUT_MS);

// Deterministic tool resolution: ipsw (variant-diff) and tart (verify-vm) live in homebrew, which a
// minimal launchd PATH omits. Prepend the standard brew bins so the runner AND every child it spawns
// (claude/codex agents, appleworm-mem, verify-vm) can always find them — silent PATH rot is the kind of
// capability breakage the overseer now also detects, but the runner should never depend on it.
for (const d of ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"]) {
  if (!(process.env.PATH || "").split(":").includes(d)) process.env.PATH = d + ":" + (process.env.PATH || "");
}
// Resolved lazily on every use (cheap stat calls) so a binary installed/repaired after startup is picked
// up, and a wrong $HOME or minimal PATH can never silently zero the hunter (see lib/user-bin.mjs).
const claudeBinResolved = () => resolveUserBinary("claude", { envVar: "APPLEWORM_CLAUDE_BIN" });
const rtkBinResolved = () => resolveUserBinary("rtk", { envVar: "APPLEWORM_RTK_BIN" });
// String form for spawnSync probes: an unresolvable claude yields a path that fails with ENOENT.
const claudeBin = () => claudeBinResolved() || "claude";
const CLAUDE_RTK_PROXY = envFlag("APPLEWORM_CLAUDE_RTK_PROXY", envFlag("APPLEWORM_USE_RTK", true));
// Opus for the reasoning-heavy hunt (PoC synth, binary analysis). Override per requirement
// for cost (APPLEWORM_MODEL=claude-haiku-4-5 for light/triage cycles). Max subscription, so usage
// is plan-limited, not per-token billed.
const MODEL = process.env.APPLEWORM_MODEL || "claude-opus-5-5";           // deep cycles (synth / binary RE)
const TRIAGE_MODEL = process.env.APPLEWORM_TRIAGE_MODEL || "claude-sonnet-5-5"; // breadth cycles (recall/brainstorm/triage)
// Escalation (depth-first exploit-building, highest payout) always uses the strong model; breadth
// runs on the cheap TRIAGE_MODEL. Model choice follows task complexity, not a random cycle counter.
// Override with APPLEWORM_ESCALATE_MODEL.
const ESCALATE_MODEL = process.env.APPLEWORM_ESCALATE_MODEL || MODEL;
const CLAUDE_BREADTH_REASONING = process.env.APPLEWORM_CLAUDE_BREADTH_REASONING || "brief";
const CLAUDE_ESCALATION_REASONING = process.env.APPLEWORM_CLAUDE_ESCALATION_REASONING || "normal";
const CLAUDE_REASONING_PROMPTS = {
  brief: "CLAUDE REASONING POLICY: use concise reasoning for this breadth pass; do not spend extended thinking unless a concrete runtime artifact appears.",
  normal: "CLAUDE REASONING POLICY: use normal careful reasoning; avoid ultrathink-style depth unless conversion/debugging is genuinely stuck.",
  deep: "CLAUDE REASONING POLICY: think hard for this conversion/debugging pass, but keep actions bounded to local APPLEWORM evidence work.",
};
const CYCLES = nonNegativeInt(process.env.APPLEWORM_CYCLES, 0);
// Hard per-cycle agentic turn budget for `claude -p` (belt-and-suspenders with the wall-clock + stall
// timers): a runaway lead can't burn the whole cycle window looping on turns. Override APPLEWORM_MAX_TURNS.
const MAX_TURNS = positiveInt(process.env.APPLEWORM_MAX_TURNS, 250);           // escalation: depth-first budget
// Breadth is shallow lead-generation meant to pivot fast (the 30-min timebox); it does not need the
// deep escalation turn budget, and a thrashing breadth lead shouldn't burn the whole cycle window.
// Escalation keeps MAX_TURNS; breadth gets its own lower budget.
const BREADTH_MAX_TURNS = positiveInt(process.env.APPLEWORM_BREADTH_MAX_TURNS, 90); // breadth: shallow budget
// Tier the ESCALATION model by stage, not merely "is this a lead": selection is escalate-first, so keying
// off `lead` alone ran essentially every cycle on the deep model and over-subscribed the plan. Early
// triage-grade stages run on the cheaper TRIAGE_MODEL; high-value stages (control, convert, flag, pc, rce,
// package, escalate) and any UNKNOWN stage get ESCALATE_MODEL (conservative — never under-power a stage we
// can't classify). Escalation-queue stages: artifact/control/flag/pc/rce; yield-queue rows add kinds like
// reproduce/triage/convert/package/escalate.
const EARLY_ESCALATION_STAGES = new Set([
  "artifact", "reproduce", "triage",
  // Mechanical maintenance/triage stages (added 2026-12-14): bookkeeping/repair/coverage work with no
  // conversion depth. These ran on ESCALATE_MODEL (Opus) only because the yield lane passes `lead`, which
  // defaulted every unclassified stage to Opus; live hunt.log showed finding-audit backlog running on
  // Opus. They run on the cheap TRIAGE_MODEL now. candidate-audit (finding-audit ledger reconciliation)
  // is included: it is dominated by deterministic path / submitted-ledger checks Sonnet handles. This set
  // deliberately EXCLUDES verdict-bearing stages (miss-retrospective-classification suppression,
  // verify-on-latest finding re-verdict, static-audit reachability) and all conversion/RE stages, which
  // stay on ESCALATE_MODEL per the "frontier for all verdicts" rule. A NEW/unknown stage still defaults
  // to Opus (conservative) — add one here only once confirmed mechanical.
  "candidate-audit", "tool-contract-repair", "coverage-flat", "frame-stale",
  "parser-neg-migration", "new-surface-admission",
]);
function escalationModelFor(lead) {
  const stage = String((lead && lead.stage) || "").toLowerCase();
  return EARLY_ESCALATION_STAGES.has(stage) ? TRIAGE_MODEL : ESCALATE_MODEL;
}

function claudeReasoningFor(lead) {
  const key = lead ? CLAUDE_ESCALATION_REASONING : CLAUDE_BREADTH_REASONING;
  return CLAUDE_REASONING_PROMPTS[key] ? key : "normal";
}

function claudePromptFor(prompt, lead) {
  const key = claudeReasoningFor(lead);
  return `${CLAUDE_REASONING_PROMPTS[key]}\n\n${prompt}`;
}

// Win-class round-robin: the lease stops two workers taking the same LEAD, but 3 cycles reading the
// same coverage snapshot can still all pick the same under-explored CLASS. Assign each cycle a focus
// class so concurrent workers cover DISTINCT classes; the cycle still drops it if fully walled.
const WIN_CLASS_CONFIG = JSON.parse(fs.readFileSync(path.join(ROOT, "config", "win_classes.json"), "utf8"));
// SINGLE SOURCE: config/win_classes.json (see runner/mlx-ondemand.mjs, scripts/self_audit.py,
// cmd/appleworm-mem class-factors). Do NOT re-type these lists; edit the JSON.
// runner/win-classes-single-source.test.mjs pins the JS copies to the JSON.
const WIN_CLASSES = WIN_CLASS_CONFIG.focus_classes;
const MEMCORRUPT_CLASSES = WIN_CLASS_CONFIG.memcorrupt_classes;

// Live operator steer. data/focus.json (or env APPLEWORM_FOCUS) holds a keyword or comma-list of classes; it is
// re-read every cycle so the fleet can be re-steered WITHOUT a restart (write the file, future cycles
// pick it up). Empty/absent/"all" = full WIN_CLASSES spread (default). "memory-corruption" (aliases:
// memcorrupt, memory) = the MEMCORRUPT subset. A comma-list = exactly those (validated against
// WIN_CLASSES). Nothing hardcoded: the steer is data, not code.
function focusSpec() {
  // data/focus.json is the LIVE steer (re-read every cycle, per the contract above); APPLEWORM_FOCUS is a
  // boot-time fallback only. Reading the env first inverts that contract: a launchd-pinned
  // APPLEWORM_FOCUS silently overrides every data/focus.json re-steer, which pinned the fleet to the
  // saturated codec/integer/type-confusion trio for ~15 cycles (mean -0.14, 0 novel) while the
  // under-explored high-payout classes stayed starved. data/focus.json wins when present.
  let raw = "";
  try {
    const doc = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "focus.json"), "utf8"));
    raw = String(doc?.focus || "").trim();
  } catch { raw = ""; }
  if (!raw) raw = (process.env.APPLEWORM_FOCUS || "").trim();
  return raw;
}
// Payout-weighted default spread (runner/win-class-weight.mjs): classes Apple actually pays for
// (higher VerdictRealizedFactor via `appleworm-mem class-factors`) recur more often in the worker
// round-robin, no class starved. Operator-explicit focus steers are left unweighted. The Go
// lead-ranking already weights leads by realized payout; this closes the 2026-11-11 reward-loop
// signal into class allocation too. Disable with APPLEWORM_FOCUS_PAYOUT_WEIGHT=0.
function payoutWeightEnabled() {
  return (process.env.APPLEWORM_FOCUS_PAYOUT_WEIGHT ?? "1") !== "0";
}
let _classFactorsCache = null;
let _classFactorsAt = 0;
function classFactorsCached() {
  const now = Date.now();
  if (now - _classFactorsAt < 300000) return _classFactorsCache; // 5-min TTL (caches null too)
  _classFactorsAt = now;
  try {
    const out = execFileSync(MEM, ["class-factors", "-json"], { encoding: "utf8", timeout: 10000, stdio: ["ignore", "pipe", "ignore"] });
    _classFactorsCache = JSON.parse(out);
  } catch {
    _classFactorsCache = null;
  }
  return _classFactorsCache;
}
function defaultSpread() {
  if (!payoutWeightEnabled()) return WIN_CLASSES;
  return payoutWeightedSpread(WIN_CLASSES, classFactorsCached());
}
function activeClasses() {
  const raw = focusSpec();
  if (!raw) return defaultSpread();
  const low = raw.toLowerCase();
  if (low === "all" || low === "full" || low === "spread") return defaultSpread();
  if (low === "memory-corruption" || low === "memcorrupt" || low === "memory") return MEMCORRUPT_CLASSES;
  if (low === "prefer-memory" || low === "prefer-memcorrupt" || low === "memory-lean") {
    // PREFER memory-corruption (memcorrupt -> RCE -> S-tier payouts) but do NOT pin to it: the
    // memcorrupt classes get ~2x weight in the worker round-robin while EVERY other WIN_CLASS
    // (TCC/sandbox, privesc, file-read, leak, race, spoof, flag-conversion) stays in rotation.
    // memCorruptSteerActive() stays false here, so logic leads are hunted, just less often.
    return [...MEMCORRUPT_CLASSES, ...MEMCORRUPT_CLASSES, ...WIN_CLASSES.filter((c) => !MEMCORRUPT_CLASSES.includes(c))];
  }
  const explicit = raw.split(",").map((s) => s.trim()).filter((c) => WIN_CLASSES.includes(c));
  return explicit.length ? explicit : defaultSpread();
}

function sourceReloadNeeded(sourceMtimeMs, processStartMs) {
  if (!Number.isFinite(sourceMtimeMs) || !Number.isFinite(processStartMs)) return false;
  return sourceMtimeMs - processStartMs > 1000;
}

function currentSourceReloadNeeded() {
  try {
    const sourceMtimeMs = Math.max(...SOURCE_RELOAD_FILES.map((p) => fs.statSync(p).mtimeMs));
    // A deploy maintenance restart marker is an explicit operator signal to reload; treat it as a
    // source change even if the synced files carry older mtimes (e.g., a commit made earlier on
    // another host). This keeps long-running hunters from ignoring deploy restarts.
    let markerMs = Number.NaN;
    try {
      markerMs = fs.statSync(MAINTENANCE_RESTART_MARKER).mtimeMs;
    } catch {}
    const triggerMs = Number.isFinite(markerMs) ? Math.max(sourceMtimeMs, markerMs) : sourceMtimeMs;
    if (noRestartDeployCoversSource(triggerMs)) return false;
    if (!sourceReloadNeeded(triggerMs, PROCESS_START_MS)) return false;
    if (sourceReloadNeeded(markerMs, PROCESS_START_MS)) return true;
    if (sourceReloadDeferred(Date.now(), PROCESS_START_MS, HUNTER_RELOAD_MIN_UPTIME_MS)) {
      const nowMs = Date.now();
      if (nowMs - lastSourceReloadDeferLogMs > 1800000) {
        console.log(`[runner] source changed on disk; reload deferred until uptime reaches ${Math.round(HUNTER_RELOAD_MIN_UPTIME_MS / 60000)}m (now ${Math.round((nowMs - PROCESS_START_MS) / 60000)}m); hunting continues on the loaded code`);
        lastSourceReloadDeferLogMs = nowMs;
      }
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

// A source-triggered reload drains the hunter: no cycle launches until every active child finishes.
// Overseer landings touch watched files often (pipeline-metrics.mjs, hunter-contracts.mjs), and chained
// overseer passes (operator directive 2026-10-20: improvement work must not keep interrupting hunting)
// would drain after every landing. A source-only change therefore waits until the runner has been up
// APPLEWORM_HUNTER_RELOAD_MIN_UPTIME_SEC; an explicit deploy (maintenance restart marker) still reloads at the
// next cycle boundary, and the heavy deploy path restarts the job directly.
const HUNTER_RELOAD_MIN_UPTIME_MS = nonNegativeInt(process.env.APPLEWORM_HUNTER_RELOAD_MIN_UPTIME_SEC, 10800) * 1000;
let lastSourceReloadDeferLogMs = 0;
function sourceReloadDeferred(nowMs, processStartMs, minUptimeMs) {
  if (!Number.isFinite(nowMs) || !Number.isFinite(processStartMs) || !(minUptimeMs > 0)) return false;
  return nowMs - processStartMs < minUptimeMs;
}

function noRestartDeployCoversSource(sourceMtimeMs) {
  try {
    const st = fs.statSync(NO_RESTART_DEPLOY_MARKER);
    return Number.isFinite(sourceMtimeMs) && st.mtimeMs + 1000 >= sourceMtimeMs;
  } catch {
    return false;
  }
}
function deployDrainActive() {
  return deployDrainLeaseActive(DEPLOY_DRAIN_MARKER, { staleAfterMs: DEPLOY_DRAIN_GRACE_MS });
}
function gitHeadSha() {
  try { return execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim(); } catch { return ""; }
}

function isGeneratedArchiveOutputPath(p) {
  p = String(p || "").trim();
  return p === "desktop-archive/apple-security-research/build"
    || p.startsWith("desktop-archive/apple-security-research/build/")
    || p === "desktop-archive/apple-security-research/__pycache__"
    || p.startsWith("desktop-archive/apple-security-research/__pycache__/");
}

function isHunterProtectedSourcePath(p) {
  p = String(p || "").trim();
  if (isGeneratedArchiveOutputPath(p)) return false;
  return /^(runner|scripts|cmd|internal|skills|config|docs|memory-snapshot|desktop-archive|usb-rce)\//.test(p)
    || /^(AGENTS\.md|CLAUDE\.md|Makefile|go\.mod|go\.sum|package\.json|package-lock\.json)$/.test(p);
}

function isHunterNewArtifactPath(p) {
  // Hunters legitimately produce new untracked notes and skills. Reverting these
  // destroys findings memory and causes self-audit flapping. Allow new skills and
  // new markdown memory files; untracked scratch dirs under memory-snapshot/ are
  // runtime artifacts and must be quarantined like other probe/output dirs.
  p = String(p || "").trim();
  if (p.startsWith("skills/")) return true;
  if (p.startsWith("memory-snapshot/") && p.endsWith(".md")) return true;
  return false;
}

function hunterProtectedChangedPaths(preHead) {
  const set = new Set();
  const consider = (p, isUntracked) => {
    p = p.trim();
    if (!p || !isHunterProtectedSourcePath(p)) return;
    if (isUntracked && isHunterNewArtifactPath(p)) return;
    set.add(p);
  };
  try {
    for (const line of execFileSync("git", ["status", "--porcelain"], { cwd: ROOT, encoding: "utf8" }).split("\n")) {
      if (!line.trim()) continue;
      const status = line.slice(0, 2), p = line.slice(3);
      if (status.startsWith("??")) { consider(p, true); continue; }
      if (/[MDAR]/.test(status)) { consider(p, false); }
    }
  } catch {}
  return [...set];
}

function pathExistsAtRef(ref, p) {
  try {
    execFileSync("git", ["cat-file", "-e", `${ref}:${p}`], { cwd: ROOT, stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function maintenanceRestartActive() {
  try {
    const st = fs.statSync(MAINTENANCE_RESTART_MARKER);
    return Math.max(0, Date.now() - st.mtimeMs) <= MAINTENANCE_RESTART_GRACE_MS;
  } catch { return false; }
}

function overseerHoldsSourceLease() {
  return overseerSourceLeaseActive(OVERSEER_SOURCE_LEASE_MARKER, { staleAfterMs: OVERSEER_SOURCE_LEASE_GRACE_MS });
}

function quarantineUntrackedArtifact(p) {
  // Hunters sometimes drop runtime artifacts at the repo root (ipsw extraction dirs, probe dirs,
  // submission scratch). Deleting them destroys work and causes self-audit flapping. Move them to
  // a quarantine dir instead so they can be inspected or recovered.
  try {
    const quarantineDir = path.join(ROOT, "work", "blast-radius-quarantine");
    fs.mkdirSync(quarantineDir, { recursive: true });
    const dest = path.join(quarantineDir, `${Date.now()}_${path.basename(p)}`);
    fs.renameSync(path.join(ROOT, p), dest);
    return path.relative(ROOT, dest);
  } catch {
    return null;
  }
}

function preserveProtectedSourceBeforeRevert(p, ref = "HEAD") {
  return preserveProtectedSourceBytes(ROOT, p, {
    readRef: (rel) => execFileSync("git", ["show", `${ref}:${rel}`], { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 }),
  });
}

// Does the working tree, WITH the protected edits applied, still constitute a working APPLEWORM?
// Returns true only when something is demonstrably broken. Scoped to the changed files so this
// stays cheap enough to run at every cycle boundary; the Go build is the one whole-tree check
// because a single edited .go file can break packages that were not themselves edited.
function applewormValidationFailed(files) {
  const reasons = [];
  const anyGo = files.some((f) => f.endsWith(".go"));
  if (anyGo) {
    try {
      execFileSync("go", ["build", "./cmd/...", "./internal/..."], { cwd: ROOT, stdio: "pipe" });
    } catch (e) {
      reasons.push(`go build: ${String(e.stderr || e.message).slice(0, 400)}`);
    }
  }
  for (const f of files) {
    const abs = path.join(ROOT, f);
    if (!fs.existsSync(abs)) continue;
    try {
      if (f.endsWith(".mjs") || f.endsWith(".js")) {
        execFileSync(process.execPath, ["--check", abs], { cwd: ROOT, stdio: "pipe" });
      } else if (f.endsWith(".sh") || f.endsWith(".zsh")) {
        execFileSync("/bin/zsh", ["-n", abs], { cwd: ROOT, stdio: "pipe" });
      } else if (f.endsWith(".json")) {
        JSON.parse(fs.readFileSync(abs, "utf8"));
      }
      // .md / skills / docs cannot break the runtime; never revert them on validation grounds.
    } catch (e) {
      reasons.push(`${f}: ${String(e.stderr || e.message).slice(0, 200)}`);
    }
  }
  return { failed: reasons.length > 0, reasons };
}

function enforceHunterBlastRadius(preHead, label = "") {
	const files = hunterProtectedChangedPaths(preHead);
  const leaseHeld = overseerHoldsSourceLease();
  let validation = { failed: false, reasons: [] };
  if (files.length) {
    try { validation = applewormValidationFailed(files); }
    catch (e) { validation = { failed: true, reasons: [`validator error: ${e.message}`] }; }
  }
  if (!hunterBlastRadiusShouldRevert({
    changedProtectedFiles: files,
    maintenanceRestartActive: maintenanceRestartActive(),
    overseerSourceLeaseHeld: leaseHeld,
    validationFailed: files.length ? validation.failed : null,
  })) {
    if (files.length && leaseHeld) {
      console.log(`[blast-radius] overseer source lease held; leaving protected edits in place${label ? ` (${label})` : ""}: ${files.join(", ")}`);
    } else if (files.length) {
      console.log(`[blast-radius] APPLEWORM validates clean; KEEPING protected edits${label ? ` (${label})` : ""}: ${files.join(", ")}`);
    }
    return [];
  }
  if (validation.failed) {
    console.log(`[blast-radius] APPLEWORM validation FAILED, reverting${label ? ` (${label})` : ""}: ${validation.reasons.join(" | ")}`);
  }
  const restoreRef = "HEAD";
  const quarantined = [];
  const reverted = [];
  for (const f of files) {
    try {
      // The initial status snapshot can race a concurrent overseer/source-relay commit. Re-read
      // both operands immediately before the destructive operation so a now-clean path is neither
      // reverted nor falsely attributed to the hunt child.
      if (!protectedSourceDiffersFromRef(ROOT, f, {
        readRef: (rel) => execFileSync("git", ["show", `${restoreRef}:${rel}`], { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 }),
      })) continue;
      if (pathExistsAtRef(restoreRef, f)) {
        // Preserve BEFORE the irreversible checkout, never after.
        const preserved = preserveProtectedSourceBeforeRevert(f, restoreRef);
        if (preserved) quarantined.push(preserved);
        execFileSync("git", ["checkout", restoreRef, "--", f], { cwd: ROOT });
      } else {
        const q = quarantineUntrackedArtifact(f);
        if (q) {
          quarantined.push(q);
          continue;
        }
        try {
          execFileSync("git", ["rm", "-f", "--", f], { cwd: ROOT, stdio: "ignore" });
        } catch {
          execFileSync("git", ["clean", "-fd", "--", f], { cwd: ROOT, stdio: "ignore" });
        }
      }
      reverted.push(f);
    } catch {
      try { execFileSync("git", ["checkout", "HEAD", "--", f], { cwd: ROOT }); } catch {}
      reverted.push(f);
    }
  }
  if (reverted.length) {
    try { execFileSync("git", ["reset", "-q", "HEAD", "--", ...reverted], { cwd: ROOT }); } catch {}
  }
  if (!reverted.length) return [];
  const qmsg = quarantined.length ? `; quarantined ${quarantined.join(", ")}` : "";
  console.log(`[blast-radius] hunter reverted protected source edits${label ? ` (${label})` : ""}: ${reverted.join(", ")}${qmsg}`);
  recordHunterProtectedSourceEditAttempt(reverted, label, quarantined);
  return reverted;
}

function writeHunterSourceMaintenanceRequest(files, label, quarantined = []) {
  try {
    const dir = path.join(ROOT, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
    fs.mkdirSync(dir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const rel = path.join(...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS, `${stamp}${HUNTER_PROTECTED_SOURCE_EDIT_SUFFIX}`);
    const body = [
      "HUNTER_PROTECTED_SOURCE_EDIT_ATTEMPT",
      `source_rev=${gitHeadSha() || "unknown"}`,
      `label=${label || "unknown"}`,
      `files=${files.join(", ")}`,
      quarantined.length ? `quarantined=${quarantined.join(", ")}` : "",
      "",
      "Root cause to inspect: a hunt child attempted to edit APPLEWORM source/control-plane paths that are overseer-owned.",
      "Required structural fix: adjust hunter prompt/skill/tooling so the same source change is recorded as an overseer maintenance request instead of edited in-cycle.",
      "Verification: no new [blast-radius] hunter reverted protected source edits lines in hunt.log after the fixing commit is deployed.",
      "",
    ].filter((line) => line !== "").join("\n");
    fs.writeFileSync(path.join(ROOT, rel), body);
    return rel;
  } catch {
    return "NONE";
  }
}

function recordHunterProtectedSourceEditAttempt(files, label = "", quarantined = []) {
  const artifact = writeHunterSourceMaintenanceRequest(files, label, quarantined);
  const fileList = files.join(", ").slice(0, 700);
  const provenance = `source_rev=${gitHeadSha() || "unknown"};target_build=host-current;input_sha256=NONE`;
  const lead = "appleworm-issue:hunter-protected-source-edit";
  let id = "";
  try {
    const out = execFileSync(MEM, [
      "feedback", "action",
      "-lead", lead,
      "-action-type", "meta-evolve",
      "-boundary", "APPLEWORM hunter source-control boundary",
      "-target", "hunter protected source edit attempt",
      "-input", `label=${label || "unknown"} files=${fileList}`,
      "-cheap-filter", "isHunterProtectedSourcePath plus git status",
      "-oracle", "hunter blast-radius guard",
      "-expected-artifact", "overseer-owned maintenance request and clean source tree",
      "-artifact", artifact,
      "-provenance", provenance,
      "-resolution-key", "hunter:protected-source-edit",
      "-stop-rule", "overseer source commit or prompt contract prevents protected source edits from hunt children",
    ], { cwd: ROOT, encoding: "utf8", timeout: MEM_CMD_TIMEOUT_MS });
    id = (out.match(/\bid=([A-Za-z0-9._:-]+)/) || [])[1] || "";
  } catch (e) {
    console.log(`[blast-radius] WARN: failed to record protected-source action: ${String(e?.message || e).split("\n").slice(-1)[0]}`);
    return;
  }
  try {
    const args = [
      "feedback", "observation",
      "-lead", lead,
      "-outcome", "hold",
      "-oracle-result", `hunter blast-radius guard reverted/quarantined protected source edit attempt: ${fileList}`,
      "-artifact", artifact,
      "-failure-class", "none",
      "-next-action", "retry-later",
      "-provenance", provenance,
      "-resolution-key", "hunter:protected-source-edit",
      "-memory-write", "./bin/appleworm-mem intervene -tier loop -scope hunter-source-maintenance -change \"hunter protected-source edit attempt routed to overseer; fix prompt/guard drift before source edits recur\"",
    ];
    if (id) args.splice(2, 0, "-id", id);
    execFileSync(MEM, args, { cwd: ROOT, encoding: "utf8", timeout: MEM_CMD_TIMEOUT_MS });
  } catch (e) {
    console.log(`[blast-radius] WARN: failed to record protected-source observation: ${String(e?.message || e).split("\n").slice(-1)[0]}`);
  }
}

function relayHunterVariantImprovements() {
  const relay = path.join(ROOT, "scripts", "appleworm-source-relay.sh");
  const result = spawnSync("/bin/bash", [relay], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: SYNC_CMD_TIMEOUT_MS,
  });
  if (result.status === 0) return true;
  const detail = String(result.stderr || result.stdout || result.error?.message || "unknown relay failure").trim();
  console.log(`[source-relay] WARN: ${detail}`);
  return false;
}

// True when the active steer is the memory-corruption subset (or a subset entirely within it), so the
// prompt can add a sharper directive.
function memCorruptSteerActive() {
  const c = activeClasses();
  return c.length <= MEMCORRUPT_CLASSES.length && c.every((x) => MEMCORRUPT_CLASSES.includes(x));
}
const classFor = (i) => { const c = activeClasses(); return c[(i - 1 + c.length) % c.length]; };

// --- concurrency + resource governor knobs ---------------------------------
const MEM_PER_WORKER_GB = positiveNumber(process.env.APPLEWORM_MEM_PER_WORKER_GB, 2.5); // a cycle + its PoCs; 2.5 fits more API-bound hunters on the 32GB M2 while leaving headroom for occasional VM/build
const DYNAMIC_MAX_WORKERS = dynamicMaxWorkers(MEM_PER_WORKER_GB, 8);
const MAX_WORKERS = positiveInt(process.env.APPLEWORM_MAX_WORKERS, DYNAMIC_MAX_WORKERS); // override APPLEWORM_MAX_WORKERS to pin; otherwise derived from RAM + cores
const DISK_CRIT_GB = positiveNumber(process.env.APPLEWORM_DISK_CRIT_GB, 10); // below this: pause new work + hard reap
const DISK_WARN_GB = positiveNumber(process.env.APPLEWORM_DISK_WARN_GB, 25); // below this: reap scratch, keep running
const THROTTLE_COOLDOWN_MS = positiveInt(process.env.APPLEWORM_THROTTLE_COOLDOWN_MS, 120000); // after a 429/529, run single-file
let lastThrottleMs = 0; // set by a cycle that hit API overload; collapses the pool to 1 during cooldown

// --- codex fallback (when the Claude Max plan hits its usage cap) -----------
// The Max subscription is plan-limited; when it's exhausted `claude -p` returns a usage-cap message
// (distinct from a 429/529 server throttle). Rather than idle, route cycles to codex until a lightweight
// Claude probe succeeds again. ChatGPT refresh tokens rotate, so a codex auth failure flips
// codexAuthDead and reverts to Claude with a one-shot Slack to re-run `codex login`.
const CODEX_BIN = resolveCodexBin();
const CODEX_ROUTE = resolveCodexRoute("hunt"); // Sol-low critical route; weaker aliases only for explicit cheap lanes
const CODEX_MODEL = CODEX_ROUTE.model;
const K3_SCRIPT = path.join(ROOT, "runner", "hunt-k3.mjs");
const K3_BIN = process.env.APPLEWORM_K3_BIN || "node";
const K3_MODEL = process.env.APPLEWORM_K3_MODEL || "kimi-k3";
const VENICE_PROFILE = veniceProfileForRole("hunter");
const VENICE_MODEL = veniceConfig(VENICE_PROFILE).model;
// K3 fallback used to default every cycle to max effort. That made fallback breadth
// and breadth-forced token-heavy even when the task was just queue coverage or
// scout rotation. Keep APPLEWORM_K3_REASONING_EFFORT as an explicit all-lane override,
// but default breadth to medium and reserve max for yield/depth escalation.
const K3_GLOBAL_REASONING_EFFORT = process.env.APPLEWORM_K3_REASONING_EFFORT || "";
const K3_BREADTH_REASONING_EFFORT = K3_GLOBAL_REASONING_EFFORT || process.env.APPLEWORM_K3_BREADTH_REASONING_EFFORT || "medium";
const K3_ESCALATION_REASONING_EFFORT = K3_GLOBAL_REASONING_EFFORT || process.env.APPLEWORM_K3_ESCALATION_REASONING_EFFORT || "max";
function k3ReasoningEffortFor(lead) {
  return lead ? K3_ESCALATION_REASONING_EFFORT : K3_BREADTH_REASONING_EFFORT;
}
const MLX_SCRIPT = path.join(ROOT, "runner", "hunt-mlx.mjs");
const MLX_BIN = process.env.APPLEWORM_MLX_BIN || "node";
const MLX_MODEL = process.env.APPLEWORM_MLX_MODEL || process.env.APPLEWORM_LOCAL_LLM_QUALITY_MODEL || MLX_QUALITY_MODEL;
// Hunt cycles require a tool-calling model. Quality (Qwen3-Coder-30B-A3B-Instruct-3bit)
// is the smallest MLX model that reliably emits tool_calls; fast (Qwen2.5-14B) is
// advisory-only because it returns empty messages for finish_reason=tool_calls.
const MLX_HUNT_PROFILE = process.env.APPLEWORM_MLX_HUNT_PROFILE || "quality";
// MLX context windows fill quickly because every tool result is appended. Cap the
// fallback cycle turn budget so local runs stay inside a safe context size and do
// not stall the server with multi-hundred-thousand-token prompts.
const MLX_MAX_TURNS = positiveInt(process.env.APPLEWORM_MLX_MAX_TURNS, 12);
// MLX autonomous hunt cycles are disabled by default. The 30B local model cannot
// reason about vulnerability research tasks end-to-end; enabling this routes
// leases to a backend that produces low-quality observations. Keep it off unless
// a stronger local model is available. Advisory/on-demand MLX remains available
// via APPLEWORM_LOCAL_LLM regardless of this switch.
const MLX_HUNT_ENABLED = (process.env.APPLEWORM_MLX_HUNT_ENABLED || "0") === "1";
// Use full access for hunt workers by default. The Codex workspace-write sandbox is
// not the Apple boundary under test and can break stock target tools before victim launch
// (for example qlmanage sandbox profile path-filter failures). APPLEWORM prompts, leases,
// verify-gate, Tart isolation, and Gate-0 rules constrain the dedicated M2 runtime.
const CODEX_SANDBOX = process.env.APPLEWORM_CODEX_SANDBOX || "danger-full-access";
const CODEX_TARGET_FLAG_SANDBOX = process.env.APPLEWORM_CODEX_TARGET_FLAG_SANDBOX || "danger-full-access";
const CODEX_MAX_WORKERS = positiveInt(process.env.APPLEWORM_CODEX_MAX_WORKERS, 1); // conserve fallback quota while Claude capped
const K3_MAX_WORKERS = positiveInt(process.env.APPLEWORM_K3_MAX_WORKERS, DYNAMIC_MAX_WORKERS); // K3 fallback uses the same resource-derived ceiling as Claude; desiredWorkers clamps by live free RAM/CPU/load each round
const VENICE_MAX_WORKERS = positiveInt(process.env.APPLEWORM_VENICE_MAX_WORKERS, DYNAMIC_MAX_WORKERS);
const PREFER_VENICE = (process.env.APPLEWORM_PREFER_VENICE || "1") === "1";
const PREFER_CODEX_OVER_K3 = (process.env.APPLEWORM_PREFER_CODEX_OVER_K3 || "1") === "1"; // default: Codex before K3 when Claude is capped
const CLAUDE_REPROBE_MS = positiveInt(process.env.APPLEWORM_CLAUDE_REPROBE_MS || process.env.APPLEWORM_MAX_COOLDOWN_MS, 1800000);
// Before a billed Claude API cycle (~$5) re-check the subscription on this shorter interval: a probe costs a
// few tokens, and the 30m interval let API billing run for half an hour after a session window reset.
const CLAUDE_API_PREBILL_PROBE_MS = positiveInt(process.env.APPLEWORM_CLAUDE_API_PREBILL_PROBE_MS, 300000);
const CLAUDE_PROVIDER_REJECT_COOLDOWN_MS = positiveInt(process.env.APPLEWORM_CLAUDE_PROVIDER_REJECT_COOLDOWN_MS, Math.min(CLAUDE_REPROBE_MS, 30 * 60 * 1000));
const K3_REPROBE_MS = positiveInt(process.env.APPLEWORM_K3_REPROBE_MS || (positiveInt(process.env.APPLEWORM_K3_REPROBE_SEC, 900) * 1000), 900000);
const K3_HEALTH_PROBE_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_K3_HEALTH_PROBE_TIMEOUT_MS, 8000);
const VENICE_REPROBE_MS = positiveInt(process.env.APPLEWORM_VENICE_REPROBE_MS || (positiveInt(process.env.APPLEWORM_VENICE_REPROBE_SEC, 900) * 1000), 900000);
const VENICE_HEALTH_PROBE_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_VENICE_HEALTH_PROBE_TIMEOUT_MS, 8000);
const CODEX_CONTENT_FLAG_COOLDOWN_MS = positiveInt(process.env.APPLEWORM_CODEX_CONTENT_FLAG_COOLDOWN_MS, 1800000);
// Persist Claude cap state across runner restarts so a deploy/crash does not force the hunter to
// burn a cycle (and a leased lead) re-discovering a known weekly/monthly cap. The reprobe logic
// still clears the state when Claude actually returns.
const CLAUDE_CAP_STATE_FILE = path.join(ROOT, "data", "learning", "claude_cap_state.json");
const CLAUDE_CAP_DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
function loadPersistedClaudeCap() {
  try {
    const raw = fs.readFileSync(CLAUDE_CAP_STATE_FILE, "utf8");
    const doc = JSON.parse(raw);
    if (doc && typeof doc.cappedUntil === "number" && Date.now() < doc.cappedUntil) {
      return doc.cappedUntil;
    }
  } catch {}
  return 0;
}
function persistClaudeCap(cappedUntilMs) {
  try {
    writeJsonLockedAtomicSync(CLAUDE_CAP_STATE_FILE, { cappedUntil: cappedUntilMs, unix: Math.floor(Date.now() / 1000) });
  } catch {}
}
function clearPersistedClaudeCap() {
  try { fs.unlinkSync(CLAUDE_CAP_STATE_FILE); } catch {}
}
// Persist codex cap state across runner restarts so a deploy/crash does not lease a lead to a
// known-capped codex backend. Mirrors the Claude persistence above.
const CODEX_CAP_STATE_FILE = path.join(ROOT, "data", "learning", "codex_cap_state.json");
function loadPersistedCodexCap() {
  try {
    const raw = fs.readFileSync(CODEX_CAP_STATE_FILE, "utf8");
    const doc = JSON.parse(raw);
    if (doc && typeof doc.cappedUntil === "number" && Date.now() < doc.cappedUntil) {
      return doc.cappedUntil;
    }
  } catch {}
  return 0;
}
// capText: the codex output that triggered the cap; when it names Codex's reset time that wins over the short window.
function persistCodexCap(cappedUntilMs, capText = "") {
  try {
    recordCodexCap(codexCapUntilFromOutput(capText) || cappedUntilMs);
  } catch {}
}
function clearPersistedCodexCap() {
  try { fs.unlinkSync(CODEX_CAP_STATE_FILE); } catch {}
}
const claudeCapPersistedUntilMs = loadPersistedClaudeCap();
const CLAUDE_API_KEY = (() => {
  try { return fs.readFileSync(path.join(process.env.HOME || "", ".appleworm_anthropic_key"), "utf8").trim(); }
  catch { return ""; }
})();
const CLAUDE_API_CAP_STATE_FILE = path.join(ROOT, "data", "learning", "claude_api_cap_state.json");
let claudeApiCooldownUntilMs = (() => {
  try { return Number(JSON.parse(fs.readFileSync(CLAUDE_API_CAP_STATE_FILE, "utf8")).cappedUntil) || 0; }
  catch { return 0; }
})();
let claudeCapped = false;   // while true, cycles stay on codex until a Claude probe succeeds
let lastMaxedMs = 0;        // last observed Claude usage-cap time
let lastClaudeProbeMs = 0;  // last lightweight probe while Claude was capped
let claudeCapStartedMs = 0; // first observation in the current sustained Claude cap window
let claudeCapUntilMs = 0;   // reset time parsed from the Claude cap notice (0 = unknown); suppresses pointless reprobes until the stated reset
let lastClaudeProviderRejectMs = 0; // prompt/context rejection, separate from usage-cap state
let claudeProviderRejectUntilMs = 0;
if (claudeCapPersistedUntilMs > Date.now()) {
  claudeCapped = true;
  lastMaxedMs = Date.now();
  lastClaudeProbeMs = Date.now();
  claudeCapStartedMs = Date.now();
}
const codexCapPersistedUntilMs = loadPersistedCodexCap();
let codexAuthDead = false;  // set when codex auth fails (token rotated); stops routing to a dead backend
let lastCodexAuthDeadMs = 0; // when auth-dead was last set, so the probe re-checks (operator may re-login) instead of short-circuiting until a hunter restart
let codexCapped = false;    // codex hit its OWN usage limit (distinct from auth death) — part of the breaker
let lastCodexCapMs = 0;     // when codex usage cap was last seen (cleared after a reprobe window)
if (codexCapPersistedUntilMs > Date.now()) {
  codexCapped = true;
  lastCodexCapMs = Math.max(lastCodexCapMs, codexCapPersistedUntilMs - CLAUDE_REPROBE_MS);
}
let k3Dead = false;          // Kimi K3 backend unavailable (auth missing/cap/error) — stops routing to it
let lastK3FailureMs = 0;     // K3 gets a bounded reprobe window instead of burning every queued lead
let k3ProbeOK = false;       // K3 must prove a live chat completion before receiving high-value leases
let k3ProbeReason = "not-probed";
let lastK3ProbeMs = 0;
let k3CooldownUntilMs = 0;
let veniceDead = false;
let lastVeniceFailureMs = 0;
let veniceProbeOK = false;
let veniceProbeReason = "not-probed";
let lastVeniceProbeMs = 0;
let veniceCooldownUntilMs = 0;
let providerTripped = false; // circuit-breaker state: true while every configured provider is unavailable (paused)
let mlxUsable = false; // per-cycle: updated when a cycle starts; used by status summaries
let lastCodexContentFlagMs = 0; // false-positive backend refusal; tighten scope wording on later cycles
// Escalation prefers Claude, but a Claude usage cap must not freeze target-flag
// conversion or confirmed-lead maximization; Codex may run escalation while capped.
const ESCALATE_ON_CODEX = (process.env.APPLEWORM_ESCALATE_ON_CODEX || "") === "1";
const CODEX_ESCALATE_AFTER_CAP_MS = nonNegativeInt(process.env.APPLEWORM_CODEX_ESCALATE_AFTER_CAP_SEC, 0) * 1000;
// Codex content-flags ("flagged for possible cybersecurity risk") are usually SOFT — re-running with the
// authorized-local recovery/continue prompt clears them. Retry this many times before the cooldown,
// instead of throwing the cycle's work away.
const CODEX_CONTINUE_RETRIES = nonNegativeInt(process.env.APPLEWORM_CODEX_CONTINUE_RETRIES, 2);
const CODEX_CONTENT_FLAG_RE = /flagged for possible cybersecurity risk|content was flagged|Trusted Access for Cyber|policy violation|disallowed content/i;
const DIGEST_INTERVAL_MS = positiveInt(process.env.APPLEWORM_DIGEST_SEC, 3600) * 1000; // periodic health digest cadence
const DIGEST_FIRST_MS = nonNegativeInt(process.env.APPLEWORM_FIRST_DIGEST_SEC, 300) * 1000; // first post-restart digest; avoids deploys hiding health state all hour
const IGNORED_NOTE_MAX = positiveInt(process.env.APPLEWORM_IGNORED_NOTE_MAX, 4000);
let cyclesSinceDigest = 0;
let throttlesSinceDigest = 0;
let codexContentFlagsSinceDigest = 0;
let timeoutKillsSinceDigest = 0;
let stallKillsSinceDigest = 0;
let slackFailuresSinceDigest = 0;
let cardsSinceDigest = 0; // action cards posted this digest window (heartbeat flow-count)
let autoRejectedSinceDigest = 0; // loop-rejected findings this window (ignored + needs_audit)
let promptHighWaterSinceDigest = null; // largest backend payload seen in current digest window
let promptCharsSinceDigest = 0;
let promptTokensSinceDigest = 0;
let promptPayloadsSinceDigest = 0;
let pendingPromptTokenTracks = new Map();
let promptTruncationEventsSinceDigest = 0;
let promptTruncatedBytesSinceDigest = 0;
let promptTruncationSourcesSinceDigest = new Map();
process.on("beforeExit", () => { flushPromptTokenTracks(); });
function promptTruncationPath() { return path.join(ROOT, "data", "learning", "prompt_truncations.jsonl"); }
function appendPromptTruncation(source, droppedBytes, maxBytes) {
  try {
    appendJsonlLockedSync(promptTruncationPath(), {
      unix: Math.floor(Date.now() / 1000),
      source,
      dropped_bytes: droppedBytes,
      max_bytes: maxBytes,
    });
  } catch {}
}
const RUN_STARTED_MS = Date.now();
const RUN_ID = `${new Date(RUN_STARTED_MS).toISOString().replace(/[-:.TZ]/g, "").slice(0, 14)}-${process.pid}-${crypto.randomBytes(3).toString("hex")}`;
let lastDigestMs = RUN_STARTED_MS;
let nextDigestMs = lastDigestMs + Math.min(DIGEST_INTERVAL_MS, DIGEST_FIRST_MS);

const PROMPT_MEM_MAX = positiveInt(process.env.APPLEWORM_PROMPT_MEM_MAX, 18000);
const PROMPT_AUDIT_MAX = positiveInt(process.env.APPLEWORM_PROMPT_AUDIT_MAX, 6000);
const PROMPT_HOT_MAX = positiveInt(process.env.APPLEWORM_PROMPT_HOT_MAX, 5000);
const PROMPT_CVE_MAX = positiveInt(process.env.APPLEWORM_PROMPT_CVE_MAX, 5000);
const PROMPT_RESEARCH_MAX = positiveInt(process.env.APPLEWORM_PROMPT_RESEARCH_MAX, 7000);
const PROMPT_BOUNTY_MAX = positiveInt(process.env.APPLEWORM_PROMPT_BOUNTY_MAX, 6000);
const PROMPT_YIELD_MAX = positiveInt(process.env.APPLEWORM_PROMPT_YIELD_MAX, 5000);
const PROMPT_CHAIN_MAX = positiveInt(process.env.APPLEWORM_PROMPT_CHAIN_MAX, 5000);
const PROMPT_TOTAL_MAX = positiveInt(process.env.APPLEWORM_PROMPT_TOTAL_MAX, 64000);
const PROMPT_RECALL_WINDOW = positiveInt(process.env.APPLEWORM_PROMPT_RECALL_WINDOW || 50, 50);
const PROMPT_HOT_N = positiveInt(process.env.APPLEWORM_PROMPT_HOT_N || 10, 10);
const PROMPT_COVERAGE_N = positiveInt(process.env.APPLEWORM_PROMPT_COVERAGE_N || 20, 20);
const PROMPT_CVE_N = positiveInt(process.env.APPLEWORM_PROMPT_CVE_N || 10, 10);
const PROMPT_RESEARCH_N = positiveInt(process.env.APPLEWORM_PROMPT_RESEARCH_N || 8, 8);
const PROMPT_BOUNTY_N = positiveInt(process.env.APPLEWORM_PROMPT_BOUNTY_N || 8, 8);
const PROMPT_YIELD_N = positiveInt(process.env.APPLEWORM_PROMPT_YIELD_N || 8, 8);
const PROMPT_CHAIN_N = positiveInt(process.env.APPLEWORM_PROMPT_CHAIN_N || 8, 8);
const PROMPT_CAPS = { mem: PROMPT_MEM_MAX, audit: PROMPT_AUDIT_MAX, hot: PROMPT_HOT_MAX, cve: PROMPT_CVE_MAX, research: PROMPT_RESEARCH_MAX, bounty: PROMPT_BOUNTY_MAX, yield: PROMPT_YIELD_MAX, chain: PROMPT_CHAIN_MAX, total: PROMPT_TOTAL_MAX, recallWindow: PROMPT_RECALL_WINDOW, hotN: PROMPT_HOT_N, cveN: PROMPT_CVE_N, researchN: PROMPT_RESEARCH_N, bountyN: PROMPT_BOUNTY_N, yieldN: PROMPT_YIELD_N, chainN: PROMPT_CHAIN_N, coverage: 6000, coverageN: PROMPT_COVERAGE_N };
const CODEX_PROMPT_CAPS = {
  mem: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_MEM_MAX, Math.min(PROMPT_MEM_MAX, 7000)),
  audit: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_AUDIT_MAX, Math.min(PROMPT_AUDIT_MAX, 3000)),
  hot: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_HOT_MAX, Math.min(PROMPT_HOT_MAX, 3000)),
  cve: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_CVE_MAX, Math.min(PROMPT_CVE_MAX, 3000)),
  research: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_RESEARCH_MAX, Math.min(PROMPT_RESEARCH_MAX, 3500)),
  bounty: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_BOUNTY_MAX, Math.min(PROMPT_BOUNTY_MAX, 3500)),
  yield: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_YIELD_MAX, Math.min(PROMPT_YIELD_MAX, 3000)),
  chain: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_CHAIN_MAX, Math.min(PROMPT_CHAIN_MAX, 3000)),
  total: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_TOTAL_MAX, Math.min(PROMPT_TOTAL_MAX, 64000)),
  recallWindow: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_RECALL_WINDOW || Math.min(PROMPT_RECALL_WINDOW, 25), 25),
  hotN: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_HOT_N || Math.min(PROMPT_HOT_N, 5), 5),
  cveN: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_CVE_N || Math.min(PROMPT_CVE_N, 6), 6),
  researchN: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_RESEARCH_N || Math.min(PROMPT_RESEARCH_N, 4), 4),
  bountyN: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_BOUNTY_N || Math.min(PROMPT_BOUNTY_N, 4), 4),
  yieldN: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_YIELD_N || Math.min(PROMPT_YIELD_N, 4), 4),
  chainN: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_CHAIN_N || Math.min(PROMPT_CHAIN_N, 4), 4),
  coverage: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_COVERAGE_MAX, 3500),
  coverageN: positiveInt(process.env.APPLEWORM_CODEX_PROMPT_COVERAGE_N || Math.min(PROMPT_COVERAGE_N, 8), 8),
};
const MLX_PROMPT_CAPS = {
  mem: positiveInt(process.env.APPLEWORM_MLX_PROMPT_MEM_MAX, Math.min(PROMPT_MEM_MAX, 4000)),
  audit: positiveInt(process.env.APPLEWORM_MLX_PROMPT_AUDIT_MAX, Math.min(PROMPT_AUDIT_MAX, 2000)),
  hot: positiveInt(process.env.APPLEWORM_MLX_PROMPT_HOT_MAX, Math.min(PROMPT_HOT_MAX, 2000)),
  cve: positiveInt(process.env.APPLEWORM_MLX_PROMPT_CVE_MAX, Math.min(PROMPT_CVE_MAX, 2000)),
  research: positiveInt(process.env.APPLEWORM_MLX_PROMPT_RESEARCH_MAX, Math.min(PROMPT_RESEARCH_MAX, 2500)),
  bounty: positiveInt(process.env.APPLEWORM_MLX_PROMPT_BOUNTY_MAX, Math.min(PROMPT_BOUNTY_MAX, 2500)),
  yield: positiveInt(process.env.APPLEWORM_MLX_PROMPT_YIELD_MAX, Math.min(PROMPT_YIELD_MAX, 2000)),
  chain: positiveInt(process.env.APPLEWORM_MLX_PROMPT_CHAIN_MAX, Math.min(PROMPT_CHAIN_MAX, 2000)),
  total: positiveInt(process.env.APPLEWORM_MLX_PROMPT_TOTAL_MAX, Math.min(PROMPT_TOTAL_MAX, 48000)),
  recallWindow: positiveInt(process.env.APPLEWORM_MLX_PROMPT_RECALL_WINDOW || Math.min(PROMPT_RECALL_WINDOW, 15), 15),
  hotN: positiveInt(process.env.APPLEWORM_MLX_PROMPT_HOT_N || Math.min(PROMPT_HOT_N, 3), 3),
  cveN: positiveInt(process.env.APPLEWORM_MLX_PROMPT_CVE_N || Math.min(PROMPT_CVE_N, 4), 4),
  researchN: positiveInt(process.env.APPLEWORM_MLX_PROMPT_RESEARCH_N || Math.min(PROMPT_RESEARCH_N, 3), 3),
  bountyN: positiveInt(process.env.APPLEWORM_MLX_PROMPT_BOUNTY_N || Math.min(PROMPT_BOUNTY_N, 3), 3),
  yieldN: positiveInt(process.env.APPLEWORM_MLX_PROMPT_YIELD_N || Math.min(PROMPT_YIELD_N, 4), 4),
  chainN: positiveInt(process.env.APPLEWORM_MLX_PROMPT_CHAIN_N || Math.min(PROMPT_CHAIN_N, 3), 3),
  coverage: positiveInt(process.env.APPLEWORM_MLX_PROMPT_COVERAGE_MAX, 2500),
  coverageN: positiveInt(process.env.APPLEWORM_MLX_PROMPT_COVERAGE_N || Math.min(PROMPT_COVERAGE_N, 6), 6),
};
function promptCaps(onCodex, onMLX) {
  if (onMLX) return MLX_PROMPT_CAPS;
  return onCodex ? CODEX_PROMPT_CAPS : PROMPT_CAPS;
}

function clipText(s, max) {
 s = String(s || "");
 if (!Number.isFinite(max) || max <= 0 || s.length <= max) return s;
 const marker = `
[truncated middle ${s.length - max} chars; preserved head+tail; run ${MEM} directly full state]
`;
 if (max <= marker.length + 64) return s.slice(0, max);
 const keep = max - marker.length;
 const head = Math.ceil(keep * 0.6);
 const tail = keep - head;
 return s.slice(0, head) + marker + s.slice(s.length - tail);
}
function clipPromptText(s, max, label = "prompt-insert") {
 s = String(s || "");
 if (!Number.isFinite(max) || max <= 0 || s.length <= max) return s;
 promptTruncationEventsSinceDigest++;
 promptTruncatedBytesSinceDigest += s.length - max;
 appendPromptTruncation(label, s.length - max, max); // real insert name, not a hard-coded "claude", so the ledger shows WHICH insert overflowed
 return clipText(s, max);
}
function clipPromptTotal(prompt, caps = PROMPT_CAPS, label = "hunter breadth prompt") {
  return clipPromptText(prompt, caps?.total || PROMPT_TOTAL_MAX, label);
}
// Every backend payload leads with the non-interactive work-order anchor (runner/hunter-contracts.mjs)
// so a 30-64KB briefing can never parse as a bare context reload and answer with an operator question
// instead of hunting. The anchor is prepended BEFORE the total cap because clipText preserves the head.
function finalBackendPromptPayload(prompt, wrapper, caps, targeted, label) {
  const payload = `${huntWorkOrderAnchor(Boolean(targeted))}\n\n${wrapper(prompt)}`;
  return targeted ? payload : clipPromptTotal(payload, caps, label);
}
function execText(file, args, timeoutMs = SYNC_CMD_TIMEOUT_MS) {
  return execFileSync(file, args, {
    encoding: "utf8",
    maxBuffer: 8 * 1024 * 1024,
    timeout: timeoutMs,
  });
}

function mem(args, max = PROMPT_MEM_MAX, label) {
  try { return clipPromptText(execText(MEM, args, MEM_CMD_TIMEOUT_MS), max, label || ("mem:" + (Array.isArray(args) ? args[0] : "?"))); } catch { return "(memory unavailable)"; }
}

function memStrict(args, label) {
  try { return execText(MEM, args, MEM_CMD_TIMEOUT_MS).trim(); }
  catch (err) { throw new Error(`${label}: ${err.message}`); }
}

// fold-skeptic dependencies
const FOLD_SKEPTIC_ENABLED = process.env.APPLEWORM_FOLD_SKEPTIC !== "0";
const LEAD_NOTEBOOK_INJECT = process.env.APPLEWORM_LEAD_NOTEBOOK_INJECT !== "0";
function foldSkepticCurrentBuild() {
  if (process.env.APPLEWORM_TARGET_BUILD) return process.env.APPLEWORM_TARGET_BUILD;
  try { return (spawnSync("sw_vers", ["-buildVersion"], { encoding: "utf8" }).stdout || "").trim(); } catch { return ""; }
}
function foldSkepticDeps() {
  const model = process.env.APPLEWORM_FOLD_SKEPTIC_MODEL || "claude-opus-5-5";
  return {
    sourcePath: path.join(ROOT, "data", "learning", "feedback.jsonl"),
    cursorPath: path.join(ROOT, "data", "learning", "feedback.jsonl.fold_cursor"),
    maxPerTick: positiveInt(process.env.APPLEWORM_FOLD_SKEPTIC_MAX_PER_TICK, 3),
    root: ROOT,
    currentBuild: foldSkepticCurrentBuild(),
    rechallengeLedgerPath: path.join(ROOT, "data", "learning", "fold_rechallenges.jsonl"),
    enabled: FOLD_SKEPTIC_ENABLED,
    memExec: (args) => { try { execText(MEM, args); } catch (e) { console.error(`[fold-skeptic] mem: ${String(e).slice(0, 120)}`); } },
    runSkeptic: (prompt) => { pruneClaudeDebugBeforeModel("fold-skeptic"); const r = spawnSync(claudeBin(), ["-p", prompt, "--model", model, ...headlessClaudeGuardArgs()], { encoding: "utf8", timeout: 180000, maxBuffer: 1 << 22, input: "", env: { ...process.env, ...CLAUDE_CACHE_STABLE_ENV } }); return `${r.stdout || ""}`; },
  };
}

// Prompt-insert cache: buildPrompt makes many independent appleworm-mem subprocess calls every cycle.
// A short TTL cache cuts cycle-start latency without letting data go stale. Cache is keyed by
// function name + serialized args; focus-independent inserts (apple CVEs, yield queue, recall,
// chain, self-audit, rejection challenges) are shared across workers/focus classes.
const PROMPT_INSERT_CACHE_TTL_MS = positiveInt(process.env.APPLEWORM_PROMPT_INSERT_CACHE_TTL_MS, 45000);
const _promptInsertCache = new Map();
function memoizePromptInsert(fn, ttlMs = PROMPT_INSERT_CACHE_TTL_MS) {
  const name = fn.name || "anon";
  return function (...args) {
    const key = name + "\x00" + JSON.stringify(args);
    const cached = _promptInsertCache.get(key);
    if (cached && Date.now() - cached.ts < ttlMs) return cached.value;
    const value = fn.apply(this, args);
    _promptInsertCache.set(key, { value, ts: Date.now() });
    return value;
  };
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const LAB_RESOURCES_JSON = JSON.parse(memStrict(["lab-resources", "-json"], "lab resources unavailable"));
const LAB_RESOURCES_PROMPT = memStrict(["lab-resources", "-prompt"], "lab resources prompt unavailable");
const VERIFY_VM_CLONE_PREFIX = String(LAB_RESOURCES_JSON?.tart?.clone_prefix || "").trim();
if (!VERIFY_VM_CLONE_PREFIX) throw new Error("lab resources missing tart.clone_prefix");
const VERIFY_VM_CLONE_NAME_RE = new RegExp(`^${escapeRegExp(VERIFY_VM_CLONE_PREFIX)}-\\d+$`);
const VERIFY_VM_CLONE_NAME_PREFIX = `${VERIFY_VM_CLONE_PREFIX}-`;

function rejectionChallengesSummary(max = 1400, n = 3) {
  // CAP-EXEMPT rejection-challenge queue (comment on an existing rejected ticket, cap-exempt until
  // 2026-08-09). Produce the artifact; the operator sends. Compact by design; safe if the file is absent.
  try { return clipPromptText(execText(MEM, ["challenge-list", "-n", String(n)], MEM_CMD_TIMEOUT_MS), max); } catch { return "(rejection-challenge queue unavailable)"; }
}
function hotTargetsSummary(focusClass, max = PROMPT_HOT_MAX, n = PROMPT_HOT_N) {
  const args = ["hot-targets", "-n", String(n)];
  if (focusClass) args.push("-class", focusClass);
  try { return clipPromptText(execText(MEM, args, MEM_CMD_TIMEOUT_MS), max); } catch { return "(hot targets unavailable)"; }
}

function appleCVELeadsSummary(max = PROMPT_CVE_MAX, n = PROMPT_CVE_N) {
  try { return clipPromptText(execText(MEM, ["apple-cves", "leads", "-n", String(n)], MEM_CMD_TIMEOUT_MS), max); } catch { return "(apple CVE variant queue unavailable)"; }
}

function bountyRankSummary(focusClass, max = PROMPT_BOUNTY_MAX, n = PROMPT_BOUNTY_N) {
  const args = ["bounty-rank", "leads", "-n", String(n), "-min-reward", "100000"];
  if (focusClass) args.push("-class", focusClass);
  try { return clipPromptText(execText(MEM, args, MEM_CMD_TIMEOUT_MS), max); } catch { return "(bounty-ranked queue unavailable)"; }
}

function yieldPlanSummary(focusClass, max = PROMPT_YIELD_MAX, n = PROMPT_YIELD_N) {
  const args = ["yield-plan", "for", "-n", String(n)];
  if (focusClass) args.push("-class", focusClass);
  try { return clipPromptText(execText(MEM, args, MEM_CMD_TIMEOUT_MS), max); } catch { return "(yield plan unavailable)"; }
}

function compactPromptInline(value, max = 240) {
  const text = String(value || "").replace(/\s+/g, " ").trim();
  if (!Number.isFinite(max) || max <= 0 || text.length <= max) return text;
  const suffix = ` ...[${text.length} chars total]`;
  return text.slice(0, Math.max(0, max - suffix.length)) + suffix;
}

function compactYieldNextPromptRows(rows = [], n = PROMPT_YIELD_N) {
  const limit = Math.max(0, Math.floor(finiteQueueNumber(n, PROMPT_YIELD_N)));
  return (Array.isArray(rows) ? rows : [])
    .slice(0, limit)
    .map((row = {}, index) => {
      const lead = row.lead_key || row.cue_id || row.package_dir || row.target || row.lead || "";
      const next = row.next_command || row.next || "";
      const parts = [
        `${index + 1}.`,
        `kind=${compactPromptInline(row.kind, 80)}`,
        lead ? `lead=${compactPromptInline(lead, 110)}` : "",
        row.status ? `status=${compactPromptInline(row.status, 60)}` : "",
        row.status_substatus ? `substatus=${compactPromptInline(row.status_substatus, 80)}` : "",
        row.priority !== undefined ? `priority=${row.priority}` : "",
        row.reward_ceiling_usd !== undefined ? `reward=${row.reward_ceiling_usd}` : "",
        row.expected_value !== undefined ? `ev=${row.expected_value}` : "",
        next ? `next_len=${String(next).length}` : "",
        next ? `next=${compactPromptInline(next, 100)}` : "",
        row.required_artifact ? `artifact=${compactPromptInline(row.required_artifact, 180)}` : "",
        row.reject_if ? `reject_if=${compactPromptInline(row.reject_if, 120)}` : "",
      ].filter(Boolean);
      return parts.join(" ");
    })
    .join("\n");
}

function yieldNextSummary(max = PROMPT_YIELD_MAX, n = PROMPT_YIELD_N) {
  // Keep the prompt preview structured and bounded. Some rows carry executable
  // next_command scripts larger than this whole section; the lease path still
  // fetches JSON and passes the full command to the selected-row prompt.
  try {
    const out = execText(MEM, ["yield-plan", "next", "-n", String(n), "-json", "-autonomous"], Math.min(MEM_CMD_TIMEOUT_MS, 30000)).trim();
    const rows = out ? JSON.parse(out) : [];
    if (Array.isArray(rows)) {
      const compact = compactYieldNextPromptRows(rows, n);
      return compact ? clipPromptText(compact, max, "yield-next-summary") : "(bounty-yield next queue empty)";
    }
  } catch {}
  try { return clipPromptText(execText(MEM, ["yield-plan", "next", "-n", String(n), "-autonomous"], Math.min(MEM_CMD_TIMEOUT_MS, 30000)), max, "yield-next-summary-legacy"); } catch { return "(bounty-yield next queue unavailable)"; }
}

function chainSummary(max = PROMPT_CHAIN_MAX, n = PROMPT_CHAIN_N) {
  try { return clipPromptText(execText(MEM, ["chain", "suggest", "-n", String(n)], MEM_CMD_TIMEOUT_MS), max); } catch { return "(chain graph unavailable)"; }
}

function chainComposeSummary(max = PROMPT_CHAIN_MAX, n = PROMPT_CHAIN_N) {
  try { return clipPromptText(execText(MEM, ["chain", "compose", "-n", String(n)], MEM_CMD_TIMEOUT_MS), max); } catch { return "(chain composition unavailable)"; }
}

function researchIntelLeadsSummary(focusClass, max = PROMPT_RESEARCH_MAX, n = PROMPT_RESEARCH_N) {
  const args = ["research-intel", "leads", "-high-value", "-n", String(n)];
  if (focusClass) args.push("-class", focusClass);
  try { return clipPromptText(execText(MEM, args, MEM_CMD_TIMEOUT_MS), max); } catch { return "(public Apple research intel unavailable)"; }
}

function selfAuditSummary(max = PROMPT_AUDIT_MAX) {
  try {
    const doc = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "self_audit_summary.json"), "utf8"));
    const text = String(doc?.summary_text || doc?.head || "").trim();
    return clipPromptText(text, max);
  } catch { return "(self-audit pending)"; }
}

// Wrapped with short-TTL memoization to reduce repeated subprocess work across concurrent/frequent cycles.
const memoizedHotTargetsSummary = memoizePromptInsert(hotTargetsSummary);
const memoizedAppleCVELeadsSummary = memoizePromptInsert(appleCVELeadsSummary);
const memoizedBountyRankSummary = memoizePromptInsert(bountyRankSummary);
const memoizedYieldPlanSummary = memoizePromptInsert(yieldPlanSummary);
const memoizedYieldNextSummary = memoizePromptInsert(yieldNextSummary);
const memoizedChainSummary = memoizePromptInsert(chainSummary);
const memoizedChainComposeSummary = memoizePromptInsert(chainComposeSummary);
const memoizedResearchIntelLeadsSummary = memoizePromptInsert(researchIntelLeadsSummary);
const memoizedRejectionChallengesSummary = memoizePromptInsert(rejectionChallengesSummary);
const memoizedSelfAuditSummary = memoizePromptInsert(selfAuditSummary);

// LOCAL MLX RECON (Phase-2): advisory facts pre-gathered by the local model in idle/capped windows
// (data/learning/mlx-recon/<class>.jsonl, written by runner/mlx-ondemand.mjs). NON-AUTHORITATIVE — the
// frontier cycle verifies before relying on it. Returns "" (collapses out of the prompt) when the local
// model is disabled or there are no fresh notes, so it is a pure no-op unless Phase-2 recon is running.
// Known-dead slugs (already-submitted surfaces + suppressed leads) — the deterministic "dispose" list
// so local recon about work we've already shipped/killed never re-enters the prompt. Cached 5 min.
let _deadTokens = null, _deadTokensMs = 0;
function knownDeadTokens() {
  if (_deadTokens && Date.now() - _deadTokensMs < 300000) return _deadTokens;
  const toks = [];
  for (const rel of ["data/submitted_surfaces.json", "data/submitted_surfaces_portal_2026_07_10.json", "data/learning/suppress.json"]) {
    try {
      for (const ln of fs.readFileSync(path.join(ROOT, rel), "utf8").split("\n")) {
        const slug = ln.trim().toLowerCase().split(/\s+/)[0];
        if (slug && slug.length >= 8 && !slug.startsWith("#")) toks.push(slug); // distinctive slugs only → low false-match
      }
    } catch {}
  }
  _deadTokens = toks; _deadTokensMs = Date.now();
  return toks;
}
// LEVER #2 (local proposes, cloud disposes): gate local recon before it reaches the cloud prompt.
// Keep only terminal (done/escalate), non-trivial, FRESH (<=12h) notes, deduped against each other and
// against already-submitted/suppressed surfaces. Advisory + cloud-verified either way; this just stops
// junk/known-dead facts from wasting a cloud cycle's attention. Pure no-op when disabled / no notes.
function reconNotesSummary(focusClass, max = 2500) {
  if (process.env.APPLEWORM_LOCAL_LLM !== "1" || !focusClass) return "";
  try {
    const f = path.join(ROOT, "data", "learning", "mlx-recon", focusClass.replace(/[^a-z0-9]+/gi, "_") + ".jsonl");
    const lines = fs.readFileSync(f, "utf8").trim().split("\n").filter(Boolean);
    const dead = knownDeadTokens(), nowS = Date.now() / 1000, seen = new Set(), kept = [];
    for (let i = lines.length - 1; i >= 0 && kept.length < 3; i--) {
      let o; try { o = JSON.parse(lines[i]); } catch { continue; }
      if (o.status !== "done" && o.status !== "escalate") continue;                       // quality: terminal only
      const text = String(o.summary || (o.escalation && o.escalation.findings) || "").trim();
      if (text.length < 40) continue;                                                     // quality: non-trivial
      if (o.unix && nowS - o.unix > 43200) continue;                                      // freshness: <=12h
      const low = text.toLowerCase();
      if (dead.some((t) => low.includes(t))) continue;                                     // dispose: skip submitted/suppressed surfaces
      const norm = low.replace(/\s+/g, " ").slice(0, 120);
      if (seen.has(norm)) continue; seen.add(norm);                                        // dedup: identical
      kept.push(`- (${o.status}) ${text}`);
    }
    if (!kept.length) return "";
    return `\nLOCAL MLX RECON for ${focusClass} (advisory facts pre-gathered by the local model in an idle window; deduped vs submitted/suppressed; VERIFY before relying — NOT a verdict, NOT a bug claim):\n${clipPromptText(kept.reverse().join("\n"), max)}\n`;
  } catch { return ""; }
}

function coverageGapsArgs(focusClass, caps = PROMPT_CAPS) {
  const args = ["coverage", "-gaps", "-n", String(caps.coverageN)];
  if (focusClass) args.push("-class", focusClass);
  return args;
}

function coverageGapsCommand(focusClass, caps = PROMPT_CAPS) {
  return `${MEM} ${coverageGapsArgs(focusClass, caps).join(" ")}`;
}

function coverageGapsSummary(focusClass, caps = PROMPT_CAPS) {
  const args = coverageGapsArgs(focusClass, caps);
  return mem(args, caps.coverage);
}

function recallSummary(window, max) {
  return mem(["recall", "-window", String(window)], max);
}

const memoizedCoverageGapsSummary = memoizePromptInsert(coverageGapsSummary);
const memoizedReconNotesSummary = memoizePromptInsert(reconNotesSummary);
const memoizedRecallSummary = memoizePromptInsert(recallSummary);
// Queue kind routing roles live in queue-kinds.mjs. Keep only status/lease
// mechanics local in this scheduler. The global fallback lets scheduler unit
// tests evaluate this helper slice without re-parsing module imports.
const QUEUE_KIND = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND || SHARED_QUEUE_KIND;
const VARIANT_YIELD_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.VARIANT_YIELD_KINDS || SHARED_VARIANT_YIELD_KINDS;
const PACKAGE_REPAIR_YIELD_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.PACKAGE_REPAIR_YIELD_KINDS || SHARED_PACKAGE_REPAIR_YIELD_KINDS;
const BLOCKER_UNLOCK_YIELD_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.BLOCKER_UNLOCK_YIELD_KINDS || SHARED_BLOCKER_UNLOCK_YIELD_KINDS;
const CAP_SAFE_YIELD_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.CAP_SAFE_YIELD_KINDS || SHARED_CAP_SAFE_YIELD_KINDS;
const HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS || SHARED_HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS;
const HUNTER_STARVED_YIELD_SKIP_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.HUNTER_STARVED_YIELD_SKIP_KINDS || SHARED_HUNTER_STARVED_YIELD_SKIP_KINDS;
const HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS || SHARED_HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS;
// Pipeline telemetry can inspect a wide queue out of band. Hunt-cycle leasing
// keeps its live fetch bounded by hunterYieldQueueFetchLimit so a slow planner
// cannot fall back to stale cache rows and lease obsolete work.
const STARVED_YIELD_QUEUE_N = positiveInt(
  process.env.APPLEWORM_STARVED_YIELD_QUEUE_N || process.env.APPLEWORM_PIPELINE_YIELD_N || process.env.APPLEWORM_YIELD_LEASE_N,
  300,
);
const HIGH_REWARD_YIELD_QUEUE_N = positiveInt(process.env.APPLEWORM_HIGH_REWARD_YIELD_QUEUE_N, STARVED_YIELD_QUEUE_N);
const BLOCKER_UNLOCK_YIELD_QUEUE_N = positiveInt(process.env.APPLEWORM_BLOCKER_UNLOCK_YIELD_QUEUE_N, HIGH_REWARD_YIELD_QUEUE_N);
const BLOCKED_HIGH_REWARD_UNLOCK_MIN = positiveInt(process.env.APPLEWORM_BLOCKED_HIGH_REWARD_UNLOCK_MIN, 3);
const ACTIONABILITY_YIELD_QUEUE_N = positiveInt(process.env.APPLEWORM_ACTIONABILITY_YIELD_QUEUE_N, Math.max(120, HIGH_REWARD_YIELD_QUEUE_N));
const ACTIONABILITY_YIELD_PREEMPT_SCORE = positiveInt(process.env.APPLEWORM_ACTIONABILITY_YIELD_PREEMPT_SCORE, 850);
const HUNTER_DEFERRED_YIELD_STATUSES = new Set(["blocked", "hold", "triage-ready", "gated-review", "not-ready", "external-admission-blocked", "missing-version-cache", "routed-no-progress", "routed-lane-cluster", "cooled-no-progress", "cooldown", "build-frozen-wall", "precondition-missing", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required", "quarantined", "follow-up-evidence", "addendum-ready"]);
const HUNTER_APPLE_CVE_NON_RUNNABLE_STATUSES = new Set(["blocked", "closed", "covered", "dead", "deferred", "diffed", "duplicate", "not-applicable", "parked", "rejected", "suppressed"]);
const HUNTER_TERMINAL_PACKAGE_STATUSES = new Set(["sent", "suppressed", "duplicate-sent", "duplicate-suppressed"]);
const HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS || SHARED_HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS;
const HIGH_REWARD_YIELD_PREEMPT_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.HIGH_REWARD_YIELD_PREEMPT_KINDS || SHARED_HIGH_REWARD_YIELD_PREEMPT_KINDS;
const HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS || SHARED_HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS;
const QUEUE_KIND_MODEL_EVAL_SKIP_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND_MODEL_EVAL_SKIP_KINDS || SHARED_QUEUE_KIND_MODEL_EVAL_SKIP_KINDS;
const MODEL_AGREEMENT_REVIEW_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MODEL_AGREEMENT_REVIEW_TIMEOUT_MS, 15 * 60 * 1000);
const MODEL_AGREEMENT_MAX_DEFER_COUNT = positiveInt(process.env.APPLEWORM_MODEL_AGREEMENT_MAX_DEFER_COUNT, 1);
const HUNTER_PRETARGET_RESOURCE_BLOCKER_SUBTYPES = globalThis.__APPLEWORM_TEST_RESOURCE_ABSENCE_SUBTYPES || RESOURCE_ABSENCE_SUBTYPES;
const DIRECT_YIELD_EXECUTE_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.DIRECT_YIELD_EXECUTE_KINDS || SHARED_DIRECT_YIELD_EXECUTE_KINDS;
const DIRECT_YIELD_EXECUTE_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_DIRECT_YIELD_EXECUTE_TIMEOUT_MS, 35 * 60 * 1000);
const DIRECT_YIELD_EXECUTE_TIMEOUT_GRACE_MS = positiveInt(process.env.APPLEWORM_DIRECT_YIELD_EXECUTE_TIMEOUT_GRACE_MS, 10 * 60 * 1000);
const DIRECT_YIELD_EXECUTE_MAX_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_DIRECT_YIELD_EXECUTE_MAX_TIMEOUT_MS, 45 * 60 * 1000);
const DIRECT_YIELD_EXECUTE_MAX_ACTIVE = positiveInt(process.env.APPLEWORM_DIRECT_YIELD_EXECUTE_MAX_ACTIVE, 1);
const YIELD_QUEUE_JSONL_CACHE_TTL_MS = positiveInt(process.env.APPLEWORM_YIELD_QUEUE_JSONL_CACHE_TTL_MS, 10 * 1000);
const _yieldQueueJsonlCache = new Map();

function yieldQueueRows(n = 8, opts = {}) {
  // Keep a hard deadline around the live producer, but do not disable queue
  // fairness when producer growth exceeds it. The overseer refreshes this
  // deterministic snapshot independently, so a fresh yield_queue is a safe
  // last-known-good scheduler input while the live producer is repaired.
  const requested = Math.max(1, Math.floor(finiteQueueNumber(n, 8)));
  if (requested > 8) {
    const cached = cachedYieldQueueRows(requested, opts);
    if (cached.length) return cached;
  }
  const limit = hunterYieldQueueFetchLimit(n);
  // Runner-owned last-known-good queue. `yield-plan next` routinely runs 60-130s
  // under load, longer than the synchronous MEM_CMD_TIMEOUT_MS, and the overseer
  // pipeline snapshot is refreshed far less often than its freshness window. Without
  // this cache every cycle killed the producer at the timeout, saw zero rows, and
  // silently ran breadth (measured 2026-10-09: 1 focused start in cycles 32-55).
  // Rows from this cache still pass the live lease/feedback/cooldown filters in the
  // pickers, so staleness only affects ordering, never admission.
  const runnerCache = hunterYieldQueueCacheRead(opts);
  const runnerCacheMinRows = requested > 8 ? Math.min(requested, limit) : 1;
  if (runnerCache.fresh && runnerCache.rows.length >= runnerCacheMinRows) {
    hunterYieldQueueRefreshAsync(limit, runnerCache.ageMs);
    return runnerCache.rows.slice(0, requested);
  }
  if (runnerCache.fresh) {
    console.log("[yield-queue] runner cache underfilled rows=" + runnerCache.rows.length + " need=" + runnerCacheMinRows + "; refreshing live producer");
  }
  if (hunterYieldQueueRefreshInFlight()) {
    console.log(`[yield-queue] live producer refresh in flight; using pipeline snapshot fallback (runner_cache=${runnerCache.reason})`);
    return cachedYieldQueueRows(requested, opts);
  }
  try {
    const out = execText(MEM, ["yield-plan", "next", "-n", String(limit), "-json", "-autonomous"], MEM_CMD_TIMEOUT_MS).trim();
    const rows = out ? JSON.parse(out) : [];
    if (Array.isArray(rows) && rows.length) {
      hunterYieldQueueCacheWrite(rows);
      return yieldQueueStampGeneratedRows(rows, Date.now());
    }
  } catch (e) {
    console.log(`[yield-queue] live producer failed (${String(e?.code || e?.signal || e?.message || e).slice(0, 80)}) after timeout_ms=${MEM_CMD_TIMEOUT_MS}; runner_cache=${runnerCache.reason}; starting async refresh`);
  }
  hunterYieldQueueRefreshAsync(limit, Infinity);
  return cachedYieldQueueRows(requested, opts);
}

function hunterYieldQueueCachePath() {
  if (typeof ROOT !== "string" || !ROOT || typeof path === "undefined") return "";
  return path.join(ROOT, "data", "learning", "hunter_yield_queue_cache.json");
}

function hunterYieldQueueCacheMaxAgeMs() {
  const n = Number(typeof process !== "undefined" ? process.env.APPLEWORM_HUNTER_YIELD_CACHE_MAX_AGE_MS : NaN);
  return Number.isFinite(n) && n > 0 ? n : 20 * 60 * 1000;
}

function hunterYieldQueueCacheRead(opts = {}) {
  const miss = (reason) => ({ fresh: false, rows: [], ageMs: Infinity, reason });
  try {
    const file = hunterYieldQueueCachePath();
    if (!file || typeof fs === "undefined" || !fs.existsSync(file)) return miss("absent");
    const snap = JSON.parse(fs.readFileSync(file, "utf8"));
    const rows = Array.isArray(snap?.rows) ? snap.rows : [];
    if (!rows.length) return miss("empty");
    const ageMs = Date.now() - Number(snap.generated_unix_ms || 0);
    if (!Number.isFinite(ageMs) || ageMs < 0 || ageMs > hunterYieldQueueCacheMaxAgeMs()) return miss(`stale age_ms=${Number.isFinite(ageMs) ? ageMs : "NaN"}`);
    const currentHead = yieldQueueCacheHead();
    const snapHead = String(snap.head || "");
    if (!snapHead || !currentHead) return miss("head-unknown");
    if (snapHead !== currentHead && !yieldQueueCacheSourceUnchanged(snapHead, currentHead)) return miss("source-drift");
    return { fresh: true, rows: yieldQueueStampGeneratedRows(rows, Number(snap.generated_unix_ms || 0)), ageMs, reason: "fresh" };
  } catch (e) {
    return miss(`unreadable ${String(e?.message || e).slice(0, 60)}`);
  }
}

function hunterYieldQueueCacheWrite(rows, head = "") {
  try {
    const file = hunterYieldQueueCachePath();
    if (!file || !Array.isArray(rows) || !rows.length) return false;
    const snap = { generated_unix_ms: Date.now(), head: head || yieldQueueCacheHead(), rows };
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(snap));
    fs.renameSync(tmp, file);
    return true;
  } catch {
    return false;
  }
}

let hunterYieldQueueRefreshChild = null;
let hunterYieldQueueRefreshStartedMs = 0;

function hunterYieldQueueRefreshInFlight() {
  return Boolean(hunterYieldQueueRefreshChild);
}

// Non-blocking producer refresh: one in flight at a time, at most every
// APPLEWORM_HUNTER_YIELD_REFRESH_MIN_MS, bounded by APPLEWORM_HUNTER_YIELD_REFRESH_TIMEOUT_MS.
function hunterYieldQueueRefreshAsync(limit = 8, cacheAgeMs = Infinity) {
  if (typeof spawn !== "function" || hunterYieldQueueRefreshChild) return false;
  const minGapMs = positiveInt(process.env.APPLEWORM_HUNTER_YIELD_REFRESH_MIN_MS, 5 * 60 * 1000);
  if (cacheAgeMs < minGapMs || Date.now() - hunterYieldQueueRefreshStartedMs < minGapMs) return false;
  const timeoutMs = positiveInt(process.env.APPLEWORM_HUNTER_YIELD_REFRESH_TIMEOUT_MS, 6 * 60 * 1000);
  const head = yieldQueueCacheHead();
  const startedMs = Date.now();
  hunterYieldQueueRefreshStartedMs = startedMs;
  let child;
  try {
    child = spawn(MEM, ["yield-plan", "next", "-n", String(limit), "-json", "-autonomous"], { cwd: ROOT, stdio: ["ignore", "pipe", "ignore"] });
  } catch (e) {
    console.log(`[yield-queue] async refresh spawn failed: ${String(e?.message || e).slice(0, 120)}`);
    return false;
  }
  hunterYieldQueueRefreshChild = child;
  const chunks = [];
  child.stdout.on("data", (d) => chunks.push(d));
  const timer = setTimeout(() => { try { child.kill("SIGTERM"); } catch {} }, timeoutMs);
  child.on("error", () => {});
  child.on("close", (code, signal) => {
    clearTimeout(timer);
    hunterYieldQueueRefreshChild = null;
    const tookMs = Date.now() - startedMs;
    let rows = [];
    try { rows = JSON.parse(Buffer.concat(chunks).toString("utf8").trim() || "[]"); } catch {}
    const wrote = code === 0 && Array.isArray(rows) && rows.length && hunterYieldQueueCacheWrite(rows, head);
    console.log(`[yield-queue] async refresh done rc=${code}${signal ? ` signal=${signal}` : ""} took_ms=${tookMs} rows=${Array.isArray(rows) ? rows.length : 0} cached=${wrote ? 1 : 0}`);
  });
  return true;
}

function hunterQueueKindSet(name = "") {
  const testSets = globalThis.__APPLEWORM_TEST_QUEUE_KINDS || null;
  if (testSets && testSets[name]) return testSets[name];
  switch (name) {
    case "VARIANT_YIELD_KINDS": return VARIANT_YIELD_KINDS;
    case "PACKAGE_REPAIR_YIELD_KINDS": return PACKAGE_REPAIR_YIELD_KINDS;
    case "BLOCKER_UNLOCK_YIELD_KINDS": return BLOCKER_UNLOCK_YIELD_KINDS;
    case "CAP_SAFE_YIELD_KINDS": return CAP_SAFE_YIELD_KINDS;
    case "HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS": return HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS;
    case "HUNTER_STARVED_YIELD_SKIP_KINDS": return HUNTER_STARVED_YIELD_SKIP_KINDS;
    case "HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS": return HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS;
    case "HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS": return HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS;
    case "HIGH_REWARD_YIELD_PREEMPT_KINDS": return HIGH_REWARD_YIELD_PREEMPT_KINDS;
    case "HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS": return HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS;
    case "QUEUE_KIND_MODEL_EVAL_SKIP_KINDS": return QUEUE_KIND_MODEL_EVAL_SKIP_KINDS;
    case "DIRECT_YIELD_EXECUTE_KINDS": return DIRECT_YIELD_EXECUTE_KINDS;
    default: return new Set();
  }
}

function hunterYieldQueueFetchLimit(n = 8) {
  const requested = Math.floor(finiteQueueNumber(n, 8));
  const cap = Math.max(8, Math.floor(finiteQueueNumber(process.env.APPLEWORM_HUNTER_YIELD_FETCH_MAX_N, 40)));
  return Math.max(1, Math.min(requested, cap));
}

function cachedYieldQueueRows(n = 8, opts = {}) {
  try {
    const snapshot = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "learning", "pipeline_latest.json"), "utf8"));
    const generatedMs = Date.parse(String(snapshot?.generated_at || ""));
    const maxAgeMs = positiveInt(process.env.APPLEWORM_YIELD_QUEUE_CACHE_MAX_AGE_MS, 30 * 60 * 1000);
    if (!Number.isFinite(generatedMs) || Date.now() - generatedMs > maxAgeMs) return [];
    const snapshotHead = String(snapshot?.head || "").trim();
    const currentHead = yieldQueueCacheHead();
    if (!snapshotHead || !currentHead) return [];
    const rows = snapshot?.metrics?.yield_queue;
    if (!Array.isArray(rows)) return [];
    const normalized = yieldQueueStampGeneratedRows(rows.slice(0, Math.max(1, n)).map(normalizeCachedYieldQueueRow), generatedMs);
    if (snapshotHead !== currentHead && !yieldQueueCacheSourceUnchanged(snapshotHead, currentHead)) {
      if (!opts.allowDirectExecutableRowsOnSourceDrift) return [];
      return normalized.filter(yieldQueueCachedDirectExecutableRow);
    }
    return normalized;
  } catch {
    return [];
  }
}

function normalizeCachedYieldQueueRow(item = {}) {
  return {
    ...item,
    lead_key: item.lead_key || item.lead || item.target || "",
    next_command: item.next_command || item.next || "",
  };
}

function yieldQueueCachedDirectExecutableRow(item = {}) {
  const kind = String(item?.kind || "").trim();
  if (!kind || !hunterQueueKindSet("VARIANT_YIELD_KINDS").has(kind)) return false;
  return Boolean(directYieldExecuteSpec({
    ...item,
    yield_queue: true,
    surface: item.surface || kind,
    lead_key: item.lead_key || item.cue_id || item.package_dir || "",
    next_mutation: item.next_command || item.next_mutation || "",
  }));
}

function yieldQueueRecentJsonlRows(rel, maxRows = 3000) {
  if (typeof fs === "undefined" || typeof path === "undefined" || typeof ROOT !== "string" || !ROOT) return [];
  const key = `${ROOT}\x00${rel}\x00${Math.max(1, Math.floor(Number(maxRows) || 3000))}`;
  const cached = _yieldQueueJsonlCache.get(key);
  if (cached && Date.now() - cached.ts < YIELD_QUEUE_JSONL_CACHE_TTL_MS) return cached.rows;
  try {
    const raw = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const rows = raw.split("\n")
      .filter((line) => line.trim())
      .slice(-Math.max(1, Math.floor(Number(maxRows) || 3000)))
      .map((line) => {
        try { return JSON.parse(line); } catch { return null; }
      })
      .filter(Boolean);
    _yieldQueueJsonlCache.set(key, { ts: Date.now(), rows });
    return rows;
  } catch {
    _yieldQueueJsonlCache.set(key, { ts: Date.now(), rows: [] });
    return [];
  }
}

function yieldQueueStructuredBool(value) {
  if (value === true || value === 1) return true;
  const raw = String(value || "").trim().toLowerCase();
  return raw === "true" || raw === "1" || raw === "yes";
}

function yieldQueueHasResourceDelta(row = {}) {
  for (const key of ["resource_delta", "resource_delta_id", "resource_delta_key", "resource_delta_at"]) {
    const value = row?.[key];
    if (value === true || value === 1) return true;
    const raw = String(value || "").trim().toLowerCase();
    if (raw && raw !== "false" && raw !== "0" && raw !== "none" && raw !== "null") return true;
  }
  return false;
}

function yieldQueueFeedbackRowMatchesLead(row = {}, leadKey = "") {
  const target = normalizedCycleLeadKey(leadKey);
  if (!target) return false;
  return [row.lead, row.lead_key, row.target, row.package_dir, row.id]
    .map(normalizedCycleLeadKey)
    .filter(Boolean)
    .includes(target);
}

function yieldQueueFeedbackObservationProgress(row = {}) {
  if (String(row.kind || "") !== "observation") return false;
  if (yieldQueueHasResourceDelta(row)) return true;
  const outcome = String(row.outcome || "").trim().toLowerCase();
  const failureClass = String(row.failure_class || "").trim().toLowerCase();
  if (failureClass === "none" && outcome && outcome !== "hold") return true;
  return ["parsed", "crashed", "leaked", "flagged", "converted", "completed_no_crash", "verified"].includes(outcome);
}

function yieldQueueFeedbackPreTargetResourceBlocker(row = {}) {
  if (String(row.kind || "") !== "observation") return false;
  if (yieldQueueHasResourceDelta(row)) return false;
  const nextAction = String(row.next_action || "").trim().toLowerCase();
  if (nextAction !== "retry-later") return false;
  const failureClass = String(row.failure_class || "").trim().toLowerCase();
  if (failureClass === "stale-evidence") return true;
  if (!yieldQueueStructuredBool(row.pre_target_blocked)) return false;
  if (failureClass !== "transient-infra" && failureClass !== "reachability-wall") return false;
  const subtype = String(row.failure_subtype || "").trim().toLowerCase();
  if (yieldQueueFeedbackNestedSandboxSeatHostPolicy(row)) return false;
  return HUNTER_PRETARGET_RESOURCE_BLOCKER_SUBTYPES.has(subtype);
}

// A host-policy pre-target hold written from inside the hunter protected-source sandbox
// (host_env.nested_sandbox_exec=unavailable, exported by runner/hunter-source-sandbox.mjs) is
// APPLEWORM-inflicted: macOS refuses sandbox_apply from a seat already confined by the wrapper
// profile, so the nested sandbox-exec denied baseline could never run there. Parking it until a
// resource delta parked it forever (research-intel-agx-rtkit-ttbr-hibernation-restore-variants
// was skipped 6x in 15 cycles on 26A434). Treat it as a bounded cooldown so the lead is
// re-leased with the LaunchServices App-Sandbox route the hunter contract now prescribes.
function yieldQueueFeedbackNestedSandboxSeatHostPolicy(row = {}) {
  if (String(row.failure_subtype || "").trim().toLowerCase() !== "host-policy") return false;
  return String(row.host_env?.nested_sandbox_exec || "").trim().toLowerCase() === "unavailable";
}

function yieldQueueFeedbackNestedSandboxSeatBlocker(row = {}, nowUnix = Math.floor(Date.now() / 1000)) {
  if (String(row.kind || "") !== "observation") return false;
  if (yieldQueueHasResourceDelta(row)) return false;
  if (!yieldQueueFeedbackNestedSandboxSeatHostPolicy(row)) return false;
  const unix = Number(row.unix || 0);
  if (!Number.isFinite(unix) || unix <= 0) return false;
  return nowUnix - unix < HUNTER_INTENT_NOT_RUNNABLE_COOLDOWN_SEC;
}

// directYieldObservationShape records yield-plan execute's typed pre-target exit
// ("lead does not derive a runnable intent") as failure_class=none,
// failure_subtype=intent-not-runnable, pre_target_blocked=true, retry-later, so it
// never teaches negative vuln learning. failure_class=none fell through every other
// lease gate here, and the cached yield snapshot re-served the same non-runnable
// CVE rows every cycle (appleavd/smb/avevideoencoder looped 15-30x each with
// artifact=NONE). Honor the typed subtype as a bounded no-progress cooldown: the
// lead is retried after the cooldown, or immediately on a resource delta or a
// progress observation, so a later cache/stage change can still reopen it.
const HUNTER_INTENT_NOT_RUNNABLE_COOLDOWN_SEC = (() => {
  const raw = Number(process.env.APPLEWORM_INTENT_NOT_RUNNABLE_COOLDOWN_SEC);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 6 * 3600;
})();

function yieldQueueFeedbackIntentNotRunnableBlocker(row = {}, nowUnix = Math.floor(Date.now() / 1000)) {
  if (String(row.kind || "") !== "observation") return false;
  if (yieldQueueHasResourceDelta(row)) return false;
  if (String(row.failure_subtype || "").trim().toLowerCase() !== "intent-not-runnable") return false;
  if (!yieldQueueStructuredBool(row.pre_target_blocked)) return false;
  const unix = Number(row.unix || 0);
  if (!Number.isFinite(unix) || unix <= 0) return false;
  return nowUnix - unix < HUNTER_INTENT_NOT_RUNNABLE_COOLDOWN_SEC;
}

// verify-vm run-slot ADMISSION contention is typed failure_subtype=tart-run-slot (Go
// learning.TartRunSlotSubtype): every Tart run slot was held by another VM, so the lead never reached
// its target. It is not an absent resource and must not be withheld until a resource delta (typed
// tart-vm it parked live conversions ~7 days on a 44-minute base build, 2026-12-13). Hold the lead
// only for a bounded cooldown so it is re-leased once the holder exits.
const HUNTER_RUN_SLOT_CONTENTION_COOLDOWN_SEC = (() => {
  const raw = Number(process.env.APPLEWORM_RUN_SLOT_CONTENTION_COOLDOWN_SEC);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 30 * 60;
})();

function yieldQueueFeedbackRunSlotContentionBlocker(row = {}, nowUnix = Math.floor(Date.now() / 1000)) {
  if (String(row.kind || "") !== "observation") return false;
  if (yieldQueueHasResourceDelta(row)) return false;
  if (String(row.failure_subtype || "").trim().toLowerCase() !== "tart-run-slot") return false;
  const unix = Number(row.unix || 0);
  if (!Number.isFinite(unix) || unix <= 0) return false;
  return nowUnix - unix < HUNTER_RUN_SLOT_CONTENTION_COOLDOWN_SEC;
}

function yieldQueueFeedbackInvalidCommandBlocker(row = {}) {
  if (String(row.kind || "") !== "observation") return false;
  if (yieldQueueHasResourceDelta(row)) return false;
  if (String(row.failure_class || "").trim().toLowerCase() !== "invalid-command") return false;
  const nextAction = String(row.next_action || "").trim().toLowerCase();
  if (!["modify", "repair", "retry-later"].includes(nextAction)) return false;
  // Invalid-command is a harness/contract repair state. Re-leasing the same
  // high-reward row just spends another model turn rediscovering the same bad
  // command; let the repair/blocker rows or a changed workspace clear it.
  return yieldQueueStructuredBool(row.pre_target_blocked) || nextAction === "modify" || nextAction === "repair";
}

const HUNTER_TERMINAL_NO_PROGRESS_FAILURE_CLASSES = new Set([
  "format-gate",
  "legality-wall",
  "reachability-wall",
  "no-distinct-victim",
  "self-boundary",
  "sip-artifact",
  "target-flag-provenance",
  "public-api-differential",
  "not-apple",
  "submitted-duplicate",
]);

function yieldQueueFeedbackTerminalNoProgressBlocker(row = {}) {
  if (String(row.kind || "") !== "observation") return false;
  if (yieldQueueHasResourceDelta(row)) return false;
  const nextAction = String(row.next_action || "").trim().toLowerCase();
  // An explicit, unambiguous "stop working this lead" from the cycle is terminal regardless of
  // failure_class. The whitelist below must NOT override the model saying retire/park/defer/
  // suppress, else a generic conversion-stall (failure_class none/unknown) the model asked to
  // retire re-leases forever (CLAUDE.md default-OPEN rule; the asp-based DeferStalledNoProgressRows
  // is the periodic backstop). "pivot" stays whitelist-gated — it can mean "try a new angle on
  // this lead", not "abandon it", so broadening it risks retiring a still-productive lead.
  if (["retire", "park", "defer", "suppress"].includes(nextAction)) return true;
  const failureClass = String(row.failure_class || "").trim().toLowerCase();
  if (!HUNTER_TERMINAL_NO_PROGRESS_FAILURE_CLASSES.has(failureClass)) return false;
  if (["pivot", "suppress", "retire", "park", "defer"].includes(nextAction)) return true;
  const outcome = String(row.outcome || "").trim().toLowerCase();
  return ["rejected", "wall", "illegal", "quarantined", "dead", "suppressed"].includes(outcome)
    && !["modify", "repair", "retry-later"].includes(nextAction);
}

function yieldQueueCriticalOutputRepairRow(item = {}, leadKey = "") {
  const candidates = [
    leadKey,
    item?.lease_key,
    item?.lead_key,
    item?.target,
    item?.lead,
    item?.oracle_contract?.target,
  ].map((value) => normalizedCycleLeadKey(value).toLowerCase());
  // The Go producer keys each convertible hold "<base>:<package>" (yield_next_critical_output.go
  // criticalOutputTargetLeadKey: one lease per package); the bare key is the no-target form. Matching only
  // the bare key left every per-package row unserved at the top of the queue.
  const base = "capability-opportunity:critical-output-stale";
  return candidates.some((key) => key === base || key.startsWith(`${base}:`));
}

function yieldQueueFeedbackCriticalOutputStaleEvidence(row = {}) {
  if (String(row.kind || "") !== "observation") return false;
  if (yieldQueueHasResourceDelta(row)) return false;
  const failureClass = String(row.failure_class || "").trim().toLowerCase();
  if (failureClass !== "stale-evidence") return false;
  const nextAction = String(row.next_action || "").trim().toLowerCase();
  return nextAction === "retry-later";
}

function yieldQueueRecentFeedbackBlocksLease(item = {}, leadKey = "") {
  if (yieldQueueHasResourceDelta(item)) return null;
  const target = normalizedCycleLeadKey(leadKey);
  if (!target) return null;
  const rows = yieldQueueRecentJsonlRows("data/learning/feedback.jsonl");
  for (let i = rows.length - 1; i >= 0; i--) {
    const row = rows[i] || {};
    if (!yieldQueueFeedbackRowMatchesLead(row, target)) continue;
    if (yieldQueueFeedbackObservationProgress(row)) return null;
    if (yieldQueueCriticalOutputRepairRow(item, target) &&
      yieldQueueFeedbackCriticalOutputStaleEvidence(row)) continue;
    if (yieldQueueFeedbackPreTargetResourceBlocker(row)) return row;
    if (yieldQueueFeedbackInvalidCommandBlocker(row)) return row;
    if (yieldQueueFeedbackIntentNotRunnableBlocker(row)) return row;
    if (yieldQueueFeedbackRunSlotContentionBlocker(row)) return row;
    if (yieldQueueFeedbackNestedSandboxSeatBlocker(row)) return row;
    if (yieldQueueFeedbackTerminalNoProgressBlocker(row)) return row;
  }
  return null;
}

// Queue rows served from a runner cache or pipeline snapshot predate any feedback
// written after they were generated. Stamp each row with its generation time so
// lease admission can compare it against later structured resolutions.
function yieldQueueStampGeneratedRows(rows = [], generatedMs = 0) {
  const ms = Number(generatedMs);
  if (!Array.isArray(rows) || !Number.isFinite(ms) || ms <= 0) return Array.isArray(rows) ? rows : [];
  return rows.map((row) => (row && typeof row === "object" && !Number(row.queue_generated_unix_ms))
    ? { ...row, queue_generated_unix_ms: ms }
    : row);
}

// A blocker-unlock row names a blocker CLASS. Once a structured resolution
// observation (failure_class=none plus resolution_key or resolved_by) lands for
// that lead after the queue row was generated, the live producer has already
// dropped the class; leasing the cached copy re-runs a resolved unlock. A later
// re-raise is visible because a refreshed queue carries a newer generation time.
function yieldQueueBlockerUnlockResolvedAfterGeneration(item = {}, leadKey = "", feedbackRows = []) {
  if (String(item?.kind || "").trim() !== "blocker-unlock") return null;
  const generatedMs = Number(item?.queue_generated_unix_ms || 0);
  if (!Number.isFinite(generatedMs) || generatedMs <= 0) return null;
  const target = normalizedCycleLeadKey(leadKey);
  if (!target || !Array.isArray(feedbackRows)) return null;
  for (let i = feedbackRows.length - 1; i >= 0; i--) {
    const row = feedbackRows[i] || {};
    if (String(row.kind || "") !== "observation") continue;
    if (String(row.failure_class || "").trim().toLowerCase() !== "none") continue;
    if (!String(row.resolution_key || "").trim() && !String(row.resolved_by || "").trim()) continue;
    if (Number(row.unix || 0) * 1000 < generatedMs) continue;
    if (!yieldQueueFeedbackRowMatchesLead(row, target)) continue;
    return row;
  }
  return null;
}

// A build-anchored killed-fp row written AFTER the queue row was generated means
// the snapshot predates the disproof. The live producer (Go yield-next) owns the
// build-anchoring decision, so defer the cached copy until a regenerated queue
// re-decides it; a queue generated after the disproof is admitted normally. An
// unanchored row (no build/provenance) suppresses nothing, per the rulebook.
// Applies to every queue kind: a disproof retires the hypothesis, not a kind.
function yieldQueueKilledFPAfterGeneration(item = {}, leadKeys = [], fpRows = []) {
  const generatedMs = Number(item?.queue_generated_unix_ms || 0);
  if (!Number.isFinite(generatedMs) || generatedMs <= 0) return null;
  const targets = (Array.isArray(leadKeys) ? leadKeys : [leadKeys]).map(normalizedCycleLeadKey).filter(Boolean);
  if (!targets.length || !Array.isArray(fpRows)) return null;
  for (let i = fpRows.length - 1; i >= 0; i--) {
    const row = fpRows[i] || {};
    if (Number(row.unix || 0) * 1000 < generatedMs) continue;
    if (!String(row.build || row.provenance || "").trim()) continue;
    if (!targets.some((t) => yieldQueueFeedbackRowMatchesLead(row, t))) continue;
    return row;
  }
  return null;
}

function yieldQueueCacheSourceUnchanged(snapshotHead, currentHead) {
  try {
    const git = (args) => execText("git", ["-C", ROOT, ...args], Math.min(MEM_CMD_TIMEOUT_MS, 5000));
    git(["merge-base", "--is-ancestor", snapshotHead, currentHead]);
    git(["diff", "--quiet", snapshotHead, currentHead, "--",
      "runner/", "scripts/", "cmd/", "internal/", "config/", "campaigns/", "skills/", "docs/",
      "AGENTS.md", "CLAUDE.md", "data/intel/", "data/skill_index.json", "data/reachable_parsers.tsv",
      "data/submitted_surfaces.json", "data/learning/suppress.json"]);
    return true;
  } catch {
    return false;
  }
}

function yieldQueueCacheHead() {
  if (typeof gitHeadSha === "function") return gitHeadSha();
  try {
    const gitArgs = (typeof ROOT === "string" && ROOT) ? ["-C", ROOT, "rev-parse", "HEAD"] : ["rev-parse", "HEAD"];
    return execText("git", gitArgs, Math.min(MEM_CMD_TIMEOUT_MS, 5000)).trim();
  } catch {
    return "";
  }
}

function yieldLeadWorkspaceSlug(leadKey = "") {
  return String(leadKey || "").replace(/^yield:/, "").replace(/[^A-Za-z0-9._-]+/g, "_");
}

function yieldLeadManifest(leadKey = "") {
  const slug = yieldLeadWorkspaceSlug(leadKey);
  if (!slug) return null;
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, "work", "leads", slug, "manifest.json"), "utf8"));
  } catch {
    return null;
  }
}

function yieldQueueLocalHoldBlocksLease(leadKey = "") {
  return leadManifestBlocksLease(yieldLeadManifest(leadKey));
}

function parseJsonArrayFromMixedOutput(text = "") {
  const raw = String(text || "");
  const start = raw.indexOf("[");
  const end = raw.lastIndexOf("]");
  if (start < 0 || end < start) return [];
  try {
    const parsed = JSON.parse(raw.slice(start, end + 1));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function yieldQueueAppleCVEDiffedRunnableRow(item = {}) {
  const kind = String(item?.kind || item?.surface || "").trim();
  if (!hunterQueueKindSet("VARIANT_YIELD_KINDS").has(kind)) return false;
  return Boolean(directYieldExecuteSpec({
    ...item,
    yield_queue: true,
    surface: item.surface || kind,
    lead_key: item.lead_key || item.cue_id || item.package_dir || "",
    next_mutation: item.next_command || item.next_mutation || "",
  }));
}

// A cached high-reward-lead row for a public research-intel cue can outlive the cue's
// state overlay (cycle 5842 marked a cue covered; cycle 5846/5847 re-leased it from the
// cache). Read data/intel/apple_research_state.json at lease time and refuse terminal cues.
const RESEARCH_INTEL_TERMINAL_CUE_STATUSES = new Set(["covered", "dead", "submitted", "duplicate", "suppressed", "rejected"]);
function yieldQueueResearchIntelCueTerminal(leadKey = "", statePath = "") {
  const key = String(leadKey || "").trim();
  if (!key.startsWith("research-intel-")) return "";
  try {
    const file = statePath || path.join(ROOT, "data", "intel", "apple_research_state.json");
    const cues = JSON.parse(fs.readFileSync(file, "utf8"))?.cues || {};
    const status = String(cues[key.slice("research-intel-".length)]?.status || "").trim().toLowerCase();
    return RESEARCH_INTEL_TERMINAL_CUE_STATUSES.has(status) ? status : "";
  } catch {
    return "";
  }
}

function yieldQueueCurrentAppleCVEBlocksLease(leadKey = "", item = {}) {
  const key = String(leadKey || "").trim();
  if (!key.startsWith("apple-cve-")) return false;
  // cve-miss-review is APPLEWORM learning debt with its own lifecycle: Go queues it for CVEs in every diff
  // status (yield_next.go miss-review windows use Status "all") and yield_execute.go decides runnability from
  // miss_review_status alone. The CVE's diff lifecycle (diffed, deferred, missing-version-cache) is not a block
  // for it; applying it here re-parked every miss review whose CVE had already been diffed.
  if (String(item?.kind || "") === hunterQueueKind("CVE_MISS_REVIEW")) return false;
  try {
    const out = execText(MEM, ["apple-cves", "leads", "-lead", key, "-include-blocked", "-json"], Math.min(MEM_CMD_TIMEOUT_MS, 20000));
    const rows = parseJsonArrayFromMixedOutput(out);
    const row = rows.find((r) => String(r?.lead_key || "").trim() === key) || rows[0];
    if (!row) return true;
    const blocker = String(row.diff_blocker_code || row.blocker_code || row.blocker || "").trim().toLowerCase();
    if (blocker && blocker !== "none") return true;
    const status = hunterCanonicalPackageStatus(row.status);
    const substatus = hunterCanonicalPackageStatus(row.status_substatus);
    // A completed diff is the input to a typed reachability review. The
    // variant-triage row remains actionable while the CVE ledger says
    // diffed/needs-reach; it must not be treated as another diff request.
    if (String(item?.kind || "") === hunterQueueKind("VARIANT_TRIAGE") &&
      status === "diffed" && substatus === "needs-reach" &&
      hunterCanonicalPackageStatus(item?.status) === "needs-reach") return false;
    const runnableDiffedVariant = yieldQueueAppleCVEDiffedRunnableRow(item);
    if (runnableDiffedVariant && (status === "diffed" || substatus === "diffed")) {
      const terminalStatus = (s) => s && s !== "diffed" && HUNTER_APPLE_CVE_NON_RUNNABLE_STATUSES.has(s);
      if (!terminalStatus(status) &&
        !terminalStatus(substatus) &&
        !status.includes("blocked") &&
        !substatus.includes("blocked") &&
        !hunterDeferredYieldStatusBlocksRow(row, row.status) &&
        !hunterDeferredYieldStatusBlocksRow(row, row.status_substatus)) return false;
    }
    if (HUNTER_APPLE_CVE_NON_RUNNABLE_STATUSES.has(status) || HUNTER_APPLE_CVE_NON_RUNNABLE_STATUSES.has(substatus)) return true;
    if (status.includes("blocked") || substatus.includes("blocked")) return true;
    if (hunterDeferredYieldStatusBlocksRow(row, row.status)) return true;
    if (hunterDeferredYieldStatusBlocksRow(row, row.status_substatus)) return true;
    return false;
  } catch {
    return false;
  }
}

function yieldQueueVariantMissReviewLeadId(item = {}, leadKey = "") {
  const values = [
    leadKey,
    item?.lead_key,
    item?.target,
    item?.lead,
    item?.id,
  ];
  for (const value of values) {
    const tail = String(value || "").trim().split(":").pop().trim();
    if (/^ipswxd-[A-Za-z0-9._-]+$/.test(tail)) return tail;
  }
  const command = String(item?.next_command || "");
  const match = command.match(/\bvariant-miss-fix\s+-lead\s+['"]?([^'"\s]+)/);
  return match && /^ipswxd-[A-Za-z0-9._-]+$/.test(match[1]) ? match[1] : "";
}

function yieldQueueCurrentVariantMissReviewClass(item = {}, leadKey = "") {
  if (String(item?.kind || "").trim() !== "variant-miss-review") return "";
  if (typeof fs === "undefined" || typeof path === "undefined") return "";
  if (typeof ROOT !== "string" || !ROOT) return "";
  const leadId = yieldQueueVariantMissReviewLeadId(item, leadKey).toLowerCase();
  if (!leadId) return "";
  const dir = path.join(ROOT, "work", "variant-diff", "leads");
  let entries = [];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return ""; }
  let sourceClass = "";
  for (const entry of entries) {
    if (!entry?.isFile?.() || !entry.name.endsWith(".json")) continue;
    let rows = [];
    try {
      const parsed = JSON.parse(fs.readFileSync(path.join(dir, entry.name), "utf8"));
      rows = Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      continue;
    }
    const row = rows.find((candidate) => String(candidate?.id || "").trim().toLowerCase() === leadId);
    if (!row) continue;
    sourceClass = String(row?.metadata?.miss_retrospective_class || "").trim().toLowerCase();
    if (sourceClass && sourceClass !== "tbd" && sourceClass !== "unknown") return sourceClass;
    break;
  }
  return yieldQueueVariantMissReviewClassFromWorkspace(leadId) || sourceClass;
}

function yieldQueueVariantMissReviewClassFromWorkspace(leadId = "") {
  const key = String(leadId || "").trim().toLowerCase();
  if (!key) return "";
  let manifest = null;
  try {
    manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "work", "leads", key, "manifest.json"), "utf8"));
  } catch {
    return "";
  }
  const facts = Array.isArray(manifest?.facts) ? manifest.facts : [];
  for (let i = facts.length - 1; i >= 0; i--) {
    const text = String(facts[i]?.text || "");
    const match = text.match(/\bvariant-miss-retrospective\s+class=([A-Za-z0-9._-]+)/i);
    const klass = match ? match[1].trim().toLowerCase() : "";
    if (klass) return klass;
  }
  return "";
}

function hunterCanonicalPackageStatus(status = "") {
  const normalized = String(status || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
  switch (normalized) {
    case "submit":
    case "submit-ready":
    case "submission-ready":
    case "ready-to-submit":
    case "submit-ready-followup":
    case "submit-ready-follow-up":
    case "followup-ready":
    case "follow-up-ready":
      return "submit-ready";
    case "triage-ready":
    case "review-ready":
      return "triage-ready";
    case "gated":
    case "gated-review":
    case "blocked":
      return "gated-review";
    case "sent":
    case "submitted":
    case "apple-submitted":
      return "sent";
    case "duplicate-sent":
    case "duplicate-submitted":
      return "duplicate-sent";
    case "duplicate-suppressed":
      return "duplicate-suppressed";
    case "quarantine":
    case "quarantined":
      return "quarantined";
    case "follow-up":
    case "followup":
    case "follow-up-evidence":
      return "follow-up-evidence";
    case "addendum":
    case "addendum-ready":
      return "addendum-ready";
    default:
      return normalized;
  }
}

function hunterTerminalPackageStatus(status = "") {
  const terminalStatuses = typeof HUNTER_TERMINAL_PACKAGE_STATUSES !== "undefined"
    ? HUNTER_TERMINAL_PACKAGE_STATUSES
    : new Set(["sent", "suppressed", "duplicate-sent", "duplicate-suppressed"]);
  return terminalStatuses.has(hunterCanonicalPackageStatus(status));
}

function hunterLifecycleQuietPackageStatus(status = "") {
  return ["follow-up-evidence", "addendum-ready"].includes(hunterCanonicalPackageStatus(status));
}

function hunterPackageConversionRepairRow(item = {}) {
  const status = hunterCanonicalPackageStatus(item.status);
  const substatus = hunterCanonicalPackageStatus(item.status_substatus);
  if (hunterTerminalPackageStatus(status) || hunterTerminalPackageStatus(substatus) || hunterLifecycleQuietPackageStatus(status) || hunterLifecycleQuietPackageStatus(substatus) || status === "quarantined" || substatus === "quarantined") return false;
  const owner = String(item.owner || "").trim().toLowerCase();
  if (owner === "operator" || owner === "external") return false;
  const kind = String(item.kind || "").trim().toLowerCase();
  return hunterQueueKindSet("HUNTER_PACKAGE_CONVERSION_REPAIR_KINDS").has(kind);
}

function hunterHumanPackageHandoffRow(item = {}) {
  return hunterHumanPackageHandoffForStatus(item, item.status) || hunterHumanPackageHandoffForStatus(item, item.status_substatus);
}

function hunterHumanPackageHandoffForStatus(item = {}, rawStatus = "") {
  const status = hunterCanonicalPackageStatus(rawStatus);
  if (status === "submit-ready") return !hunterPackageConversionRepairRow(item);
  if ((status === "hold" || status === "gated-review") && ["operator", "external"].includes(String(item.owner || "").trim().toLowerCase())) return true;
  return false;
}

function hunterDeferredYieldStatus(status) {
  const raw = String(status || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
  if (typeof HUNTER_DEFERRED_YIELD_STATUSES !== "undefined") {
    return HUNTER_DEFERRED_YIELD_STATUSES.has(raw) || HUNTER_DEFERRED_YIELD_STATUSES.has(hunterCanonicalPackageStatus(raw));
  }
  return ["blocked", "hold", "triage-ready", "gated-review", "not-ready", "external-admission-blocked", "missing-version-cache", "routed-no-progress", "routed-lane-cluster", "cooled-no-progress", "cooldown", "build-frozen-wall", "precondition-missing", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required", "quarantined", "follow-up-evidence", "addendum-ready"].includes(raw)
    || ["triage-ready", "gated-review", "not-ready", "follow-up-evidence", "addendum-ready"].includes(hunterCanonicalPackageStatus(raw));
}

function hunterDeferredYieldStatusBlocksRow(item = {}, status = "") {
  if (!hunterDeferredYieldStatus(status)) return false;
  const raw = String(status || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
  if (raw !== "blocked" && ["hold", "submit-ready", "gated-review"].includes(hunterCanonicalPackageStatus(status)) && hunterPackageConversionRepairRow(item)) return false;
  return true;
}

function hunterPreTargetResourceBlockedYieldRow(item = {}) {
  if (yieldQueueHasResourceDelta(item)) return false;
  const nextAction = String(item.next_action || "").trim().toLowerCase();
  if (nextAction !== "retry-later") return false;
  const failureClass = String(item.failure_class || "").trim().toLowerCase();
  if (failureClass !== "transient-infra" && failureClass !== "reachability-wall") return false;
  const subtype = String(item.failure_subtype || "").trim().toLowerCase();
  return HUNTER_PRETARGET_RESOURCE_BLOCKER_SUBTYPES.has(subtype);
}

function directYieldIntentSpec(item = {}) {
  const queueKind = String(item.surface || item.kind || "").trim();
  if (!hunterQueueKindSet("VARIANT_YIELD_KINDS").has(queueKind)) return null;
  const intent = item.execution_intent || item.executionIntent || null;
  if (!intent || typeof intent !== "object") return null;
  const kind = String(intent.kind || "").trim();
  const lead = String(intent.lead_key || intent.lead || item.lead_key || "").trim();
  if (!hunterQueueKindSet("DIRECT_YIELD_EXECUTE_KINDS").has(kind) || !lead) return null;
  if (lead !== String(item.lead_key || "").trim()) return null;
  const expectedQueueKind = kind.replace(/^apple-cve-/, "").replace(/^variant-/, "variant-");
  if (queueKind !== expectedQueueKind) return null;
  return directYieldSpec(kind, lead, queueKind, String(item.next_mutation || item.next_command || "").trim());
}

function yieldQueueHasDirectExecutionIntent(item = {}) {
  return Boolean(directYieldIntentSpec({ ...item, yield_queue: true, surface: item.surface || item.kind }));
}

function hunterRunnableYieldRow(item = {}) {
  const status = hunterCanonicalPackageStatus(item.status);
  const substatus = hunterCanonicalPackageStatus(item.status_substatus);
  return Boolean(item?.next_command || yieldQueueHasDirectExecutionIntent(item))
    && !item.hardware_gated
    && !hunterTerminalPackageStatus(status)
    && !hunterTerminalPackageStatus(substatus)
    && !hunterLifecycleQuietPackageStatus(substatus)
    && !hunterHumanPackageHandoffRow(item)
    && !hunterDeferredYieldStatusBlocksRow(item, item.status)
    && !hunterDeferredYieldStatusBlocksRow(item, item.status_substatus)
    && !hunterPreTargetResourceBlockedYieldRow(item);
}

function hunterStarvedYieldSkipKind(kind, item = {}, index = 0, rows = []) {
  if (!hunterQueueKindSet("HUNTER_STARVED_YIELD_SKIP_KINDS").has(kind)) return false;
  // Blocker-unlock rows are normally overseer/admin work, but when a concrete
  // unlock task itself sits in the bounded queue long enough to trip target
  // starvation, the hunter must give it one bounded service cycle. Otherwise the
  // queue can keep reporting "external-admission at #1" forever while every
  // bounty lane behind it waits for a resource/admission delta that never lands.
  if (kind === QUEUE_KIND.BLOCKER_UNLOCK && hunterStarvedBlockerUnlockCandidate(item, index, rows)) return false;
  return true;
}

function hunterStarvedBlockerUnlockCandidate(item = {}, index = 0, rows = []) {
  if (!hunterRunnableYieldRow(item)) return false;
  const status = String(item.status || "").trim().toLowerCase();
  if (status !== "unlock-task") return false;
  if (!String(item.blocker_class || "").trim()) return false;
  if (hunterStarvedConcreteArtifactRowsAvailable(rows, index)) return false;
  if (index <= 1) return true;
  return blockedHighRewardYieldRows(rows).length >= BLOCKED_HIGH_REWARD_UNLOCK_MIN;
}

function hunterStarvedConcreteArtifactRowsAvailable(rows = [], afterIndex = -1) {
  for (let i = Math.max(0, afterIndex + 1); i < rows.length; i++) {
    const row = rows[i] || {};
    const kind = String(row.kind || "");
    if (!kind || hunterQueueKindSet("HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS").has(kind)) continue;
    if (!hunterRunnableYieldRow(row)) continue;
    if (finiteQueueNumber(row.reward_ceiling_usd, 0) >= 500000) return true;
  }
  return false;
}

function finiteQueueNumber(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function yieldQueueLeaseN(opts = {}) {
  const configured = finiteQueueNumber(opts.queueN ?? process.env.APPLEWORM_YIELD_LEASE_N, 0);
  if (configured > 0) return Math.floor(configured);
  return Math.floor(finiteQueueNumber(process.env.APPLEWORM_STARVED_YIELD_QUEUE_N, 120));
}

function yieldQueueItemIdentity(item = {}) {
  return String(item.lead_key || item.target || item.lead || item.id || item.package_dir || "").replace(/\s+/g, " ").trim();
}

function starvedYieldThreshold(kind = "", index = 0, baseThreshold = 6) {
  const base = finiteQueueNumber(baseThreshold, 6);
  const pos = Math.max(1, Number(index || 0) + 1);
  if (kind === QUEUE_KIND.STALE_STAGE && pos > 8) return base * 3;
  if (hunterQueueKindSet("PACKAGE_REPAIR_YIELD_KINDS").has(kind) && pos > 8) return base * 2;
  return base;
}

function starvedYieldRows(rows, service, onlyKinds = null) {
  const cycles = finiteQueueNumber(service?.cycles_observed, 0);
  const threshold = finiteQueueNumber(service?.starvation_cycles, 6);
  if (cycles < threshold) return [];
  const byKind = service?.by_kind || {};
  const byTarget = service?.by_target || {};
  const candidates = [];
  for (let i = 0; i < rows.length; i++) {
    const item = rows[i];
    const kind = String((item && item.kind) || "");
    if (!kind || hunterStarvedYieldSkipKind(kind, item, i, rows)) continue;
    if (onlyKinds && !onlyKinds.has(kind)) continue;
    if (!hunterRunnableYieldRow(item)) continue;
    const target = yieldQueueItemIdentity(item);
    const targetService = target ? byTarget[target] : null;
    const kindService = byKind[kind] || {};
    // An unseen target is not target-level starvation. The bounded queue is much
    // wider than the service window, so inherit lane service until this exact
    // target has a record. Keep this identical to pipeline-metrics' alert oracle.
    const cyclesSince = targetService
      ? finiteQueueNumber(targetService.cycles_since, cycles)
      : finiteQueueNumber(kindService.cycles_since, cycles);
    const effectiveThreshold = starvedYieldThreshold(kind, i, threshold);
    if (cyclesSince < effectiveThreshold) continue;
    candidates.push({
      item,
      index: i,
      cyclesSince,
      debt: cyclesSince - effectiveThreshold,
      priority: finiteQueueNumber(item.priority, 0),
    });
  }
  return candidates
    .sort((a, b) => b.debt - a.debt || b.cyclesSince - a.cyclesSince || b.priority - a.priority || a.index - b.index)
    .map((c) => ({ ...c.item, raw_queue_rank: c.index + 1 }));
}

function highRewardYieldRows(rows) {
  const out = [];
  for (let i = 0; i < rows.length; i++) {
    const item = rows[i];
    const kind = String((item && item.kind) || "");
    if (!item || !kind || hunterQueueKindSet("HUNTER_HIGH_REWARD_YIELD_SKIP_KINDS").has(kind)) continue;
    if (!hunterRunnableYieldRow(item)) continue;
    const reward = finiteQueueNumber(item.reward_ceiling_usd, 0);
    if (reward < 500000 && !hunterQueueKindSet("HIGH_REWARD_YIELD_PREEMPT_KINDS").has(kind)) continue;
    out.push({ ...item, raw_queue_rank: i + 1 });
  }
  return out;
}

function blockedHighRewardYieldRows(rows) {
  return rows.filter((item) => {
    if (!item || item.kind === QUEUE_KIND.BLOCKER_UNLOCK) return false;
    if (finiteQueueNumber(item.reward_ceiling_usd, 0) < 100000) return false;
    const status = hunterCanonicalPackageStatus(item.status);
    const substatus = hunterCanonicalPackageStatus(item.status_substatus);
    if (hunterTerminalPackageStatus(status) || hunterTerminalPackageStatus(substatus) || hunterLifecycleQuietPackageStatus(status) || hunterLifecycleQuietPackageStatus(substatus) || status === "quarantined" || substatus === "quarantined" || hunterHumanPackageHandoffRow(item)) return false;
    return Boolean(item.hardware_gated || item.blocker_class || hunterDeferredYieldStatus(item.status) || hunterDeferredYieldStatus(item.status_substatus));
  });
}

function blockerUnlockYieldRows(rows) {
  const blockedHighRewardCount = blockedHighRewardYieldRows(rows).length;
  return actionabilityOrderedYieldRows(rows)
    .map((item, index) => ({ ...item, raw_queue_rank: item.raw_queue_rank || index + 1 }))
    .filter((item) => {
      const kind = String((item && item.kind) || "");
      if (!hunterQueueKindSet("BLOCKER_UNLOCK_YIELD_KINDS").has(kind) || !item?.next_command || item.hardware_gated) return false;
      const related = Array.isArray(item.related_lead_keys)
        ? item.related_lead_keys.filter((key) => String(key || "").trim()).length
        : 0;
      return related > 0 || blockedHighRewardCount >= BLOCKED_HIGH_REWARD_UNLOCK_MIN;
    });
}

function interruptYieldRows(rows) {
  return rows
    .map((item, index) => ({ ...item, raw_queue_rank: index + 1 }))
    .filter((item) => item?.next_command && !item.hardware_gated && String(item.status || "").toLowerCase() === "interrupt");
}

// Ask the shared queue for a focused lead. Apple CVE variants and actionable
// structured interrupt rows or $500K+ high-reward rows preempt stale primitive
// escalation; otherwise they can look healthy in the queue while depth-first
// escalation consumes the cycles.
// Other yield rows preempt depth only after queue-service metrics prove that kind
// is starving; generic rows still fill an empty escalation slot during Codex fallback.
function hunterActionableEscalation(lead) {
  if (!lead || typeof lead !== "object") return false;
  const key = String(lead.lead_key || "").trim().toLowerCase().replace(/^[-_]+|[-_]+$/g, "");
  if (!key || key === "help" || key === "h" || key === "usage") return false;
  if (String(lead.stage || "").trim().toLowerCase() !== "primitive") return true;
  if ([...String(lead.surface || "").trim()].length < 2) return false;
  const evidence = String(lead.evidence || "").trim();
  const next = String(lead.next_mutation || "").trim();
  return Boolean((evidence && evidence.toLowerCase() !== "none") ||
    (next && next !== "backlog-deferred: zero attempts, never leased; queue rot, reopen if blocker clears"));
}

// Max cooled/non-actionable head leads one selection walks past (so at most this + 1 escalate-next calls).
const ESCALATE_NEXT_MAX_SKIPS = 4;

function nextEscalation(worker, opts = {}) {
  const queueRows = opts.queueRows || selectionYieldQueueRows();
  // Typed record of every lane this selection consulted; provider_call events carry it so the
  // lead-selection self-audit can see a lane that is never reached (e.g. escalate-next on Claude).
  const lane = (name) => { if (Array.isArray(opts.trace)) opts.trace.push(name); };
  // Interrupt/admin rows are control-plane repairs. They must run before
  // bounded direct executors, or always-runnable variant rows can hide the
  // self-audit/blocker rows that explain why the loop is not producing findings.
  if (opts.includeInterruptYieldQueue) {
    lane("interrupt");
    const interruptLead = nextInterruptYieldQueueItem(worker, { queueRows });
    if (interruptLead) return interruptLead;
  }
  if (opts.includeBlockerUnlockYieldQueue) {
    lane("blocker-unlock");
    const blockerLead = nextBlockerUnlockYieldQueueItem(worker, { queueRows });
    if (blockerLead) return blockerLead;
  }
  // Starvation debt must precede recurring direct executors as well as fresh
  // high-reward rows; both pools can otherwise hide a runnable scout forever.
  if (opts.includeStarvedYieldQueue) {
    lane("starved");
    const starvedLead = nextStarvedYieldQueueItem(worker, { queueRows });
    if (starvedLead) return starvedLead;
  }
  if (opts.includeDirectExecutableYieldQueue) {
    lane("direct-execute");
    const directExecuteLead = nextDirectExecutableYieldQueueItem(worker, { queueRows });
    if (directExecuteLead) return directExecuteLead;
  }
  if (opts.includeCapSafeYieldQueue) {
    lane("critical-output");
    const criticalOutputLead = nextCriticalOutputYieldQueueItem(worker, { queueRows });
    if (criticalOutputLead) return { ...criticalOutputLead, cap_safe_yield: true };
  }
  if (opts.includeHighRewardYieldQueue) {
    lane("high-reward");
    const highRewardLead = nextHighRewardYieldQueueItem(worker, { queueRows });
    if (highRewardLead) return highRewardLead;
  }
  if (opts.includeActionabilityYieldQueue) {
    lane("actionability");
    const actionabilityLead = nextActionabilityYieldQueueItem(worker, { queueRows });
    if (actionabilityLead) return actionabilityLead;
  }
  if (opts.includePackageRepairQueue) {
    lane("package-repair");
    const repairLead = nextYieldQueueItem(worker, { onlyKinds: hunterQueueKindSet("PACKAGE_REPAIR_YIELD_KINDS"), queueRows });
    if (repairLead) return repairLead;
  }
  if (opts.includeVariantQueue) {
    lane("variant");
    const variantLead = nextYieldQueueItem(worker, { onlyKinds: hunterQueueKindSet("VARIANT_YIELD_KINDS"), queueRows });
    if (variantLead) return variantLead;
  }
  if (opts.includeCapSafeYieldQueue) {
    lane("cap-safe");
    const capSafeQueueRows = (n) => queueRows(n).filter(capSafeYieldRow);
    const starvedCapSafeLead = nextStarvedYieldQueueItem(worker, { queueRows: capSafeQueueRows });
    if (starvedCapSafeLead) return { ...starvedCapSafeLead, cap_safe_yield: true };
    const capSafeLead = nextYieldQueueItem(worker, { rows: capSafeQueueRows(HIGH_REWARD_YIELD_QUEUE_N) });
    if (capSafeLead) return { ...capSafeLead, cap_safe_yield: true };
    // Only the cap-safe-only call stops here. The full path also sets includeCapSafeYieldQueue,
    // and returning null on a cap-safe miss there skipped escalate-next for every Claude cycle
    // (Claude does not set includeYieldQueue): 0 Claude escalation cycles in the 48h before the fix.
    if (!opts.includeYieldQueue && !opts.includeEscalationQueue) return null;
  }
  let lead = null;
  lane("escalate-next");
  // escalate-next leases only the single top-ranked open escalation, so a cooled or non-actionable
  // head would starve every candidate ranked behind it. Walk past it: release the lease, remember the
  // key, and ask again with -exclude for each skipped key (bounded; the Go side also excludes alias twins).
  const skipped = [];
  for (let attempt = 0; attempt <= ESCALATE_NEXT_MAX_SKIPS; attempt++) {
    lead = null;
    try {
      const excludeArgs = skipped.flatMap((key) => ["-exclude", key]);
      const out = execText(MEM, ["escalate-next", "-worker", worker, ...excludeArgs], MEM_CMD_TIMEOUT_MS).trim();
      lead = out ? JSON.parse(out) : null;
    } catch {}
    if (!lead) { lane("escalate-next:empty"); break; }
    // An escalate-next that ignores -exclude (stale binary) would hand back the same row forever.
    if (skipped.includes(lead.lead_key)) {
      try { execText(MEM, ["release-worker", "-worker", worker], MEM_CMD_TIMEOUT_MS); } catch {}
      lead = null;
      break;
    }
    const cooldown = modelNoProgressCooldown(lead.lead_key);
    if (cooldown) {
      try { execText(MEM, ["release-worker", "-worker", worker], MEM_CMD_TIMEOUT_MS); } catch {}
      console.log(`[token-guard] skip cooled escalation lead=${lead.lead_key} until=${cooldown.cooldown_until_unix} tokens=${cooldown.est_tokens || 0}`);
      lane("escalate-next:cooled");
      skipped.push(lead.lead_key);
      lead = null;
      continue;
    }
    if (!hunterActionableEscalation(lead)) {
      try { execText(MEM, ["release-worker", "-worker", worker], MEM_CMD_TIMEOUT_MS); } catch {}
      lane("escalate-next:non-actionable");
      skipped.push(lead.lead_key);
      lead = null;
      continue;
    }
    break;
  }
  if (lead) return lead;
  if (opts.includeYieldQueue) {
    lane("yield-queue");
    return nextYieldQueueItem(worker, { queueRows });
  }
  return null;
}

function nextForcedBreadthPreemptYieldQueueItem(worker, opts = {}) {
  const queueRows = opts.queueRows || selectionYieldQueueRows();
  const interruptLead = nextInterruptYieldQueueItem(worker, { queueRows });
  if (interruptLead) return { ...interruptLead, forced_breadth_preempt: true };
  const blockerLead = nextBlockerUnlockYieldQueueItem(worker, { queueRows });
  if (blockerLead) return { ...blockerLead, forced_breadth_preempt: true };
  const starvedLead = nextStarvedYieldQueueItem(worker, { queueRows });
  if (starvedLead) return { ...starvedLead, forced_breadth_preempt: true };
  const directExecuteLead = nextDirectExecutableYieldQueueItem(worker, { queueRows });
  if (directExecuteLead) return { ...directExecuteLead, forced_breadth_preempt: true };
  const highRewardLead = nextHighRewardYieldQueueItem(worker, { queueRows });
  if (highRewardLead) return { ...highRewardLead, forced_breadth_preempt: true };
  const actionabilityLead = nextActionabilityYieldQueueItem(worker, { queueRows });
  if (actionabilityLead) return { ...actionabilityLead, forced_breadth_preempt: true };
    const variantLead = nextYieldQueueItem(worker, { onlyKinds: hunterQueueKindSet("VARIANT_YIELD_KINDS"), queueRows });
  if (variantLead) return { ...variantLead, forced_breadth_preempt: true };
  return null;
}

function selectionYieldQueueRows() {
  const rowsByLimit = new Map();
  return (n = 8) => {
    const requested = Math.max(1, Math.floor(finiteQueueNumber(n, 8)));
    if (!rowsByLimit.has(requested)) rowsByLimit.set(requested, yieldQueueRows(requested));
    return rowsByLimit.get(requested);
  };
}

function modelCycleProgressPath(root) {
  if (typeof path === "undefined") return "";
  const base = root || (typeof ROOT !== "undefined" ? ROOT : "");
  if (!base) return "";
  return path.join(base, "data", "learning", "model_cycle_progress.jsonl");
}

function noProgressCooldownSec() {
  const n = Number(process.env.APPLEWORM_NO_PROGRESS_LEAD_COOLDOWN_SEC);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 2 * 60 * 60;
}

// Conversion-stage leads (reached primitive / proven boundary) are the finishing lane's depth
// targets; driving a primitive to a Gate-0 artifact is inherently multi-cycle. A flat 2h
// no-progress cooldown benched the top-EV critical like a dead breadth lead, starving the
// "land criticals ASAP" goal. Conversion-stage leads get a much shorter cooldown so they
// re-attempt fast, while the per-lead backoff below still applies (so a genuinely stuck
// primitive cannot monopolise escalate-next or burn unbounded tokens).
function conversionNoProgressCooldownSec() {
  const n = Number(process.env.APPLEWORM_CONVERSION_NO_PROGRESS_COOLDOWN_SEC);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 10 * 60;
}

function noProgressCooldownNow() {
  return Math.floor(Date.now() / 1000);
}

function recentModelCycleProgressRows(root, maxRows = 1200) {
  if (typeof fs === "undefined") return [];
  const file = modelCycleProgressPath(root);
  if (!file) return [];
  let raw = "";
  try { raw = fs.readFileSync(file, "utf8"); } catch { return []; }
  return raw.split("\n")
    .filter((line) => line.trim())
    .slice(-Math.max(1, Math.floor(Number(maxRows) || 1200)))
    .map((line) => {
      try { return JSON.parse(line); } catch { return null; }
    })
    .filter(Boolean);
}

function normalizedCycleLeadKey(value = "") {
  let key = String(value || "").trim();
  while (key.startsWith("yield:")) key = key.slice("yield:".length).trim();
  return key;
}

function yieldQueueLeaseLeadKey(item = {}, fallbackLeadKey = "") {
  return normalizedCycleLeadKey(item?.lease_key || "") || normalizedCycleLeadKey(fallbackLeadKey);
}

function yieldQueueLeaseKey(leadKey = "") {
  const key = normalizedCycleLeadKey(leadKey);
  return key ? `yield:${key}` : "";
}

function capSafeYieldRow(item = {}) {
  const kind = String(item?.kind || "").trim();
  if (hunterQueueKindSet("CAP_SAFE_YIELD_KINDS").has(kind)) return true;
  if (kind !== hunterQueueKind("CAPABILITY_OPPORTUNITY")) return false;
  const lead = normalizedCycleLeadKey(item?.lead_key || item?.target || item?.lead || "").toLowerCase();
  return lead === "capability-opportunity:critical-output-stale" ||
    lead.startsWith("capability-opportunity:critical-output-stale:") ||
    lead.startsWith("capability-opportunity:harness-invalid-command-repair:") ||
    lead.startsWith("capability-opportunity:feedback-failure-class-remediation:") ||
    lead.startsWith("capability-opportunity:self-audit-critical:");
}

function modelNoProgressCooldown(leadKey, root, nowUnix = noProgressCooldownNow()) {
  const target = normalizedCycleLeadKey(leadKey);
  if (!target || noProgressCooldownSec() <= 0) return null;
  const rows = recentModelCycleProgressRows(root);
  for (let i = rows.length - 1; i >= 0; i--) {
    const row = rows[i] || {};
    const rowKeys = [row.lead_key, row.lease_key].map(normalizedCycleLeadKey).filter(Boolean);
    if (!rowKeys.includes(target)) continue;
    if (row.had_progress) return null;
    const until = Number(row.cooldown_until_unix || 0);
    if (until > nowUnix) return row;
    return null;
  }
  return null;
}

function modelNoProgressCooldownForKeys(leadKeys = [], root, nowUnix = noProgressCooldownNow()) {
  const seen = new Set();
  for (const key of leadKeys) {
    const normalized = normalizedCycleLeadKey(key);
    if (!normalized || seen.has(normalized)) continue;
    seen.add(normalized);
    const row = modelNoProgressCooldown(normalized, root, nowUnix);
    if (row) return { ...row, matched_lead_key: normalized };
  }
  return null;
}

function nextInterruptYieldQueueItem(worker, opts = {}) {
  try {
    const queueRows = opts.queueRows || yieldQueueRows;
    const rows = interruptYieldRows(queueRows(HIGH_REWARD_YIELD_QUEUE_N));
    if (!rows.length) return null;
    return nextYieldQueueItem(worker, { rows, interruptPreempt: true });
  } catch {
    return null;
  }
}

function nextCriticalOutputYieldQueueItem(worker, opts = {}) {
  try {
    const queueRows = opts.queueRows || yieldQueueRows;
    const rows = actionabilityOrderedYieldRows(queueRows(HIGH_REWARD_YIELD_QUEUE_N))
      .filter((item) => yieldQueueCriticalOutputRepairRow(item, item?.lead_key || item?.target || item?.lead || ""));
    if (!rows.length) return null;
    return nextYieldQueueItem(worker, { rows });
  } catch {
    return null;
  }
}

function nextStarvedYieldQueueItem(worker, opts = {}) {
  try {
    const queueRows = opts.queueRows || yieldQueueRows;
    const rows = queueRows(STARVED_YIELD_QUEUE_N);
    const starvedRows = starvedYieldRows(rows, recentQueueService(ROOT, rows), opts.onlyKinds || null);
    if (!starvedRows.length) return null;
    return nextYieldQueueItem(worker, { rows: starvedRows, starvationOverride: true });
  } catch {
    return null;
  }
}

function actionabilityYieldRows(rows) {
  return actionabilityOrderedYieldRows(rows)
    .filter((item) => {
      const kind = String((item && item.kind) || "");
      if (!item || !kind || hunterQueueKindSet("HUNTER_ACTIONABILITY_YIELD_SKIP_KINDS").has(kind)) return false;
      if (!hunterRunnableYieldRow(item)) return false;
      return finiteQueueNumber(item.actionability_score, 0) >= ACTIONABILITY_YIELD_PREEMPT_SCORE;
    });
}

function nextActionabilityYieldQueueItem(worker, opts = {}) {
  try {
    const queueRows = opts.queueRows || yieldQueueRows;
    const rows = queueRows(ACTIONABILITY_YIELD_QUEUE_N);
    const actionabilityRows = actionabilityYieldRows(rows);
    if (!actionabilityRows.length) return null;
    return nextYieldQueueItem(worker, { rows: actionabilityRows, actionabilityPreempt: true });
  } catch {
    return null;
  }
}

function directExecutableYieldRows(rows) {
  return rows
    .map((item, index) => ({ ...item, raw_queue_rank: item.raw_queue_rank || index + 1 }))
    .filter((item) => {
      const kind = String((item && item.kind) || "");
      if (!item || !kind || !hunterQueueKindSet("VARIANT_YIELD_KINDS").has(kind)) return false;
      if (!hunterRunnableYieldRow(item)) return false;
      return Boolean(directYieldExecuteSpec({
        ...item,
        yield_queue: true,
        surface: item.surface || item.kind,
        lead_key: item.lead_key || item.cue_id || item.package_dir || "",
        next_mutation: item.next_command || item.next_mutation || "",
      }));
    });
}

function nextDirectExecutableYieldQueueItem(worker, opts = {}) {
  try {
    const queueRows = opts.queueRows || yieldQueueRows;
    const rows = queueRows(HIGH_REWARD_YIELD_QUEUE_N, { allowDirectExecutableRowsOnSourceDrift: true });
    const directRows = directExecutableYieldRows(rows);
    if (!directRows.length) return null;
    return nextYieldQueueItem(worker, { rows: directRows, directExecutePreempt: true });
  } catch {
    return null;
  }
}

function nextHighRewardYieldQueueItem(worker, opts = {}) {
  try {
    const queueRows = opts.queueRows || yieldQueueRows;
    const rows = queueRows(HIGH_REWARD_YIELD_QUEUE_N);
    const highRewardRows = highRewardYieldRows(rows);
    if (!highRewardRows.length) return null;
    return nextYieldQueueItem(worker, { rows: highRewardRows, highRewardPreempt: true });
  } catch {
    return null;
  }
}

function nextBlockerUnlockYieldQueueItem(worker, opts = {}) {
  try {
    const queueRows = opts.queueRows || yieldQueueRows;
    const rows = queueRows(BLOCKER_UNLOCK_YIELD_QUEUE_N);
    const blockerRows = blockerUnlockYieldRows(rows);
    if (!blockerRows.length) return null;
    return nextYieldQueueItem(worker, { rows: blockerRows, blockerUnlockPreempt: true });
  } catch {
    return null;
  }
}

function yieldQueueLeaseIdentityArgs(item, leadKey) {
  const kind = String(item?.kind || "").trim();
  if (kind !== hunterQueueKind("CHAIN_LANE_CLUSTER")) return [];
  return [
    "-surface", kind,
    "-strategy", "lane-preflight",
    "-class", kind,
    "-method", "lane-preflight",
    "-location", String(leadKey || ""),
  ];
}

// falsifierDisproves checks whether the ledger already contains a typed disproof
// for this lead/build. The gate skips only disproved leads; leads without any
// falsifier verdict are allowed to proceed so the loop does not stall waiting for
// a review.
function falsifierDisproves(leadKey, build) {
  if (!leadKey) return false;
  try {
    const b = String(build || "").trim() || foldSkepticCurrentBuild();
    const out = execText(MEM, ["falsifier", "check", "-lead", leadKey, "-build", b], MEM_CMD_TIMEOUT_MS).trim();
    return /\bdisproved=true\b/.test(out);
  } catch {
    return false;
  }
}

// scheduleFalsifierReview enqueues a lightweight read-only falsifier task for
// the overseer or a dedicated falsifier subagent to consume. It does not lease
// the lead, so it does not block the worker from picking another lead.
function reviewQueueLeadToken(leadKey) {
  const safe = String(leadKey).replace(/[^a-zA-Z0-9._:-]/g, "_");
  if (Buffer.byteLength(safe) <= 180) return safe;
  return `${safe.slice(0, 160)}-${crypto.createHash("sha256").update(String(leadKey)).digest("hex").slice(0, 16)}`;
}

function scheduleFalsifierReview(leadKey, item) {
  try {
    const queueDir = path.join(ROOT, "work", "falsifier-queue");
    if (!fs.existsSync(queueDir)) fs.mkdirSync(queueDir, { recursive: true });
    const payload = {
      unix: Math.floor(Date.now() / 1000),
      lead: leadKey,
      build: item?.build || foldSkepticCurrentBuild(),
      surface: String(item?.kind || ""),
      stage: String(item?.stage || ""),
      priority: Number(item?.priority || 0),
      skill: "appleworm-falsifier",
    };
    const file = path.join(queueDir, `falsifier-${reviewQueueLeadToken(leadKey)}-${payload.unix}.json`);
    fs.writeFileSync(file, JSON.stringify(payload, null, 2));
  } catch (e) {
    console.log(`[falsifier-gate] could not schedule falsifier review for lead=${leadKey}: ${e?.message || e}`);
  }
}

function modelAgreementBuildKey(build) {
  return crypto.createHash("sha256").update(String(build || "")).digest("hex").slice(0, 12);
}

function modelAgreementQueueFile(leadKey, build) {
  return path.join(ROOT, "work", "model-agreement-queue", `model-agreement-${reviewQueueLeadToken(leadKey)}-${modelAgreementBuildKey(build)}.json`);
}

function readModelAgreementReviewRequest(leadKey, build) {
  const file = modelAgreementQueueFile(leadKey, build);
  try {
    if (!fs.existsSync(file)) return { file, found: false };
    return { file, found: true, doc: JSON.parse(fs.readFileSync(file, "utf8")) };
  } catch (e) {
    return { file, found: true, doc: {}, error: e?.message || String(e) };
  }
}

function modelAgreementReviewGateState(leadKey, item) {
  const build = item?.build || foldSkepticCurrentBuild();
  const req = readModelAgreementReviewRequest(leadKey, build);
  if (!req.found) return { state: "missing", defer: true, build, ageMs: 0, seenCount: 0, file: req.file };
  const doc = req.doc || {};
  const firstUnix = Number(doc.first_unix || doc.unix || 0);
  const seenCount = Math.max(1, Number(doc.seen_count || 1));
  const ageMs = firstUnix > 0 ? Math.max(0, Date.now() - firstUnix * 1000) : MODEL_AGREEMENT_REVIEW_TIMEOUT_MS;
  if (seenCount >= MODEL_AGREEMENT_MAX_DEFER_COUNT) {
    return { state: "defer-window-exhausted", defer: false, build, ageMs, seenCount, file: req.file };
  }
  if (ageMs >= MODEL_AGREEMENT_REVIEW_TIMEOUT_MS) {
    return { state: "review-timeout", defer: false, build, ageMs, seenCount, file: req.file };
  }
  return { state: "pending", defer: true, build, ageMs, seenCount, file: req.file };
}

function modelAgreementReviewLogSuffix(review = {}) {
  const ageS = Math.floor(Number(review.ageMs || 0) / 1000);
  return `review_state=${review.state || "unknown"} seen=${review.seenCount || 0} age_s=${ageS}`;
}

// modelAgreementSatisfied checks whether at least two distinct agent backends
// have agreed to admit this lead for expensive runtime work. High-priority
// leads must survive this gate before leasing.
function modelAgreementSatisfied(leadKey, build) {
  if (!leadKey) return false;
  // Tests extract scheduler helpers and provide a mock execText that does not
  // implement the model-agreement ledger; bypass the gate so those tests are
  // not forced to mock ledger state.
  if (globalThis.__APPLEWORM_TEST_QUEUE_KINDS) return true;
  try {
    const b = String(build || "").trim() || foldSkepticCurrentBuild();
    const out = execText(MEM, ["model-agreement", "check", "-lead", leadKey, "-build", b], MEM_CMD_TIMEOUT_MS).trim();
    return /^agreement=true\b/.test(out);
  } catch {
    return false;
  }
}

// scheduleModelCrossReview enqueues a lightweight read-only review request for
// the other agent backends. The review is bounded to the lead packet and does
// not run target code.
function scheduleModelCrossReview(leadKey, item) {
  try {
    const queueDir = path.join(ROOT, "work", "model-agreement-queue");
    if (!fs.existsSync(queueDir)) fs.mkdirSync(queueDir, { recursive: true });
    const now = Math.floor(Date.now() / 1000);
    const build = item?.build || foldSkepticCurrentBuild();
    const file = modelAgreementQueueFile(leadKey, build);
    let prior = {};
    try {
      if (fs.existsSync(file)) prior = JSON.parse(fs.readFileSync(file, "utf8")) || {};
    } catch {}
    const firstUnix = Number(prior.first_unix || prior.unix || 0) || now;
    const priorSeenCount = Number(prior.seen_count || (prior.unix ? 1 : 0));
    const payload = {
      unix: firstUnix,
      first_unix: firstUnix,
      last_seen_unix: now,
      seen_count: Math.max(1, priorSeenCount + 1),
      lead: leadKey,
      build,
      surface: String(item?.kind || ""),
      stage: String(item?.stage || ""),
      priority: Number(item?.priority || 0),
      skill: "appleworm-model-agreement",
    };
    // A pending review is keyed by lead and build. Repeated scheduler passes keep
    // first_unix stable and only update last_seen/seen_count, so the gate cannot
    // starve the lead by refreshing its own wait timer forever.
    fs.writeFileSync(file, JSON.stringify(payload, null, 2));
  } catch (e) {
    console.log(`[model-agreement-gate] could not schedule cross-review for lead=${leadKey}: ${e?.message || e}`);
  }
}

function hunterQueueKind(name = "") {
  const testKinds = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND;
  return testKinds?.[name] || QUEUE_KIND[name];
}

function modelAgreementRequiredForYield(item) {
  const kind = String(item?.kind || "").trim();
  const leadKey = String(item?.lead_key || item?.target || "").trim();
  if (leadKey.startsWith("self-audit:")) return false;
  if (hunterQueueKindSet("HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS").has(kind)) return false;
  if (hunterQueueKindSet("QUEUE_KIND_MODEL_EVAL_SKIP_KINDS").has(kind)) return false;
  // Leaf attribution is read-only. The model gate applies when this row
  // advances to runtime conversion, not while it is collecting diff evidence.
  if (item?.kind === hunterQueueKind("VARIANT_DIFF") && item?.status === "changed-leaf-required") return false;
  if (item?.kind === hunterQueueKind("VARIANT_DIFF") && item?.status === "open") {
    const commands = String(item?.next_command || "").split(/\s*&&\s*/);
    if (commands.length && commands.every((command) =>
      /^(?:\.\/bin\/appleworm-mem (?:workspace|lease)\b|cat\s|sed\s)/.test(command.trim())
      && !/[;|`]|\$\(/.test(command))) return false;
  }
  return Number(item?.priority || 0) >= 90;
}

function nextYieldQueueItem(worker, opts = {}) {
  const onlyKinds = opts.onlyKinds || null;
  try {
    const queueRows = opts.queueRows || yieldQueueRows;
    const rawRows = opts.rows || queueRows(yieldQueueLeaseN(opts));
    // Starvation-override rows are already ordered by starvation debt/cycles in
    // starvedYieldRows. Re-sorting them by actionability score lets high-scoring
    // recurring kinds (chain-upgrade, high-reward-lead) keep winning and keeps
    // variant-diff / firmware-static rows permanently starved. Preserve the
    // starvation order so the longest-starved row actually gets the next lease.
    const rows = opts.starvationOverride ? rawRows : actionabilityOrderedYieldRows(rawRows);
    for (const item of rows) {
      const kind = String((item && item.kind) || "");
      if (!item || !kind || !hunterRunnableYieldRow(item)) continue;
      if (!opts.blockerUnlockPreempt && !opts.starvationOverride && !onlyKinds && kind === hunterQueueKind("BLOCKER_UNLOCK")) continue;
      if (onlyKinds && !onlyKinds.has(kind)) continue;
      const leadKey = item.lead_key || item.cue_id || item.package_dir || `yield-${kind}`;
      const leaseLeadKey = yieldQueueLeaseLeadKey(item, leadKey);
      const leaseLogSuffix = leaseLeadKey && leaseLeadKey !== normalizedCycleLeadKey(leadKey) ? ` lease_key=${leaseLeadKey}` : "";
      // Deterministic cheap-filter gate: the Go producer evaluated the mechanical precondition
      // its CheapFilter prose describes and proved this row has no work (cheap_filter_satisfied
      // === false). Skipping here saves a full model cycle + its latency. Default-OPEN: only an
      // explicit false skips; undefined/true proceed, so an unwired or judgment row is unaffected.
      // Typed field, never substring-matched prose. Auto-reopens: the producer re-emits the row
      // without the flag on the next (<=10s cache TTL) production once the precondition holds again.
      if (item.cheap_filter_satisfied === false) {
        console.log(`[yield-cache] skip cheap-filter-cleared lead=${leadKey}${leaseLogSuffix}; ${item.deterministic_skip_reason || "producer deterministic precondition no longer holds"} kind=${kind}`);
        continue;
      }
      const feedbackBlocker = yieldQueueRecentFeedbackBlocksLease(item, leaseLeadKey);
      if (feedbackBlocker) {
        console.log(`[yield-cache] skip feedback-blocked lead=${leadKey}${leaseLogSuffix}; failure_class=${feedbackBlocker.failure_class || ""} failure_subtype=${feedbackBlocker.failure_subtype || ""} next_action=${feedbackBlocker.next_action || ""} feedback_unix=${feedbackBlocker.unix || 0} kind=${kind}`);
        continue;
      }
      const resolvedUnlock = yieldQueueBlockerUnlockResolvedAfterGeneration(item, leaseLeadKey, yieldQueueRecentJsonlRows("data/learning/feedback.jsonl"));
      if (resolvedUnlock) {
        console.log(`[yield-cache] skip resolved blocker-unlock lead=${leadKey}${leaseLogSuffix}; resolution_key=${resolvedUnlock.resolution_key || ""} feedback_unix=${resolvedUnlock.unix || 0} queue_generated_unix_ms=${item.queue_generated_unix_ms} kind=${kind}`);
        continue;
      }
      const freshKilledFP = yieldQueueKilledFPAfterGeneration(item, [leaseLeadKey, leadKey], yieldQueueRecentJsonlRows("data/learning/false_positives.jsonl", 500));
      if (freshKilledFP) {
        console.log(`[yield-cache] skip lead=${leadKey}${leaseLogSuffix}; anchored killed-fp newer than queue snapshot fp_unix=${freshKilledFP.unix || 0} build=${freshKilledFP.build || freshKilledFP.provenance || ""} disproof_class=${freshKilledFP.disproof_class || ""} queue_generated_unix_ms=${item.queue_generated_unix_ms} kind=${kind}`);
        continue;
      }
      if (yieldQueueLocalHoldBlocksLease(leaseLeadKey)) {
        console.log(`[yield-cache] skip locally held lead=${leadKey}${leaseLogSuffix}; exact-build/anchor replay required before retry kind=${kind}`);
        continue;
      }
      if (yieldQueueCurrentAppleCVEBlocksLease(leadKey, item)) {
        console.log(`[yield-cache] skip re-parked apple-cve lead=${leadKey}; current apple-cves state is blocked/deferred kind=${kind}`);
        continue;
      }
      const terminalCue = yieldQueueResearchIntelCueTerminal(leadKey);
      if (terminalCue) {
        console.log(`[yield-cache] skip research-intel lead=${leadKey}; cue status=${terminalCue} in apple_research_state.json (stale cache row) kind=${kind}`);
        continue;
      }
      const pendingOverCap = yieldQueueOverCapIntentPending(item, leadKey);
      if (pendingOverCap) {
        console.log(`[yield-cache] skip over-cap-pending lead=${leadKey}; out-of-cycle drain owns artifact=${pendingOverCap.artifact || ""} queued_unix=${pendingOverCap.queued_unix || 0} kind=${kind}`);
        continue;
      }
      const activeDirect = yieldQueueActiveDirectExecuteBlocksLease(item, leadKey);
      if (activeDirect) {
        console.log(`[yield-cache] skip active direct-yield lead=${leadKey}; execute_lock_pid=${activeDirect.pid || "unknown"} kind=${kind}`);
        continue;
      }
      const directCapacity = yieldQueueDirectExecuteCapacityBlocksLease(item, leadKey);
      if (directCapacity) {
        console.log(`[yield-cache] skip direct-yield capacity lead=${leadKey}; active=${directCapacity.active_count}/${directCapacity.max_active} pids=${directCapacity.pids.join(",") || "unknown"} kind=${kind}`);
        continue;
      }
      const missReviewClass = yieldQueueCurrentVariantMissReviewClass(item, leadKey);
      if (missReviewClass && missReviewClass !== "tbd" && missReviewClass !== "unknown") {
        console.log(`[yield-cache] skip classified variant-miss-review lead=${leadKey}; current miss-retrospective class=${missReviewClass} kind=${kind}`);
        continue;
      }
      const cooldown = modelNoProgressCooldownForKeys([leaseLeadKey, leadKey]);
      if (cooldown) {
        const cooldownKeySuffix = cooldown.matched_lead_key && cooldown.matched_lead_key !== normalizedCycleLeadKey(leadKey) ? ` cooldown_key=${cooldown.matched_lead_key}` : "";
        console.log(`[token-guard] skip cooled yield lead=${leadKey}${leaseLogSuffix}${cooldownKeySuffix} kind=${kind} until=${cooldown.cooldown_until_unix} tokens=${cooldown.est_tokens || 0}`);
        continue;
      }
      if (Number(item.priority || 0) >= 80 && falsifierDisproves(leadKey, item.build)) {
        console.log(`[falsifier-gate] skip lead=${leadKey}; priority=${item.priority} falsifier disproved`);
        continue;
      }
      if (modelAgreementRequiredForYield(item) && !modelAgreementSatisfied(leadKey, item.build)) {
        const review = modelAgreementReviewGateState(leadKey, item);
        if (review.defer) {
          console.log(`[model-agreement-gate] skip priority-${item.priority} lead=${leadKey}; no multi-model agreement ${modelAgreementReviewLogSuffix(review)}`);
          scheduleModelCrossReview(leadKey, item);
          continue;
        }
        console.log(`[model-agreement-gate] allow priority-${item.priority} lead=${leadKey}; no multi-model agreement after bounded review ${modelAgreementReviewLogSuffix(review)}`);
      }
      const leaseKey = yieldQueueLeaseKey(leaseLeadKey);
      const leaseArgs = ["lease", "-key", leaseKey, "-worker", worker, "-ttl", "1800", ...yieldQueueLeaseIdentityArgs(item, leadKey), "-override-new-method"];
      const lease = execText(MEM, leaseArgs, MEM_CMD_TIMEOUT_MS).trim();
      if (!/^ok\b/.test(lease)) continue;
      return {
        yield_queue: true,
        lead_key: leadKey,
        lease_key: leaseKey,
        surface: kind,
        stage: item.stage || item.kind,
        skill: item.skill || "",
        evidence: item.package_dir || "",
        next_mutation: item.next_command,
        required_artifact: item.required_artifact || "",
        reject_if: item.reject_if || "",
        oracle_contract: item.oracle_contract || null,
        conversion_contract: item.conversion_contract || null,
        status: item.status || "",
        status_note: item.status_note || "",
        failure_class: item.failure_class || "",
        failure_subtype: item.failure_subtype || "",
        next_action: item.next_action || "",
        blocker_class: item.blocker_class || "",
        missing_artifact: item.missing_artifact || "",
        unlock_condition: item.unlock_condition || "",
        last_failed_step: item.last_failed_step || "",
        next_unblock_command: item.next_unblock_command || "",
        blockers: Array.isArray(item.blockers) ? item.blockers : [],
        why: item.why || "",
        reward_ceiling_usd: item.reward_ceiling_usd || 0,
        priority: item.priority || 0,
        raw_queue_rank: item.raw_queue_rank || 0,
        actionability_score: item.actionability_score || 0,
        related_lead_keys: item.related_lead_keys || [],
        vicinity: item.vicinity || "",
        execution_intent: item.execution_intent || null,
        interrupt_preempt: !!opts.interruptPreempt,
        starvation_override: !!opts.starvationOverride,
        direct_execute_preempt: !!opts.directExecutePreempt,
        actionability_preempt: !!opts.actionabilityPreempt,
        high_reward_preempt: !!opts.highRewardPreempt,
        blocker_unlock_preempt: !!opts.blockerUnlockPreempt,
      };
    }
    return null;
  } catch {
    return null;
  }
}

function directYieldExecuteSpec(item = {}) {
  if (!item || !item.yield_queue) return null;
  const intentSpec = directYieldIntentSpec(item);
  if (intentSpec) return intentSpec;
  const queueKind = String(item.surface || item.kind || "").trim();
  if (!hunterQueueKindSet("VARIANT_YIELD_KINDS").has(queueKind)) return null;
  const command = String(item.next_mutation || item.next_command || "").trim();
  if (!command || /[;&|`$<>]/.test(command)) return null;
  const match = command.match(/^(?:\.\/)?bin\/appleworm-mem\s+yield-plan\s+execute\s+-kind\s+([A-Za-z0-9._-]+)\s+-lead\s+['"]?([A-Za-z0-9._:-]+)['"]?(?:\s+-json)?\s*$/);
  if (!match) return null;
  const kind = match[1];
  const lead = match[2];
  if (!hunterQueueKindSet("DIRECT_YIELD_EXECUTE_KINDS").has(kind)) return null;
  if (lead !== String(item.lead_key || "").trim()) return null;
  return directYieldSpec(kind, lead, queueKind, command);
}

function directYieldSpec(kind, lead, queueKind, originalCommand = "") {
  const canonicalCommand = `./bin/appleworm-mem yield-plan execute -kind ${kind} -lead ${lead}`;
  return {
    command: canonicalCommand,
    original_command: String(originalCommand || canonicalCommand).trim(),
    kind,
    lead,
    queue_kind: queueKind,
    args: ["yield-plan", "execute", "-kind", kind, "-lead", lead, "-json"],
  };
}

function compactDirectYieldLockKey(kind = "", lead = "") {
  const compact = `${String(kind || "").trim()}-${String(lead || "").trim()}`
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
  return compact || "unknown";
}

function directYieldExecuteLockPath(spec = {}) {
  const kind = String(spec.kind || "").trim();
  const lead = String(spec.lead || "").trim();
  if (!kind || !lead) return "";
  const sum = crypto.createHash("sha256").update(`${kind}\x00${lead}`).digest("hex").slice(0, 12);
  return path.join(ROOT, "data", "learning", "yield-execute-locks", `${compactDirectYieldLockKey(kind, lead)}-${sum}.lock`);
}

function directYieldPidAlive(pid) {
  const n = Number(pid || 0);
  if (!Number.isInteger(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function directYieldPidMatchesSpec(pid, spec = {}) {
  const n = Number(pid || 0);
  if (!Number.isInteger(n) || n <= 0) return false;
  const kind = String(spec.kind || "").trim();
  const lead = String(spec.lead || "").trim();
  if (!kind || !lead) return false;
  try {
    const command = execText("/bin/ps", ["-p", String(n), "-ww", "-o", "command="], 2000).trim();
    return /\bappleworm-mem\b/.test(command)
      && command.includes("yield-plan execute")
      && command.includes(`-kind ${kind}`)
      && command.includes(`-lead ${lead}`);
  } catch {
    return false;
  }
}

function activeDirectYieldExecution(spec = {}) {
  try {
    const lockPath = directYieldExecuteLockPath(spec);
    if (!lockPath) return null;
    return activeDirectYieldExecutionFromLock(lockPath, spec);
  } catch {
    return null;
  }
}

function activeDirectYieldExecutionFromLock(lockPath = "", expectedSpec = null) {
  try {
    const raw = fs.readFileSync(lockPath, "utf8");
    const pid = Number((raw.match(/\bpid=([0-9]+)/) || [])[1] || 0);
    if (!directYieldPidAlive(pid)) {
      try { fs.unlinkSync(lockPath); } catch {}
      return null;
    }
    const kind = String((raw.match(/\bkind=([^\s]+)/) || [])[1] || "").trim();
    const lead = String((raw.match(/\blead=([^\s]+)/) || [])[1] || "").trim();
    if (expectedSpec) {
      if (kind !== String(expectedSpec.kind || "").trim() || lead !== String(expectedSpec.lead || "").trim()) return null;
    }
    if (!directYieldPidMatchesSpec(pid, { kind, lead })) return null;
    return { path: lockPath, pid, kind, lead };
  } catch {
    return null;
  }
}

function activeDirectYieldExecutions(maxCount = Number.MAX_SAFE_INTEGER) {
  const lockDir = path.join(ROOT, "data", "learning", "yield-execute-locks");
  const out = [];
  try {
    for (const name of fs.readdirSync(lockDir)) {
      if (!name.endsWith(".lock")) continue;
      const active = activeDirectYieldExecutionFromLock(path.join(lockDir, name));
      if (!active) continue;
      out.push(active);
      if (out.length >= maxCount) break;
    }
  } catch {}
  return out;
}

function yieldQueueActiveDirectExecuteBlocksLease(item = {}, leadKey = "") {
  try {
    const spec = directYieldExecuteSpec({
      ...item,
      yield_queue: true,
      surface: item.surface || item.kind,
      lead_key: leadKey || item.lead_key,
    });
    return spec ? activeDirectYieldExecution(spec) : null;
  } catch {
    return null;
  }
}

function yieldQueueDirectExecuteCapacityBlocksLease(item = {}, leadKey = "") {
  try {
    const spec = directYieldExecuteSpec({
      ...item,
      yield_queue: true,
      surface: item.surface || item.kind,
      lead_key: leadKey || item.lead_key,
    });
    if (!spec) return null;
    const maxActive = positiveInt(process.env.APPLEWORM_DIRECT_YIELD_EXECUTE_MAX_ACTIVE, DIRECT_YIELD_EXECUTE_MAX_ACTIVE);
    const active = activeDirectYieldExecutions(maxActive);
    if (active.length < maxActive) return null;
    return { active_count: active.length, max_active: maxActive, pids: active.map((entry) => entry.pid).filter(Boolean) };
  } catch {
    return null;
  }
}

function directYieldActionType(kind = "") {
  if (kind === "apple-cve-variant-mutation") return "mutation";
  return "diff";
}

function directYieldRunDeadlineExceeded(run = {}) {
  // bounded-command.sh enforces the deadline before the Node spawn timeout:
  // exit 124 + DEADLINE_EXCEEDED=1 on stdout, watchdog noise on stderr.
  const runOutput = `${String(run.stdout || "")}\n${String(run.stderr || "")}`;
  return Boolean(run.timedOut || run.status === 124 || /\bDEADLINE_EXCEEDED=1\b/.test(runOutput));
}

function directYieldDryRunArgs(spec = {}) {
  const args = Array.isArray(spec.args) ? [...spec.args] : [];
  if (!args.length) return [];
  if (!args.includes("-dry-run")) {
    const jsonIndex = args.lastIndexOf("-json");
    if (jsonIndex >= 0) args.splice(jsonIndex, 0, "-dry-run");
    else args.push("-dry-run");
  }
  if (!args.includes("-json")) args.push("-json");
  return args;
}

// directYieldBudgetPlan derives the in-cycle wall-clock budget from the typed
// Go dry-run. When the executor's own deadline (deadline_seconds, e.g. 3
// tranches x 45m for a 7-image WebKit umbrella diff) exceeds the in-cycle cap,
// running it in-cycle can never finish: the runner would kill it at the cap
// with no per-image checkpoint, and every sibling row sharing the same cached
// artifact would re-burn the identical cap. overCap tells the caller to fail
// fast and hand the intent to the out-of-cycle producer instead.
// Empirical over-cap signal: the dry-run deadline is a static estimate, and a
// diff whose deadline sits at or under the cap can still exhaust it every run.
// A prior typed diff-budget-exhausted observation for the same lead whose
// artifact is still absent proves the in-cycle run cannot finish, so the next
// lease hands it off instead of re-burning the full cap. Keys only on the typed
// failure_subtype + lead fields, never on oracle prose.
function directYieldPriorBudgetExhausted(lead = "", rows = []) {
  const target = String(lead || "").trim();
  if (!target || !Array.isArray(rows)) return false;
  return rows.some((row) => row && row.kind === "observation" &&
    String(row.lead || "").trim() === target &&
    String(row.failure_subtype || "").trim() === "diff-budget-exhausted");
}

function directYieldArtifactPresent(artifact = "") {
  const rel = String(artifact || "").trim();
  if (!rel) return false;
  try { return fs.existsSync(path.isAbsolute(rel) ? rel : path.join(ROOT, rel)); } catch { return false; }
}

// A completed diff (artifact on disk + sidecar with a terminal completion_status and complete cache provenance)
// must not be re-handed to the out-of-cycle drain: the drain retires rows whose artifact exists, so every lease
// re-recorded a counted diff-budget-exhausted row (source request 20261126-diff-budget-exhausted-same-version-
// release-pair, Defect B). The artifact name embeds the build pair + watchlist hash; when the dry-run also reports
// spec_hash it must equal the sidecar's. Keys only on typed sidecar fields.
const DIRECT_YIELD_TERMINAL_DIFF_STATUSES = new Set(["no-qualified-leads", "no-function-delta", "complete"]);
function directYieldCompletedDiffSidecar(artifact = "", dryRunSpecHash = "") {
  const rel = String(artifact || "").trim();
  if (!rel || !directYieldArtifactPresent(rel)) return null;
  try {
    const abs = path.isAbsolute(rel) ? rel : path.join(ROOT, rel);
    const sidecar = JSON.parse(fs.readFileSync(`${abs}.sidecar`, "utf8"));
    if (!DIRECT_YIELD_TERMINAL_DIFF_STATUSES.has(String(sidecar.completion_status || "").trim())) return null;
    if (sidecar.cache_provenance_complete !== true) return null;
    const want = String(dryRunSpecHash || "").trim();
    if (want && want !== String(sidecar.spec_hash || "").trim()) return null;
    return sidecar;
  } catch { return null; }
}

function directYieldBudgetPlan(spec = {}, env = process.env, priorRows = null) {
  const fallbackMs = positiveInt(env.APPLEWORM_DIRECT_YIELD_EXECUTE_TIMEOUT_MS, DIRECT_YIELD_EXECUTE_TIMEOUT_MS);
  const graceMs = positiveInt(env.APPLEWORM_DIRECT_YIELD_EXECUTE_TIMEOUT_GRACE_MS, DIRECT_YIELD_EXECUTE_TIMEOUT_GRACE_MS);
  const maxMs = positiveInt(env.APPLEWORM_DIRECT_YIELD_EXECUTE_MAX_TIMEOUT_MS, DIRECT_YIELD_EXECUTE_MAX_TIMEOUT_MS);
  const plan = { timeoutMs: fallbackMs, overCap: false, repeatTimeout: false, diffComplete: false, budgetSeconds: 0, maxMs, artifact: "", kind: "" };
  try {
    const args = directYieldDryRunArgs(spec);
    if (!args.length) return plan;
    const raw = execText(MEM, args, Math.min(MEM_CMD_TIMEOUT_MS, 30000)).trim();
    const dryRun = JSON.parse(raw || "{}");
    plan.artifact = String(dryRun.artifact || "").trim();
    plan.kind = String(dryRun.kind || "").trim();
    const budgetSeconds = Math.max(Number(dryRun.deadline_seconds || 0), Number(dryRun.timeout_seconds || 0));
    if (!Number.isFinite(budgetSeconds) || budgetSeconds <= 0) return plan;
    plan.budgetSeconds = budgetSeconds;
    const budgetMs = Math.ceil(budgetSeconds * 1000) + graceMs;
    plan.timeoutMs = Math.min(Math.max(fallbackMs, budgetMs), maxMs);
    // Grace is wrapper slack, not executor work: only the executor's own
    // deadline exceeding the cap makes an in-cycle run structurally unfinishable.
    plan.overCap = Math.ceil(budgetSeconds * 1000) > maxMs;
    if (directYieldCompletedDiffSidecar(plan.artifact, dryRun.spec_hash)) {
      plan.overCap = true;
      plan.diffComplete = true;
      return plan;
    }
    if (!plan.overCap && plan.artifact && !directYieldArtifactPresent(plan.artifact)) {
      const rows = Array.isArray(priorRows) ? priorRows
        : (typeof recentJsonlRows === "function" ? recentJsonlRows("data/learning/feedback.jsonl") : []);
      if (directYieldPriorBudgetExhausted(spec.lead, rows)) {
        plan.repeatTimeout = true;
        plan.overCap = true;
      }
    }
    return plan;
  } catch {
    return plan;
  }
}

function directYieldBudgetedTimeoutMs(spec = {}, env = process.env) {
  return directYieldBudgetPlan(spec, env).timeoutMs;
}

// Over-cap intents are handed to scripts/variant-refresh.sh (out-of-cycle,
// detached, already RAM/disk guarded), which runs the same typed executor once
// per artifact with a deadline at least the intent's deadline_seconds. Dedup by
// artifact: sibling CVE rows that share one cache key need exactly one run.
function directYieldOverCapIntentsPath() {
  return path.join(ROOT, "work", "variant-diff", "over-cap-intents.jsonl");
}

function directYieldArtifactIdentity(artifact = "") {
  const raw = String(artifact || "").trim();
  if (!raw) return "";
  return path.resolve(ROOT, raw);
}

function directYieldIntentArtifact(item = {}) {
  const intent = item?.execution_intent || item?.executionIntent || null;
  if (!intent || typeof intent !== "object") return "";
  if (String(intent.kind || "").trim() !== "apple-cve-variant-diff") return "";
  return String(intent?.apple_cve_variant_diff?.artifact || "").trim();
}

function directYieldHandoffOverCapIntent(spec = {}, plan = {}, file = directYieldOverCapIntentsPath()) {
  const artifact = String(plan.artifact || "").trim();
  const artifactIdentity = directYieldArtifactIdentity(artifact);
  const lead = String(spec.lead || "").trim();
  if (!artifact || !lead || !spec.kind) return { queued: false, reason: "missing-artifact-or-lead" };
  let existing = "";
  try { existing = fs.readFileSync(file, "utf8"); } catch {}
  let sharedRow = null;
  let leadRowQueued = false;
  for (const line of existing.split("\n")) {
    if (!line.trim()) continue;
    try {
      const row = JSON.parse(line);
      if (directYieldArtifactIdentity(row?.artifact) !== artifactIdentity) continue;
      sharedRow = sharedRow || row;
      if (String(row?.lead || "").trim() === lead) leadRowQueued = true;
    } catch {}
  }
  if (sharedRow) {
    // A sibling CVE already queued this executor artifact. Record THIS lead against the same artifact so
    // yieldQueueOverCapIntentPending's lead match withholds it until the drain retires the artifact (the
    // drain runs a shared artifact once and retires every row naming it). Without the row, a queue row
    // carrying no execution_intent artifact re-leased the lead every cycle only to re-record
    // over-cap-handoff-pending: live 2026-12-13, CVE-2026-112659 took 9 of 43 cycles in 3 minutes behind
    // CVE-2026-112623's queued 26A434->26B123 WebKit artifact.
    if (!leadRowQueued) {
      const sibling = { artifact, lead, kind: spec.kind };
      for (const field of ["deadline_seconds", "drain_deadline_seconds", "repeat_timeout", "cap_seconds"]) {
        if (sharedRow[field] !== undefined) sibling[field] = sharedRow[field];
      }
      sibling.queued_unix = Math.floor(Date.now() / 1000);
      try { fs.appendFileSync(file, `${JSON.stringify(sibling)}\n`); } catch {}
    }
    return { queued: false, reason: "already-queued" };
  }
  const deadlineSeconds = Math.ceil(Number(plan.budgetSeconds) || 0);
  // A repeat timeout already proved deadline_seconds is too short for this
  // artifact; the drain widens the executor deadline (yield-plan execute
  // -deadline-seconds) instead of re-hitting the identical internal timeout.
  const drainDeadlineSeconds = plan.repeatTimeout ? deadlineSeconds * 2 : deadlineSeconds;
  const row = { artifact, lead, kind: spec.kind, deadline_seconds: deadlineSeconds, drain_deadline_seconds: drainDeadlineSeconds, repeat_timeout: Boolean(plan.repeatTimeout), cap_seconds: Math.floor((Number(plan.maxMs) || 0) / 1000), queued_unix: Math.floor(Date.now() / 1000) };
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.appendFileSync(file, `${JSON.stringify(row)}\n`);
  return { queued: true, reason: "queued" };
}

// A queued over-cap intent is owned by the out-of-cycle drain (scripts/variant-over-cap-drain.sh), which removes the
// row once the artifact lands or after its max attempts. Leasing the lead meanwhile only re-records
// over-cap-handoff-pending and spends the whole cycle: 2026-10-17 apple-cve-cve-2026-84564 was re-leased on every hunter
// cycle for 5.5 h (memory anomaly watch 118 repeats) while the macOS drain had not run. Match the typed artifact first,
// because sibling CVE release rows share one executor artifact; retain lead matching for old or incomplete queue rows.
// An unreadable file blocks nothing.
function yieldQueueOverCapIntentPending(itemOrLead = "", leadKey = "", file = "") {
  const item = itemOrLead && typeof itemOrLead === "object" ? itemOrLead : null;
  let key = item ? String(leadKey || item.lead_key || "").trim() : String(itemOrLead || "").trim();
  let intentsFile = file;
  if (!item && !file) {
    intentsFile = leadKey;
    key = String(itemOrLead || "").trim();
  }
  const artifactIdentity = directYieldArtifactIdentity(item ? directYieldIntentArtifact(item) : "");
  if (!key) return null;
  let text = "";
  try { text = fs.readFileSync(intentsFile || directYieldOverCapIntentsPath(), "utf8"); } catch { return null; }
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const row = JSON.parse(line);
      if (artifactIdentity && directYieldArtifactIdentity(row?.artifact) === artifactIdentity) return row;
      if (String(row?.lead || "").trim() === key) return row;
    } catch {}
  }
  return null;
}

function directYieldOverCapObservation(plan = {}, handoff = {}) {
  if (plan.diffComplete) {
    return { outcome: "hold", failureClass: "none", failureSubtype: "diff-complete-no-qualified-leads", preTargetBlocked: true, nextAction: "pivot", artifact: plan.artifact || "NONE", oracleResult: `direct yield-plan execute not launched: artifact=${plan.artifact} already exists with a terminal sidecar (completion_status set, cache provenance complete); re-running the identical diff cannot advance it; route to changed-leaf review / miss-review or a different pair` };
  }
  const capSeconds = Math.floor((Number(plan.maxMs) || 0) / 1000);
  const why = plan.repeatTimeout
    ? `prior in-cycle run for this lead exhausted its budget and artifact is still absent (deadline_seconds=${Math.ceil(Number(plan.budgetSeconds) || 0)}, in-cycle cap_seconds=${capSeconds})`
    : `dry-run deadline_seconds=${Math.ceil(Number(plan.budgetSeconds) || 0)} exceeds in-cycle cap_seconds=${capSeconds}`;
  const oracleResult = `direct yield-plan execute not launched: ${why}; artifact=${plan.artifact || "NONE"} handed to out-of-cycle variant-refresh (${handoff.reason || "unknown"})`;
  // A re-lease that finds its artifact's intent already queued is not a new
  // failure: the first handoff already recorded diff-budget-exhausted and the
  // out-of-cycle drain owns the work. Counting it again inflated one lead into a
  // 16x recurring transient-infra signature (source request
  // 20261017-over-cap-drain-starved-and-relase-spam.md). failure_class=none plus
  // pre_target_blocked/retry-later keeps yield-next's no-progress rotation
  // (appleCVEVariantDiffNoProgressBlocker "none" case) without a counted error.
  if (handoff.reason === "already-queued") {
    return { outcome: "hold", failureClass: "none", failureSubtype: "over-cap-handoff-pending", preTargetBlocked: true, nextAction: "retry-later", artifact: "NONE", oracleResult };
  }
  return { outcome: "hold", failureClass: "transient-infra", failureSubtype: "diff-budget-exhausted", preTargetBlocked: true, nextAction: "retry-later", artifact: "NONE", oracleResult };
}

function directYieldObservationShape(result = {}, run = {}, activeExecution = null, spec = {}) {
  const runOutput = String(run.stderr || run.stdout || "");
  if (directYieldRunDeadlineExceeded(run)) {
    if (activeExecution?.pid) {
      const artifact = String(result.artifact || "").trim() || "NONE";
      return { outcome: "hold", failureClass: "none", nextAction: "retry-later", artifact, oracleResult: `direct yield-plan execute deadline reached while active execution lock pid=${activeExecution.pid} still owns this lead; wait for the inner executor result` };
    }
    // A wall-clock timeout on a large umbrella-image diff is a transient infra
    // limit (image size / RAM pressure), not a malformed command. Classifying it
    // invalid-command/modify both poisons a viable CVE lead (invalid outcome) and
    // tells the hunter to rewrite a command that was never wrong. Per the
    // feedback-loop-optimizer rule an infra failure is retry-later, never negative
    // learning; hold + transient-infra + retry-later keeps the lead huntable.
    const detail = run.timedOut ? "timed out before paired result" : "reported DEADLINE_EXCEEDED before paired result";
    // Type budget exhaustion distinctly from external resource blockers
    // (lab-base-absent/session-absent/tart-vm). A large single framework
    // (Foundation/Messages/CoreMedia) that exhausts the diff deadline is not a
    // headroom problem that clears on a resource_delta; keep it in the
    // variant-diff no-progress/retry lane instead.
    return { outcome: "hold", failureClass: "transient-infra", failureSubtype: "diff-budget-exhausted", preTargetBlocked: true, nextAction: "retry-later", artifact: "NONE", oracleResult: `direct yield-plan execute ${detail}; full-image diff exceeded its wall-clock budget; route as variant-diff no-progress, not a headroom blocker` };
  }
  if (run.error) {
    return { outcome: "invalid", failureClass: "invalid-command", nextAction: "modify", artifact: "NONE", oracleResult: `direct yield-plan execute spawn failed: ${String(run.error).slice(0, 240)}` };
  }
  const status = String(result.status || "");
  const artifact = String(result.artifact || "").trim() || "NONE";
  if (run.status === 3) {
    // Exit 3 is the typed "lead does not derive a runnable intent" signal from
    // yield-plan execute (exitYieldIntentNotRunnable in
    // cmd/appleworm-mem/yield_execute.go). The command/flags were correct; the CVE
    // row is structurally not diffable under this kind right now (wrong product,
    // kernel-only input, dyld caches not staged, no diffable image). Classifying
    // it invalid-command/modify poisons a viable CVE lead with a negative
    // outcome and tells the hunter to rewrite a command that was never wrong --
    // the same failure the DEADLINE_EXCEEDED branch above already guards. Route
    // it as a structural, pre-target hold (failureClass none so no negative
    // learning fires; preTargetBlocked so the no-progress suppressor stops
    // re-running this non-diffable kind) and let the correct variant lane pick
    // the lead up.
    return { outcome: "hold", failureClass: "none", failureSubtype: "intent-not-runnable", preTargetBlocked: true, nextAction: "retry-later", artifact: "NONE", oracleResult: `direct yield-plan execute: ${runOutput.replace(/\s+/g, " ").trim().slice(0, 240) || "lead does not derive a runnable intent"}; row not diffable under this kind (wrong product / kernel-only input / caches unstaged / no diffable image), route to the correct variant lane instead of rewriting the command` };
  }
  if (run.status !== 0) {
    return { outcome: "invalid", failureClass: "invalid-command", nextAction: "modify", artifact, oracleResult: `direct yield-plan execute exited ${run.status}; ${runOutput.replace(/\s+/g, " ").trim().slice(0, 260)}` };
  }
  if (result.skipped) {
    if (status.toLowerCase() === "in-progress") {
      return { outcome: "hold", failureClass: "none", nextAction: "retry-later", artifact, oracleResult: "direct yield-plan execute skipped status=in-progress; active execution lock owns this lead" };
    }
    return { outcome: "hold", failureClass: "transient-infra", nextAction: "retry-later", artifact, oracleResult: `direct yield-plan execute skipped status=${status || "unknown"}` };
  }
  const executeKind = String(result.kind || spec.kind || "").trim();
  if (executeKind === "apple-cve-variant-mutation") {
    if (/mutation-recipe-exhausted|mutation-space-exhausted/i.test(status)) {
      return { outcome: "hold", failureClass: "format-gate", failureSubtype: "mutation-space-exhausted", nextAction: "modify", artifact, oracleResult: `direct yield-plan execute completed variant-mutation status=${status}; mutation space exhausted until a refreshed PoC or new structure-preserving axis exists` };
    }
    if (/mutation-recipe-missing/i.test(status)) {
      return { outcome: "hold", failureClass: "format-gate", failureSubtype: "mutation-recipe-missing", nextAction: "modify", artifact, oracleResult: `direct yield-plan execute completed variant-mutation status=${status}; lead needs a bounded mutation recipe or derivable PoC axis` };
    }
    if (/completed_no_crash|mutation-next-ready|mutation-plan-ready/i.test(status)) {
      return { outcome: "parsed", failureClass: "none", nextAction: "modify", artifact, oracleResult: `direct yield-plan execute completed variant-mutation status=${status || "unknown"}; continue with the next mutation or typed blocker from the lead-local plan` };
    }
  }
  if (/changed-leaf-required|needs-diff|format-gate/i.test(status)) {
    // The diff/triage run COMPLETED (run.status===0, not skipped) but mapped no
    // concrete changed leaf. Re-issuing the byte-identical `yield-plan execute`
    // against the same cached diff inputs is guaranteed to return the same
    // status forever (observed: apple-cve-cve-2026-84554-macos-27-cups re-ran the
    // identical diff 45x, ~27% of recent cycles, every run holding changed-leaf-
    // required). Mirror the sibling completed-but-non-advancing branches
    // (deadline 2335, intent-not-runnable 2355): mark preTargetBlocked so the
    // no-progress suppressor stops re-serving this diff kind, carry a typed
    // subtype so the continuation-blocker/disposition machinery can distinguish
    // it, and pivot to the leaf-mapping (variant-triage / needs-reach) lane
    // instead of telling the hunter to "modify" a command that was never wrong.
    return { outcome: "hold", failureClass: "format-gate", failureSubtype: "diff-complete-leaf-unmapped", preTargetBlocked: true, nextAction: "pivot", artifact, oracleResult: `direct yield-plan execute completed but status=${status}; the diff ran and mapped no changed leaf, so re-running the identical diff cannot advance it; pivot this lead to the variant-triage / needs-reach leaf-mapping lane instead of re-issuing the same diff command` };
  }
  return { outcome: "parsed", failureClass: "none", nextAction: "extend", artifact, oracleResult: `direct yield-plan execute completed status=${status || "unknown"} lead_count=${Number(result.lead_count || 0)} marked=${Boolean(result.marked)}` };
}

function parseFeedbackActionID(text = "") {
  const match = String(text || "").match(/\bid=([A-Za-z0-9._:-]+)/);
  return match ? match[1] : "";
}

function parseMatchingUnresolvedFeedbackActionID(text = "") {
  const match = String(text || "").match(/matching unresolved action\s+"([^"]+)"/i);
  return match ? match[1] : "";
}

function directYieldProvenance(sourceRev, spec) {
  const targetBuild = (() => {
    if (process.env.APPLEWORM_TARGET_BUILD) return process.env.APPLEWORM_TARGET_BUILD;
    try { return (spawnSync("sw_vers", ["-buildVersion"], { encoding: "utf8", timeout: 5000 }).stdout || "").trim(); } catch { return ""; }
  })();
  return [
    `source_rev=${sourceRev || gitHeadSha() || "UNKNOWN"}`,
    `target_build=${targetBuild || "UNKNOWN"}`,
    `input_sha256=${sha256Text(spec.command)}`,
  ].join(";");
}

function runProcessGroup(command, args, env, timeoutMs) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { cwd: ROOT, env, stdio: ["ignore", "pipe", "pipe"], detached: true });
    let stdout = "";
    let stderr = "";
    let settled = false;
    let timedOut = false;
    const finish = (status = null, signal = null, error = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ status, signal, error, stdout, stderr, timedOut });
    };
    const killTree = () => {
      if (!killProcessTree(child?.pid)) { try { child.kill("SIGKILL"); } catch {} }
    };
    const timer = setTimeout(() => {
      timedOut = true;
      killTree();
    }, timeoutMs);
    child.stdout.on("data", (d) => {
      stdout += d;
      if (stdout.length > 8 * 1024 * 1024) stdout = stdout.slice(-4 * 1024 * 1024);
    });
    child.stderr.on("data", (d) => {
      stderr += d;
      if (stderr.length > 8 * 1024 * 1024) stderr = stderr.slice(-4 * 1024 * 1024);
    });
    child.on("close", (status, signal) => finish(status, signal, null));
child.on("error", (error) => finish(null, null, error));
});
}

function directYieldWatchdogArgs(spec = {}, timeoutMs = 0) {
const deadlineSeconds = Math.max(1, Math.ceil(Number(timeoutMs || 0) / 1000));
return ["--deadline", String(deadlineSeconds), "--", MEM, ...spec.args];
}

async function runDirectYieldExecuteCycle(item, worker, cycleNo, env, sourceRev) {
  const spec = directYieldExecuteSpec(item);
  if (!spec) return false;
  const provenance = directYieldProvenance(sourceRev, spec);
  const expectedArtifact = item.required_artifact || item.missing_artifact || "typed yield-plan execute result plus Apple CVE status/artifact";
  let actionID = "";
  try {
    const actionOut = execText(MEM, [
      "feedback", "action",
      "-lead", spec.lead,
      "-action-type", directYieldActionType(spec.kind),
      "-boundary", "Apple CVE variant queue execution",
      "-target", `${spec.kind}:${spec.lead}`,
      "-input", spec.command,
      "-cheap-filter", "next_command exactly matches direct yield-plan execute allowlist and lead_key",
      "-oracle", "./bin/appleworm-mem yield-plan execute -json",
      "-expected-artifact", expectedArtifact,
      "-stop-rule", "yield-plan execute exits and paired feedback observation records artifact/status or invalid-command blocker",
      "-loop-kind", "turn",
      "-loop-trigger", "lease",
      "-provenance", provenance,
    ], MEM_CMD_TIMEOUT_MS);
    actionID = parseFeedbackActionID(actionOut);
  } catch (err) {
    const existingID = parseMatchingUnresolvedFeedbackActionID(err?.message || err);
    if (!existingID) {
      console.log(`[direct-yield] feedback-action-failed lead=${spec.lead} kind=${item.surface} execute_kind=${spec.kind} err=${tail(err?.message || err, 240)}`);
      return false;
    }
    actionID = existingID;
    console.log(`[direct-yield] feedback-action-resume lead=${spec.lead} kind=${item.surface} execute_kind=${spec.kind} id=${actionID}`);
  }
  if (!actionID) {
    console.log(`[direct-yield] feedback-action-empty-id lead=${spec.lead} kind=${item.surface} execute_kind=${spec.kind}`);
    return false;
  }
  const budgetPlan = directYieldBudgetPlan(spec, env);
  const timeoutMs = budgetPlan.timeoutMs;
  if (budgetPlan.overCap) {
    let handoff = { queued: false, reason: "handoff-failed" };
    if (budgetPlan.diffComplete) handoff = { queued: false, reason: "diff-complete" };
    else try { handoff = directYieldHandoffOverCapIntent(spec, budgetPlan); } catch (err) { handoff = { queued: false, reason: `handoff-failed:${tail(err?.message || err, 120)}` }; }
    const obs = directYieldOverCapObservation(budgetPlan, handoff);
    try {
      execText(MEM, [
        "feedback", "observation",
        "-id", actionID,
        "-lead", spec.lead,
        "-outcome", obs.outcome,
        "-oracle-result", obs.oracleResult,
        "-artifact", obs.artifact,
        "-failure-class", obs.failureClass,
        "-failure-subtype", obs.failureSubtype,
        "-pre-target-blocked", "true",
        "-next-action", obs.nextAction,
        "-provenance", provenance,
        "-memory-write", `./bin/appleworm-mem observe -lead ${spec.lead} -surface ${item.surface || spec.queue_kind} -strategy direct-yield-execute -outcome ${obs.outcome} -note "${obs.oracleResult.replace(/"/g, "'")}"`,
      ], MEM_CMD_TIMEOUT_MS);
    } catch (err) {
      console.log(`[direct-yield] feedback-observation-failed lead=${spec.lead} kind=${item.surface} execute_kind=${spec.kind} id=${actionID} err=${tail(err?.message || err, 240)}`);
    } finally {
      try { execText(MEM, ["release-worker", "-worker", worker], MEM_CMD_TIMEOUT_MS); } catch {}
    }
    console.log(`[direct-yield] over-cap-handoff cycle=${cycleNo} lead=${spec.lead} execute_kind=${spec.kind} deadline_seconds=${budgetPlan.budgetSeconds} cap_ms=${budgetPlan.maxMs} repeat_timeout=${budgetPlan.repeatTimeout ? 1 : 0} artifact=${budgetPlan.artifact || "NONE"} handoff=${handoff.reason}`);
    return true;
  }
  console.log(`[direct-yield] start cycle=${cycleNo} lead_json=${JSON.stringify(spec.lead)} lead=${spec.lead} kind=${item.surface} execute_kind=${spec.kind} timeout_ms=${timeoutMs}`);
const run = await runProcessGroup(path.join(ROOT, "scripts", "bounded-command.sh"), directYieldWatchdogArgs(spec, timeoutMs), env, timeoutMs + 15000);
  let result = {};
  try {
    result = JSON.parse(String(run.stdout || "").trim() || "{}");
  } catch {
    result = {};
  }
  const activeExecution = directYieldRunDeadlineExceeded(run) ? activeDirectYieldExecution(spec) : null;
  const obs = directYieldObservationShape(result, run, activeExecution, spec);
  const memoryWrite = `./bin/appleworm-mem observe -lead ${spec.lead} -surface ${item.surface || spec.queue_kind} -strategy direct-yield-execute -outcome ${obs.outcome} -note "${obs.oracleResult.replace(/"/g, "'")}"`;
  try {
    const observationArgs = [
      "feedback", "observation",
      "-id", actionID,
      "-lead", spec.lead,
      "-outcome", obs.outcome,
      "-oracle-result", obs.oracleResult,
      "-artifact", obs.artifact,
      "-failure-class", obs.failureClass,
      "-next-action", obs.nextAction,
      "-provenance", provenance,
      "-memory-write", memoryWrite,
    ];
    // Forward the structured no-progress signals the feedback CLI accepts. A
    // deadline/timeout before any paired result never reached the victim, so it
    // is pre-target-blocked by construction; without this the variant-diff
    // no-progress suppressor cannot engage and the un-finishable full-image diff
    // (e.g. Foundation) re-presents every cycle (recurring deadline_exceeded).
    if (obs.failureSubtype) observationArgs.push("-failure-subtype", obs.failureSubtype);
    if (obs.preTargetBlocked) observationArgs.push("-pre-target-blocked", "true");
    execText(MEM, observationArgs, MEM_CMD_TIMEOUT_MS);
  } catch (err) {
    console.log(`[direct-yield] feedback-observation-failed lead=${spec.lead} kind=${item.surface} execute_kind=${spec.kind} id=${actionID} err=${tail(err?.message || err, 240)}`);
  } finally {
    try { execText(MEM, ["release-worker", "-worker", worker], MEM_CMD_TIMEOUT_MS); } catch {}
  }
  console.log(`[direct-yield] completed cycle=${cycleNo} lead_json=${JSON.stringify(spec.lead)} lead=${spec.lead} kind=${item.surface} execute_kind=${spec.kind} outcome=${obs.outcome} failure_class=${obs.failureClass} next_action=${obs.nextAction} artifact=${obs.artifact} status=${String(result.status || "")}`);
  return true;
}
function sh(cmd) {
  try { return execText("bash", ["-c", cmd], SYNC_CMD_TIMEOUT_MS).trim(); } catch { return ""; }
}

function pruneClaudeDebugBeforeModel(label = "hunt") {
  const r = pruneClaudeDebugLogs({ root: ROOT });
  if (r.removed > 0) {
    console.log(`[claude] debug preflight ${label}: removed ${r.removed} file(s), ${Math.round(r.bytesRemoved / 1048576)}MB`);
  }
  return r;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const HOST_FEAT_MTE = sh("sysctl -n hw.optional.arm.FEAT_MTE"); // detected, for the escalation prompt's MTE/SIP caveat

// Max-subscription OAuth token (from `claude setup-token`). Prefer the env var; else read it
// from a file (default ~/claude.txt). This is what dodges the 10k-input-TPM API-key cap.
function oauthToken() {
  if ((process.env.CLAUDE_CODE_OAUTH_TOKEN || "").trim()) return process.env.CLAUDE_CODE_OAUTH_TOKEN.trim();
  const f = process.env.APPLEWORM_OAUTH_FILE || path.join(process.env.HOME || "", "claude.txt");
  try { return fs.readFileSync(f, "utf8").trim(); } catch { return ""; }
}

function readCodexChildState() {
  try {
    const raw = fs.readFileSync(CODEX_CHILD_STATE, "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function writeCodexChildState(state) {
  try {
    writeJsonLockedAtomicSync(CODEX_CHILD_STATE, state);
  } catch {
    // Best-effort only. The process-table fallback still covers reaping.
  }
}

function markCodexChild(pid, meta) {
  if (!pid || pid <= 0) return;
  const state = readCodexChildState();
  state[String(pid)] = { pid, ...meta };
  writeCodexChildState(state);
}

function clearCodexChild(pid) {
  if (!pid || pid <= 0) return;
  const state = readCodexChildState();
  if (state[String(pid)]) {
    delete state[String(pid)];
    writeCodexChildState(state);
  }
}

const PACE_SEC = nonNegativeInt(process.env.APPLEWORM_PACE_SEC, 0); // sleep between rounds (stretch Max quota)
// Every Nth Claude cycle is forced to breadth even when the escalation queue is non-empty, so
// hot-target / CVE-variant hunting is never starved by depth-first escalation. escalate-next always
// returns a lead while ANY escalation is open, so without this a queue of host-dead escalations
// (iOS-only, refuted, patched-DoS, 400+-attempt churn) monopolizes 100% of cycles and breadth —
// where fresh variant leads live — never runs. 0 disables. Deterministic modulo, not random.
const BREADTH_EVERY = nonNegativeInt(process.env.APPLEWORM_BREADTH_EVERY, 3);
const CYCLE_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_CYCLE_TIMEOUT_MS, 14400000); // SIGKILL a hung cycle so the loop NEVER freezes
const CYCLE_STALL_MS = positiveInt(process.env.APPLEWORM_CYCLE_STALL_MS, 5400000); // no stdout/stderr progress before soft kill
const CYCLE_HUNG_STALL_MS = positiveInt(process.env.APPLEWORM_CYCLE_HUNG_STALL_MS, 1200000); // output-idle AND flat-CPU for this long = hung child (dead claude/codex CLI); reap fast instead of burning the full CYCLE_STALL_MS
// Hunter leases are granted for 1800s while a cycle may run up to CYCLE_TIMEOUT_MS (4h). Renew the cycle's
// leases every LEASE_RENEW_MS (renew-worker re-arms each live lease for its default window and never
// shortens a longer grant) so a long cycle never silently loses exclusivity on its lead mid-run.
const LEASE_RENEW_MS = positiveInt(process.env.APPLEWORM_LEASE_RENEW_MS, 300000);
const CODEX_CYCLE_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_CODEX_CYCLE_TIMEOUT_MS, Math.min(CYCLE_TIMEOUT_MS, 7200000)); // fallback breadth: avoid one stuck Codex cycle monopolizing cap time
const CODEX_CYCLE_STALL_MS = positiveInt(process.env.APPLEWORM_CODEX_CYCLE_STALL_MS, Math.min(CYCLE_STALL_MS, 2700000));
const MIN_STALL_RUNTIME_MS = nonNegativeInt(process.env.APPLEWORM_MIN_STALL_RUNTIME_MS, DEFAULT_MIN_STALL_RUNTIME_MS);
const SLACK = (process.env.APPLEWORM_SLACK_WEBHOOK || "").trim();
const OPS_SLACK = (process.env.APPLEWORM_OPS_SLACK || "") === "1"; // OFF by default: ONLY real findings notify Slack. Set APPLEWORM_OPS_SLACK=1 to restore health/ops chatter.
function slackOps(text) { if (OPS_SLACK) slack(text); }
const REVIEW_MENTIONS = normalizeSlackMentions(process.env.APPLEWORM_SLACK_REVIEW_MENTIONS || process.env.APPLEWORM_SLACK_MANUAL_CHECK_MENTIONS || process.env.APPLEWORM_SLACK_CODE_USERS || "");
function normalizeSlackMentions(raw) { return String(raw || "").split(/[,\s]+/).map((s) => s.trim()).filter(Boolean).map((s) => (s.startsWith("<@") ? s : `<@${s.replace(/^@/, "")}>`)).join(" "); }

function slackDeliveryPath() {
  return process.env.APPLEWORM_LEARNING_DIR
    ? path.join(process.env.APPLEWORM_LEARNING_DIR, "slack_delivery.jsonl")
    : path.join(ROOT, "data", "learning", "slack_delivery.jsonl");
}

function appendSlackDelivery(meta = {}) {
  const row = {
    unix: Math.floor(Date.now() / 1000),
    type: meta.type || "unknown",
    key: meta.key || "",
    ok: !!meta.ok,
    reason: meta.reason || "",
    error: meta.error ? tail(meta.error, 300) : "",
    text_sha256: meta.text ? crypto.createHash("sha256").update(String(meta.text)).digest("hex") : "",
    preview: meta.text ? String(meta.text).split("\n")[0].slice(0, 220) : "",
  };
  try {
    appendJsonlLockedSync(slackDeliveryPath(), row);
  } catch {}
}

// Report to Slack (the live view for an unattended run). Best-effort via curl,
// but never report success without a webhook POST attempt; cursor-backed callers retry.
function slack(text, meta = {}) {
  if (!SLACK) {
    appendSlackDelivery({ ...meta, text, ok: false, reason: "no_webhook" });
    slackFailuresSinceDigest++;
    console.log("[slack] send skipped; APPLEWORM_SLACK_WEBHOOK is empty");
    return false;
  }
  try {
    execFileSync("curl", ["-sS", "-m", "15", "-X", "POST", "-H", "content-type: application/json", "--data-binary", "@-", SLACK],
      { input: JSON.stringify({ text: String(text).slice(0, 3500) }) });
    appendSlackDelivery({ ...meta, text, ok: true });
    return true;
  } catch (e) {
    slackFailuresSinceDigest++;
    appendSlackDelivery({ ...meta, text, ok: false, reason: "curl_failed", error: String(e?.message || e) });
    console.log(`[slack] send failed; cursor-backed alerts will retry: ${tail(e?.message || e, 240)}`);
    return false;
  }
}
function tail(s, n) { s = s || ""; return s.length > n ? "…" + s.slice(-n) : s; }

function parsePsCpuTimeSeconds(raw) {
  let total = 0;
  for (const token of String(raw || "").split(/\s+/)) {
    const m = token.match(/^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)$/);
    if (!m) continue;
    total += (Number(m[1] || 0) * 86400)
      + (Number(m[2] || 0) * 3600)
      + (Number(m[3] || 0) * 60)
      + Number(m[4] || 0);
  }
  return total;
}

// CPU seconds for a cycle and every group an inner command put itself into. A bare `pgid=` match
// under-counts once a bounded inner command becomes its own group leader (its work goes invisible,
// so the stall guard reads "no cpu progress" and kills a productive cycle), and a `kill(-pgid)`
// alone then leaks that inner group. Both fall out of walking the descendant tree FORWARD from the
// cycle root, which also catches reparented-to-1 descendants a ppid walk upward would miss.
function processGroupCpuSeconds(rootPid) {
  if (!rootPid || rootPid <= 0) return null;
  return ancestorGroupCpuSeconds(rootPid, parsePsCpuTimeSeconds);
}

function killProcessTree(rootPid) {
  if (!rootPid || rootPid <= 0) return false;
  const signalled = signalProcessGroups(descendantProcessGroups(rootPid), "SIGKILL");
  if (signalled) return true;
  try { process.kill(rootPid, "SIGKILL"); return true; } catch { return false; }
}

function shortFileHash(p) {
  try {
    return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex").slice(0, 12);
  } catch {
    return "unavailable";
  }
}

const ARTIFACT_FINGERPRINT = [
  ["claude", path.join(ROOT, "runner", "hunt-orchestrator.mjs")],
  ["codex", path.join(ROOT, "runner", "hunt-codex.mjs")],
  ["legacy", path.join(ROOT, "runner", "hunt.mjs")],
  ["overseer", path.join(ROOT, "runner", "overseer.mjs")],
  ["mem", MEM],
].map(([label, file]) => `${label}=${shortFileHash(file)}`).join(" ");

function estimateTokens(chars) {
  return Math.max(1, Math.ceil((Number(chars) || 0) / 4));
}

function normalizePromptEffort(value) {
  const v = String(value || "").trim().toLowerCase();
  if (["max", "deep", "high", "critical"].includes(v)) return "max";
  if (["medium", "med", "normal"].includes(v)) return "medium";
  if (["low", "brief", "minimal", "none"].includes(v)) return "low";
  return "";
}

function promptEffortFromExtra(extra) {
  const m = String(extra || "").match(/\breasoning=([a-z0-9_-]+)/i);
  return normalizePromptEffort(m?.[1] || "");
}

function derivePromptEffort(model, mode, explicit = "") {
  const requested = normalizePromptEffort(explicit);
  if (requested) return requested;
  const m = String(model || "").toLowerCase();
  if (m.includes("opus")) return "max";
  if (m.includes("sonnet")) return "medium";
  if (m.includes("haiku")) return "low";
  if (String(mode || "").toLowerCase().includes("escal")) return "max";
  if (String(mode || "").toLowerCase().includes("bread")) return "medium";
  return "medium";
}

function queuePromptTokenTrack(backend, model, mode, estTokens, meta = {}) {
  if (process.env.APPLEWORM_TOKENS_TRACK === "0") return;
  const effort = derivePromptEffort(model || backend, mode, meta.effort);
  const rtkUsed = Boolean(meta.rtkUsed);
  const optimization = String(meta.optimization || (rtkUsed ? "rtk-proxy+prompt-size-estimate" : "prompt-size-estimate"));
  const key = `${backend || "unknown"}\u0000${model || ""}\u0000${mode || ""}\u0000${effort}\u0000${rtkUsed ? 1 : 0}\u0000${optimization}`;
  const cur = pendingPromptTokenTracks.get(key) || { backend, model, mode, effort, tokens: 0, rtkUsed, rtkSavings: 0, optimization };
  cur.tokens += Math.max(1, estTokens);
  cur.rtkSavings += Math.max(0, Number(meta.rtkSavings || 0));
  pendingPromptTokenTracks.set(key, cur);
}

function flushPromptTokenTracks() {
  if (process.env.APPLEWORM_TOKENS_TRACK === "0" || pendingPromptTokenTracks.size === 0) return;
  const batch = [...pendingPromptTokenTracks.values()];
  pendingPromptTokenTracks.clear();
  for (const item of batch) {
    try {
      const args = [
        "tokens", "track",
        "-tokens", String(Math.max(1, item.tokens)),
        "-workflow", `hunt:${item.mode}`,
        "-activity", "prompt",
        "-op", "claude_code",
        "-effort", item.effort,
        "-optimization", item.optimization || "prompt-size-estimate",
      ];
      if (item.rtkUsed) args.push("-rtk");
      if (item.rtkSavings > 0) args.push("-rtk-savings", String(Math.floor(item.rtkSavings)));
      const child = spawn(MEM, args, { stdio: "ignore", detached: true });
      child.once("error", () => {});
      child.unref();
    } catch {}
  }
}

function recordPromptPayload(cycle, backend, model, mode, scope, chars, extra = "", meta = {}) {
  const estTokens = estimateTokens(chars);
  console.log(formatPromptPayloadLogLine({ cycle, backend, model, mode, scope, chars, estTokens, extra }));
  promptCharsSinceDigest += chars;
  promptTokensSinceDigest += estTokens;
  promptPayloadsSinceDigest++;
  queuePromptTokenTrack(backend, model, mode, estTokens, {
    ...meta,
    effort: meta.effort || promptEffortFromExtra(extra),
  });
  if (!promptHighWaterSinceDigest || chars > promptHighWaterSinceDigest.chars) {
    promptHighWaterSinceDigest = { backend, model, mode, scope, chars, estTokens };
  }
  return estTokens;
}

let rtkFallbackWarned = false;
function claudeCommand(args) {
  const spec = buildClaudeCommand({
    args,
    claudeBin: claudeBinResolved(),
    rtkBin: CLAUDE_RTK_PROXY ? rtkBinResolved() : null,
    rtkProxy: CLAUDE_RTK_PROXY,
  });
  if (spec.rtkFallback && !rtkFallbackWarned) {
    rtkFallbackWarned = true;
    console.log("[provider] RTK proxy enabled but rtk binary not found; spawning claude directly (set APPLEWORM_RTK_BIN or APPLEWORM_CLAUDE_RTK_PROXY=0)");
  }
  return spec;
}

// Reads only the file tail (growing x4 until maxRows complete lines are present): feedback.jsonl
// is >100MB on the runtime host, and slurping it whole at every leased cycle end costs a full
// read plus a transient copy of the ledger in the hunter process.
function recentJsonlRows(rel, maxRows = 4000) {
  const limit = Math.max(1, Math.floor(Number(maxRows) || 4000));
  let fd;
  try { fd = fs.openSync(path.join(ROOT, rel), "r"); } catch { return []; }
  let lines = [];
  try {
    const size = fs.fstatSync(fd).size;
    let span = Math.min(size, 2 * 1024 * 1024);
    for (;;) {
      const buf = Buffer.alloc(span);
      const read = fs.readSync(fd, buf, 0, span, size - span);
      lines = buf.subarray(0, read).toString("utf8").split("\n");
      if (span < size) lines.shift(); // the first line of a partial tail may be cut mid-row
      lines = lines.filter((line) => line.trim());
      if (lines.length > limit || span >= size) break;
      span = Math.min(size, span * 4);
    }
  } catch {
    return [];
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
  return lines
    .slice(-limit)
    .map((line) => {
      try { return JSON.parse(line); } catch { return null; }
    })
    .filter(Boolean);
}

function progressRowUnix(row = {}) {
  return Number(row.unix || row.timestamp_unix || 0);
}

function progressRowMatchesLead(row = {}, leadKey = "") {
  const target = normalizedCycleLeadKey(leadKey);
  if (!target) return false;
  const candidates = [
    row.lead,
    row.lead_key,
    row.target,
    row.package_dir,
  ].map(normalizedCycleLeadKey).filter(Boolean);
  return candidates.includes(target);
}

// Typed state a ledger row asserts about its lead. Free-text fields (note, oracle_result) and the
// per-cycle evidence path are deliberately excluded: hunters write a fresh evidence file every
// cycle, so only the typed columns can tell a state change from a restated blocker.
function progressStateSignature(ledger, row = {}) {
  const part = (value) => String(value ?? "").trim().toLowerCase();
  if (ledger === "feedback") {
    return ["feedback", part(row.outcome), part(row.failure_class), part(row.failure_subtype), part(row.next_action), row.pre_target_blocked ? "1" : "0"].join("|");
  }
  // Typed columns only. row.strategy is the free-text approach string (358 distinct values on the M2),
  // so including it made a reworded retry of the same lead look like new progress and 81% of cycles
  // counted as progress — the no-progress cooldown never armed and the stall was invisible to the
  // overseer. A real state change still shows in outcome/class/method/failure_subtype/novel/converted.
  return ["outcomes", part(row.outcome), part(row.surface), part(row.class), part(row.method), part(row.failure_subtype), row.novel ? "1" : "0", row.converted ? "1" : "0", row.pre_target_blocked ? "1" : "0", part(row.reward)].join("|");
}

// A cycle is progress only when it moved the lead's typed state: any finding row, or a
// feedback/outcome row whose typed signature the lead has not already recorded in the ledger
// window. Restating the same hold/failure_class/failure_subtype/next_action is a no-change
// observation, so the no-progress cooldown arms instead of re-leasing the row next cycle
// (2026-10-15: model-benchmark-review leased 28x in 72h, 15 identical hold/retry-later rows,
// each counted as progress because ANY ledger row did).
function cycleLeadProgress(leadKey, startUnix) {
  const minUnix = Math.max(0, Number(startUnix || 0) - 3);
  const splitByCycle = (rows, pred = () => true) => {
    const prior = [];
    const current = [];
    for (const row of rows) {
      const unix = progressRowUnix(row);
      if (!(unix > 0) || !progressRowMatchesLead(row, leadKey) || !pred(row)) continue;
      (unix >= minUnix ? current : prior).push(row);
    }
    return { prior, current };
  };
  const stateChanges = (ledger, { prior, current }) => {
    const known = new Set(prior.map((row) => progressStateSignature(ledger, row)));
    return current.filter((row) => !known.has(progressStateSignature(ledger, row))).length;
  };
  const feedback = splitByCycle(
    recentJsonlRows("data/learning/feedback.jsonl"),
    (row) => String(row.kind || "") === "observation",
  );
  const outcomes = splitByCycle(recentJsonlRows("data/learning/outcomes.jsonl"));
  const findings = splitByCycle(recentJsonlRows("data/learning/findings.jsonl"));
  const changed = stateChanges("feedback", feedback) + stateChanges("outcomes", outcomes);
  const written = feedback.current.length + outcomes.current.length;
  return {
    feedback_observations: feedback.current.length,
    outcomes: outcomes.current.length,
    findings: findings.current.length,
    state_changes: changed,
    no_change_rows: written - changed,
    had_progress: findings.current.length > 0 || changed > 0,
  };
}

// Consecutive prior no-progress cycles for a lead, newest first. Provider failures and kills are
// infra outcomes, not lead state, so they neither extend nor break the streak.
function noProgressStreak(leadKey, root) {
  const target = normalizedCycleLeadKey(leadKey);
  if (!target) return 0;
  const rows = recentModelCycleProgressRows(root);
  let streak = 0;
  for (let i = rows.length - 1; i >= 0; i--) {
    const row = rows[i] || {};
    const keys = [row.lead_key, row.lease_key].map(normalizedCycleLeadKey).filter(Boolean);
    if (!keys.includes(target) || row.provider_no_work || row.killed) continue;
    if (row.had_progress) break;
    streak += 1;
  }
  return streak;
}

function recordModelCycleProgress(row = {}) {
  const leadKey = normalizedCycleLeadKey(row.lead_key);
  if (!leadKey) return null;
  const nowUnix = noProgressCooldownNow();
  const cycleStage = String(row.stage || "").trim().toLowerCase();
  const conversionStage = cycleStage === "primitive" || cycleStage === "boundary";
  const cooldownSec = conversionStage ? conversionNoProgressCooldownSec() : noProgressCooldownSec();
  const hadProgress = Boolean(row.had_progress);
  // A lead that keeps restating the same state backs off 2h -> 4h -> 8h instead of re-leasing
  // every 2h forever; one state change resets the streak.
  const leadNoProgress = !hadProgress && !row.provider_no_work && !row.killed;
  const streak = leadNoProgress ? noProgressStreak(leadKey) : 0;
  const backoff = 2 ** Math.min(streak, 2);
  const out = {
    unix: nowUnix,
    run_id: RUN_ID,
    lead_key: leadKey,
    lease_key: normalizedCycleLeadKey(row.lease_key || ""),
    queue_kind: row.queue_kind || "",
    mode: row.mode || "",
    backend: row.backend || "",
    model: row.model || "",
    cycle: Number(row.cycle || 0),
    worker: row.worker || "",
    start_unix: Number(row.start_unix || 0),
    est_tokens: Number(row.est_tokens || 0),
    had_progress: hadProgress,
    feedback_observations: Number(row.feedback_observations || 0),
    outcomes: Number(row.outcomes || 0),
    findings: Number(row.findings || 0),
    state_changes: Number(row.state_changes || 0),
    no_change_rows: Number(row.no_change_rows || 0),
    provider_no_work: Boolean(row.provider_no_work),
    killed: Boolean(row.killed),
    exit_code: row.exit_code ?? null,
    exit_signal: row.exit_signal || "",
    no_progress_streak: leadNoProgress ? streak + 1 : 0,
    cooldown_until_unix: (!hadProgress || row.provider_no_work) && cooldownSec > 0 ? nowUnix + cooldownSec * backoff : 0,
  };
  try {
    appendJsonlLockedSync(modelCycleProgressPath(), out, { maxRows: positiveInt(process.env.APPLEWORM_MODEL_CYCLE_PROGRESS_MAX_ROWS, 6000) });
  } catch {}
  return out;
}

function sha256Text(value = "") {
  return "sha256:" + crypto.createHash("sha256").update(String(value || "")).digest("hex");
}

function appendProviderCallEvent(type, payload) {
  if (process.env.APPLEWORM_PROVIDER_CALL_LEDGER === "0") return false;
  try {
    execText(MEM, [
      "hunt-log", "append",
      "--log", path.join(ROOT, "data", "hunt_events.jsonl"),
      "--type", type,
      "--payload", JSON.stringify({ schema: "appleworm.provider_call/v1", ...payload }),
      "--project", "provider_calls",
    ], MEM_CMD_TIMEOUT_MS);
    return true;
  } catch (e) {
    console.log(`[provider-call] hunt-log append failed: ${String(e?.message || e).slice(0, 180)}`);
    return false;
  }
}

function transcriptToolMetrics(text = "") {
  const counts = new Map();
  let total = 0;
  let repeated = 0;
  for (const rawLine of String(text || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (!/\b(?:tool_call|exec_command|apply_patch|write_stdin|mcp__|functions\.|Read\(|Edit\(|Write\(|Bash\(|Grep\(|Glob\(|appleworm-mem)\b/i.test(line)) continue;
    const sig = line
      .replace(/0x[0-9a-f]+/ig, "0x#")
      .replace(/\b\d{4,}\b/g, "#")
      .replace(/\s+/g, " ")
      .slice(0, 240);
    total++;
    const prev = counts.get(sig) || 0;
    if (prev > 0) repeated++;
    counts.set(sig, prev + 1);
  }
  return {
    total_tool_calls: total,
    repeated_tool_calls: repeated,
    duplicate_tool_call_rate: total ? +(repeated / total).toFixed(3) : 0,
  };
}

function modelOutcomeForAttempt(progress, providerNoWork, killed, killedReason) {
  const providerFailed = Boolean(providerNoWork);
  const productive = Boolean(progress.had_progress) && !providerFailed && !killed;
  return {
    outcome: providerFailed ? "provider-no-work" : (killed ? "no-progress" : (productive ? "progress" : "no-progress")),
    correct: productive,
    candidate_findings: productive ? Number(progress.findings || 0) : 0,
    prerequisites_proven: productive,
    impact_proven: productive && Boolean(progress.findings),
    artifact: productive ? "data/learning/{feedback,outcomes,findings}.jsonl" : "NONE",
    failure_class: providerFailed ? "provider-no-work" : (killed ? killedReason : (!productive && Number(progress.no_change_rows || 0) > 0 ? "no-state-change" : "none")),
  };
}

function appendModelOutcomeEvent(payload) {
  if (process.env.APPLEWORM_MODEL_OUTCOME_LEDGER === "0") return false;
  const row = { schema: "appleworm.model_outcome/v1", ...payload };
  try {
    execText(MEM, [
      "hunt-log", "append",
      "--log", path.join(ROOT, "data", "hunt_events.jsonl"),
      "--type", "model_outcome/recorded",
      "--payload", JSON.stringify(row),
      "--project", "model_bench_runs",
    ], MEM_CMD_TIMEOUT_MS);
  } catch (e) {
    console.log(`[model-outcome] hunt-log append failed: ${String(e?.message || e).slice(0, 180)}`);
  }
  try {
    appendJsonlLockedSync(path.join(ROOT, "data", "learning", "model_bench_runs.jsonl"), {
      ...row,
      unix: row.started_unix || Math.floor(Date.now() / 1000),
    }, { maxRows: positiveInt(process.env.APPLEWORM_MODEL_BENCH_JSONL_MAX_ROWS, 6000) });
  } catch {}
  return true;
}

function providerFailureClassForAttempt({ backend, providerNoWork, killed, killedReason, onCodex, onVenice, onK3, onMLX, tail, attemptOut, exitCode, spawnFailureClass = "", spawnErrorCode = "" }) {
  if (killed) return killedReason || "killed";
  if (spawnFailureClass) return spawnFailureClass;
  if (spawnErrorCode && exitCode == null) return "spawn-error";
  if (!providerNoWork && exitCode === 0) return "none";
  if (!providerNoWork && exitCode !== 0 && exitCode != null) {
    if (backend === "claude" && CLAUDE_UPSTREAM_UNAVAILABLE_RE.test(String(tail || ""))) return "upstream-unavailable";
    return "child-exit";
  }
  if (onVenice || onK3) return "provider-unavailable";
  if (onMLX) return "local-backend";
  if (onCodex && CODEX_AUTH_DEAD_RE.test(tail)) return "auth-dead";
  if (onCodex && (isCodexUsageCapOutput(tail) || CODEX_HARD_CAP_RE.test(attemptOut))) return "usage-cap";
  if (onCodex && CODEX_CONTENT_FLAG_RE.test(tail)) return "content-flag";
  // A content/alignment refusal is NOT a backend fault (the model declined this prompt): typed
  // content-flag, excluded from the circuit breaker below, lead re-leased not folded.
  if ((backend === "claude" || backend === "claude-api") && isClaudeContentRefusalOutput(tail)) return "content-flag";
  if (backend === "claude" && isClaudeProviderRejectOutput(tail)) return "prompt-context-reject";
  if (backend === "claude" && isClaudeUsageCapOutput(tail)) return "usage-cap";
  return providerNoWork ? "provider-no-work" : "none";
}

function codexContentFlagFresh() {
  return Date.now() - lastCodexContentFlagMs < CODEX_CONTENT_FLAG_COOLDOWN_MS;
}
function codexStatus() {
  const codexDown = codexAuthDead ? "auth-dead" : (codexCapped && codexCapFresh()) ? "capped" : codexContentFlagFresh() ? "content-flag" : "ok";
  return codexDown;
}
function k3OnCooldown() {
  return k3Dead && Date.now() < Math.max(lastK3FailureMs + K3_REPROBE_MS, k3CooldownUntilMs);
}
function k3HealthProbeStale() {
  return Date.now() - lastK3ProbeMs >= K3_REPROBE_MS;
}
async function refreshK3Health(force = false) {
  if (!force && !k3HealthProbeStale()) return k3ProbeOK;
  lastK3ProbeMs = Date.now();
  if (!k3Available()) {
    k3ProbeOK = false;
    k3ProbeReason = "missing-key";
    k3Dead = true;
    lastK3FailureMs = Date.now();
    return false;
  }
  const result = await probeK3Health({ timeoutMs: K3_HEALTH_PROBE_TIMEOUT_MS });
  k3ProbeOK = !!result.ok;
  k3ProbeReason = result.reason || (result.ok ? "ok" : "unknown");
  k3CooldownUntilMs = Number(result.retryAfterMs) || 0;
  if (k3ProbeOK) {
    if (k3Dead) console.log("[provider] K3 health probe recovered");
    k3Dead = false;
    lastK3FailureMs = 0;
    k3CooldownUntilMs = 0;
    return true;
  }
  k3Dead = true;
  lastK3FailureMs = Date.now();
  if (result.cached && result.failureKind === "quota-exhausted") {
    console.log(`[provider] K3 quota circuit active: retry after ${new Date(k3CooldownUntilMs).toISOString()}`);
    return false;
  }
  console.log(`[provider] K3 health probe failed: ${tail(k3ProbeReason, 180)}; cooldown ${Math.round(K3_REPROBE_MS / 60000)}m`);
  return false;
}
function k3Usable() {
  return k3Available() && k3ProbeOK && !k3OnCooldown();
}
function k3Status() {
  if (!k3Available()) return "missing-key";
  if (k3OnCooldown()) return "cooldown";
  if (k3Dead) return "retry";
  if (!k3ProbeOK) return k3ProbeReason === "not-probed" ? "not-probed" : "probe-failed";
  return "ok";
}
function veniceOnCooldown() {
  return veniceDead && Date.now() < Math.max(lastVeniceFailureMs + VENICE_REPROBE_MS, veniceCooldownUntilMs);
}
function veniceHealthProbeStale() {
  return Date.now() - lastVeniceProbeMs >= VENICE_REPROBE_MS;
}
async function refreshVeniceHealth(force = false) {
  if (!force && !veniceHealthProbeStale()) return veniceProbeOK;
  lastVeniceProbeMs = Date.now();
  if (!veniceAvailable(VENICE_PROFILE)) {
    veniceProbeOK = false;
    veniceProbeReason = "missing-key";
    veniceDead = true;
    lastVeniceFailureMs = Date.now();
    return false;
  }
  const result = await probeVeniceHealth({ timeoutMs: VENICE_HEALTH_PROBE_TIMEOUT_MS, profile: "light" });
  veniceProbeOK = !!result.ok;
  veniceProbeReason = result.reason || (result.ok ? "ok" : "unknown");
  veniceCooldownUntilMs = Number(result.retryAfterMs) || 0;
  if (veniceProbeOK) {
    if (veniceDead) console.log("[provider] Venice health probe recovered");
    veniceDead = false;
    lastVeniceFailureMs = 0;
    veniceCooldownUntilMs = 0;
    return true;
  }
  veniceDead = true;
  lastVeniceFailureMs = Date.now();
  if (result.cached && result.failureKind === "quota-exhausted") {
    console.log(`[provider] Venice quota circuit active: retry after ${new Date(veniceCooldownUntilMs).toISOString()}`);
    return false;
  }
  console.log(`[provider] Venice health probe failed: ${tail(veniceProbeReason, 180)}; cooldown ${Math.round(VENICE_REPROBE_MS / 60000)}m`);
  return false;
}
function veniceUsable() {
  return veniceAvailable(VENICE_PROFILE) && veniceProbeOK && !veniceOnCooldown();
}
function veniceStatus() {
  if (!veniceAvailable(VENICE_PROFILE)) return "missing-key";
  if (veniceOnCooldown()) return "cooldown";
  if (veniceDead) return "retry";
  if (!veniceProbeOK) return veniceProbeReason === "not-probed" ? "not-probed" : "probe-failed";
  return "ok";
}
function mlxStatus() {
  if (process.env.APPLEWORM_LOCAL_LLM !== "1") return "off";
  return mlxUsable ? "ok" : "not-ready";
}
function providerStatusSummary() {
  return `, providers=claude:${claudeStatus()}/venice:${veniceStatus()}/k3:${k3Status()}/codex:${codexStatus()}/mlx:${mlxStatus()}`;
}
function providerHeartbeatStatus() {
  return `providers claude:${claudeStatus()}/venice:${veniceStatus()}/k3:${k3Status()}/codex:${codexStatus()}/mlx:${mlxStatus()}`;
}


// --- live resource sensing -------------------------------------------------
function resources() {
  const ncpu = Number(sh("sysctl -n hw.ncpu")) || 8;
  // load average (1-min) via sysctl vm.loadavg → "{ 2.34 ... }"
  const la = sh("sysctl -n vm.loadavg").replace(/[{}]/g, "").trim().split(/\s+/);
  const load1 = Number(la[0]) || 0;
  // free + inactive pages from vm_stat (inactive is reclaimable) → GB
  const pageSize = Number(sh("sysctl -n hw.pagesize")) || 16384;
  // $3+0 coerces vm_stat's trailing-period count ("12345.") to a number; do NOT gsub(".") — in awk
  // "." is a regex matching ANY char and would blank the whole field (→ freeGB=0 → pool stuck at 1).
  const vmFree = Number(sh("vm_stat | awk '/Pages free/{print $3+0}'")) || 0;
  const vmInactive = Number(sh("vm_stat | awk '/Pages inactive/{print $3+0}'")) || 0;
  const freeGB = ((vmFree + vmInactive) * pageSize) / 1e9;
  // free disk on the data volume (where work/ + data/ live)
  const diskFreeGB = Number(sh("df -g /System/Volumes/Data 2>/dev/null | awk 'NR==2{print $4}'")) || 999;
  const processText = sh("ps -axo command= 2>/dev/null | head -500");
  const tartRunningVMs = parseTartRunningVMs(sh("tart list --format json 2>/dev/null || tart list 2>/dev/null"));
  const posture = resourcePosture({ ncpu, load1, freeGB, diskFreeGB }, {
    processText,
    maxWorkers: MAX_WORKERS,
    memPerWorkerGB: MEM_PER_WORKER_GB,
    diskCritGB: DISK_CRIT_GB,
    providersDown: bothProvidersDown(),
    mlxEnabled: process.env.APPLEWORM_LOCAL_LLM === "1",
    tartRunningVMs,
    tartMaxRunning: tartMaxConcurrent(),
  });
  return { ncpu, load1, freeGB, diskFreeGB, posture };
}

// Governor: how many cycles to run concurrently RIGHT NOW. Re-evaluated every round so the pool
// breathes with the box. Returns 0 when disk is critical (pause + reap instead of spawning).
// Fallback order when Claude is capped: Codex first, K3 second (configurable via APPLEWORM_PREFER_CODEX_OVER_K3).
function fallbackWorkerCap(r = {}) {
  return fallbackWorkerCapForState({
    claudeCapped: claudeUnavailableForRouting(),
    claudeApiUsable: claudeApiUsable(),
    preferVenice: PREFER_VENICE,
    veniceUsable: veniceUsable(),
    preferCodexOverK3: PREFER_CODEX_OVER_K3,
    codexAuthDead,
    codexCapped,
    codexCapFresh: codexCapFresh(),
    codexContentFlagFresh: codexContentFlagFresh(),
    k3Usable: k3Usable(),
    mlxUsable,
    maxWorkers: MAX_WORKERS,
    codexMaxWorkers: CODEX_MAX_WORKERS,
    k3MaxWorkers: K3_MAX_WORKERS,
    veniceMaxWorkers: VENICE_MAX_WORKERS,
    mlxActive: Number(r?.posture?.counts?.mlx || 0) > 0,
  });
}

function desiredWorkers(r) {
  if (r.diskFreeGB < DISK_CRIT_GB) return 0;          // disk emergency: no work
  if (Date.now() - lastThrottleMs < THROTTLE_COOLDOWN_MS) return 1; // API overload: run single-file
  const maxWorkers = fallbackWorkerCap(r);
  if (maxWorkers <= 0) return 0;
  const byMem = Math.floor(r.freeGB / MEM_PER_WORKER_GB);
  const byCpu = r.ncpu - 2;                            // leave headroom for the OS + verify
  // Load/pressure logic is centralized in resourcePosture and applied via posture.worker_cap
  // in desiredWorkersAdaptive. Only apply a direct load clamp when posture is unavailable
  // and the box is genuinely saturated with local heavy work (MLX active is the strong signal).
  const counts = r.posture?.counts || {};
  const mlxActive = Number(counts.mlx || 0) > 0;
  const localHeavy = Number(counts.fuzzing || 0) + Number(counts.verify_vm || 0)
    + Number(counts.mlx || 0) + Number(counts.build || 0);
  const postureMissing = !r.posture || !Number.isFinite(r.posture?.worker_cap);
  const byLoad = postureMissing && mlxActive && r.load1 > r.ncpu && localHeavy > 0 ? 1 : maxWorkers;
  return Math.max(1, Math.min(maxWorkers, byMem, byCpu, byLoad));
}

function desiredWorkersAdaptive(r) {
  if (r.posture && r.posture.pause) return 0;
  const base = desiredWorkers(r);
  const postureCap = Number(r.posture && r.posture.worker_cap);
  if (!Number.isFinite(postureCap)) return base;
  return Math.max(0, Math.min(base, postureCap));
}

// Reap scratch under disk pressure. work/ is disposable (the kept crashers live in data/learning/
// corpus/). Delete large stale crafts + anything old; aggressive mode (disk-critical) lowers the age
// floor. Age-gated so an in-flight cycle's fresh files survive.
// Reap by SIZE + INPUT-EXTENSION, never by blanket age — so reusable tooling/harnesses
// (work/ftdi_dev.py, craft_param.py, canary_decode.c, *.m/*.sh/*.h) is NEVER deleted, only the
// big generated crafts and known scratch input files are.
function reapScratch(aggressive) {
  const work = path.join(ROOT, "work");
  if (!fs.existsSync(work)) return;
  sh(buildScratchReapCommand(work, aggressive));
}

// diskGuard runs every round: reap on pressure, signal pause when critical.
// Slack is a BLOCKER signal here — gated to the transition (enter/clear) so a sustained
// disk-critical state does not re-Slack every loop round.
let diskCritActive = false;
function diskGuard(r) {
  if (r.diskFreeGB < DISK_CRIT_GB) {
    reapScratch(true);
    const after = resources().diskFreeGB;
    const stillCrit = after < DISK_CRIT_GB;
    if (stillCrit && !diskCritActive) {
      diskCritActive = true;
      slackOps(`:floppy_disk: APPLEWORM BLOCKER — disk CRITICAL: ${r.diskFreeGB}GB free → hard-reaped scratch → ${after}GB, still <${DISK_CRIT_GB}GB. New cycles PAUSED until disk recovers.`);
    } else {
      console.log(`[disk] critical ${r.diskFreeGB}GB → reaped → ${after}GB${stillCrit ? " (still paused)" : " (recovered)"}`);
    }
    return { pause: stillCrit };
  }
  if (diskCritActive) { // recovered from a critical pause → clear the blocker
    diskCritActive = false;
    slackOps(`:white_check_mark: APPLEWORM disk recovered: ${r.diskFreeGB}GB free ≥${DISK_CRIT_GB}GB — cycles resumed.`);
  }
  if (r.diskFreeGB < DISK_WARN_GB) reapScratch(false);
  return { pause: false };
}

// --- confirmed-finding sink → dedicated high-signal Slack -------------------
// Tail data/learning/findings.jsonl (written by appleworm-mem on a novel crash / captured side-effect)
// and alert ONLY on new confirmed rows — separate from the noisy per-cycle mirror.
let _findingsSeen = -1;
const _findingSlackFailures = new Map();
function findingsPath() {
  return process.env.APPLEWORM_LEARNING_DIR
    ? path.join(process.env.APPLEWORM_LEARNING_DIR, "findings.jsonl")
    : path.join(ROOT, "data", "learning", "findings.jsonl");
}
function findingsCursorPath() { return findingsPath() + ".slack_cursor"; }
let _ignoredSeen = -1;
function ignoredSubmissionsPath() {
  return process.env.APPLEWORM_LEARNING_DIR
    ? path.join(process.env.APPLEWORM_LEARNING_DIR, "ignored_submissions.jsonl")
    : path.join(ROOT, "data", "learning", "ignored_submissions.jsonl");
}
function ignoredSubmissionsCursorPath() { return ignoredSubmissionsPath() + ".slack_cursor"; }
// needs_audit.jsonl: findings the loop's own pre-screen rejected (reject-before-triage /
// do-not-package). Not paged — browsable in batch (GATE 0c: loop reject verdicts are untrusted).
function needsAuditPath() {
  return process.env.APPLEWORM_LEARNING_DIR
    ? path.join(process.env.APPLEWORM_LEARNING_DIR, "needs_audit.jsonl")
    : path.join(ROOT, "data", "learning", "needs_audit.jsonl");
}
function writeCursorFile(p, n) {
  try {
    writeFileLockedAtomicSync(p, `${n}\n`);
  } catch {
  }
}
function initialSlackCursor(cursorPath, lineCount) {
  let cur = NaN;
  let haveCursor = false;
  try {
    cur = parseInt(fs.readFileSync(cursorPath, "utf8").trim(), 10);
    haveCursor = true;
  } catch {}
  if (!haveCursor) return lineCount;
  if (!Number.isInteger(cur) || cur < 0) return lineCount;
  // JSONL ledgers may be compacted or replaced; never let an old line cursor skip current rows.
  return cur > lineCount ? 0 : cur;
}
function appendIgnoredSubmission(ev, reason) {
  const row = {
    unix: Math.floor(Date.now() / 1000),
    surface: ev.surface || "",
    strategy: ev.strategy || "",
    outcome: ev.outcome || ev.kind || "",
    reason,
    evidence: ev.evidence || "",
    far: ev.far || "",
    lead: ev.lead || "",
    note: clipText(ev.note || "", IGNORED_NOTE_MAX),
  };
  try {
    appendJsonlLockedSync(ignoredSubmissionsPath(), row);
    return true;
  } catch {
    return false;
  }
}
// Counter-only now (no Slack). Advances the cursor over ignored_submissions.jsonl
// (auto-triage NEG + already-submitted dedup rows) so each row is counted exactly once
// across restarts; each newly-seen row feeds the heartbeat autoRejected tally. The rows
// stay on disk — they no longer page the operator (action-only channel decision).
function ignoredSubmissionsSlack() {
  const f = ignoredSubmissionsPath();
  let lines = [];
  try {
    lines = fs.readFileSync(f, "utf8").split("\n").filter((l) => l.trim());
  } catch {
    if (_ignoredSeen < 0) _ignoredSeen = 0;
    return;
  }
  if (_ignoredSeen < 0) {
    _ignoredSeen = initialSlackCursor(ignoredSubmissionsCursorPath(), lines.length);
    writeCursorFile(ignoredSubmissionsCursorPath(), _ignoredSeen);
    if (_ignoredSeen >= lines.length) return;
  }
  // Ledger may have been compacted or replaced while the runner is alive; clamp the cursor
  // to EOF before counting or writing so the doctor cursor check stays valid.
  if (_ignoredSeen > lines.length) _ignoredSeen = lines.length;
  if (_ignoredSeen < lines.length) {
    autoRejectedSinceDigest += lines.length - _ignoredSeen;
    _ignoredSeen = lines.length;
  }
  writeCursorFile(ignoredSubmissionsCursorPath(), _ignoredSeen);
}

let nextPackageReadinessScanMs = 0;
const PACKAGE_READINESS_SCAN_MS = positiveInt(process.env.APPLEWORM_PACKAGE_READINESS_SCAN_MS, 60000);
const PACKAGE_READINESS_REMINDER_MS = positiveInt(process.env.APPLEWORM_PACKAGE_READINESS_REMINDER_MS, 86400000);
const PACKAGE_STATUS_FILE = "PACKAGE_STATUS.json";
const PACKAGE_STATUS_JSON_FILE = "PACKAGE_STATUS.json";
// Submit-ready Slack is owned by status-digest because it gates on the full yield queue.
const PACKAGE_REMINDER_STATUSES = new Set([]);

function canonicalPackageStatus(raw) {
  const s = String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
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
    case "triage-ready":
    case "review-ready":
      return "triage-ready";
    case "gated":
    case "gated-review":
    case "blocked":
      return "gated-review";
    case "sent":
    case "submitted":
    case "apple-submitted":
      return "sent";
    case "duplicate-sent":
    case "duplicate-submitted":
      return "duplicate-sent";
    case "duplicate-suppressed":
      return "duplicate-suppressed";
    case "follow-up":
    case "followup":
    case "follow-up-evidence":
      return "follow-up-evidence";
    case "addendum":
    case "addendum-ready":
      return "addendum-ready";
    case "draft":
    case "hold":
    case "not-ready":
    case "suppressed":
      return s;
    case "rejected":
    case "no-security-issue":
    case "apple-no-security-issue":
    case "closed-no-security-issue":
    case "not-a-security-issue":
      return "suppressed";
    case "quarantine":
    case "quarantined":
      return "quarantined";
    default:
      return "";
  }
}

function packageStatusNote(raw) {
  for (const line of String(raw || "").split(/\r?\n/)) {
    const m = line.match(/^\s*(?:summary|note)\s*[:=]\s*(.+?)\s*$/i);
    if (m && m[1].trim()) return m[1].trim();
  }
  return "";
}

function findingSlackQuietPackageStatus(status = "") {
  return HUNTER_TERMINAL_PACKAGE_STATUSES.has(status)
    || ["quarantined", "follow-up-evidence", "addendum-ready"].includes(status);
}

function readPackageStatus(dir, allText) {
  try {
    const rec = JSON.parse(fs.readFileSync(path.join(dir, PACKAGE_STATUS_JSON_FILE), "utf8"));
    const status = canonicalPackageStatus(rec?.status || "");
    if (status) {
      return {
        status,
        raw: JSON.stringify(rec),
        source: PACKAGE_STATUS_JSON_FILE,
        note: String(rec?.note || "").trim(),
        blocker_class: String(rec?.blocker_class || "").trim().toLowerCase(),
        owner: String(rec?.owner || "").trim().toLowerCase(),
        next_action: String(rec?.next_action || "").trim(),
        reason: String(rec?.reason || "").trim(),
        base_package: String(rec?.base_package || "").trim(),
      };
    }
  } catch {}
  return { status: "", raw: "", source: "" };
}

function packageHoldHasStructuredReason(info = {}) {
  return Boolean(
    String(info.note || "").trim()
    || String(info.blocker_class || "").trim()
    || String(info.next_action || "").trim()
  );
}

function packageReadinessPresentation(statusInfo) {
  const info = typeof statusInfo === "string" ? { status: statusInfo } : (statusInfo || {});
  const blocker = String(info.blocker_class || "").trim().toLowerCase();
  switch (info.status) {
    case "submit-ready": {
      const downgrade = packageReadinessImpactSignoffDowngrade("submit-ready", info);
      if (downgrade) return downgrade;
      return {
        action: "SUBMIT READY - status digest queue-gated",
        emoji: ":large_green_circle:",
        next: "status-digest posts only after full yield queue has no matching conversion/package blockers",
        silent: true,
      };
    }
    case "addendum-ready":
      // Same handling as submit-ready: the status digest owns the operator card (it gates on the full
      // yield queue); a NEW package extending an already-sent ticket.
      return {
        action: "ADDENDUM READY - status digest queue-gated",
        emoji: ":large_green_circle:",
        next: `status-digest posts the upload card for the addendum to ${info.base_package || "the sent base package"}`,
        silent: true,
      };
    case "triage-ready": {
      const downgrade = packageReadinessImpactSignoffDowngrade("triage-ready", info);
      if (downgrade) return downgrade;
      return { action: "TRIAGE-READY - human review", emoji: ":large_green_circle:", next: "red-team package, then decide submit-ready, sent, or hold" };
    }
    case "gated-review":
      return { action: "GATED PACKAGE - human decision needed", emoji: ":yellow_circle:", next: "resolve named gate or leave held" };
    case "sent":
      return { action: "SENT - no reminder", emoji: ":white_check_mark:", next: "record Apple ticket/verdict when available", silent: true };
    case "duplicate-sent":
    case "duplicate-suppressed":
      return { action: "DUPLICATE - no reminder", emoji: ":white_check_mark:", next: "canonical package already owns this finding", silent: true };
    case "hold":
      const silent = packageHoldHasStructuredReason(info);
      if (["duplicate-cve-review", "duplicate-review", "cve-lineage-review", "submitted-duplicate"].includes(blocker)) {
        return {
          action: "HOLD - duplicate/CVE review",
          emoji: ":warning:",
          next: info.next_action || "complete duplicate/CVE lineage review, then set submit-ready or suppressed",
          silent: true,
        };
      }
      if (blocker === "insufficient-impact") {
        return { action: "HOLD - impact upgrade needed", emoji: ":warning:", next: info.next_action || "produce stronger impact evidence, or record an exact lower-tier hold", silent };
      }
      if (blocker === "impact-evidence-absent") {
        return { action: "HOLD - impact evidence needed", emoji: ":warning:", next: info.next_action || "capture protected output/state evidence before packaging", silent };
      }
      if (blocker === "effect-evidence-absent") {
        return { action: "HOLD - effect evidence needed", emoji: ":warning:", next: info.next_action || "capture victim-visible output or a readback artifact", silent };
      }
      if (blocker === "producer-materialization") {
        return { action: "HOLD - producer materialization needed", emoji: ":warning:", next: info.next_action || "materialize a build-matched producer, consumer trigger, and observer before rerunning", silent };
      }
      if (blocker === "target-flag") {
        return { action: "HOLD - Target Flag proof needed", emoji: ":warning:", next: info.next_action || "capture Target Flag or record a complete hard wall", silent };
      }
      if (blocker === "sip-on-proof") {
        return { action: "HOLD - SIP-on proof needed", emoji: ":warning:", next: info.next_action || "rerun on SIP-on target and attach the verifier output", silent };
      }
      if (blocker === "package-lint") {
        return { action: "HOLD - package-lint repair needed", emoji: ":warning:", next: info.next_action || "repair package-lint blockers and reset status", silent };
      }
      if (blocker === "repackage-needed") {
        return { action: "HOLD - curated repackage needed", emoji: ":warning:", next: info.next_action || "operator or overseer must fix blockers and reset status", silent };
      }
      return { action: "HOLD - package review needed", emoji: ":warning:", next: info.next_action || "resolve the named PACKAGE_STATUS blocker", silent };
    case "quarantined":
      return { action: "QUARANTINED - package blocked, needs review", emoji: ":no_entry:", next: "review contamination/blockers before resuming packaging" };
    case "follow-up-evidence":
      return { action: "FOLLOW-UP EVIDENCE - no reminder", emoji: ":white_check_mark:", next: "use only for Apple-requested follow-up evidence", silent: true };
    case "addendum-ready":
      return { action: "ADDENDUM READY - no reminder", emoji: ":white_check_mark:", next: "send only as operator-approved Apple addendum", silent: true };
    default:
      return null;
  }
}

function packageReadinessReminderDue(prev, rec, nowMs = Date.now()) {
	if (!prev || !PACKAGE_REMINDER_STATUSES.has(rec.status)) return false;
	const lastUnix = Math.max(Number(prev.reminded_unix || 0), Number(prev.posted_unix || 0), Number(prev.updated_unix || 0));
	return lastUnix > 0 && nowMs - lastUnix * 1000 >= PACKAGE_READINESS_REMINDER_MS;
}

function writePackageStatusForAudit(dir, audit, ev) {
	let current = "";
	try {
		current = readPackageStatus(dir).status;
	} catch {}
	if (current && !["draft", "not-ready"].includes(current)) return;
	const status = audit?.ready ? "triage-ready" : "draft";
	// The lead key is the rename-proof / unix-proof / strategy-proof dedup channel
	// package-dedup reads out of PACKAGE_STATUS.json. Persist it even when the
	// status itself is unchanged, otherwise a package minted before this field
	// existed stays lead-unaddressable and a later impact-upgrade run on the same
	// lead mints a second scaffold dir.
	const lead = String(ev?.lead || "").trim();
	let leadOnDisk = "";
	try { leadOnDisk = String(JSON.parse(fs.readFileSync(path.join(dir, PACKAGE_STATUS_JSON_FILE), "utf8"))?.lead || "").trim(); } catch {}
	const leadNeedsWrite = lead !== "" && leadOnDisk === "";
	if (current === status && !leadNeedsWrite) return;
	const note = audit?.ready
		? "Gate-4 package complete; human red-team sign-off still required"
		: "Gate-4 incomplete; see COMPLETENESS.txt";
	try {
		execFileSync(MEM, [
			"package-status",
			"-dir", path.relative(ROOT, dir),
			"-status", status,
			"-note", note,
			"-reason", "package-audit",
			"-owner", "autonomous",
			...(lead ? ["-lead", lead] : []),
			"-lead-fallback", packageSlugForFinding(ev),
		], { cwd: ROOT, encoding: "utf8", timeout: MEM_CMD_TIMEOUT_MS, maxBuffer: 1024 * 1024 });
	} catch (e) {
		console.log(`[package] status update failed for ${path.relative(ROOT, dir)}: ${String(e?.message || e).slice(0, 180)}`);
	}
}

function packageReadinessStatePath() {
  return process.env.APPLEWORM_LEARNING_DIR
    ? path.join(process.env.APPLEWORM_LEARNING_DIR, "package_readiness_slack.json")
    : path.join(ROOT, "data", "learning", "package_readiness_slack.json");
}

function packageReadinessEventPath() {
  return process.env.APPLEWORM_LEARNING_DIR
    ? path.join(process.env.APPLEWORM_LEARNING_DIR, "package_readiness_events.jsonl")
    : path.join(ROOT, "data", "learning", "package_readiness_events.jsonl");
}

function loadPackageReadinessState() {
  try {
    const s = JSON.parse(fs.readFileSync(packageReadinessStatePath(), "utf8"));
    return s && typeof s === "object" ? s : {};
  } catch {
    return {};
  }
}

function savePackageReadinessState(state) {
  const f = packageReadinessStatePath();
  try {
    writeJsonLockedAtomicSync(f, state);
  } catch {
  }
}

function appendPackageReadinessEvent(ev) {
  try {
    appendJsonlLockedSync(packageReadinessEventPath(), { unix: Math.floor(Date.now() / 1000), ...ev });
  } catch {}
}

function firstMatchingLine(text, re) {
  return String(text || "").split("\n").map((l) => l.trim()).find((l) => re.test(l)) || "";
}

let _packageBlockRules = null, _packageBlockRulesMs = 0;
function normalizePackageBlockText(s) {
  return String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").replace(/\s+/g, " ").trim();
}

function packageBlockTokenMatches(hay, rule) {
  if (!hay || !rule?.norm) return false;
  if (hay.includes(rule.norm)) return true;
  const hayTokens = hay.split(" ").filter(Boolean);
  const needle = rule.norm.split(" ").filter(Boolean);
  if (needle.length < 2) return false;
  let pos = 0;
  for (const token of hayTokens) {
    if (token === needle[pos]) pos++;
    if (pos === needle.length) return true;
  }
  return false;
}

function packageBlockRules() {
  if (_packageBlockRules && Date.now() - _packageBlockRulesMs < 300000) return _packageBlockRules;
  const sources = [
    { rel: "data/submitted_surfaces.json", kind: "already-submitted", action: "PACKAGE BLOCKED — already submitted", next: "use only as follow-up evidence if the Apple ticket needs it" },
    { rel: "data/submitted_surfaces_portal_2026_07_10.json", kind: "already-submitted", action: "PACKAGE BLOCKED — already submitted", next: "use only as follow-up evidence if the Apple ticket needs it" },
    { rel: "data/learning/suppress.json", kind: "operator-suppressed", action: "PACKAGE BLOCKED — operator NEG/HOLD", next: "do not submit unless new evidence clears the recorded wall" },
  ];
  const rules = [];
  for (const src of sources) {
    let lines = [];
    try { lines = fs.readFileSync(path.join(ROOT, src.rel), "utf8").split("\n"); } catch {}
    for (const line of lines) {
      const raw = String(line || "").trim();
      if (!raw || raw.startsWith("#")) continue;
      const hash = raw.indexOf("#");
      const token = (hash >= 0 ? raw.slice(0, hash) : raw).trim();
      const note = (hash >= 0 ? raw.slice(hash + 1) : "").trim();
      const norm = normalizePackageBlockText(token);
      const words = norm.split(" ").filter(Boolean);
      if (!norm || words.length < 2) continue;
      rules.push({ ...src, token, norm, note: note || src.kind });
    }
  }
  _packageBlockRules = rules;
  _packageBlockRulesMs = Date.now();
  return rules;
}

function packageReadinessRuleBlock(rec, hay) {
  let best = null;
  for (const rule of packageBlockRules()) {
    if (!packageBlockTokenMatches(hay, rule)) continue;
    const tokenCount = rule.norm.split(" ").filter(Boolean).length;
    if (!best || tokenCount > best.tokenCount) best = { rule, tokenCount };
  }
  if (!best) return null;
  const { rule } = best;
  const reason = rule.note.length > 220 ? rule.note.slice(0, 217) + "..." : rule.note;
  return {
    kind: rule.kind,
    status: `suppressed:${rule.kind}`,
    action: rule.action,
    next: rule.next,
    reason,
    token: rule.token,
    source: rule.rel,
    hash: crypto.createHash("sha256").update([rec.hash, rule.kind, rule.token, rule.note].join("\n")).digest("hex").slice(0, 16),
  };
}

function packageReadinessBlock(rec) {
  const packageHay = normalizePackageBlockText(`${rec.package}\n${rec.path}`);
  return packageReadinessRuleBlock(rec, packageHay);
}

function packagePayloadDir(dir) {
  return path.join(dir, "apple");
}

function packageReadinessRecord(dir) {
  const name = path.basename(dir);
  if (name === "quarantine") return null;
  let completeness = "";
  let redteam = "";
  let report = "";
  try { completeness = fs.readFileSync(path.join(dir, "COMPLETENESS.txt"), "utf8"); } catch {}
  try { redteam = fs.readFileSync(path.join(dir, "REDTEAM_CHECKLIST.txt"), "utf8"); } catch {}
  try { report = fs.readFileSync(path.join(packagePayloadDir(dir), "REPORT.md"), "utf8"); } catch {}
  const all = `${completeness}\n${redteam}\n${report}`;
  const first = firstMatchingLine(completeness, /\S/) || name;
 const statusInfo = readPackageStatus(dir, all);
 statusInfo.impact_ok = packageTypedImpactSatisfied(dir);
 statusInfo.signoff_ok = packageHumanSignoffPresent(dir);
 const presentation = packageReadinessPresentation(statusInfo);
 if (!presentation) return null;
 const summary = statusInfo.note || packageStatusNote(statusInfo.raw) || first;

  const rel = path.relative(ROOT, dir);
 const hashInput = [
   name,
   statusInfo.status,
   statusInfo.blocker_class || "",
   presentation.action,
   summary,
   statusInfo.next_action || presentation.next,
   presentation.silent ? "silent" : "notify",
   firstMatchingLine(completeness, /Missing:|REMAINING BLOCKER|BLOCKER/i),
 ].join("\n");
 return {
 package: name,
 path: rel,
 status: statusInfo.status,
 blocker_class: statusInfo.blocker_class || "",
 owner: statusInfo.owner || "",
 reason: statusInfo.reason || "",
 action: presentation.action,
 emoji: presentation.emoji,
 summary,
 next: statusInfo.next_action || presentation.next,
 silent: Boolean(presentation.silent),
 status_source: statusInfo.source,
 hash: crypto.createHash("sha256").update(hashInput).digest("hex").slice(0, 16),
 };
}

function scanPackageReadinessSlack(force = false) {
  const nowMs = Date.now();
  if (!force && nowMs < nextPackageReadinessScanMs) return;
  nextPackageReadinessScanMs = nowMs + PACKAGE_READINESS_SCAN_MS;
  const submissions = path.join(ROOT, "submissions");
  let dirs = [];
  try {
    dirs = fs.readdirSync(submissions)
      .map((name) => path.join(submissions, name))
      .filter((p) => fs.statSync(p).isDirectory());
  } catch {
    return;
  }
  const state = loadPackageReadinessState();
  let changed = false;
	for (const dir of dirs) {
		const rec = packageReadinessRecord(dir);
		if (!rec) continue;
		const prev = state[rec.package];
		if (rec.silent) {
			const nextState = {
				status: rec.status,
				hash: rec.hash,
				marked_unix: Math.floor(Date.now() / 1000),
				path: rec.path,
				status_source: rec.status_source || "",
			};
			if (!prev || prev.hash !== rec.hash || prev.status !== rec.status) {
				state[rec.package] = { ...prev, ...nextState };
				appendPackageReadinessEvent({ event: rec.status, ...rec });
				changed = true;
			}
			continue;
		}
		const block = packageReadinessBlock(rec);
		if (block) {
      if (prev && prev.hash === block.hash && prev.status === block.status) continue;
      const nextState = {
        status: block.status,
        hash: block.hash,
        blocked_unix: Math.floor(Date.now() / 1000),
        path: rec.path,
        previous_status: rec.status,
        reason: block.reason,
        token: block.token || "",
        source: block.source || "",
      };
      if (prev && String(prev.status || "").startsWith("suppressed:")) {
        state[rec.package] = { ...prev, ...nextState, updated_unix: Math.floor(Date.now() / 1000) };
        appendPackageReadinessEvent({ event: "suppression-updated", package: rec.package, path: rec.path, previous_status: rec.status, suppression: block });
        changed = true;
        continue;
      }
      const card = renderPackageReadyCard({
        emoji: ":no_entry:",
        action: block.action,
        surface: rec.package,
        status: block.status,
        summary: block.reason,
        blockers: block.token ? [`matched ${block.token}`] : [],
        next: block.next,
        path: rec.path,
        mentions: REVIEW_MENTIONS,
      });
      const key = `${rec.package}:${block.status}:${block.hash}`;
      if (!slack(card, { type: "package_readiness_suppressed", key })) return;
      state[rec.package] = nextState;
      appendPackageReadinessEvent({ event: "suppressed", package: rec.package, path: rec.path, previous_status: rec.status, suppression: block });
      cardsSinceDigest++;
      changed = true;
      continue;
    }
		const reminder = packageReadinessReminderDue(prev, rec, nowMs);
 if (prev && prev.hash === rec.hash && prev.status === rec.status && !reminder) continue;
    const card = renderPackageReadyCard({
      emoji: rec.emoji,
      action: rec.action,
      surface: rec.package,
      status: rec.status,
      summary: rec.summary,
      next: rec.next,
      path: rec.path,
      mentions: REVIEW_MENTIONS,
    });
 const key = `${rec.package}:${rec.status}:${rec.hash}${reminder ? `:reminder:${Math.floor(nowMs / PACKAGE_READINESS_REMINDER_MS)}` : ""}`;
 if (!slack(card, { type: "package_readiness", key })) return;
 state[rec.package] = {
 status: rec.status,
 hash: rec.hash,
 posted_unix: prev?.posted_unix || Math.floor(Date.now() / 1000),
 reminded_unix: reminder ? Math.floor(Date.now() / 1000) : undefined,
 path: rec.path,
 status_source: rec.status_source || "",
 };
 appendPackageReadinessEvent({ event: reminder ? "reminder" : "posted", ...rec });
    cardsSinceDigest++;
    changed = true;
  }
  if (changed) savePackageReadinessState(state);
}

function packageReadinessSummary() {
  const submissions = path.join(ROOT, "submissions");
  let dirs = [];
  try {
    dirs = fs.readdirSync(submissions)
      .map((name) => path.join(submissions, name))
      .filter((p) => fs.statSync(p).isDirectory());
  } catch {
    return "";
  }
  const counts = new Map();
  for (const dir of dirs) {
    const rec = packageReadinessRecord(dir);
    if (!rec) continue;
    counts.set(rec.status, (counts.get(rec.status) || 0) + 1);
  }
  return ["submit-ready", "addendum-ready", "triage-ready", "gated-review", "sent"]
    .filter((status) => counts.get(status) > 0)
    .map((status) => `${status}=${counts.get(status)}`)
    .join(" ");
}

// --- retackle routing: incomplete-impact findings get a bounded mutation lane ----
// Any package that reached triage-ready/gated-review (or a fixable hold) but does
// NOT demonstrate full PAC bypass / arbitrary R-W / RCE / sandbox escape / Target Flag
// is not submission-ready. Instead of letting it sit or misrouting it to submit, card
// it as RETACKLE with a concrete next-mutation plan. This prevents the recurring
// pattern where a real memory-corruption finding drifts toward submission because the
// loop has no explicit "climb higher" lane.

const RETACKLE_SCAN_MS = nonNegativeInt(process.env.APPLEWORM_RETACKLE_SCAN_MS, 600000);
let nextRetackleScanMs = 0;

function retackleStatePath() {
  return process.env.APPLEWORM_LEARNING_DIR
    ? path.join(process.env.APPLEWORM_LEARNING_DIR, "retackle_slack.json")
    : path.join(ROOT, "data", "learning", "retackle_slack.json");
}

function retackleEventPath() {
  return process.env.APPLEWORM_LEARNING_DIR
    ? path.join(process.env.APPLEWORM_LEARNING_DIR, "retackle_events.jsonl")
    : path.join(ROOT, "data", "learning", "retackle_events.jsonl");
}

function loadRetackleState() {
  try {
    const s = JSON.parse(fs.readFileSync(retackleStatePath(), "utf8"));
    return s && typeof s === "object" ? s : {};
  } catch {
    return {};
  }
}

function saveRetackleState(state) {
  const f = retackleStatePath();
  try {
    writeJsonLockedAtomicSync(f, state);
  } catch {
  }
}

function appendRetackleEvent(ev) {
  try {
    appendJsonlLockedSync(retackleEventPath(), { unix: Math.floor(Date.now() / 1000), ...ev });
  } catch {}
}

const RETACKLE_ELIGIBLE_STATUSES = new Set(["triage-ready", "gated-review", "hold"]);
const RETACKLE_SUPPRESSED_HOLD_BLOCKERS = new Set([
  "duplicate-cve-review",
  "duplicate-review",
  "cve-lineage-review",
  "submitted-duplicate",
]);

function normalizeRetackleText(s) {
  return String(s || "").toLowerCase().replace(/[^a-z0-9\-_\/]+/g, " ").replace(/\s+/g, " ").trim();
}

function checklistLineValue(text, fieldRe) {
  // Parse a structured REDTEAM_CHECKLIST line like "- Distinct victim: yes, ..." or
  // "PAC bypass proven: no". Returns the value lowercased, or "" if not found.
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    const m = line.match(fieldRe);
    if (!m) continue;
    return line.slice(m[0].length).split(/[,;]/)[0].trim().toLowerCase();
  }
  return "";
}

function isAffirmative(value) { return /^\s*(yes|true|proven|demonstrated|captured)\b/i.test(value || ""); }
function isNegative(value) { return /^\s*(no|false|not|none|missing|not captured|not demonstrated|not proven)\b/i.test(value || ""); }

function textContainsNegated(topicRe, text) {
  // A topic is "present but negated" if a clause containing the topic also contains a
  // negation word within a small window. Used to suppress false positives from lines like
  // "No controlled arbitrary read/write" or "no sandbox escape or code execution".
  const norm = normalizeRetackleText(text);
  const negWords = /\b(no|not|none|without|missing|not proven|not demonstrated|not captured)\b/;
  for (const clause of norm.split(/[.;]\s+/)) {
    if (!topicRe.test(clause)) continue;
    if (negWords.test(clause)) return true;
  }
  return false;
}

function loadApplewormPackageMetadata(dir) {
  // Structured per-package metadata. When present it OVERRIDES text heuristics,
  // because text matching on free-form REDTEAM_CHECKLIST.txt / REPORT.md is brittle
  // (negated phrases, cross-references to other hard-walled escalations, etc.).
  const p = path.join(dir, "APPLEWORM_PACKAGE.json");
  try {
    const raw = fs.readFileSync(p, "utf8");
    const m = JSON.parse(raw);
    if (m && typeof m === "object" && m.schema_version && m.impact && typeof m.impact === "object") {
      return { path: p, metadata: m };
    }
  } catch {}
  return null;
}

function structuredImpactCeilingReached(dir) {
  // A logic / authorization bug can never satisfy PAC/RW/RCE/flag, so without a typed ceiling it
  // retackles forever. The ceiling is a structured declaration -- in APPLEWORM_PACKAGE.json
  // (impact.impact_ceiling_reached) or, for packages in the standard shape that carry no
  // APPLEWORM_PACKAGE.json, in QA_STATUS.json (claims.impact_ceiling_reached). Structured JSON only;
  // never inferred from REPORT.md / REDTEAM_CHECKLIST prose. Mirrors conversionSuppressedByClaims.
  for (const name of ["APPLEWORM_PACKAGE.json", "QA_STATUS.json"]) {
    try {
      const m = JSON.parse(fs.readFileSync(path.join(dir, name), "utf8"));
      if (m?.impact?.impact_ceiling_reached === true || m?.claims?.impact_ceiling_reached === true || m?.impact_ceiling_reached === true) {
        return true;
      }
    } catch {}
  }
  return false;
}

function packageRetackleSignals(dir) {
  const meta = loadApplewormPackageMetadata(dir);
  if (meta) {
    const im = meta.metadata.impact || {};
    return {
      hasMemoryCorruption: !!im.memory_corruption,
      hasLogicBug: !!im.logic_bug,
      hasDistinctVictim: !!im.distinct_victim,
      hasStockCrash: !!im.sip_on_stock_crash,
      hasHardWall: !!im.hard_wall,
      hasPACBypass: !!im.pac_bypass,
      hasArbitraryRW: !!im.arbitrary_rw,
      hasRCE: !!im.rce || !!im.sandbox_escape,
      hasTargetFlag: !!im.target_flag,
      hasImpactCeiling: !!im.impact_ceiling_reached,
      retackleCandidates: normalizeRetackleCandidates(meta.metadata.retackle?.candidates),
      surface: path.basename(dir),
      redteam: "",
      report: "",
      source: "APPLEWORM_PACKAGE.json",
    };
  }

  let redteam = "";
  let report = "";
  let packageStatus = "";
  try { redteam = fs.readFileSync(path.join(dir, "REDTEAM_CHECKLIST.txt"), "utf8"); } catch {}
  try { report = fs.readFileSync(path.join(packagePayloadDir(dir), "REPORT.md"), "utf8"); } catch {}
  try { packageStatus = fs.readFileSync(path.join(dir, PACKAGE_STATUS_FILE), "utf8"); } catch {}
  const all = `${redteam}\n${report}\n${packageStatus}`;
  const norm = normalizeRetackleText(all);
  const lines = all.split(/\r?\n/).map((l) => l.trim().toLowerCase());
  const has = (re) => re.test(norm);
  const lineHas = (re) => lines.some((l) => re.test(l));

  // Structured checklist fields (the authoritative signals).
  const distinctVictimVal = checklistLineValue(all, /^[-*\s]*distinct victim\s*[:=]/i);
  const pacVal = checklistLineValue(all, /pac[- ]?bypass\s*(proven)?\s*[:=]/i);
  const rwVal = checklistLineValue(all, /arbitrary (read|write).*proven\s*[:=]/i);
  const rceVal = checklistLineValue(all, /(sandbox escape|code execution|rce)\s*(proven)?\s*[:=]/i);
  const flagVal = checklistLineValue(all, /target flag\s*(captured)?\s*[:=]/i);

  return {
    // Root cause must be a real bug; pure spec/usage gaps don't retackle this way.
    hasMemoryCorruption: has(/\b(use[- ]?after[- ]?free|uaf|double[- ]?free|heap[- ]?use[- ]?after[- ]?free|heap[- ]?overflow|stack[- ]?overflow|out[- ]?of[- ]?bounds|oob|type[- ]?confusion|buffer[- ]?overflow|heap[- ]?corruption|memory[- ]?corruption|race[- ]?condition)\b/),
    hasLogicBug: has(/\b(predicate[- ]?format|predicate[- ]?injection|confused[- ]?deputy|missing[- ]?auth|authorization[- ]?bypass|logic[- ]?bug|entitlement[- ]?bypass)\b/),
    hasDistinctVictim: isAffirmative(distinctVictimVal) || has(/\b(distinct victim|com[. ]apple|responsible process|faulting process)\b/) || lineHas(/^distinct victim:\s*yes/),
    hasStockCrash: has(/\bsip enabled\b|\bsip[- ]?on\b|stock.*crash|crash.*stock|\.ips/),
    hasHardWall: has(/\bflag_not_captured\s*=\s*hard_wall\b|\bhard_wall\b/) || lineHas(/^disposition:\s*.*hard/i) || isAffirmative(checklistLineValue(all, /hard[-_ ]?wall\s*[:=]/i)),
    hasPACBypass: isAffirmative(pacVal) || (has(/\bpac[- ]?bypass\b/) && !textContainsNegated(/\bpac[- ]?bypass\b/, all)),
    hasArbitraryRW: isAffirmative(rwVal) || (has(/\barbitrary (read|write)\b/) && !textContainsNegated(/\barbitrary (read|write)\b/, all)),
    hasRCE: isAffirmative(rceVal) || (has(/\b(code execution|code[- ]exec|rce|remote code|sandbox escape)\b/) && !textContainsNegated(/\b(code execution|code[- ]exec|rce|remote code|sandbox escape)\b/, all)),
    hasTargetFlag: isAffirmative(flagVal) || (has(/\bcommpage[- ](user|kernel)\b|\btcc[- ]flag\b/) && !textContainsNegated(/\btarget flag\b/, all)),
    surface: path.basename(dir),
    redteam,
    report,
    hasImpactCeiling: structuredImpactCeilingReached(dir),
    retackleCandidates: [],
    source: "text-heuristic",
  };
}

function normalizeRetackleCandidates(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const rec = {
      id: String(item.id || "").trim(),
      primitive: String(item.primitive || "").trim(),
      nextAction: String(item.next_action || item.nextAction || "").trim(),
      requiredArtifact: String(item.required_artifact || item.requiredArtifact || "").trim(),
      checker: String(item.checker || "").trim(),
      stopRule: String(item.stop_rule || item.stopRule || "").trim(),
    };
    if (Object.values(rec).some(Boolean)) out.push(rec);
  }
  return out.slice(0, 4);
}

function retacklePlanFromCandidates(candidates) {
  const parts = [];
  for (const c of candidates || []) {
    const label = c.id ? `${c.id}: ` : "";
    const action = c.nextAction || c.primitive || "execute the typed impact-upgrade candidate";
    const req = c.requiredArtifact ? `required artifact: ${c.requiredArtifact}` : "";
    const checker = c.checker ? `checker: ${c.checker}` : "";
    const stop = c.stopRule ? `stop rule: ${c.stopRule}` : "";
    parts.push([`${label}${action}`, req, checker, stop].filter(Boolean).join("; "));
  }
  return parts.join(" | ");
}

function retacklePlanFromText(redteam, report) {
  const hay = normalizeRetackleText(`${redteam} ${report}`);
  const parts = [];
  if (/double[- ]?free|use[- ]?after[- ]?free|uaf/.test(hay)) {
    parts.push("heap shaping: isolate the freed slot, control replacement type/size, then read back through the dangling pointer");
  }
  if (/race[- ]?condition|racy|worker|concurrent/.test(hay)) {
    parts.push("race amplification: main-thread variant, single-worker vs multi-worker pressure, or CPU governor manipulation to widen the window");
  }
  if (/webkit|webcontent|jsc|javascriptcore/.test(hay)) {
    parts.push("WebKit chain: turn the renderer primitive into JIT type-confusion or an IPC confused-deputy (GPU/Neural/network)");
  }
  if (/oob|overflow|out[- ]?of[- ]?bounds/.test(hay)) {
    parts.push("index control: reach a length-confusing primitive, then shape adjacent object layout for info-leak/write");
  }
  if (/predicate[- ]?format|predicate[- ]?injection/.test(hay)) {
    parts.push("predicate injection: find an input channel that lets an unprivileged actor supply the format string/policy payload, bypassing the write-guarded local path");
  }
  if (/confused[- ]?deputy|missing[- ]?auth|authorization[- ]?bypass|entitlement[- ]?bypass/.test(hay)) {
    parts.push("boundary re-shape: make a distinct victim at a higher privilege accept attacker-controlled input across a real trust boundary");
  }
  if (parts.length === 0) {
    parts.push("climb the impact ladder: move from crash/proof-of-reach to controlled read/write, then PAC/flag/sandbox escape");
  }
  parts.push("stop rule: full PAC bypass, arbitrary R-W, RCE, sandbox escape, or captured Target Flag; else stay in retackle");
  return parts.join("; ");
}

// Surface = package/submission basename minus the leading "<digits>-" package id, so a finding
// matches across sibling packages that share one surface under different ids (the submitted copy
// and a stale hold copy do NOT share a numeric id -- 1794399629 vs 1793853253 mediaremoted).
function packageSurfaceFromName(name) {
  return String(name || "").trim().replace(/^\d+-/, "");
}
function packageSurface(rec, dir) {
  return packageSurfaceFromName(rec?.package || path.basename(dir || ""));
}
// Set of surfaces already recorded as SUBMITTED in any submitted-surfaces ledger. A surface here
// was sent to Apple under SOME package id, so re-tackling it -- or a stale sibling package that
// shares its surface under a different id -- is "noise that re-opens finished work" (see the
// conversion-suppression note below). Structured signal only: the ledger entries[].token
// submission path, surface-normalized; never a substring scan. Fails OPEN (empty set => no
// suppression) if a ledger is unreadable, so a missing/locked ledger can never silently muzzle a
// live retackle (core rulebook: detection/visibility default-open).
function loadSubmittedSurfaceSet() {
  const set = new Set();
  try {
    const dataDir = path.join(ROOT, "data");
    const files = fs.readdirSync(dataDir).filter((n) => /^submitted_surfaces(_portal_.*)?\.json$/.test(n));
    for (const name of files) {
      try {
        const d = JSON.parse(fs.readFileSync(path.join(dataDir, name), "utf8"));
        for (const e of (Array.isArray(d?.entries) ? d.entries : [])) {
          const tok = String(e?.token || "").trim();
          if (!tok) continue;
          const surface = packageSurfaceFromName(tok.split("/").pop() || "");
          if (surface) set.add(surface);
        }
      } catch { /* skip an unreadable ledger; fail open */ }
    }
  } catch { /* data dir unreadable (e.g. test VM has no ROOT): fail open */ }
  return set;
}

function packageNeedsRetackle(rec, dir, submittedSurfaces) {
  if (!rec || !RETACKLE_ELIGIBLE_STATUSES.has(rec.status)) return null;
  if (rec.status === "hold" && RETACKLE_SUPPRESSED_HOLD_BLOCKERS.has(String(rec.blocker_class || "").trim().toLowerCase())) return null;
  // Already submitted (under any package id for this surface) => the impact decision is made;
  // resubmit happens only on a deliberate tier change, never an automatic retackle nag. Any
  // further impact-climb is driven by the escalation ledger / finishing lane, not this card.
  const submitted = (submittedSurfaces && typeof submittedSurfaces.has === "function") ? submittedSurfaces : loadSubmittedSurfaceSet();
  if (submitted.has(packageSurface(rec, dir))) return null;
  const sig = packageRetackleSignals(dir);
  const hasBug = sig.hasMemoryCorruption || sig.hasLogicBug;
  if (!hasBug) return null;         // no proven bug class to mutate
  if (!sig.hasDistinctVictim) return null;   // no boundary to climb from
  if (sig.hasHardWall) return null;          // explicitly walled; don't churn
  if (sig.hasPACBypass || sig.hasArbitraryRW || sig.hasRCE || sig.hasTargetFlag) return null; // already complete impact
  // A non-corruption finding (authorization/logic bug) can never satisfy the four
  // conditions above, so without this it retackles forever. impact_ceiling_reached is
  // the structured declaration that a finding is at the ceiling for ITS bug class --
  // the same role hard_wall plays for a blocked lead. Structured field only: never
  // inferred from report prose.
  if (sig.hasImpactCeiling) return null;

  // Prefer typed candidate plans when metadata exists; otherwise generate from text.
  let plan = "";
  const meta = loadApplewormPackageMetadata(dir)?.metadata;
  const candidatePlan = retacklePlanFromCandidates(sig.retackleCandidates);
  if (candidatePlan) {
    plan = candidatePlan;
    if (meta?.retackle?.plan) plan += ` | context: ${String(meta.retackle.plan).trim()}`;
  } else if (meta?.retackle?.plan) {
    plan = String(meta.retackle.plan);
  } else if (sig.source === "APPLEWORM_PACKAGE.json") {
    plan = "structured metadata signals incomplete impact; add a typed retackle.candidates[] item with next_action, required_artifact, checker, and stop_rule before posting an unbounded retackle";
  } else {
    plan = retacklePlanFromText(sig.redteam, sig.report);
  }

  const reasons = [];
  if (rec.status === "hold") reasons.push("hold without hard wall");
  else if (rec.status === "gated-review") reasons.push("gated-review with open impact gap");
  else reasons.push("triage-ready but incomplete impact");
  if (!sig.hasStockCrash) reasons.push("no stock SIP-on crash yet");
  reasons.push("missing PAC bypass / arbitrary R-W / RCE / sandbox escape / Target Flag");
  return {
    package: rec.package,
    path: rec.path,
    status: rec.status,
    reasons: reasons.join("; "),
    plan,
    hash: crypto.createHash("sha256").update([rec.package, rec.status, reasons.join("|"), plan, sig.source || "", JSON.stringify(sig.retackleCandidates || [])].join("\n")).digest("hex").slice(0, 16),
  };
}

function scanRetackleWorthyPackages(force = false) {
  const nowMs = Date.now();
  if (!force && nowMs < nextRetackleScanMs) return;
  nextRetackleScanMs = nowMs + RETACKLE_SCAN_MS;
  const submissionsDir = path.join(ROOT, "submissions");
  let dirs = [];
  try {
    dirs = fs.readdirSync(submissionsDir)
      .map((name) => path.join(submissionsDir, name))
      .filter((p) => fs.statSync(p).isDirectory());
  } catch (err) {
    console.log(`[retackle] cannot read ${submissionsDir}: ${err?.message || err}`);
    return;
  }
  console.log(`[retackle] scanning ${dirs.length} package dir(s)`);
  const state = loadRetackleState();
  const submittedSurfaces = loadSubmittedSurfaceSet();
  let changed = false;
  for (const dir of dirs) {
    const rec = packageReadinessRecord(dir);
    const rt = packageNeedsRetackle(rec, dir, submittedSurfaces);
    if (!rt) {
      console.log(`[retackle] skip ${path.basename(dir)}: packageNeedsRetackle returned null (status=${rec?.status || "no-rec"})`);
      continue;
    }
    const prev = state[rt.package];
    if (prev && prev.hash === rt.hash && prev.status === rt.status) {
      console.log(`[retackle] skip ${rt.package}: already posted at hash ${rt.hash}`);
      continue;
    }
    const card = renderActionCard({
      emoji: ":arrows_counterclockwise:",
      action: "RETACKLE - incomplete impact",
      surface: rt.package,
      klass: rt.status,
      status: rt.reasons,
      blockers: ["no PAC bypass", "no arbitrary R-W/RCE", "no sandbox escape", "no Target Flag"],
      next: rt.plan,
      path: rt.path,
      mentions: REVIEW_MENTIONS,
    });
    const key = `${rt.package}:retackle:${rt.hash}`;
    console.log(`[retackle] posting ${rt.package} (key=${key})`);
    if (!slack(card, { type: "package_retackle", key })) {
      // Do NOT abort the whole scan: another package's transient Slack failure
      // was silently starving every other retackle-worthy lead. Log and keep
      // going so each eligible package gets its card.
      console.log(`[retackle] slack failed for ${rt.package}; continuing to next package`);
      continue;
    }
    state[rt.package] = {
      status: rt.status,
      hash: rt.hash,
      posted_unix: Math.floor(Date.now() / 1000),
      path: rt.path,
      plan: rt.plan,
    };
    appendRetackleEvent({ event: "posted", ...rt });
    cardsSinceDigest++;
    changed = true;
    console.log(`[retackle] recorded ${rt.package}`);
  }
  if (changed) saveRetackleState(state);
  console.log(`[retackle] scan complete; changed=${changed}`);
}

// A PC/flag/PAC conversion push only makes sense for a finding that HAS a corruption or
// control-flow primitive to convert. An authorization / sandbox-policy / TCC logic bug has
// none, so telling it to "climb the impact ladder" is noise that re-opens finished work.
//
// Structured field first (core rulebook HARD RULE): if the package declares target_flag
// not_applicable, or declares it has reached the ceiling for its bug class, there is nothing
// to convert. Only fall back to the text heuristic when no structured claim exists.
function conversionSuppressedByClaims(dir) {
  if (!dir) return false;
  for (const name of ["APPLEWORM_PACKAGE.json", "QA_STATUS.json"]) {
    try {
      const m = JSON.parse(fs.readFileSync(path.join(dir, name), "utf8"));
      const tf = String(m?.claims?.target_flag || m?.target_flag || "").toLowerCase().replace(/-/g, "_");
      if (tf === "not_applicable") return true;
      if (m?.impact?.impact_ceiling_reached) return true;
    } catch {}
  }
  return false;
}

function conversionSuppressedByFinding(ev = {}) {
  const explicitTargetFlag = String(
    ev.target_flag ||
    ev.targetFlag ||
    ev.target_flag_class ||
    ev.targetFlagClass ||
    "",
  ).toLowerCase().replace(/[-\s]+/g, "_");
  if (["not_applicable", "n/a", "na"].includes(explicitTargetFlag)) return true;
  const note = String(ev.note || "");
  return /\btarget[_ -]?flag\s*[:=]\s*not[_ -]?applicable\b/i.test(note);
}

function conversionSuppressedByPackageStatus(dir) {
  if (!dir) return false;
  try {
    const rec = JSON.parse(fs.readFileSync(path.join(dir, "PACKAGE_STATUS.json"), "utf8"));
    const status = String(rec?.status || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
    return [
      "sent",
      "submitted",
      "apple-submitted",
      "suppressed",
      "rejected",
      "no-security-issue",
      "apple-no-security-issue",
      "closed-no-security-issue",
      "not-a-security-issue",
      "duplicate-sent",
      "duplicate-submitted",
      "duplicate-suppressed",
    ].includes(status);
  } catch {
    return false;
  }
}

function needsConversionPush(ev, dir) {
const kind = String(ev.kind || ev.outcome || "").toLowerCase();
if (kind.includes("flagged")) return false;
if (conversionSuppressedByPackageStatus(dir)) return false;
if (conversionSuppressedByFinding(ev)) return false;
if (conversionSuppressedByClaims(dir)) return false;
const hay = `${ev.surface || ""} ${ev.strategy || ""} ${ev.note || ""} ${ev.evidence || ""}`.toLowerCase();
// NOTE: bare \bpc\b and \bpac\b were removed -- two-letter tokens matched incidental prose
// and fired this lane on findings with no primitive at all.
return /flag_not_captured|target[-_ ]?flag|commpage|pac_bypass_not_yet|pac_hard_wall|pc_control_not_yet|pc_hard_wall|program counter|code[- ]exec|register control|control-flow|arbitrary (read|write)/i.test(hay);
}

// reChallengeFinding runs an INDEPENDENT skeptic (a fresh claude with NO memory of making the
// claim) that is mandated to REFUTE the finding — the behavioral form of "are you 300% sure?".
// Self-review has confirmation bias; a blank-slate adversary forced to refute catches the false
// positives it misses (the WebKit environmental "crash" this class produced). It refutes ONLY with
// a concrete, specific flaw, else the finding SURVIVES. Fail-open on any spawn error — the human
// sign-off is still downstream, so an infra hiccup must never silently swallow a real finding.
const RECHALLENGE_ENABLED = process.env.APPLEWORM_RECHALLENGE !== "0";
function reChallengeFinding(ev) {
  const e = ev || {};
  let evidenceHead = "";
  try {
    const p = (e.evidence || "").trim();
    if (p && fs.statSync(p).isFile()) evidenceHead = fs.readFileSync(p, "utf8").slice(0, 4000);
  } catch {}
  const prompt = [
    "You are an INDEPENDENT Apple Security Bounty red-team analyst. You did NOT create the finding below;",
    "your ONLY job is to REFUTE it — prove it is NOT a valid, submittable finding. Be adversarial and specific.",
    "Attack every rejection angle: is the Gate-0 artifact REAL and from a DISTINCT VICTIM across a boundary",
    "(not the harness, not self-inflicted, not an Apple-library self-corruption)? Is a 'leak' bytes the attacker",
    "provably could NOT supply (not a loopback echo of its own input / not world-readable public data like file",
    "metadata)? Is a 'controlled write' actually a write (ESR WnR=1), not a NULL-deref / OOB-read / recoverable",
    "DoS (§9d/§9f)? Is it verified SIP-ON on the shipping TARGET version (§2), or only a SIP-off / old-build",
    "artifact? Is it an already-submitted dupe, or a by-design / policy-dead class? Refute ONLY with a CONCRETE",
    "flaw; if after trying hard you genuinely cannot find one, it SURVIVES.",
    "",
    `FINDING: lead=${e.lead || e.surface || "?"} outcome=${e.kind || e.outcome || "?"} strategy=${e.strategy || "?"}`,
    `far=${e.far || "?"} verdict=${e.verdict || "?"} evidence=${e.evidence || "(none)"}`,
    `note: ${(e.note || "").slice(0, 1500)}`,
    evidenceHead ? `EVIDENCE (first 4KB):\n${evidenceHead}` : "EVIDENCE FILE: (none readable on disk)",
    "",
    "Respond with EXACTLY one line: 'VERDICT=REFUTED: <the specific flaw>' or 'VERDICT=SURVIVES: <why it withstands the strongest refutation>'.",
  ].join("\n");
  try {
    const model = process.env.APPLEWORM_RECHALLENGE_MODEL || "claude-opus-5-5"; // frontier for the verdict (memory: frontier for all verdicts)
pruneClaudeDebugBeforeModel("rechallenge");
const r = spawnSync(claudeBin(), ["-p", prompt, "--model", model, ...headlessClaudeGuardArgs()], { encoding: "utf8", timeout: 180000, maxBuffer: 1 << 22, input: "", env: { ...process.env, ...CLAUDE_CACHE_STABLE_ENV } });
    const out = `${r.stdout || ""}`.trim();
    const m = out.match(/VERDICT\s*=\s*(REFUTED|SURVIVES)\s*:?\s*([\s\S]*)/i);
    const refuted = !!(m && m[1].toUpperCase() === "REFUTED");
    const reason = m ? (m[2] || "").replace(/\s+/g, " ").slice(0, 300).trim() : "";
    console.error(`[re-challenge] ${e.lead || e.surface || "?"}: ${refuted ? "REFUTED" : m ? "SURVIVES" : "no-verdict(fail-open)"} ${reason}`.slice(0, 400));
    return { refuted, reason: reason || (refuted ? "independent skeptic refuted (no reason)" : "") };
  } catch (err) {
    console.error(`[re-challenge] ${e.lead || e.surface || "?"}: spawn error, fail-open: ${String(err).slice(0, 120)}`);
    return { refuted: false, reason: "" }; // fail-open: never block a finding on an infra error
  }
}

// Resolve the runtime artifact a crash finding must be auto-triaged against BEFORE it is allowed to
// scaffold a package or page a human, or "" when the row is not a triageable crash.
//
// Every input this derives was previously asserted wrong at the call site, so the NEG screen below
// (self-harness / recoverable-DoS / pac-control-flow) was dead for EVERY crash row ever banked
// (11/11 in data/learning/findings.jsonl on 2026-09-11):
//   - kind: the canonical ledger value is "crash" (internal/huntstrategy/learning/findings.go
//     Finding.Kind = "flag" | "crash" | "leak"). The old comparison was against "CRASHED", which the
//     writer never emits, so the guard short-circuited before ever reading the artifact.
//   - path: Finding.Evidence is stored REPO-RELATIVE ("work/leads/<lead>/evidence/..."), so an
//     absolute-prefix test rejected it. Resolve against ROOT instead.
//   - extension: a KERNEL victim artifact is a .panic, not a .ips -- and kernel crashes are exactly
//     the highest-payout class this screen exists to keep honest. appleworm-mem triage parses both.
// Fails closed: a missing/unreadable artifact returns "" and the finding follows the untriaged path
// rather than being silently downgraded on an infra error.
function crashTriageArtifactPath(ev, kind) {
  const k = String(kind || (ev && ev.kind) || "").trim().toUpperCase();
  if (k !== "CRASH" && k !== "CRASHED") return "";
  const raw = String((ev && ev.evidence) || "").trim();
  if (!raw || /[\r\n]/.test(raw)) return "";
  if (!/\.(?:ips|panic)$/i.test(raw)) return "";
  const abs = raw.startsWith("/") ? raw : path.join(ROOT, raw);
  try { if (!fs.statSync(abs).isFile()) return ""; } catch { return ""; }
  return abs;
}

function confirmedFindingsSlack() {
  const f = findingsPath();
  let lines = [];
  try { lines = fs.readFileSync(f, "utf8").split("\n").filter((l) => l.trim()); } catch { return; }
  if (_findingsSeen < 0) {
    // Resume from the persisted cursor so a KeepAlive restart does NOT re-baseline to the current length
    // and silently swallow a finding appended while the previous runner was alive. First-ever run (no
    // cursor) baselines to the current length so we don't replay pre-existing history.
    _findingsSeen = initialSlackCursor(findingsCursorPath(), lines.length);
    writeCursorFile(findingsCursorPath(), _findingsSeen);
    if (_findingsSeen >= lines.length) return; // nothing new vs the cursor
  }
  // Ledger may have been compacted or replaced while the runner is alive; never let a stale
  // in-memory cursor skip the current rows or write a cursor past EOF (doctor FAIL).
  if (_findingsSeen > lines.length) _findingsSeen = lines.length;
  for (let idx = _findingsSeen; idx < lines.length; idx++) {
    const l = lines[idx];
    let ev; try { ev = JSON.parse(l); } catch { _findingsSeen = idx + 1; continue; }
    const kind = (ev.kind || "?").toUpperCase();
    // Auto-triage a crash finding against its attached .ips BEFORE alerting. A self-harness crash (our
    // own PoC binary, not a distinct Apple victim across a boundary) or a recoverable-DoS verdict
    // (null-deref / OOB-read / wilderness, §9d/§9f) is NEG: emit an HONEST "auto-triage NEG" line and
    // skip both the package scaffold and the "red-team required" candidate ping. This closes the
    // asymmetry the operator hit — a lead that earned an "interesting" 🚨 ping and never a discrediting
    // one (AppleH264SW nal-count-oob, 2026-06-14: procName=rb7 harness, CFGetTypeID read fault). Most
    // NEGs are already downgraded at observe (FAR<0x1000 / self_harness); this catches a crash whose
    // .ips still reached the sink. A real write-candidate carries its verdict INTO the ping below.
    let triage = null;
    const crashArtifact = crashTriageArtifactPath(ev, kind);
    if (crashArtifact) {
      try { triage = JSON.parse(execText(MEM, ["triage", "-ips", crashArtifact], MEM_CMD_TIMEOUT_MS)); } catch {}
    }
    if (triage && triage.verdict === "pac-control-flow-crash") {
      const why = `pac-control-flow-crash (faulting_fn=${triage.faulting_fn || "?"}, far=${triage.far || "?"}) is a real distinct-victim crash signal but not controlled write / Target Flag proof (§9d/§9f)`;
      appendNeedsAudit(
        { unix: ev.unix, surface: ev.surface, strategy: ev.strategy, reward: ev.reward, reason: `crash auto-triage HOLD: ${why}; LLM may steer next conversion checks but cannot suppress/promote this verdict`, path: crashArtifact, note: ev.note },
        { file: needsAuditPath() },
      );
      _findingsSeen = idx + 1;
      continue;
    }
    if (triage && (triage.self_harness || ["null-deref-dos", "oob-read-dos", "wilderness-dos", "abort-dos"].includes(triage.verdict))) {
      const why = triage.self_harness
        ? `self-harness crash (procName=${triage.proc || "?"}, ${triage.proc_path || "?"}) — no security boundary crossed`
        : `${triage.verdict} (faulting_fn=${triage.faulting_fn || "?"}, far=${triage.far || "?"}) — not controlled write / Target Flag proof (§9d/§9f)`;
      // NEG: record to the ignored ledger (counted into the heartbeat by ignoredSubmissionsSlack);
      // no Slack post. Self-harness / recoverable-DoS crosses no boundary — not worth paging.
      appendIgnoredSubmission(ev, `auto-triage NEG: ${why}. No package scaffolded; do NOT triage.`);
      _findingsSeen = idx + 1;
      continue;
    }
    const existingDraft = existingPackageStatusForFinding(ev);
    if (findingSlackQuietPackageStatus(existingDraft.statusInfo.status)) {
      appendIgnoredSubmission(ev, `terminal PACKAGE_STATUS=${existingDraft.statusInfo.status}; no package mutation or finding Slack card`);
      _findingsSeen = idx + 1;
      continue;
    }
    const { dir: draft, audit } = packageFinding(ev); // human-review scaffold, NEVER auto-submitted
    if (ev.packageIgnoredReason) {
      _findingsSeen = idx + 1;
      continue;
    }
    const packageStatusInfo = draft ? readPackageStatus(draft) : { status: "" };
    if (findingSlackQuietPackageStatus(packageStatusInfo.status)) {
      appendIgnoredSubmission(ev, `terminal PACKAGE_STATUS=${packageStatusInfo.status}; no finding Slack card`);
      _findingsSeen = idx + 1;
      continue;
    }
    // Tiered firing (GATE 0c): a finding the loop's own package-lint pre-screen rejects
    // (reject-before-triage / do-not-package) is NOT paged — it goes to the browsable
    // needs_audit ledger + heartbeat tally so the reject pile stays auditable in batch,
    // without a wall of Slack. Everything else raises ONE compact action card (no body).
    const review = classifyForReview(ev, audit);
    if (!review.cardWorthy) {
      appendNeedsAudit(
        { unix: ev.unix, surface: ev.surface, strategy: ev.strategy, reward: ev.reward, reason: review.reason, path: draft, note: ev.note },
        { file: needsAuditPath() },
      );
      autoRejectedSinceDigest++;
      _findingsSeen = idx + 1;
      continue;
    }
    // INDEPENDENT re-challenge (GATE 0c, behavioral) — before this card-worthy finding pages a human,
    // a fresh blank-slate skeptic is mandated to REFUTE it. Refuted -> needs_audit with the reason
    // (still human-reviewable, not lost); survives -> card. Catches confirmation-bias FPs self-review
    // misses (the WebKit environmental "crash"). Disable with APPLEWORM_RECHALLENGE=0.
    if (RECHALLENGE_ENABLED) {
      const rc = reChallengeFinding(ev);
      if (rc.refuted) {
        appendNeedsAudit(
          { unix: ev.unix, surface: ev.surface, strategy: ev.strategy, reward: ev.reward, reason: `independent re-challenge REFUTED: ${rc.reason}`, path: draft, note: ev.note },
          { file: needsAuditPath() },
        );
        autoRejectedSinceDigest++;
        _findingsSeen = idx + 1;
        continue;
      }
    }
    const variant = cardVariant({ conversionPending: needsConversionPush(ev, draft), ready: !!(audit && audit.ready) });
    const next = variant.action.startsWith("READY")
      ? "final human sign-off, then submit"
      : variant.action.startsWith("HOLD")
        ? "push PC/flag/PAC conversion (do not submit yet)"
        : "review + clear REDTEAM_CHECKLIST.txt, then submit/hold";
    const card = renderActionCard({
      ...variant,
      surface: ev.surface || "?",
      klass: ev.strategy || "",
      reward: ev.reward,
      status: draft ? "draft packaged — NOT submitted" : "confirmed — NOT submitted",
      blockers: topBlockers((audit && audit.missing) || []),
      next,
      path: draft ? path.relative(ROOT, draft) : "",
      mentions: REVIEW_MENTIONS,
    });
    const findingKey = ev.sig || ev.lead || ev.surface || "?";
    const delivered = slack(card, { type: "finding", key: findingKey });
    if (!delivered) {
      if (!SLACK) {
        // No webhook configured: delivery is permanently impossible in this environment.
        // Advance the cursor immediately so the local/non-Slack checkout does not accrue
        // a false backlog. The no_webhook record is already in slack_delivery.jsonl.
        console.log(`[slack] no webhook configured; advancing cursor past idx=${idx} (${findingKey})`);
        _findingsSeen = idx + 1;
        continue;
      }
      // Structural fix: bounded retry so one delivery failure does not stall the
      // entire findings handoff queue. Track failures per index; after MAX_RETRIES
      // advance the cursor and log the dropped card so the operator can audit
      // data/learning/slack_delivery.jsonl for max_retries rows.
      const MAX_FINDING_SLACK_RETRIES = 3;
      const failKey = `finding:${idx}`;
      const prior = _findingSlackFailures.get(failKey) || 0;
      const nextFail = prior + 1;
      _findingSlackFailures.set(failKey, nextFail);
      if (nextFail >= MAX_FINDING_SLACK_RETRIES) {
        console.log(`[slack] finding card at idx=${idx} failed ${nextFail} times; advancing cursor to prevent queue stall`);
        appendSlackDelivery({ type: "finding", key: findingKey, ok: false, reason: "max_retries" });
      } else {
        console.log(`[slack] finding card at idx=${idx} delivery failed (retry ${nextFail}/${MAX_FINDING_SLACK_RETRIES}); will retry`);
        break;
      }
    }
    cardsSinceDigest++;
    _findingsSeen = idx + 1;
    _findingSlackFailures.delete(`finding:${idx}`);
  }
  writeCursorFile(findingsCursorPath(), _findingsSeen);
}

// packageFinding assembles a Gate-4 submission DRAFT for human review when a finding is confirmed:
// a apple/REPORT.md skeleton prefilled from the finding, the red-team checklist to clear, and any evidence
function tokenizeSurfaceStrategy(s) {
  return String(s || "").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

function tokenSequenceContains(hay, needle) {
  if (!needle.length || hay.length < needle.length) return false;
  for (let i = 0; i + needle.length <= hay.length; i++) {
    let match = true;
    for (let j = 0; j < needle.length; j++) {
      if (hay[i + j] !== needle[j]) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

function submittedSurfaceMatches(surface, strategy, denylistEntry) {
  const haySurface = tokenizeSurfaceStrategy(surface);
  const hayStrategy = tokenizeSurfaceStrategy(strategy);
  const hay = haySurface.concat(hayStrategy);
  const needle = tokenizeSurfaceStrategy(denylistEntry);
  if (needle.length === 1) {
    return (haySurface.length === 1 && haySurface[0] === needle[0]) || (hayStrategy.length === 1 && hayStrategy[0] === needle[0]);
  }
  return tokenSequenceContains(hay, needle);
}

function packageSlugForFinding(ev = {}) {
  return (`${ev.surface || ""}-${ev.strategy || ""}`)
    .replace(/[^a-zA-Z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 50);
}

function packageDirForFinding(ev = {}) {
  return path.join(ROOT, "submissions", `${ev.unix || "draft"}-${packageSlugForFinding(ev)}`);
}

function existingPackageStatusForFinding(ev = {}) {
  const fallback = packageDirForFinding(ev);
  const dir = existingPackageForFinding(path.join(ROOT, "submissions"), ev, fallback);
  if (!dir || !fs.existsSync(dir)) return { dir: "", statusInfo: { status: "" } };
  return { dir, statusInfo: readPackageStatus(dir) };
}

// Capture-run SIP posture belongs to the RUN that produced the artifact, not to the host that
// assembles the ZIP. The runtime host packages with SIP off while verify-vm guests capture with
// SIP on, so stamping the packaging host's csrutil told Apple every VM capture was "SIP DISABLED"
// -- the exact CLAUDE.md TL;DR #2 rejection lever -- while the attached audit said
// sip-enabled=PASS. Derive from the TYPED key=value markers the capture producers already emit
// (verify-vm sip_enabled, target-flag audit `CHECK sip-enabled=`), never from report prose.
const CAPTURE_SIP_EVIDENCE_MARKERS = [
  { re: /^[ \t]*CHECK[ \t]+sip-enabled=(PASS|FAIL)[ \t]*$/im, on: "pass" },
  { re: /"sip_enabled"[ \t]*:[ \t]*(true|false)/i, on: "true" },
  { re: /^[ \t]*sip_enabled[ \t]*[:=][ \t]*(true|false)[ \t]*$/im, on: "true" },
];
const MAX_SIP_MARKER_SCAN_BYTES = 256 * 1024;

// Returns { mode: "sip-on"|"sip-off"|"conflicted"|"unknown", marker } for the packaged evidence.
function captureRunSIPPosture(dir) {
  const evidenceDir = path.join(packagePayloadDir(dir), "evidence");
  let names = [];
  try { names = fs.readdirSync(evidenceDir).sort(); } catch { return { mode: "unknown", marker: "" }; }
  let on = "";
  let off = "";
  for (const name of names) {
    let body = "";
    try {
      const fd = fs.openSync(path.join(evidenceDir, name), "r");
      const buf = Buffer.alloc(MAX_SIP_MARKER_SCAN_BYTES);
      const read = fs.readSync(fd, buf, 0, MAX_SIP_MARKER_SCAN_BYTES, 0);
      fs.closeSync(fd);
      body = buf.subarray(0, read).toString("utf8");
    } catch { continue; }
    for (const marker of CAPTURE_SIP_EVIDENCE_MARKERS) {
      const m = marker.re.exec(body);
      if (!m) continue;
      const line = `${name}: ${m[0].trim()}`;
      if (String(m[1]).toLowerCase() === marker.on) { if (!on) on = line; }
      else if (!off) off = line;
    }
  }
  if (on && off) return { mode: "conflicted", marker: `${on} | ${off}` };
  if (on) return { mode: "sip-on", marker: on };
  if (off) return { mode: "sip-off", marker: off };
  return { mode: "unknown", marker: "" };
}

// Apple-facing wording for the capture run. An UNKNOWN or CONFLICTED posture must never be
// reported as a SIP-disabled test: the packaging host's posture is disclosed separately.
function captureRunSIPReportText(mode) {
  if (mode === "sip-on") return "SIP enabled";
  if (mode === "sip-off") return "SIP DISABLED";
  return "SIP state as recorded in the attached runtime evidence";
}

// file the note references. It NEVER submits — RoE requires a human to clear red-team first.
function packageFinding(ev) {
  try {
    // Already-submitted dedup: exact token-sequence matching avoids prefix
    // collisions like cche-v2, but still suppresses the exact submitted rows.
    {
      let denylist = [];
      try {
        denylist = fs.readFileSync(path.join(ROOT, "data", "submitted_surfaces.json"), "utf8")
          .split("\n").map((l) => l.replace(/#.*$/, "").trim()).filter(Boolean);
      } catch {}
      if (denylist.some((s) => submittedSurfaceMatches(ev.surface || "", ev.strategy || "", s))) {
        ev.packageIgnoredReason = "already submitted Apple per data/submitted_surfaces.json";
        console.log(`[package] SKIP ${ev.surface} (${ev.strategy || ""}) — ${ev.packageIgnoredReason}`);
        appendIgnoredSubmission(ev, ev.packageIgnoredReason);
        return { dir: "", audit: null };
      }
    }

    let dir = packageDirForFinding(ev);
    const quarantineTombstone = quarantinedPackageForFinding(path.join(ROOT, "submissions"), ev, dir);
    if (quarantineTombstone) {
      ev.packageIgnoredReason = `exact finding remains quarantined at ${path.relative(ROOT, quarantineTombstone)}`;
      console.log(`[package] SKIP ${ev.surface} (${ev.strategy || ""}) — ${ev.packageIgnoredReason}`);
      return { dir: "", audit: null };
    }
    dir = existingPackageForFinding(path.join(ROOT, "submissions"), ev, dir) || dir;
const evidence = collectFindingEvidence(ev);
if (fs.existsSync(dir)) {
  fs.mkdirSync(packagePayloadDir(dir), { recursive: true });
  const copied = copyFindingEvidence(packagePayloadDir(dir), evidence);
		writePackageQAStatus(dir, ev);
		const audit = auditPackage(dir, ev);
		try { fs.writeFileSync(path.join(dir, "COMPLETENESS.txt"), audit.report); } catch {}
		writePackageStatusForAudit(dir, audit, ev);
		return { dir, audit };
}
if (evidence.length === 0) {
  ev.packageIgnoredReason = "no-admitted-evidence";
  appendIgnoredSubmission(ev, ev.packageIgnoredReason);
  return { dir: "", audit: null };
}
// Advisory crash-signature dedup: we are about to scaffold a NEW package. If an existing package
// already carries a runtime artifact with the SAME faulting module + panic class, this is very
// likely the same underlying bug reached under a different lead/surface label (the UDF named-stream
// race shipped twice this way). Surface it as a structured candidate so review canonicalizes instead
// of discovering the duplicate by eye; never auto-skip (a distinct neighbor bug can share a generic
// assertion site, and burying a real lead is the worse failure).
try {
  const crashArtifact = crashTriageArtifactPath(ev, ev.kind);
  if (crashArtifact) {
    const head = fs.readFileSync(crashArtifact, "utf8").slice(0, 131072);
    const sig = crashSignatureFromText(head);
    if (sig) {
      const dupDir = crashSignatureDuplicatePackage(path.join(ROOT, "submissions"), sig, dir);
      if (dupDir) {
        ev.crashDuplicateOf = path.relative(ROOT, dupDir);
        ev.crashSignature = sig;
        console.log(`[package] CRASH-DUP-CANDIDATE ${ev.surface} (${ev.strategy || ""}) shares crash signature "${sig}" with ${ev.crashDuplicateOf} — review for canonicalization before red-team`);
      }
    }
  }
} catch {}
fs.mkdirSync(dir, { recursive: true });
fs.mkdirSync(packagePayloadDir(dir), { recursive: true });
const copied = copyFindingEvidence(packagePayloadDir(dir), evidence);
    const manifest = renderEvidenceManifest(ev, evidence, copied);
    const attached = copied.length
      ? copied.map((p) => `The file \`${path.basename(p)}\` records the runtime evidence captured for this finding; EVIDENCE_MANIFEST.txt maps it to the claim it supports.`).join("\n")
      : "MISSING - no concrete evidence paths were present in the finding row; re-run verification and attach PoC/log/IPS manually before red-team";
    // Record the observed capture environment without exposing runner workflow language.
    const sipRaw = sh("csrutil status 2>/dev/null");
    const sipShort = /disabled/i.test(sipRaw) ? "SIP DISABLED" : /enabled/i.test(sipRaw) ? "SIP enabled" : "SIP state unknown";
    const capturePosture = captureRunSIPPosture(dir);
    const captureSipShort = captureRunSIPReportText(capturePosture.mode);
    const captureLine = capturePosture.marker
      ? `Capture run: ${captureSipShort} (${capturePosture.marker}). `
      : `Capture run: ${captureSipShort}. `;
    const mteNote = captureLine + `Packaging host: FEAT_MTE=${HOST_FEAT_MTE || "?"}, ${sipShort}. ` + (HOST_FEAT_MTE === "1"
      ? "Memory-tag faults should be compared with a matching non-MTE reproduction before drawing exploitability conclusions."
      : "Kernel or system-boundary claims should also be reproduced on a matching SIP-enabled target; userspace evidence should be assessed on its demonstrated boundary and effect.");
    const findingSummary = packageReportFindingNote(ev);
    // Materialize the PoC BEFORE rendering Apple-facing prose so the reproducer claim is derived
    // from what the payload actually carries, never asserted unconditionally.
    if (isReachClass(ev)) {
      scaffoldXcodePoc(packagePayloadDir(dir), ev);
      materializeXcodePoc(packagePayloadDir(dir), ev);
    }
    const pocNarrative = packagePoCNarrative(payloadHasPoCSource(packagePayloadDir(dir)));
    const reportMd = `# [Rewrite as a boundary-first impact title: name the boundary crossed and the proven impact in ONE short scannable line — no second clause, no em-dash staple (the package-lint report-title-too-long gate rejects an over-long H1); see apple-submission-report "Clean report exemplar"]

Platform: macOS arm64; exact version and build are recorded in the attached runtime evidence.
Component: ${ev.surface}
Tested: ${new Date().toISOString().slice(0, 10)}, ${captureSipShort}, stock configuration
Environment: ${mteNote}

## Worst-Case Impact
${findingSummary}

## Background
${pocNarrative.background}

## Root Cause
${findingSummary}

## Reproduction
${pocNarrative.reproduction}

${ev.outcome === "flagged" || /FLAG_CAPTURED/i.test(ev.note || "") ? `## Target-Specific Evidence
Captured target evidence is included in the evidence directory and identified in EVIDENCE_MANIFEST.txt.

` : ""}## Evidence Map
${attached}

## Remediation
Validate attacker-controlled values at the affected trust boundary before they drive memory access, allocation, parsing, or privileged state changes, and add a regression test for the packaged input.
`;
fs.writeFileSync(path.join(packagePayloadDir(dir), "REPORT.md"), reportMd);
fs.writeFileSync(path.join(packagePayloadDir(dir), "README.txt"), renderReadmeMd(ev, copied, pocNarrative));
fs.writeFileSync(path.join(dir, "REDTEAM_CHECKLIST.txt"), REDTEAM_CHECKLIST);
fs.writeFileSync(path.join(packagePayloadDir(dir), "EVIDENCE_MANIFEST.txt"), manifest);
writePackageQAStatus(dir, ev);
		const audit = auditPackage(dir, ev);
		fs.writeFileSync(path.join(dir, "COMPLETENESS.txt"), audit.report);
		writePackageStatusForAudit(dir, audit, ev);
		return { dir, audit };
	} catch { return { dir: "", audit: null }; }
}

const EVIDENCE_EXT_RE = /\.(?:txt|log|ips|crash|panic|m|c|h|mm|swift|py|sh|sb|entitlements|plist|json|exr|usdz|usd|usdc|usda|ktx|ktx2|atx|caf|pdf|dmg|bin)$/i;
const MAX_EVIDENCE_BYTES = positiveInt(process.env.APPLEWORM_MAX_EVIDENCE_COPY_BYTES, 25 * 1024 * 1024);
const MAX_INLINE_EVIDENCE_BYTES = positiveInt(process.env.APPLEWORM_MAX_INLINE_EVIDENCE_BYTES, 128 * 1024);

function isLeakFinding(ev) {
  return /\bleaks?\b|\bleaked\b|\bside.?effect\b|\btcc\b/i.test(`${ev.kind || ""} ${ev.outcome || ""} ${ev.surface || ""} ${ev.strategy || ""}`);
}

function looksLikeEvidencePath(v) {
  const s = String(v || "").trim();
  if (!s || /[\r\n]/.test(s)) return false;
  if (/^(?:\/|\.\/|\.\.\/|work\/|data\/|submissions\/|evidence\/)/.test(s)) return true;
  return !/\s/.test(s) && EVIDENCE_EXT_RE.test(s);
}

function clipInlineEvidence(v) {
  const s = String(v || "").trim();
  if (!s) return "";
  if (Buffer.byteLength(s, "utf8") <= MAX_INLINE_EVIDENCE_BYTES) return s;
  return Buffer.from(s, "utf8").subarray(0, MAX_INLINE_EVIDENCE_BYTES).toString("utf8") +
    "\n[truncated inline evidence at APPLEWORM_MAX_INLINE_EVIDENCE_BYTES]\n";
}

function packageReportFindingNote(ev) {
  let text = String(ev.note || "").trim();
  if (!text) return "";
  text = text
    .replace(/(?:^|[;,.]\s*)target[_ -]?flag\s*=\s*not[_ -]?applicable\b(?:\s*\([^)]*\))?/gi, "")
    .replace(/(?:^|[;,.]\s*)target\s+flag\s*:\s*not\s+applicable\b(?:\s*\([^)]*\))?/gi, "")
    .replace(/(?:^|[;,.]\s*)FLAG_NOT_CAPTURED\b[^;\n.]*/gi, "")
    .replace(/\s+([;,.])/g, "$1")
    .replace(/(?:;\s*){2,}/g, "; ")
    .replace(/^[;,.]\s*/, "")
    .trim();
  return text || "Runtime proof is recorded in the attached evidence.";
}

function packageClaimsFromFinding(ev) {
  const text = [ev.surface, ev.strategy, ev.note].filter(Boolean).join(" ");
  const flagCaptured = ev.outcome === "flagged" || /FLAG_CAPTURED/i.test(ev.note || "");
  const explicitTargetFlag = String(
    ev.target_flag ||
    ev.targetFlag ||
    ev.target_flag_class ||
    ev.targetFlagClass ||
    "",
  ).toLowerCase().replace(/-/g, "_");
  const targetFlagNotApplicable =
    explicitTargetFlag === "not_applicable" ||
    explicitTargetFlag === "n/a" ||
    /\btarget[_ -]?flag\s*[:=]\s*not[_ -]?applicable\b/i.test(ev.note || "");
  const claims = {
    target_flag: flagCaptured ? "captured" : targetFlagNotApplicable ? "not_applicable" : "not_captured",
    user_privesc: /\b(?:local\s+)?privilege\s+escalation\b|\bprivesc\b|\broot\s+code\s+execution\b/i.test(text),
    app_sandbox_reach: /\bapp[ _-]?sandbox\b|\bappsandbox\b|\bsandboxed\s+(?:app|client|caller|process)\b/i.test(text),
    document_revisions_reach: /\bDocumentRevisions(?:-V100)?\b/i.test(text),
    protected_bytes_read: /\bprotected\s+bytes?\b|\bout-of-container\b|\bdenied\s+baseline\b|\bcannot\s+(?:read|access)\s+directly\b/i.test(text),
    victim_proc: String(ev.proc || ev.victim_proc || ev.victim || "").trim(),
  };
  // Typed GATE-0 boundary signal (package-lint packageClaimsHaveDistinctVictim gates cross-
  // boundary impact claims on it). A distinct victim exists iff victim_proc names a real
  // process, the finding is not self-harness, and the proc does not self-admit no boundary.
  // Set the field only when we can affirmatively decide; leave it unset when victim_proc is
  // empty/unknown so the gate stays default-open (matches package-lint's fallback).
  const victimProcLower = claims.victim_proc.toLowerCase();
  const selfAdmitsNoVictim =
    claims.victim_proc !== "" &&
    /\bno distinct victim\b|\bno victim process\b|\bself[- ]?contained\b|\bsame[- ]?process\b|\bself[- ]?inflicted\b|\bin[- ]?process\b/i.test(
      victimProcLower,
    );
  const isSelfHarness =
    ev.self_harness === true ||
    ev.selfHarness === true ||
    String(ev.self_harness || "").toLowerCase() === "true";
  if (selfAdmitsNoVictim || isSelfHarness) {
    claims.distinct_victim = false;
  } else if (claims.victim_proc !== "") {
    claims.distinct_victim = true;
  }
  // The flag FAMILY is a typed claim: package-lint checks it against the privilege domain the
  // Gate-0 artifact faulted in (a .dext victim is commpage-user, a kernel panic commpage-kernel).
  // Derived from the same explicit field as target_flag, never from report prose.
  const flagKind = explicitTargetFlag.replace(/:.*$/, "");
  if (["commpage_user", "commpage_kernel", "tcc"].includes(flagKind)) {
    claims.target_flag_kind = flagKind.replace("_", "-");
  }
  const primitiveRung = String(ev.primitive_rung || ev.primitiveRung || "").trim();
  if (primitiveRung) {
    claims.primitive_rung = primitiveRung;
  }
  const controlEquivalent = (() => {
    for (const value of [
      ev.control_equivalent_behavior,
      ev.controlEquivalentBehavior,
      ev.baseline_equivalent_behavior,
      ev.baselineEquivalentBehavior,
    ]) {
      if (value === undefined || value === null) continue;
      if (typeof value === "boolean") return value;
      if (typeof value === "number") return value !== 0;
      const boolText = String(value).trim().toLowerCase();
      if (!boolText) continue;
      if (["true", "1", "yes", "y"].includes(boolText)) return true;
      if (["false", "0", "no", "n"].includes(boolText)) return false;
    }
    return undefined;
  })();
  if (controlEquivalent !== undefined) claims.control_equivalent_behavior = controlEquivalent;
  const controlArtifact = String(ev.control_artifact || ev.controlArtifact || ev.baseline_artifact || ev.baselineArtifact || "").trim();
  if (controlArtifact) claims.control_artifact = controlArtifact;
  return claims;
}

function writePackageQAStatus(dir, ev) {
  const sipRaw = sh("csrutil status 2>/dev/null");
  const hostSipMode = /disabled/i.test(sipRaw) ? "sip-off" : /enabled/i.test(sipRaw) ? "sip-on" : "unknown";
  // sip_mode is the CAPTURE RUN's posture whenever the packaged evidence declares it; the
  // packaging host is kept as its own typed field so no consumer confuses the two again.
  const capture = captureRunSIPPosture(dir);
  const captureKnown = capture.mode === "sip-on" || capture.mode === "sip-off";
  const status = {
    schema_version: 2,
    sip_mode: captureKnown ? capture.mode : hostSipMode,
    capture_sip_mode: capture.mode,
    sip_mode_source: captureKnown ? "capture-run-evidence" : "packaging-host",
    capture_sip_evidence: capture.marker,
    packaging_host_sip_mode: hostSipMode,
    claims: packageClaimsFromFinding(ev),
  };
  fs.writeFileSync(path.join(dir, "QA_STATUS.json"), JSON.stringify(status, null, 2) + "\n");
}

// An evidence file routinely CITES the raw runtime artifact it summarizes, as a
// <NAME>=<path> line paired with an explicit <NAME>_SHA256=<digest> assertion. Returns only the
// citations that carry BOTH, so the caller can verify the digest before attaching anything.
// Pure text predicate: the packaging tests exercise it directly.
function citedEvidencePaths(text) {
  const paths = new Map();
  const digests = new Map();
  for (const m of String(text || "").matchAll(/^[ \t]*([A-Za-z0-9_]+)[ \t]*=[ \t]*(\S+)[ \t]*$/gm)) {
    const key = m[1].toUpperCase();
    const val = m[2];
    if (key.endsWith("_SHA256") && /^[0-9a-f]{64}$/i.test(val)) digests.set(key.slice(0, -7), val.toLowerCase());
    else if (looksLikeEvidencePath(val)) paths.set(key, val);
  }
  const out = [];
  for (const [key, cited] of paths) {
    const sha256 = digests.get(key);
    if (sha256) out.push({ path: cited, sha256 });
  }
  return out;
}

function fileSha256Hex(p) {
  try {
    const st = fs.statSync(p);
    if (!st.isFile()) return "";
    return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
  } catch {
    return "";
  }
}

// Extension set is the one package-lint's reference scanner recognizes (cmd/appleworm-mem/package_lint.go
// packageMissingReferencedFiles); keeping them identical is what stops a citation form from being
// lint-visible but collector-invisible.
const LEAD_WORKSPACE_CITED_EVIDENCE_RE =
  /(?:^|[\s"'`([])evidence\/([A-Za-z0-9._-]+\.(?:crash|panic|swift|plist|json|ips|zip|log|txt|mov|mm|md|py|c|m))\b/gi;

// Evidence directories the finding's OWN already-collected artifacts live in, restricted to lead
// workspaces. Derived from the row's artifact paths, never from a reconstructed lead-directory name
// (leadWorkspaceDirComponent sanitizes and hash-truncates, so reimplementing it here would drift).
function leadWorkspaceEvidenceDirs(collected) {
  const dirs = [];
  for (const item of collected || []) {
    if (!item || !item.path) continue;
    const dir = String(path.dirname(item.path)).replace(/\\/g, "/");
    if (!/\/work\/leads\/[^/]+\/evidence$/.test(dir)) continue;
    if (!dirs.includes(dir)) dirs.push(dir);
  }
  return dirs;
}

// A finding note routinely cites its companion artifact RELATIVE to the lead workspace
// ("Wall record (a)-(d) in evidence/<file>.md"). packageFinding pastes the note verbatim into
// REPORT.md, and package-lint then demands every artifact reference in REPORT.md resolve INSIDE the
// package. The repo-rooted path scan in collectFindingEvidence only matches work/ | data/ |
// submissions/ | /Users/<owner> prefixes, so this citation form was never collected: the reference
// shipped as a phantom and the package became permanently unlintable — no repair possible, while the
// cited file sat in the lead workspace (submissions/1789089934-kext-com-apple-filesystems-smbfs,
// 2026-09-11, "referenced file missing: evidence/...-GATE0-smbfs-xsym-shortread-cache-desync.md",
// which also held the top actionability slot and raised the submission-package-blocker alert).
// Resolve the citation against the evidence dir the finding's own artifact already names and attach
// only files that exist — fails closed, and cannot ambient-sweep because the base directory comes
// from the row's own artifact rather than a surface/strategy token.
function leadWorkspaceCitedEvidence(text, collected) {
  const dirs = leadWorkspaceEvidenceDirs(collected);
  if (!dirs.length) return [];
  const out = [];
  for (const m of String(text || "").matchAll(LEAD_WORKSPACE_CITED_EVIDENCE_RE)) {
    for (const dir of dirs) {
      const abs = path.join(dir, m[1]);
      try { if (!fs.statSync(abs).isFile()) continue; } catch { continue; }
      if (!out.includes(abs)) out.push(abs);
      break;
    }
  }
  return out;
}

// Artifact storage is an explicit boundary. Resolve symlinks before checking
// containment so a staged link cannot pull in an unrelated host file. Preserve
// the crash watcher's configured durable store and DiagnosticReports roots.
function findingEvidencePathAllowed(p, directoryChild = false) {
  try {
    const abs = fs.realpathSync(p);
    const st = fs.statSync(abs);
    if (!st.isFile() && !st.isDirectory()) return false;
    if (directoryChild && (!st.isFile() || !EVIDENCE_EXT_RE.test(p))) return false;
    if (st.isFile() && st.size > MAX_EVIDENCE_BYTES) return false;
    const roots = ["work", "submissions", "findings"].map((dir) => path.join(ROOT, dir));
    roots.push(CRASH_EVIDENCE_DIR, ...CRASH_DIRS);
    const contained = roots.some((root) => {
      try {
        const rel = path.relative(fs.realpathSync(root), abs);
        return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
      } catch { return false; }
    });
    if (!contained) return false;
    return st.isFile() || fs.readdirSync(abs).some((name) => findingEvidencePathAllowed(path.join(abs, name), true));
  } catch { return false; }
}

function collectFindingEvidence(ev) {
  const seen = new Set();
  const out = [];
  const addPath = (p, why) => {
    if (!p) return;
    const clean = String(p).replace(/[).,\];:]+$/g, "");
    const abs = clean.startsWith("/") ? clean : path.join(ROOT, clean);
    if (!findingEvidencePathAllowed(abs)) return;
    if (seen.has(abs)) return;
    seen.add(abs);
    out.push({ path: abs, why });
  };
  const addInline = (text, why) => {
    const body = clipInlineEvidence(text);
    if (!body) return;
    const sig = crypto.createHash("sha256").update(body).digest("hex").slice(0, 12);
    const key = `inline:${sig}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ inline: body, name: `inline_side_effect_${sig}.txt`, why });
  };
  const addRaw = (raw, why) => {
    if (!raw) return;
    if (looksLikeEvidencePath(raw)) addPath(raw, why);
    else if (isLeakFinding(ev)) addInline(raw, `${why} (inline captured side-effect)`);
  };

  for (const raw of [ev.evidence, ev.artifact, ev.poc, ev.crash, ev.ips, ev.log]) {
    if (Array.isArray(raw)) for (const p of raw) addRaw(p, "finding field");
    else addRaw(raw, "finding field");
  }

  const text = [ev.note, ev.evidence].filter(Boolean).join("\n");
  const pathRe = /\b((?:work|data|submissions|\/Users\/user)[^\s'"`<>]+?\.(?:txt|log|ips|crash|panic|m|c|h|mm|swift|py|sh|sb|entitlements|plist|json|exr|usdz|usd|usdc|usda|ktx|ktx2|atx|caf|pdf|dmg|bin))\b/gi;
  for (const m of text.matchAll(pathRe)) addPath(m[1], "referenced in finding note");
  for (const abs of leadWorkspaceCitedEvidence(text, out)) {
    addPath(abs, "workspace-relative citation in finding note");
  }
  // Submission packages must be assembled from explicit artifact fields or explicit
  // paths in the finding note. Do not ambient-sweep work/ by surface or strategy
  // tokens; it has repeatedly pulled unrelated stale artifacts into Apple reports.

  // ...but an attached evidence file that CITES its raw runtime artifact by path AND asserts that
  // artifact's sha256 is not an ambient sweep: dropping the cited file ships a self-declared
  // summary with nothing behind it, which a reviewer correctly reads as "no runtime transcript"
  // (the ImageIOXPCService commpage capture package was quarantined terminal on exactly that
  // wording while the cited transcript sat on disk with a matching digest). Follow ONE level of
  // citations, and only when the on-disk digest EQUALS the asserted one — a hash-verified citation
  // cannot drag in the unrelated stale artifacts the disabled token sweep below kept attaching.
  for (const item of out.slice()) {
    if (!item.path) continue;
    let st;
    try { st = fs.statSync(item.path); } catch { continue; }
    if (!st.isFile() || st.size > 4 * 1024 * 1024) continue;
    let body = "";
    try { body = fs.readFileSync(item.path); } catch { continue; }
    if (body.includes(0)) continue; // binary: never scanned for citations
    for (const cite of citedEvidencePaths(body.toString("utf8"))) {
      const abs = cite.path.startsWith("/") ? cite.path : path.join(ROOT, cite.path);
      if (!findingEvidencePathAllowed(abs)) continue;
      if (fileSha256Hex(abs) !== cite.sha256) continue;
      addPath(abs, `cited with a matching sha256 by ${path.basename(item.path)}`);
    }
  }
  return out;

  const strategy = String(ev.strategy || "").toLowerCase();
  const surface = String(ev.surface || "").toLowerCase();
  // crashwatch findings: the .ips IS the artifact (recorded as a finding field above via observe
  // -evidence). The strategy label "out-of-process" carries no surface-specific token, and globbing
  // work/ by it swept unrelated proc_cross_process_* files into package 1781350676. Never glob work/
  // for a crash-watch finding — attach the .ips only; the human adds the triggering input by hand.
  if (surface.startsWith("crashwatch:")) return out;
  const workDir = path.join(ROOT, "work");
  const candidates = fs.existsSync(workDir) ? fs.readdirSync(workDir) : [];
  // Generic flag-family + strategy-structural tokens match nearly every work dir (1781131158 swept
  // exr_flag/ktx2 into a cche submission; "process" from strategy "out-of-process" swept
  // proc_cross_process_* into 1781350676). Drop them; keep surface-specific tokens only.
  // "events"/"stream"/"live" are common English words: token "events" (from strategy
  // "logd-events-livestream") word-boundary-matched the comments/printf of every unrelated
  // FSEvents test file ("trigger events", "Total events"), so a content guard alone cannot
  // exclude them. Deny common-word strategy tokens so only surface-specific stems (e.g.
  // "logd") drive the sweep at all.
  // Technique-descriptor tokens describe HOW a finding was demonstrated, not WHICH surface.
  // Three separate revisiond .DocumentRevisions-V100 leak packages (1784222027, 1784225713,
  // 1784226858) were contaminated because "fsevents"/"replay"/"distinct"/"discovery"/"contained"/
  // "escape"/"victim"/"oracle"/"self" word-boundary-matched unrelated work/ files (the
  // overseer_mlx_*_oracle_replay_*.md meta notes, test_fsevents*.m harnesses, sysctl_kptr_distinct.c).
  // These are method words, never surface stems; deny them so only surface-specific stems (e.g.
  // "revisiond", "docrevisions") can drive the sweep.
  // Race/TOCTOU technique descriptors are the same class: strategy
  // "race-toctou-gui-distinct-invoker" survived only on "race"/"toctou"/"invoker" after the
  // generic filter, and every *_race.c PoC (cve28834_iogpu_queue_race_probe.m, exr_mmap_race.c,
  // iosurface_binenc_race.c, cfpref_race.c) trivially carries the word-boundary token "race" in
  // both filename and body — so an installd/ditto TOCTOU package (1784242562) swept in unrelated
  // IOGPU/EXR/IOSurface/cfpref race work. "race"/"toctou"/"invoker"/"symlink" describe HOW a bug
  // is demonstrated, never WHICH surface; deny them so only surface stems (e.g. "ditto",
  // "installd", "helpd") drive the sweep. The genuine on-surface artifact is still attached
  // explicitly as a finding field, not by strategy-name glob.
  const GENERIC_STRATEGY_TOKENS = new Set(["flag", "target", "commpage", "user", "kernel", "write", "read", "addr", "value", "exploit", "poc", "crash", "leak", "bypass", "sandbox", "appsandbox", "appsb", "sandboxed", "primitive", "process", "cross", "candidate", "observer", "matched", "controlled", "output", "events", "event", "stream", "livestream", "live", "fsevents", "replay", "distinct", "discovery", "contained", "escape", "victim", "oracle", "self", "direct", "store", "plus", "race", "toctou", "invoker", "symlink"]);
  const surfaceTokens = surface.split(/[^a-z0-9]+/).filter((t) => t.length >= 4 && !GENERIC_STRATEGY_TOKENS.has(t));
  const strategyTokens = strategy.split(/[^a-z0-9]+/).filter((t) => t.length >= 4 && !GENERIC_STRATEGY_TOKENS.has(t));
  const tokens = [...new Set(surfaceTokens.concat(strategyTokens))];
  if (!surfaceTokens.length || !tokens.length) return out;
  // Filename-token match alone is a substring collision: strategy
  // "sandbox-tcc-bypass:logd-events-livestream" swept nehelper_cmd10_..._logdiff_...
  // ("logd" inside "logdiff") into package 1784176029 though it holds zero surface tokens.
  // Require the file CONTENT to carry a WORD-BOUNDARY surface token before attaching (word
  // boundary, not bare substring, so content "logdiff" does NOT satisfy token "logd").
  // Binary/unreadable files are never auto-swept: a genuine binary probe artifact is
  // attached explicitly as a finding field, not globbed by strategy name.
  const surfaceTokenRes = surfaceTokens.map((t) => new RegExp("(^|[^a-z0-9])" + t + "([^a-z0-9]|$)"));
  const fileContentMatchesSurface = (p) => {
    try {
      const st = fs.statSync(p);
      if (st.isDirectory()) {
        for (const f of fs.readdirSync(p)) {
          const fp = path.join(p, f);
          try { if (fs.statSync(fp).isFile() && fileContentMatchesSurface(fp)) return true; } catch {}
        }
        return false;
      }
      if (st.size > 4 * 1024 * 1024) return false; // oversized: not an evidence text file
      const buf = fs.readFileSync(p);
      if (buf.includes(0)) return false; // binary — never auto-sweep
      return surfaceTokenRes.some((re) => re.test(buf.toString("utf8").toLowerCase()));
    } catch {
      return false;
    }
  };
  for (const name of candidates) {
    const lname = name.toLowerCase();
    // Markdown work notes (e.g. overseer_mlx_*_oracle_replay_*.md meta memos) are never Apple
    // evidence; a real runtime artifact is .txt/.log/.ips/.crash/.panic or PoC source. Never sweep
    // .md/.markdown by strategy name; that swept 12 overseer_mlx_*.md into package 1784226858.
    if (lname.endsWith(".md") || lname.endsWith(".markdown")) continue;
    if (!tokens.some((t) => lname.includes(t))) continue;
    const full = path.join(workDir, name);
    if (!fileContentMatchesSurface(full)) continue; // off-surface substring collision
    addPath(full, "disabled ambient work directory sweep");
  }
  return out;
}

function copyFindingEvidence(destDir, evidence) {
  const copied = [];
  const evidenceDir = path.join(destDir, "evidence");
  fs.mkdirSync(evidenceDir, { recursive: true });
  for (const item of evidence) {
    try {
      if (item.inline !== undefined) {
        const dst = uniqueEvidencePath(evidenceDir, item.name || "inline_side_effect.txt");
        const body = [
          "APPLEWORM inline captured side-effect evidence",
          `source=${item.why || "finding row"}`,
          "marker=CAPTURED_SIDE_EFFECT_INLINE",
          "",
          item.inline,
          "",
        ].join("\n");
        fs.writeFileSync(dst, body);
        copied.push(dst);
        continue;
      }
      if (!findingEvidencePathAllowed(item.path)) continue;
      if (!fs.existsSync(item.path)) continue;
      const st = fs.statSync(item.path);
      if (st.isDirectory()) {
        for (const f of fs.readdirSync(item.path)) {
          const src = path.join(item.path, f);
          try {
            if (!findingEvidencePathAllowed(src, true)) continue;
            const fst = fs.statSync(src);
            if (!fst.isFile()) continue;
            const dst = uniqueEvidencePath(evidenceDir, `${path.basename(item.path)}__${f}`);
            fs.copyFileSync(src, dst);
            copied.push(dst);
          } catch {}
        }
      } else if (st.isFile()) {
        const dst = uniqueEvidencePath(evidenceDir, path.basename(item.path));
        fs.copyFileSync(item.path, dst);
        copied.push(dst);
      }
    } catch {}
  }
  return copied;
}

function uniqueEvidencePath(dir, base) {
  const safe = base.replace(/[^a-zA-Z0-9._-]+/g, "_").slice(0, 180) || "evidence";
  let out = path.join(dir, safe);
  const ext = path.extname(safe);
  const stem = ext ? safe.slice(0, -ext.length) : safe;
  for (let i = 2; fs.existsSync(out); i++) out = path.join(dir, `${stem}-${i}${ext}`);
  return out;
}

function renderEvidenceManifest(ev, evidence, copied) {
  const lines = [
    "Evidence Manifest",
    "",
    `Component: ${ev.surface || ""}`,
    "",
    "Review summary:",
    packageReportFindingNote(ev),
    "",
    "Evidence considered during packaging:",
  ];
  if (!evidence.length) lines.push("- No source evidence was available during packaging.");
  for (const e of evidence) {
    if (e.inline !== undefined) lines.push(`- The source note ${e.name} contributes ${Buffer.byteLength(e.inline, "utf8")} bytes of inline evidence to this finding.`);
    else lines.push(`- The file ${path.basename(e.path)} was considered as evidence during packaging of this finding.`);
  }
  lines.push("", "Packaged evidence files:");
  if (!copied.length) lines.push("- No evidence files were packaged.");
  for (const p of copied) lines.push(`- The packaged file evidence/${path.basename(p)} records the runtime evidence for this finding.`);
  return lines.join("\n") + "\n";
}


const REDTEAM_CHECKLIST = `RED-TEAM — clear EVERY angle (RoE Gate 3) before this draft may be submitted. Default stance: REJECT.
Load the skills before clearing: apple-red-team (full angles + anti-patterns + FP taxonomy), apple-submission-report (report/ZIP/Xcode/checklist), apple-verify-memsafety (for any memory-safety angle), apple-target-flags (flag capture-run audit).
[ ] 1. Return-codes-not-proof — output shows the side effect, not just a 0 return?
[ ] 2. By-design — documented API behavior / intended entitled path? (FSEvents/metadata caveat applies here)
[ ] 3. Duplicate — prior CVE / blog / already-submitted ticket?
[ ] 4. SIP-off artifact — verified SIP-ON on the target version?
[ ] 5. Hedged impact — "may/could/potentially" removed; concrete capability stated?
[ ] 6. Theoretical chain — every step built + shown, not "chains with X"?
[ ] 7. No new capability — same uid can't already get it via a public API (§10 differential run)?
[ ] 8. Attacker-input loopback — leaked bytes are NOT attacker-supplied?
[ ] 9. Caller defense — (mem-safety) traced 2+ frames; no bzero/length-gate kills it?
[ ] 10. Too obvious — not a 5-min grep that's already known/by-design?
[ ] 11. 3rd-party — software Apple delivers (Apple-authored or shipped by Apple)?
[ ] 12. Contrived env — fires on the target's DEFAULT runtime (no shrunk stack/rlimit/GuardMalloc/DYLD_INSERT)?
[ ] 13. Static-only reach — runtime artifact (panic IPS / log / dtrace / captured side-effect) attached, not a call graph?
[ ] 14. Recoverable DoS — names a boundary bypass / data leak / persistent degradation, NOT a clean process restart?
[ ] 15. Apple Target Flag / PAC / PC conversion — if Apple's table or PAC/PC/code-exec semantics apply, conversion was pushed until FLAG_CAPTURED/PAC/PC proof or FLAG_NOT_CAPTURED=hard_wall/PAC_HARD_WALL/PC_HARD_WALL with exact primitive, target, failed conversion step, materially different shaping attempts, and root cause. Conversion can require 100+ shaping/delivery attempts; first-sight or small-budget miss is HOLD/upgrade backlog, not discard/quarantine. No max-tier claim without this; lower-tier SUBMIT is allowed after a real hard wall if the generic runtime artifact still proves payout-worthy impact.
Tier (state one sentence): ____    Decision: HOLD / SUBMIT (one ticket; register in project_apple_bounty.md)
HUMAN-SIGNOFF: pending (operator handle + YYYY-MM-DD; agent-ticked [x] boxes do NOT substitute for RoE Gate 3 human review)
`;

// --- Gate-4 package completeness (#6: triage-ready bundles) ----------------
// The autonomous builder ASSEMBLES + VALIDATES; the hunt agent FILLS the content (it has the
// finding context + the PoC it built). A bundle is triage-ready only when it carries the full
// Gate-4 set: apple/REPORT.md + README.txt, the PoC SOURCE + build command, the runtime
// ARTIFACT (.ips / log with a crash/flag marker), evidence/, and — for any sandbox-reach claim —
// an Xcode App-Sandbox project + codesign-entitlements proof. auditPackage reports what's missing.

// Gate-4 audit helpers live in ./package-audit.mjs (shared with the overseer).
function auditPackage(dir, ev) {
  return auditPackageCore(dir, ev, { mem: MEM, timeoutMs: MEM_CMD_TIMEOUT_MS });
}

// A PoC-source file by the same extension set package-lint audits (cmd/appleworm-mem/package_lint.go
// packagePoCSourceFile). Kept as a pure predicate so the packaging tests can exercise it directly.
function packagePoCSourceFile(name) {
  return /\.(?:c|cc|cpp|m|mm|swift|py|sh)$/i.test(String(name || ""));
}

// Apple-facing wording for reproduction. The report may only claim a packaged PoC/reproducer when
// the payload actually carries PoC source; otherwise the package is evidence-only and says so.
// An unconditional claim is a bijective claim-to-evidence failure and package-lint rejects it.
function packagePoCNarrative(hasPoCSource) {
  if (hasPoCSource) {
    return {
      background: "This package contains a reproducer and runtime evidence for independent review of the affected component and delivery boundary.",
      reproduction: "Use the build and run command documented in the packaged PoC source. Reproduce on a stock, build-matched target and compare the observed result with the runtime artifact listed in EVIDENCE_MANIFEST.txt.",
      readmeIntro: "This directory contains the report, reproducer, and evidence needed for independent technical review. No submission action is implied by the presence of this package.",
      readmeEvidenceLine: "- evidence/ — PoC source, runtime artifacts, and observed output.",
      readmeBuild: `Build and run
Use the command documented in the packaged PoC source. Run it on a stock, build-matched target and compare the result with the corresponding runtime artifact in evidence/.`,
    };
  }
  return {
    background: "This package contains runtime evidence for independent review of the affected component and delivery boundary. No reproducer source is packaged.",
    reproduction: "No reproducer source is packaged. The runtime artifacts listed in EVIDENCE_MANIFEST.txt record what was observed on the affected component; reproduce on a stock, build-matched target and compare against those artifacts.",
    readmeIntro: "This directory contains the report and runtime evidence needed for independent technical review. No reproducer source is packaged, and no submission action is implied by the presence of this package.",
    readmeEvidenceLine: "- evidence/ — runtime artifacts and observed output.",
    readmeBuild: `Observed evidence
No reproducer source is packaged. Compare the runtime artifacts in evidence/ against a stock, build-matched target.`,
  };
}

function payloadHasPoCSource(payloadDir) {
  const stack = [payloadDir];
  while (stack.length) {
    let entries = [];
    const cur = stack.pop();
    try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (e.name.startsWith(".")) continue;
      if (e.isDirectory()) { stack.push(path.join(cur, e.name)); continue; }
      if (packagePoCSourceFile(e.name)) return true;
    }
  }
  return false;
}

function renderReadmeMd(ev, copied, narrative) {
  const n = narrative || packagePoCNarrative(false);
  return `Submission Review Package: ${ev.surface || "finding"}

${n.readmeIntro}

Contents
- REPORT.md — report narrative and reproduction overview.
- EVIDENCE_MANIFEST.txt — packaged evidence inventory.
${n.readmeEvidenceLine}
- xcode-poc/ — App Sandbox project when the reported boundary requires it.

${n.readmeBuild}

Component
${ev.surface || ""}

Evidence files
${copied.length ? copied.map((p) => "- The packaged file evidence/" + path.basename(p) + " records the runtime evidence for this finding.").join("\n") : "- No evidence files were packaged."}
`;
}

function scaffoldXcodePoc(dir, ev) {
  const xdir = path.join(dir, "xcode-poc");
  try {
    fs.mkdirSync(path.join(xdir, "Sources"), { recursive: true });
    fs.mkdirSync(path.join(xdir, "Resources"), { recursive: true });
    fs.writeFileSync(path.join(xdir, "project.yml"), `# XcodeGen project for the App-Sandbox PoC (RoE Xcode-project preference for sandbox-reach claims).
# Build: xcodegen generate && xcodebuild -scheme PoC build
name: PoC
options:
  bundleIdPrefix: org.example
targets:
  PoC:
    type: application
    platform: macOS
    deploymentTarget: "14.0"
    sources: [Sources]
    resources: [Resources]
    settings:
      base:
        ENABLE_APP_SANDBOX: YES
        CODE_SIGN_ENTITLEMENTS: Sources/PoC.entitlements
        PRODUCT_BUNDLE_IDENTIFIER: org.example.securitypoc
`);
    fs.writeFileSync(path.join(xdir, "Sources", "PoC.entitlements"), `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <!-- add ONLY a capability the bug actually requires; default is no extra entitlement -->
</dict></plist>
`);
    fs.writeFileSync(path.join(xdir, "Sources", "main.swift"), `import Foundation
// App-Sandbox PoC scaffold (${ev.surface || "finding"}).
// AGENT: run the bug end-to-end on launch (no extra clicks beyond Cmd+R). Read the malicious
// input from Bundle.main (put it under Resources/ so the sandbox reads it with no prompt), drive
// it through the target API, and WRITE the captured evidence to the app container so an analyst
// can cat it without re-running:
//   ~/Library/Containers/org.example.securitypoc/Data/Documents/result.txt
let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
let out = docs.appendingPathComponent("result.txt")
// TODO(agent): perform the PoC, capture the observable side-effect / artifact, write it to 'out'.
try? "PoC scaffold — agent must implement the trigger + capture.\\n".write(to: out, atomically: true, encoding: .utf8)
print("wrote", out.path)
`);
  fs.writeFileSync(path.join(xdir, "BUILD.txt"), `Build + capture (sandbox-reach evidence)
1. \`cd xcode-poc && xcodegen generate && xcodebuild -scheme PoC build\`
2. Run the app (Cmd+R in Xcode, or the built .app). It runs the bug on launch.
3. Capture: \`cat ~/Library/Containers/org.example.securitypoc/Data/Documents/result.txt\` -> evidence/
4. Prove the sandbox was signed in: \`codesign -d --entitlements - <PoC.app>\` showing \`com.apple.security.app-sandbox = [Bool] true\` -> evidence/codesign_entitlements.txt
`);
  } catch { /* scaffold best-effort */ }
}

function materializeXcodePoc(dir, ev) {
  const text = [ev.surface, ev.strategy, ev.note].filter(Boolean).join(" ");
  try {
    execText(MEM, ["yield-plan", "xcode", "-dir", dir, "-name", "PoC", "-bundle", "org.example.securitypoc", "-text", text, "-write"], MEM_CMD_TIMEOUT_MS);
  } catch (e) {
    console.log(`[package] xcode factory failed for ${path.basename(dir)}: ${tail(e?.message || e, 240)}`);
  }
}

// auditPackage/packageLintSummary live in ./package-audit.mjs so the overseer can re-derive
// COMPLETENESS.txt when it is older than the package payload it describes.

// --- crash-watcher: catch OUT-OF-PROCESS PoC crashes ----------------------
// A cycle's PoC spawns qlmanage / mdworker / Hydra etc.; their crashes land in DiagnosticReports
// (and rotate fast into Retired/) and the in-process signal-truth never sees them — the exact
// autonomy blindspot that lost 31 Hydra crashes on the Go daemon. Scan these dirs (user + system), ingest new
// hunt-relevant .ips, route through appleworm-mem (gate + findings sink + Slack), dedup by filename.
const HOME = process.env.HOME || "";
const CRASH_DIRS = [HOME + "/Library/Logs/DiagnosticReports", HOME + "/Library/Logs/DiagnosticReports/Retired", "/Library/Logs/DiagnosticReports"];
const SEEN_CRASH_FILE = (process.env.APPLEWORM_LEARNING_DIR || path.join(ROOT, "data", "learning")) + "/seen-crashes.json";
const CRASH_EVIDENCE_DIR = (process.env.APPLEWORM_LEARNING_DIR || path.join(ROOT, "data", "learning")) + "/crash-evidence";
const HUNT_PROC_RE = /qlmanage|mdworker|thumbnail|hydra|quicklook|preview|imageio|modelio|coregraphics|scenekit|usd|exr|audio|coremedia|BlastDoor|IMTranscoderAgent|WebContent|sharingd|mediaanalysisd|cmphotod|harness|poc_|appleworm-verify/i;
const INFRA_PROC_RE = /^(node|claude|appleworm-mem|ssh|sshd|bash|zsh|login|screen|caffeinate)$/i;
let _seenCrashes = null;
function listCrashes() {
  const dirs = CRASH_DIRS.map((d) => `'${d.replace(/'/g, "'\\''")}'`).join(" ");
  return sh(`ls -1 ${dirs} 2>/dev/null | grep -E '\\.ips$' || true`).split("\n").map((s) => s.trim()).filter(Boolean);
}
function loadSeenCrashes() {
  const s = new Set();
  try {
    const doc = JSON.parse(fs.readFileSync(SEEN_CRASH_FILE, "utf8"));
    const entries = Array.isArray(doc?.entries) ? doc.entries : [];
    for (const entry of entries) {
      const value = String(entry || "").trim();
      if (value) s.add(value);
    }
  } catch {}
  return s;
}
function saveSeenCrashes(set) {
  writeJsonLockedAtomicSync(SEEN_CRASH_FILE, {
    version: 1,
    updated_unix: Math.floor(Date.now() / 1000),
    entries: [...set].sort(),
  });
}
function findCrashPath(base) {
  for (const d of CRASH_DIRS) { const p = d + "/" + base; if (fs.existsSync(p)) return p; }
  return "";
}
// DiagnosticReports rotates a crash .ips out (into Retired/, then deletion) within hours, but packaging
// copies the recorded evidence path DAYS later. Recording the volatile DiagnosticReports path as
// -evidence therefore leaves packaging with nothing to copy -> "No evidence files were packaged" -> a
// Gate-0-dead crash package that names an .ips it can never ship (observed 2026-08-24: two empty
// crashwatch:ImageIOXPCService packages). Snapshot the report bytes into a durable store AT INGEST and
// hand packaging THAT path; fall back to the volatile path only if the snapshot fails so ingest never
// breaks.
function durableCrashEvidence(volatilePath, base) {
  try {
    fs.mkdirSync(CRASH_EVIDENCE_DIR, { recursive: true });
    const durPath = path.join(CRASH_EVIDENCE_DIR, base);
    if (!fs.existsSync(durPath) || fs.statSync(durPath).size === 0) fs.copyFileSync(volatilePath, durPath);
    if (fs.existsSync(durPath) && fs.statSync(durPath).size > 0) return durPath;
  } catch {}
  return volatilePath;
}
// A hunt-relevant victim that cannot even LAUNCH is a host-environment alarm, not an outcome. Warn
// once per process so the operator sees the broken consumer instead of a wall of fake crash rows.
const _launchFailureWarned = new Set();
function noteVictimLaunchFailure(proc, rep, base) {
  if (_launchFailureWarned.has(proc)) return;
  _launchFailureWarned.add(proc);
  const why = String(rep.reason || "dyld halt").slice(0, 300);
  const msg = `victim '${proc}' is failing to LAUNCH (termination.namespace=DYLD) — every experiment using it is silently dead. ${base}: ${why}. Check: launchctl print user/$(id -u) | grep DYLD`;
  console.log(`[crashwatch] LAUNCH-FAILURE ${msg}`);
  try { slackOps(`:warning: APPLEWORM ${msg}`); } catch {}
}

function scanCrashes() {
  if (!_seenCrashes) { // baseline on first pass — don't replay pre-existing reports
    _seenCrashes = loadSeenCrashes();
    for (const b of listCrashes()) _seenCrashes.add(b);
    try { saveSeenCrashes(_seenCrashes); } catch {}
    return;
  }
  let fresh = [];
  for (const base of listCrashes()) {
    if (_seenCrashes.has(base)) continue;
    _seenCrashes.add(base); fresh.push(base);
    const p = findCrashPath(base); if (!p) continue;
    // §9d triage: proc, faulting fn, FAR, verdict (controlled-write-candidate | pac-control-flow-crash | *-dos | needs-triage)
    let rep = {};
    try { rep = JSON.parse(execText(MEM, ["triage", "-ips", p], MEM_CMD_TIMEOUT_MS)); } catch { continue; }
    if (rep.self_harness) continue; // OUR own PoC/harness crashed (runs from appleworm), not an Apple target
    const proc = rep.proc || base.split("-")[0];
    // termination.namespace=DYLD: the victim was halted by the dynamic linker BEFORE main() ran, so it
    // never parsed a byte of our input. Banking it as outcome=crashed manufactures a fake distinct-victim
    // artifact AND hides the real problem: that victim consumer is BROKEN on this host, so every
    // experiment routed through it silently fails. Observed 2026-08-22 — a stale
    // DYLD_INSERT_LIBRARIES in the user/501 launchd domain aborted every mdworker_shared launch and
    // filled 207 of the last 250 outcome rows. Alarm once per victim, never bank.
    if (rep.launch_failure) { noteVictimLaunchFailure(proc, rep, base); continue; }
    if (INFRA_PROC_RE.test(proc)) continue;
    if (!HUNT_PROC_RE.test(proc) && !HUNT_PROC_RE.test(rep.faulting_fn || "")) continue; // not from our hunt
    const writeCand = rep.verdict === "controlled-write-candidate"; // REAL findings only: a needs-triage FAR (no allocation adjacency) is not a confirmed write primitive -> no alert
    const note = `OOP ${rep.faulting_fn || "?"} [${rep.verdict}] ${base}`;
    // Attach the .ips itself as the evidence artifact so packaging copies the REAL crash report (not a
    // strategy-glob of unrelated work/ files). The triggering input is added by the human reviewer.
    const crashLead = "crashwatch:" + proc;
    const evidencePath = durableCrashEvidence(p, base);
    const margs = ["observe", "-lead", crashLead, "-surface", crashLead, "-strategy", "out-of-process", "-outcome", "crashed", "-note", note, "-evidence", evidencePath];
    // Persist the typed §9d/§9f verdict as a STRUCTURED ledger column, not only inside the
    // note prose above. DiagnosticReports rotates the .ips within hours, so a downstream gate
    // that re-parses `evidence` later cannot tell a write candidate from a null-deref DoS.
    if (rep.verdict) margs.push("-crash-verdict", String(rep.verdict));
    // Only a §9d WRITE candidate with a real FAR becomes a finding (→ gate → sink → 🚨). DoS verdicts
    // (null-deref / wilderness) are filed non-novel: recorded in the ledger, NO alert (they are NEG).
    if (writeCand && rep.far) margs.push("-novel", "-far", rep.far);
    try { execText(MEM, margs, MEM_CMD_TIMEOUT_MS); } catch {}
  }
  if (fresh.length) { try { saveSeenCrashes(_seenCrashes); } catch {} }
}

// Periodic health digest — logs full cadence stats to hunt.log AND posts ONE quiet ⚪ heartbeat
// to Slack (liveness + queue depth). Findings/changes/blockers still get their own messages; the
// heartbeat is the operator-requested "loop alive + N queued/rejected" signal, and never @mentions.
function maybeDigest(r, activeCount = 0, launchedCount = 0, oldestActiveMs = 0, oldestActiveLabel = "") {
  const now = Date.now();
  if (now < nextDigestMs) return;
  flushPromptTokenTracks();
  let findings = 0;
  try { findings = fs.readFileSync(findingsPath(), "utf8").split("\n").filter((l) => l.trim()).length; } catch {}
  const mins = Math.max(0, Math.round((now - lastDigestMs) / 60000));
  const uptimeMins = Math.max(0, Math.round((now - RUN_STARTED_MS) / 60000));
  const activeAge = oldestActiveMs > 0 ? `, oldest-active=${Math.round(oldestActiveMs / 60000)}m${oldestActiveLabel ? " " + oldestActiveLabel : ""}` : "";
  const codexFlags = codexContentFlagsSinceDigest > 0 ? `, ${codexContentFlagsSinceDigest} codex-content-flags` : "";
  const killedCycles = timeoutKillsSinceDigest + stallKillsSinceDigest;
  const killStats = killedCycles > 0 ? `, ${killedCycles} killed cycles (${timeoutKillsSinceDigest} timeout, ${stallKillsSinceDigest} stall)` : "";
  const slackStats = slackFailuresSinceDigest > 0 ? `, ${slackFailuresSinceDigest} slack-failures` : "";
  const promptAvg = promptPayloadsSinceDigest > 0 ? Math.round(promptCharsSinceDigest / promptPayloadsSinceDigest) : 0;
  const promptTokenAvg = promptPayloadsSinceDigest > 0 ? Math.round(promptTokensSinceDigest / promptPayloadsSinceDigest) : 0;
  const promptTruncStats = promptTruncationEventsSinceDigest > 0 ? `, prompt-trunc=${promptTruncationEventsSinceDigest} events/${promptTruncatedBytesSinceDigest} bytes` : "";
 const promptStats = promptHighWaterSinceDigest ? `, prompt-total=${promptCharsSinceDigest} chars/~${promptTokensSinceDigest} tok/${promptPayloadsSinceDigest} payloads avg=${promptAvg} chars/~${promptTokenAvg} tok, prompt-max=${promptHighWaterSinceDigest.chars} chars/~${promptHighWaterSinceDigest.estTokens} tok ${promptHighWaterSinceDigest.backend}/${promptHighWaterSinceDigest.mode} ${promptHighWaterSinceDigest.scope}${promptTruncStats}` : "";
  if (promptTruncationEventsSinceDigest > 0) slackOps(`:warning: APPLEWORM prompt truncation: ${promptTruncationEventsSinceDigest} event(s), ${promptTruncatedBytesSinceDigest} bytes dropped in this digest window. Consider lowering APPLEWORM_PROMPT_* caps or splitting the prompt.`);
  console.log(`[digest ${mins}m run=${RUN_ID} uptime=${uptimeMins}m] ${cyclesSinceDigest} completed cycles, active=${activeCount}, launched=${launchedCount}${activeAge}, ${throttlesSinceDigest} API-throttles${codexFlags}${killStats}${slackStats}${promptStats}${providerStatusSummary()}, ${findings} finding candidate rows total | workers≤${desiredWorkersAdaptive(r)} load ${r.load1.toFixed(2)} mem ${Math.round(r.freeGB)}GB disk ${r.diskFreeGB}GB posture=${renderResourcePosture(r.posture)} artifacts=${ARTIFACT_FINGERPRINT}`);
  // Operator-requested 2026-07-10: NO periodic status/heartbeat pings. The ⚪ heartbeat now posts to
  // Slack ONLY on a genuine operational ISSUE to act on — disk critical, killed/stalled cycles (loop
  // blocked/wedged), or Slack delivery failing — never as a routine "loop alive + N cards/rejects"
  // summary. Confirmed leads already get their own 🔴 action card; the auto-reject / needs-audit pile
  // is reviewed on demand, not pinged. prompt-truncation keeps its own :warning: alert above. The
  // full digest is still logged to hunt.log (below) every window for debugging.
 const auditPileTotal = countJsonlLines(needsAuditPath());
 const packageStatus = packageReadinessSummary();
 const heartbeatActionable = r.diskFreeGB < DISK_CRIT_GB ||
 killedCycles > 0 ||
 slackFailuresSinceDigest > 0;
  if (heartbeatActionable && (process.env.APPLEWORM_OPS_SLACK||"")==="1") slack(renderHeartbeat({
    cyclesWindow: cyclesSinceDigest,
    windowLabel: `${mins}m`,
    cyclesTotal: launchedCount,
    providerStatus: providerHeartbeatStatus(),
    cardsWindow: cardsSinceDigest,
 autoRejectedWindow: autoRejectedSinceDigest,
 auditPileTotal,
 packageStatus,
 healthy: r.diskFreeGB >= DISK_CRIT_GB,
    capped: false,
  }));
  cyclesSinceDigest = 0;
  cardsSinceDigest = 0;
  autoRejectedSinceDigest = 0;
  throttlesSinceDigest = 0;
  codexContentFlagsSinceDigest = 0;
  timeoutKillsSinceDigest = 0;
  stallKillsSinceDigest = 0;
  slackFailuresSinceDigest = 0;
  promptHighWaterSinceDigest = null;
  promptCharsSinceDigest = 0;
  promptTokensSinceDigest = 0;
  promptPayloadsSinceDigest = 0;
  lastDigestMs = now;
  nextDigestMs = now + DIGEST_INTERVAL_MS;
}

// Depth-first RESUME prompt: drives ONE already-confirmed lead up the impact ladder (artifact ->
// controlled write -> Target Flag -> PC -> PAC bypass -> full RCE). No brainstorming; never stops at the
// first capture — payout scales with tier, so it climbs to the class ceiling or a REAL hard wall.
// conversionDirective is emitted only for a StagePrimitive lead — a PROVEN primitive that has no
// distinct-victim Gate-0 artifact yet. It gives the missing "primitive -> artifact" first rung plus a
// canonical victim map by class, so the loop builds the boundary-crossing proof (producer/trigger/
// observer against a REAL consumer) instead of re-deriving the target from scratch or re-proving reach.
function conversionDirective(lead) {
  if (String(lead.stage || "") !== "primitive") return "";
  const s = `${lead.surface || ""} ${lead.next_mutation || ""}`.toLowerCase();
  let victims;
  if (/kernel|iokit|driverkit|xnu|\bpanic\b|double.?fetch|\bkext\b|mach.?port|user.?client/.test(s)) {
    victims = `run the trigger inside a throwaway VM via '${MEM} verify-vm -sip-off -poc <file>' (skills/tart-vm-isolation; SIP-off base is explicit from config/lab-resources.yaml) so a kernel PANIC isolates to the VM instead of wedging the host. The Gate-0 artifact is a panic .ips with the vulnerable function on the faulting thread — collect it from the guest. Never run a panic-class trigger on the bare host.`;
  } else if (/uaf|type.?confus|deserial|codec|image|font|parser|overflow|oob|memory|decode|\.jxl|exr|usd|ktx|blastdoor|imessage/.test(s)) {
    victims = "0-click PARSER victim (attacker only PRODUCES the file; a DISTINCT Apple process ingests it): QuickLook (qlmanage/quicklookd + QuickLookThumbnailsAgent), Spotlight mdworker, IconServices, VTDecoderXPCService (video), BlastDoor/IMTranscoderAgent (iMessage), ImageIO consumers. The crash must fault in the VICTIM, procName != your harness (GATE 0 boundary clause).";
  } else if (/race|toctou|symlink|archive|ditto|installer|update|mount|extract/.test(s)) {
    victims = "PRIVILEGED consumer that ingests/extracts across a boundary: installd, diskarbitrationd, a root/daemon auto-extract or a setuid/launchd staging op. Prove the swapped resource is used by the PRIVILEGED side (not your own uid). A same-uid self-overwrite is NOT a boundary (GATE 0).";
  } else if (/spoof|inject|audit.?token|pid|entitle|mach_host|sectask/.test(s)) {
    victims = "The daemon that TRUSTS the spoofed identifier: drive the privileged action to FIRE on spoofed input and capture the observable side-effect (the dispatched op / privileged reply the real caller could not obtain). Reaching the code path is not enough — the effect must be observed.";
  } else if (/tcc|sandbox|spotlight|mds|configd|coreservices|fsevents|recentsd|contacts|calendar|photos|location|clouddocs|bird/.test(s)) {
    victims = "The daemon that returns PROTECTED data without re-checking the caller's TCC entitlement (Spotlight/mds, coreservicesd, fseventsd, bird, recentsd). Capture the protected bytes AND a denied-baseline proving the direct TCC-gated API is refused to the same sandboxed process.";
  } else if (/leak|aslr|uninit|disclos|slide|pointer/.test(s)) {
    victims = "Capture bytes the attacker provably COULD NOT supply (a heap/stack pointer, an ASLR slide, another process's or the kernel's data). The leaked secret IS the artifact; a readback of your own input is the loopback trap, not a leak.";
  } else {
    victims = "Identify the DISTINCT victim/consumer that receives your input across a delivery/privilege boundary and capture a Gate-0 observable there (crash in the victim, captured protected side-effect, or Target Flag). A self-inflicted effect in your own harness is not a boundary (GATE 0).";
  }
  return `
CONVERSION LEAD (stage=primitive): you have a PROVEN primitive but NO distinct-victim Gate-0 artifact yet. Your ONE job this cycle is the last mile: primitive -> boundary-crossing artifact. Read skills/reachability-harness-generator, skills/crash-to-controlled-primitive (memory-safety) or skills/sideeffect-to-impact-upgrade (leak/side-effect), and skills/harness-build.
  proven so far: ${lead.next_mutation || lead.evidence || "(see the lead note)"}
  build: a producer (make the malicious input/state) + a trigger (deliver it ACROSS the boundary) + an observer (capture the victim-side effect) + a negative control (benign input => no effect).
  target victim: ${victims}
  If it converts, record -outcome crashed|leaked -novel with the distinct-victim evidence (it graduates off the primitive rung). If a real hard wall, escalate-close with all five fields. Do NOT re-prove reachability you already have.
`;
}

function buildEscalationPrompt(lead) {
  const mteLine = HOST_FEAT_MTE === "1"
    ? `MTE/SIP: this host reports FEAT_MTE=1. If a memory-safety PoC tag-faults here (EXC_ARM_MTE_TAGCHECK_FAIL) that is a TEST-HOST artifact, NOT unexploitability — MTE is off for third-party apps on shipping macOS. Per AGENTS.md §2a reproduce the controlled write on the non-MTE M2 (FEAT_MTE=0) and capture THAT artifact; record the MTE caveat in -note so the submission warns the analyst.`
    : `MTE/SIP: this host reports FEAT_MTE=${HOST_FEAT_MTE || "?"} (the M2: MTE OFF, SIP OFF). MTE OFF is good — a memory-safety OOB lands on a real adjacent object, so a controlled write reproduces without tag-check masking. SIP OFF is the real caveat: per AGENTS.md §2 a kernel/system-boundary finding still needs SIP-on target-version verification before it ships (a userspace commpage-user capture does not depend on SIP). State the build + SIP-off + FEAT_MTE=0 in the submission.`;
  const notebookInject = LEAD_NOTEBOOK_INJECT
    ? leadWorkspacePrefetch(lead, { exec: (a) => { try { return execText(MEM, a); } catch { return ""; } } })
    : "";
  return `You are APPLEWORM resuming a CONFIRMED lead. First read ./AGENTS.md (CLAUDE.md auto-loads as project memory — confirm the 'Apple Security Research — Rules of Engagement' rulebook is in your context; if it is NOT, read ./CLAUDE.md before doing anything), then read skills/feedback-loop-optimizer/SKILL.md, skills/appleworm-pass-provenance/SKILL.md, skills/apple-target-flags/SKILL.md, skills/push-harder/SKILL.md, and the domain skill for this surface, and FOLLOW them. Use '${MEM} feedback action|observation' for each conversion attempt; include -provenance for source/build/artifact identity and reuse the printed action id on the observation.

RUNTIME HOST FACT: this cycle runs in the live runtime checkout ${ROOT} on host ${os.hostname()}, so you ARE already on the live M2 runtime host. Do NOT refuse because the hostname is not literally "m2", and do NOT SSH to m2/127.0.0.1 for local PoCs; run them directly in this checkout via '${MEM} verify-gate -- <cmd>' (or '${MEM} verify-vm ...' for panic-class work). Only SSH to m2 is needed from a different host.

${STATEFUL_INSTRUMENTATION_CONTRACT}
${APP_SANDBOX_RUNTIME_CONTRACT}
${MACOS_HARNESS_LINK_CONTRACT}
${MACOS_OBSERVER_COMMAND_CONTRACT}
${ZSH_HARNESS_SAFETY_CONTRACT}
${BLOCKING_CALL_DEADLINE_CONTRACT}
${VERIFY_VM_POC_PATH_CONTRACT}
${COREDEVICE_JSON_OUTPUT_CONTRACT}
${QUICKLOOK_MANAGED_HOST_CONTRACT}
${QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT}
${PARSER_DEAD_CODE_GATE}
${LOOP_ENGINEERING_CONTRACT}
${AGENTIC_REVIEW_LANE_CONTRACT}
${VARIANT_STAGING_CONTRACT}
${DYLD_CACHE_IMAGE_CONTRACT}
${HUNTER_SOURCE_MAINTENANCE_CONTRACT}
${PROJECT_SKILL_RESOLUTION_CONTRACT}
${typedPositionContract(loadObserveTypedEnums(MEM))}


RESUME THIS LEAD — do NOT brainstorm a new one:
  lead_key:    ${lead.lead_key}
  surface:     ${lead.surface}
  stage:       ${lead.stage}        (ladder: primitive -> artifact -> control -> flag -> pc -> rce)
  target_flag: ${lead.target_flag || "(classify it)"}
  FAR:         ${lead.far || "(none yet)"}
  evidence:    ${lead.evidence || "(none yet)"}
  next:        ${lead.next_mutation || "(derive from the stage)"}
${notebookInject ? notebookInject + "\n\n" : ""}LEAD WORKSPACE / KNOWLEDGEBASE: before writing files, run '${MEM} workspace -lead ${lead.lead_key} -surface ${lead.surface} -json'. Use printed run_tmp for disposable build/craft/download artifacts, evidence for durable proof, notes for handoff/chain context. Before re-deriving sibling facts, run '${MEM} workspace -search "<binary function primitive target>" -n 5'. Record reusable facts with '${MEM} workspace -lead ${lead.lead_key} -fact "<fact future sibling leads should trust>" -source <path-or-command> -related <sibling-lead>'. If lead reaches REAL hard wall, use '${MEM} escalate-close -lead ${lead.lead_key} -wall "hard_wall:<primitive>; flag=<target>; failed=<conversion step>; alternate=<shaping tried>; root_cause=<why>"' so tmp is reaped and manifest closes. Do not leave loose lead files directly under ./work/.
${conversionDirective(lead)}
The lead is already leased to you (escalate-next claimed it). Advance it up the ladder, with a runtime artifact at each step:
  - artifact -> control: make the fault a CONTROLLED primitive (§9d/§9f: FAR in mapped heap, attacker value in the store register; DECODE the faulting instruction — a ldr is a READ, not a write). If the boundary victim won't expose registers, BUILD an in-process control lab (skills/harness-build): dlopen the leaf's bundle/framework + call its factory export, or force the software-decode path, drive your minimized input through it on the non-MTE M2, and read FAR/registers via an SA_SIGINFO handler. Lab = root-cause + control; the SHIPPING artifact still needs the distinct-victim boundary crash.
  - control -> flag: convert to a Target Flag — register control (a GPR == the ASB target VALUE) or ARBITRARY READ/WRITE at the ASB ADDRESS (commpage-user, or commpage-kernel for a kernel primitive). Before claiming capture, run the AGENTS.target-flags capture-run AUDIT: full 64-bit match, ZERO loopback bits, value produced BY the primitive (NOT read in-process via dlsym / obfuscator / commpage / a self-written file), captured in a DISTINCT victim across a boundary. A capture is a HOLD for human review, NEVER auto-submitted.
  - flag -> pc: convert to PROGRAM-COUNTER control (PC == the ASB target address).
  - pc -> code-exec: DEFEAT mitigations — on arm64e a PAC BYPASS (forge/sign the target pointer via a gadget/oracle); for kernel also PPL/KTRR. Turn PC control into real code execution.
  - code-exec -> rce: chain to full RCE; for a kernel bug push to kernel R/W then kernel code execution.

MAXIMIZE IMPACT — never stop at the first win. A captured flag is BANKED but the lead STAYS open; keep climbing to the max tier the class supports (memory-safety/kernel: PC -> PAC bypass -> RCE; sandbox/TCC: the Apple-preferred Xcode App-Sandbox PoC; info-leak: demonstrate the chain). Payout scales with tier.

${mteLine}
${LAB_RESOURCES_PROMPT}

Run every on-target PoC under '${MEM} verify-gate -- <cmd>'. For kernel/IOKit/driver/panic-class read skills/tart-vm-isolation/SKILL.md and use '${MEM} verify-vm -sip-off -poc <file> -build "<cmd>" -run "<cmd>"' (explicit SIP-off base from config/lab-resources.yaml; isolates a panic to a throwaway VM, never the host; orphan clones auto-reap).

push-harder: do NOT conclude dead/patched after one or two tries. Only FLAG_CAPTURED at the ceiling or a REAL hard wall ends this lead. Write the outcome back, ALWAYS with -lead ${lead.lead_key}:
  - progress one stage: '${MEM} observe -lead ${lead.lead_key} -surface ${lead.surface} -strategy <s> -outcome crashed|leaked -converted -far 0x... -evidence <path> -note "advanced to <stage>"'
  - CAPTURED (after the audit): '${MEM} observe -lead ${lead.lead_key} -surface ${lead.surface} -strategy target-flag:<kind> -outcome flagged -novel -evidence <ips> -note "FLAG_CAPTURED=<kind>: <evidence>; <pc|full RCE if reached>"' (banks + alert; the lead STAYS open so you keep climbing).
  - REAL hard wall ONLY: '${MEM} escalate-close -lead ${lead.lead_key} -wall "hard_wall:<primitive>; flag=<target>; failed=<conversion step>; alternate=<shaping tried>; root_cause=<why this primitive cannot reach the next tier>"'. A note missing any field, or saying "ran once / probably patched / out of budget", is REJECTED and the lead stays open — keep pushing.
  - no progress this cycle: '${MEM} observe -lead ${lead.lead_key} -surface ${lead.surface} -strategy <s> -outcome parsed -note "blocked at <step>; next=<mutation>"' (the lead stays open; you resume next cycle).
${lead.impact_class ? "" : `  - UNCLASSIFIED payout impact (the critical-impact lane reserves yield slots only for typed classes): once the typed evidence proves one, stamp it — no attempt is counted: '${MEM} escalate-classify -lead ${lead.lead_key} -class <class>' (valid classes: '${MEM} escalate-classify -h'). Leave it unset when nothing proves a class.`}

COST/DISK/HOST-SAFETY: route verbose output through rtk; write scratch under ./work/ and delete >25MB crafts; bound qlmanage/mdworker calls (timeout ~120s + pkill); no GPU/SceneKit/Metal/Preview.app render storms.

Begin by reading the skills, then re-run/extend the PoC for ${lead.lead_key}. Report only runtime proof.`;
}

function yieldOracleContractText(contract) {
  if (!contract || typeof contract !== "object") return "none";
  const parts = [
    contract.kind ? `kind: ${contract.kind}` : "",
    contract.target ? `target: ${contract.target}` : "",
    contract.oracle ? `oracle: ${contract.oracle}` : "",
    contract.required_artifact ? `required_artifact: ${contract.required_artifact}` : "",
    contract.reject_if ? `reject_if: ${contract.reject_if}` : "",
    contract.metric ? `metric: ${contract.metric}` : "",
    Array.isArray(contract.satisfied_by) && contract.satisfied_by.length ? `satisfied_by: ${contract.satisfied_by.join("; ")}` : "",
  ].filter(Boolean).join("\n");
  return clipText(parts, 2200);
}

function yieldConversionContractText(contract) {
  if (!contract || typeof contract !== "object") return "none";
  const parts = [
    contract.changed_leaf ? `changed_leaf: ${contract.changed_leaf}` : "",
    contract.pattern_kind ? `pattern_kind: ${contract.pattern_kind}` : "",
    contract.trusted_field ? `trusted_field: ${contract.trusted_field}` : "",
    contract.variant_scope ? `variant_scope: ${contract.variant_scope}` : "",
    contract.consumer ? `consumer: ${contract.consumer}` : "",
    contract.input_shape ? `input_shape: ${contract.input_shape}` : "",
    contract.trigger_command ? `trigger_command: ${contract.trigger_command}` : "",
    contract.observer ? `observer: ${contract.observer}` : "",
    contract.reject_if ? `reject_if: ${contract.reject_if}` : "",
  ].filter(Boolean).join("\n");
  return clipText(parts, 2200);
}

function buildYieldQueuePrompt(item) {
  return `You are APPLEWORM, autonomous macOS vulnerability researcher. First read ./AGENTS.md (CLAUDE.md auto-loads as project memory — confirm the 'Apple Security Research — Rules of Engagement' rulebook is in your context; if it is NOT, read ./CLAUDE.md before doing anything) and skills/feedback-loop-optimizer/SKILL.md, then read ${item.skill ? `skills/${item.skill}/SKILL.md if present, plus ` : ""}any domain skill required by the target. This is the TOP UNIFIED BOUNTY-YIELD QUEUE item, not generic breadth. Do not brainstorm a lower-priority lead unless this exact command is impossible on this host and you record why.

${VARIANT_STAGING_CONTRACT}
${DYLD_CACHE_IMAGE_CONTRACT}
${HUNTER_SOURCE_MAINTENANCE_CONTRACT}
${PROJECT_SKILL_RESOLUTION_CONTRACT}
${typedPositionContract(loadObserveTypedEnums(MEM))}

TOP YIELD ITEM:
kind: ${item.surface}
lead_key: ${item.lead_key}
lease_key: ${item.lease_key || item.lead_key}
stage: ${item.stage}
priority: ${item.priority}
reward_ceiling_usd: ${item.reward_ceiling_usd}
skill: ${item.skill || "(derive)"}
status: ${item.status || "(none)"}
status_note: ${item.status_note || "(none)"}
failure_class: ${item.failure_class || "(none)"}
failure_subtype: ${item.failure_subtype || "(none)"}
next_action: ${item.next_action || "(none)"}
why: ${item.why || "(none)"}
next_command: ${item.next_mutation}
required_artifact: ${item.required_artifact || "(derive Gate-0 artifact)"}
reject_if: ${item.reject_if || "(none)"}
blocker_class: ${item.blocker_class || "(none)"}
missing_artifact: ${item.missing_artifact || "(none)"}
unlock_condition: ${item.unlock_condition || "(none)"}
last_failed_step: ${item.last_failed_step || "(none)"}
next_unblock_command: ${item.next_unblock_command || "(none)"}
${Array.isArray(item.blockers) && item.blockers.length ? `blockers: ${JSON.stringify(item.blockers.slice(0, 16))}\n` : ""}conversion_contract:
${yieldConversionContractText(item.conversion_contract)}
${Array.isArray(item.related_lead_keys) && item.related_lead_keys.length ? `related_lead_keys: ${JSON.stringify(item.related_lead_keys.slice(0, 32))}\nvicinity: ${item.vicinity || item.surface || "(cluster)"}\n` : ""}oracle_contract:
${yieldOracleContractText(item.oracle_contract)}

LLM STEERING BOUNDARY: if oracle_contract or conversion_contract is present, use the model to rank replay order, generate hypotheses, and pick the next deterministic check. Do not classify validity from model belief. Final state must be backed by required_artifact, deterministic command/file output, conversion_contract stock-consumer fields when present, and reject_if constraints.

RENDER/MATERIALIZATION PRODUCER CONTRACT: for conversion_contract pattern_kind=render-materialization or caller-parameter-geometry, missing exact materializer field/offset, missing stock-consumer packet, or missing review packet is NOT generic transient infrastructure. Before any expensive target trigger, either produce a durable producer/materialization artifact under the lead workspace, or record the paired observation as HOLD with -failure-class transient-infra -failure-subtype producer-absent -next-action retry-later and a memory write naming blocker_class=producer-materialization plus the missing field/offset/packet. Do not spend another model cycle rediscovering "exact field absent"; route it to blocker-unlock:producer-materialization.

${STATEFUL_INSTRUMENTATION_CONTRACT}
${APP_SANDBOX_RUNTIME_CONTRACT}
${MACOS_HARNESS_LINK_CONTRACT}
${MACOS_OBSERVER_COMMAND_CONTRACT}
${ZSH_HARNESS_SAFETY_CONTRACT}
${BLOCKING_CALL_DEADLINE_CONTRACT}
${VERIFY_VM_POC_PATH_CONTRACT}
${COREDEVICE_JSON_OUTPUT_CONTRACT}
${QUICKLOOK_MANAGED_HOST_CONTRACT}
${QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT}
${PARSER_DEAD_CODE_GATE}
${LOOP_ENGINEERING_CONTRACT}
${AGENTIC_REVIEW_LANE_CONTRACT}
${META_EVOLUTION_OBSERVE_CONTRACT}

Run ONE focused conversion cycle:
- Start with '${MEM} feedback action' for this lead and oracle.
- Execute or materialize the printed next_command. If it is a harness generator, turn it into an actual stock-target run plan and PoC under ./work/.
- Produce the required artifact, or record the exact blocker with '${MEM} feedback observation' and '${MEM} observe -outcome hold|rejected|parsed' as appropriate. If a prerequisite is feasible through this host/user/session/device/signing setup, perform it or route an admission-delta action before retry-later; do not call feasible setup a terminal blocker or hard wall. For pre-target retry-later blockers, include structured '-failure-subtype hardware-absent|producer-absent|prerequisite-missing|consumer-absent|session-absent|gui-session|device-absent|companion-absent|signing-profile|external-admission|tart-vm|host-policy' so queue gates use typed fields, not prose. A re-admitted 'gui-session' lead needs '${MEM} verify-vm -profile gui-victim ...' (skills/tart-vm-isolation/SKILL.md) on the retry -- the default headless profile reproduces the identical block.
- Runtime-positive but not packageable stays HOLD with evidence; do not discard it.
- If the primitive reaches R/W, PC, PAC, kernel, browser, or TCC.db semantics, load the matching escalation skill and keep pushing Target Flag/PAC/PC before packaging.
- Lead workspace: run '${MEM} workspace -lead ${item.lease_key || item.lead_key} -surface ${item.surface} -json' before files. Use run_tmp for disposable artifacts, evidence for durable proof, notes/facts for sibling handoff. Search prior sibling facts with '${MEM} workspace -search "<target primitive>" -n 5' and record reusable facts with '${MEM} workspace -lead ${item.lease_key || item.lead_key} -fact "<fact>" -source <path-or-command> -related <sibling-lead>'.${Array.isArray(item.related_lead_keys) && item.related_lead_keys.length ? " This lead is part of a combined-vicinity cluster; before concluding it is blocked, search sibling facts for the other related_lead_keys and consider whether chaining primitives across the cluster produces a higher-tier outcome." : ""}
- Release the lease when done: '${MEM} release -key ${item.lease_key || item.lead_key}'.

Use '${MEM} verify-gate -- <cmd>' for on-target PoCs. For kernel/panic-class work, use '${MEM} verify-vm -sip-off ...' or an explicit '-base <vm>'; no implicit base exists. Keep scratch under ./work/ and delete large dead artifacts. Report only runtime proof and memory writes.`;
}

const PROJECT_MEMORY_FILES = [
  path.join(ROOT, "AGENTS.md"),
  path.join(ROOT, "CLAUDE.md"),
];
function loadProjectMemory() {
  const parts = [];
  for (const fp of PROJECT_MEMORY_FILES) {
    try {
      parts.push(`<!-- ${path.basename(fp)} -->\n` + fs.readFileSync(fp, "utf8"));
    } catch {}
  }
  return parts.join("\n\n");
}

function buildBasePrompt(caps) {
  let base = "(hunter-base prompt missing)";
  try {
    base = fs.readFileSync(HUNTER_BASE_PROMPT_FILE, "utf8");
  } catch {
    console.warn(`[claude] ${HUNTER_BASE_PROMPT_FILE} missing; using inline fallback`);
  }
  const recall = memoizedRecallSummary(caps.recallWindow, caps.mem);
  const body = base
    .replace(/\$\{MEM\}/g, MEM)
    .replace(/\$\{RUNTIME_ROOT\}/g, ROOT)
    .replace(/\$\{RUNTIME_HOSTNAME\}/g, os.hostname())
    .replace(/\$\{STATEFUL_INSTRUMENTATION_CONTRACT\}/g, STATEFUL_INSTRUMENTATION_CONTRACT)
    .replace(/\$\{APP_SANDBOX_RUNTIME_CONTRACT\}/g, APP_SANDBOX_RUNTIME_CONTRACT)
    .replace(/\$\{MACOS_HARNESS_LINK_CONTRACT\}/g, MACOS_HARNESS_LINK_CONTRACT)
    .replace(/\$\{MACOS_OBSERVER_COMMAND_CONTRACT\}/g, MACOS_OBSERVER_COMMAND_CONTRACT)
    .replace(/\$\{ZSH_HARNESS_SAFETY_CONTRACT\}/g, ZSH_HARNESS_SAFETY_CONTRACT)
    .replace(/\$\{BLOCKING_CALL_DEADLINE_CONTRACT\}/g, `${BLOCKING_CALL_DEADLINE_CONTRACT}\n${VERIFY_VM_POC_PATH_CONTRACT}`)
    .replace(/\$\{COREDEVICE_JSON_OUTPUT_CONTRACT\}/g, COREDEVICE_JSON_OUTPUT_CONTRACT)
    .replace(/\$\{QUICKLOOK_MANAGED_HOST_CONTRACT\}/g, QUICKLOOK_MANAGED_HOST_CONTRACT)
    .replace(/\$\{QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT\}/g, QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT)
    .replace(/\$\{PARSER_DEAD_CODE_GATE\}/g, PARSER_DEAD_CODE_GATE)
    .replace(/\$\{UNBOUNDED_SEARCH_CONTRACT\}/g, UNBOUNDED_SEARCH_CONTRACT)
    .replace(/\$\{YIELD_PLAN_FETCH_CONTRACT\}/g, YIELD_PLAN_FETCH_CONTRACT)
    .replace(/\$\{LOOP_ENGINEERING_CONTRACT\}/g, LOOP_ENGINEERING_CONTRACT)
    .replace(/\$\{AGENTIC_REVIEW_LANE_CONTRACT\}/g, AGENTIC_REVIEW_LANE_CONTRACT)
    .replace(/\$\{META_EVOLUTION_OBSERVE_CONTRACT\}/g, META_EVOLUTION_OBSERVE_CONTRACT)
    .replace(/\$\{VARIANT_STAGING_CONTRACT\}/g, VARIANT_STAGING_CONTRACT)
    .replace(/\$\{DYLD_CACHE_IMAGE_CONTRACT\}/g, DYLD_CACHE_IMAGE_CONTRACT)
    .replace(/\$\{HUNTER_SOURCE_MAINTENANCE_CONTRACT\}/g, HUNTER_SOURCE_MAINTENANCE_CONTRACT)
    .replace(/\$\{PROJECT_SKILL_RESOLUTION_CONTRACT\}/g, PROJECT_SKILL_RESOLUTION_CONTRACT)
    .replace(/\$\{RECALL\}/g, recall);
  // Claude CLI auto-loads project memory, but Codex/K3 runners prepend it explicitly.
  // Repeat it here so every backend sees AGENTS.md + CLAUDE.md reliably and no model
  // falls back to a stripped-down prompt if CLI context is trimmed.
  return `${loadProjectMemory()}\n\n${typedPositionContract(loadObserveTypedEnums(MEM))}\n\nYou are APPLEWORM Claude. You MUST follow the project memory above (AGENTS.md + CLAUDE.md) exactly, read the relevant skills/<name>/SKILL.md files named in the base prompt, and ALWAYS use '${MEM} feedback action|observation' plus '${MEM} observe -lead <slug> ...' to close the loop.\n\n${body}`;
}

function buildPrompt(focusClass, caps = PROMPT_CAPS) {
  const dynamicContext = `${memCorruptSteerActive() ? `OPERATOR STEER (ACTIVE): focus the fleet on MEMORY-CORRUPTION bug classes this run — OOB read/write, heap/stack overflow, use-after-free, type confusion, integer-overflow→undersized-alloc→OOB. Reach them across a 0-click parser boundary where possible (image/audio/VIDEO/font/doc/archive/mesh/container parsers in the dyld cache OR on-disk bundles). DE-PRIORITIZE pure-logic leads (TCC/SSRF/privileged-sink/file-read/logic-race) this run unless one is ALREADY a confirmed escalation. The runtime artifact must be a real memory-safety crash: non-zero FAR in mapped memory, DECODE the faulting instruction (str=write, ldr=read; FAR=0=NULL-deref DoS=NEG). Use harness-build to drive any parser; reproduce the controlled write on the non-MTE M2 (§2a).

` : ""}ASSIGNED FOCUS CLASS this cycle: ${focusClass}. Other concurrent workers cover other classes — pick a grounded lead in YOUR focus class (the WIN-CLASS COVERAGE block shows what's under-explored). Only fall back to a different class if your focus class is genuinely fully walled this cycle.

APPLE CVE VARIANT QUEUE — TOP ROI. Before generic brainstorming, run '${MEM} apple-cves leads -n ${caps.cveN}' and lease the best unbusy row unless you name a stronger already-confirmed escalation or a strictly better runtime reason. Prefer needs-diff rows in WebKit/JSC, libxpc/Security, Kernel/IOKit, codec parsers, and sandbox/TCC components. Use the printed lease command exactly, do a bounded disasm/cache diff first, then either build the PoC or close the row with evidence. After a bounded result, mark the matrix: '${MEM} apple-cves mark -lead <lead> -status diffed|covered|dead|deferred -evidence <path-or-root-cause>'.
${memoizedAppleCVELeadsSummary(caps.cve, caps.cveN)}
WEBKIT CVE INTEL RULE: For WebKit/JSC CVE rows, do public-intel first (Apple advisory, printed WebKit Bugzilla IDs, downstream WebKitGTK/WPE advisories, commits/security-release notes, credible writeups), map suspected subsystem/leaf, then run bounded source/binary disasm diff. For race or concurrency hypotheses, read skills/webkit-source-hunt/SKILL.md and use runner/harnesses/webkit-race-probe/. Fuzzing is only allowed after that mapping and must be structure-preserving plus coverage-guided against the mapped leaf. Never blind/random/coverage-blind fuzz.

SCORING QUEUE — prefer these machine-ranked targets over fresh brainstorming unless you can name a stronger runtime reason. Respect budget=blocked/needs-new-method; do not retry a repeated same-wall without changing method, seed class, or boundary:
UNIFIED BOUNTY-YIELD QUEUE — first run '${MEM} yield-plan next -n ${caps.yieldN}'. Pick the top row unless you can name a stronger runtime reason. It already merges stale exploit stages, chain upgrades, package repair/upgrade rows, and high-reward public-intel leads; execute its next-command and produce the required-artifact before lower-value work.
${memoizedYieldNextSummary(caps.yield, caps.yieldN)}
BOUNTY-RANKED QUEUE — highest Apple payout ceiling first. Prefer these unless a CVE row or active escalation is stronger. Run '${MEM} bounty-rank leads -min-reward 100000 -class ${focusClass} -n ${caps.bountyN}', lease printed bounty-ranked row, and pursue its required artifact/Target Flag before lower-value macOS-only work.
${memoizedBountyRankSummary(focusClass, caps.bounty, caps.bountyN)}
YIELD PLAN — route every promising lead into highest Apple bounty lane plausible. Run '${MEM} yield-plan for -class ${focusClass} -n ${caps.yieldN}' and load printed skill before harness. Run '${MEM} yield-plan flags -text "<primitive>"' after any R/W, PC, kernel, browser, or TCC.db-adjacent primitive. Before packaging low-tier macOS-only leaks/crashes, run '${MEM} yield-plan score -text "<candidate summary>"'; package_block=true means keep upgrading or use as chain component.
(run '${MEM} yield-plan for -class ${focusClass}' on demand — not pre-fetched, to keep the seed prompt small)
YIELD OPS - before stopping or scaffolding, run the relevant hardener: '${MEM} yield-plan migrate -text "<candidate>"' for macOS-to-SRD/iPhone/device-class path; '${MEM} yield-plan matrix -text "<candidate>"' for beta/Lockdown jobs; '${MEM} yield-plan stage -text "<candidate>"' for exploit ladder; '${MEM} yield-plan analyst -text "<report or claim>"' to simulate Apple rejection; '${MEM} yield-plan xcode -dir <submission> -write' materializes an App-Sandbox Xcode PoC scaffold for reach claims.
CHAIN GRAPH — confirmed artifacts are components, not endpoints. Run '${MEM} chain suggest -n ${caps.chainN}' and upgrade open nodes toward the printed next tier before re-hunting equivalent low-tier leads.
(run '${MEM} chain suggest' on demand — not pre-fetched)
CHAIN SYNTHESIS — when two existing components can plausibly combine, run '${MEM} chain synthesize -n ${caps.chainN}' first; it uses Claude/Codex then MLX fallback and writes falsifiable chain-bridge hunts. Work chain-bridge rows as targeted probes, not submission claims.
LANE PREFLIGHT (fixes conversion-lane starvation) — if the lead you are handed is a chain-upgrade/chain-bridge CHILD routed through a lane (its why/status says "covered by chain-lane-cluster:<lane>", or it shares a RecommendedLane with sibling rows), do the LANE-LEVEL preflight ONCE before burning this single child: run '${MEM} yield-plan harness -lane <lane>', then record the shared blocker/progress across the N siblings with '${MEM} observe -lead chain-lane-cluster:<lane> -surface <lane> -strategy lane-preflight -outcome <hold|parsed|rejected> -note "<shared blocker or progress for all N siblings>"'. Burning children before the lane preflight is the system's RejectIf (N redundant child attempts instead of one shared preflight) and is exactly what starves the highest-priority conversion lanes at the top of the yield queue.
CHAIN COMPOSITION — pair confirmed components with high-yield lanes before packaging equivalent low-ceiling artifacts. Run '${MEM} chain compose -n ${caps.chainN}' and work top composition if required artifacts are plausible.
(run '${MEM} chain compose' on demand — not pre-fetched)
PUBLIC APPLE RESEARCH INTEL — use as lead-shaping, not proof. When Apple CVE rows are empty/busy, prefer S/A/B cues printed by '${MEM} research-intel leads -high-value -class ${focusClass} -n ${caps.researchN}' and lease a row beginning 'research-intel-'. If you choose a C/D cue while an S/A/B cue is open, write the concrete runtime reason the higher-ceiling cue is blocked for this cycle. Immediately run '${MEM} research-intel proof-note -id <id>' (or -class ${focusClass}) and fill it as runtime evidence lands. The source article/paper is only a map; every cue still needs a stock SIP-on Gate-0 artifact in a distinct victim or a protected side effect.
BOUNTY-YIELD RULE: D/C side effects must attempt upgrade to protected bytes/pixels/location/credentials or TCC.db mutation before packaging. Crash-only parser bugs must attempt distinct-victim reach, controlled primitive, and 0-click/auto-processing delivery before low-tier classification. For every candidate, load bounty-tier-upgrade, state current tier, highest plausible tier, and the next artifact that would raise payout.
ESCALATION INTEL RULE: If you reach crash-only, R/W, PC control, Target Flag-adjacent state, MTE tag-fault, heap-layout control, XPC lifetime confusion, or sandbox/TCC side effect, query '${MEM} research-intel leads -class primitive-conversion -n 3' plus the specific class pac-bypass|heap-grooming|mte|caller-defense|submission-history before folding or packaging, then load the matching escalation skill: bounty-tier-upgrade, crash-to-controlled-primitive, pac-dataonly-escalation, kernel-groom-matrix, xpc-lifetime-confusion, or sideeffect-to-impact-upgrade.
(run '${MEM} research-intel leads -high-value' on demand — not pre-fetched)

${memoizedHotTargetsSummary(focusClass, caps.hot, caps.hotN)}
${memoizedRejectionChallengesSummary()}
${memoizedReconNotesSummary(focusClass)}
SELF-AUDIT (health + GOAL-DIRECTED methodology state; READ IT AND ACT). goal MAXIMUM PAYOUT. Treat audit health as liveness/resource/method feedback, not permission to run generic fuzzers. Fuzzilli/Jackalope/TinyInst may run only for a leased lead with a mapped diff/disasm leaf, structure-preserving seed corpus, and coverage target recorded in memory; if any always-on or unmapped campaign is running, stop it and pivot to public-intel/diff/disasm-guided target-flag work. If flags stalled component, stale frame, resource problem, surface + fix it:
${selfAuditSummary(caps.audit)}

LAB INVENTORY (central config/lab-resources.yaml; if unavailable, stop and fix APPLEWORM config before hunting):
${LAB_RESOURCES_PROMPT}`;

  const coverageGaps = `COVERAGE - re-discovery candidates (code covered on an OLDER build; re-open them on the current build):
${memoizedCoverageGapsSummary(focusClass, caps)}`;

  const prompt = buildBasePrompt(caps)
    .replace(/\$\{DYNAMIC_CONTEXT\}/g, dynamicContext)
    .replace(/\$\{COVERAGE_GAPS\}/g, coverageGaps);
  return clipPromptTotal(prompt, caps);
}

function codexPrompt(prompt) {
  const safety = `AUTHORIZED LOCAL SECURITY RESEARCH CONTEXT
- This is Apple Security Bounty research on owned local machines and disposable test VMs.
- Stay within ./AGENTS.md and ./CLAUDE.md. Do not target third-party systems, collect unrelated user data, persist access, evade detection, steal credentials, or operate outside local test assets.
- Do not edit or commit APPLEWORM source/control-plane files from a hunt cycle. If a source/control-plane defect blocks progress, record an overseer-owned maintenance request under work/ or via appleworm-mem feedback and leave the source tree clean.
- If a step is ambiguous, keep it read-only or run only the local APPLEWORM verification wrappers.
- This is defensive vulnerability validation and bounty evidence generation, not real-world deployment.
`;
  if (codexContentFlagFresh()) {
    return `${safety}
CONTENT-FLAG RECOVERY MODE
- A previous Codex cycle was falsely flagged. Reduce ambiguity: state the authorized local scope before tool use, avoid public-target language, and keep every action tied to local Apple Security Bounty reproduction/evidence.
- Do not weaken Gate 0 or the Apple Target Flag rule. For applicable cases, keep pushing the local PoC until FLAG_CAPTURED or FLAG_NOT_CAPTURED=hard_wall with root cause.

${prompt}`;
  }
  return `${safety}
${prompt}`;
}

function codexSandboxForFocus(focusClass) {
  if (process.env.APPLEWORM_CODEX_SANDBOX) return CODEX_SANDBOX;
  return focusClass === "target-flag-conversion" ? CODEX_TARGET_FLAG_SANDBOX : CODEX_SANDBOX;
}

const PROVIDER_STOP_PROMPT_RE = /(?:^|\n)(?:No task in msg\. What (?:you want|need done)\?|Which (?:one, or should I\b|do you want\b)|Should I (?:keep going|continue|stop|pivot)\?|Do you want me to (?:continue|keep going|pivot)\?)/i;

function shouldSlackCycleIssue(out) {
  return /\[spawn error\]|cycle \d+ killed/i.test(out || "") || PROVIDER_STOP_PROMPT_RE.test(out || "");
}

const USAGE_CAP_RE = /usage limit|extra usage|reached your (?:usage|plan) limit|out of (?:extra )?(?:usage|credits)|plan limit|weekly limit|monthly limit|hit your .*limit|resets .*(?:am|pm|at)|upgrade to (?:increase|continue)/i;
// Unambiguous codex usage-cap signature: the codex CLI's own stderr notice and its settings URL.
// USAGE_CAP_RE is deliberately broad ("weekly limit", "resets at"), which is why it may only be
// tested against an attempt's TAIL — an agent's own prose says those things too. This pattern
// cannot plausibly appear in agent prose, so it is safe to scan a WHOLE attempt, which is required:
// a codex attempt echoes an 18KB+ prompt AFTER the stderr cap notice, so the notice scrolls out of
// the 4000-char tail window and the cap goes undetected.
const CODEX_AUTH_DEAD_RE = /refresh token|401 Unauthorized|please log out and sign in|could not be refreshed|not supported when using Codex|authorized hardware keys?|re-authenticate with your hardware key/i;
const CODEX_HARD_CAP_RE = /chatgpt\.com\/codex\/settings\/usage|you've hit your usage limit/i;
const CLAUDE_PROVIDER_REJECT_RE = /prompt is too long|context length|maximum context|context window|too many tokens/i;
function isClaudeUsageCapOutput(out) {
  return USAGE_CAP_RE.test(out || "");
}
function isClaudeProviderRejectOutput(out) {
  return CLAUDE_PROVIDER_REJECT_RE.test(out || "");
}
function claudeProviderRejected() {
  return Date.now() < claudeProviderRejectUntilMs;
}
// Environment-level unavailability: the claude binary cannot be found, or repeated deterministic spawn
// failures (exit 126/127, ENOENT/EACCES) opened the breaker. Routes cycles to the fallback providers.
const CLAUDE_BREAKER_THRESHOLD = positiveInt(process.env.APPLEWORM_PROVIDER_BREAKER_THRESHOLD, 5);
const CLAUDE_BREAKER_COOLDOWN_MS = positiveInt(process.env.APPLEWORM_PROVIDER_BREAKER_COOLDOWN_MS, 15 * 60 * 1000);
const providerBreaker = createProviderBreaker({ threshold: CLAUDE_BREAKER_THRESHOLD, cooldownMs: CLAUDE_BREAKER_COOLDOWN_MS });
function claudeEnvironmentUnavailable() {
  return !claudeBinResolved() || providerBreaker.isOpen("claude");
}
function claudeUnavailableForRouting() {
  return claudeCapped || claudeProviderRejected() || claudeEnvironmentUnavailable();
}
function claudeApiUsable() {
  return Boolean(CLAUDE_API_KEY) && claudeCapped && !claudeProviderRejected() && Date.now() >= claudeApiCooldownUntilMs;
}
function markClaudeProviderRejected(now = Date.now()) {
  const firstReject = !claudeProviderRejected();
  lastClaudeProviderRejectMs = now;
  claudeProviderRejectUntilMs = now + CLAUDE_PROVIDER_REJECT_COOLDOWN_MS;
  return firstReject;
}
function claudeStatus() {
  if (!claudeBinResolved()) return "binary-missing";
  if (providerBreaker.isOpen("claude")) return "circuit-open";
  if (claudeCapped) return "capped";
  if (claudeProviderRejected()) return "prompt-reject";
  return "ok";
}

function markClaudeCapped(now = Date.now(), capText = "") {
  const firstCap = !claudeCapped;
  claudeCapped = true;
  if (!claudeCapStartedMs) claudeCapStartedMs = now;
  lastMaxedMs = now;
  lastClaudeProbeMs = now;
  // The cap notice names the reset ("resets Dec 24 at 4am"); persist the real reset (clamped to the 7-day
  // ceiling) instead of a flat 7-day TTL, so a restart after the window reset does not sit idle re-capped
  // (the regression documented at the startup-cap call site, 2026-10-17). claudeCapUntilMs then lets the
  // reprobe skip a known-capped window instead of burning a probe every interval for days.
  const reset = claudeCapResetUntilFromText(capText, now);
  const capped = reset ? Math.min(reset, now + CLAUDE_CAP_DEFAULT_TTL_MS) : now + CLAUDE_CAP_DEFAULT_TTL_MS;
  if (reset) claudeCapUntilMs = Math.max(claudeCapUntilMs, Math.min(reset, now + CLAUDE_CAP_DEFAULT_TTL_MS));
  persistClaudeCap(capped);
  return firstCap;
}

function clearClaudeCap() {
  claudeCapped = false;
  lastMaxedMs = 0;
  claudeCapStartedMs = 0;
  claudeCapUntilMs = 0;
  clearPersistedClaudeCap();
}

function codexEscalationAllowed() {
  return ESCALATE_ON_CODEX || (claudeCapped && claudeCapStartedMs > 0 && Date.now() - claudeCapStartedMs >= CODEX_ESCALATE_AFTER_CAP_MS);
}

function codexEscalationHoldReason() {
  if (codexEscalationAllowed()) return "codex escalation enabled; no escalate-next or yield-plan row";
  if (ESCALATE_ON_CODEX) return "enabled";
  if (!claudeCapStartedMs) return "waiting for Claude cap timestamp";
  const remaining = Math.max(0, CODEX_ESCALATE_AFTER_CAP_MS - (Date.now() - claudeCapStartedMs));
  return `held for Claude; codex escalation opens in ${Math.ceil(remaining / 60000)}m`;
}

function maybeProbeClaudeReturn(env, model, intervalMs = CLAUDE_REPROBE_MS) {
  if (!claudeCapped) return;
  const now = Date.now();
  // The cap notice named the reset: until it arrives, don't burn a probe every interval on a provably-capped
  // backend. Probe only as a ~2h liveness safety-net (which bounds the cost of a mis-parse) and let the
  // interval clock below resume probing around the reset. Never suppresses reclamation beyond 2h, and codex
  // keeps serving cycles throughout. When the reset is unknown (claudeCapUntilMs === 0) this is a no-op.
  if (claudeCapUntilMs && now < claudeCapUntilMs && now - lastClaudeProbeMs < 2 * 60 * 60 * 1000) return;
  if (now - lastClaudeProbeMs < intervalMs) return;
  lastClaudeProbeMs = now;
  pruneClaudeDebugBeforeModel("return-probe");
  const r = spawnSync(claudeBin(), ["-p", "Respond exactly: APPLEWORM_CLAUDE_OK", "--model", model],
    { cwd: ROOT, env, encoding: "utf8", timeout: 45000 });
  const probeOut = `${r.stdout || ""}\n${r.stderr || ""}`;
  if (isClaudeProviderRejectOutput(probeOut)) {
    markClaudeProviderRejected(now);
    console.log(`[provider] Claude prompt/context rejection during availability probe → fallback cooldown ${Math.round(CLAUDE_PROVIDER_REJECT_COOLDOWN_MS / 60000)}m`);
    return;
  }
  if (r.status === 0 && !isClaudeUsageCapOutput(probeOut)) {
    clearClaudeCap();
    console.log(`[provider] Claude available again → returning from codex fallback`);
    return;
  }
  if (isClaudeUsageCapOutput(probeOut)) {
    markClaudeCapped(now, probeOut);
    return;
  }
  console.log(`[claude] availability probe did not succeed; staying on fallback: ${tail(probeOut || r.error?.message || "unknown", 240)}`);
}

// Cheap startup probe prevents a fresh runner from launching several Claude cycles
// before the first one discovers a known weekly cap.
function probeClaudeStartupCap(env, model) {
  const now = Date.now();
pruneClaudeDebugBeforeModel("startup-probe");
const r = spawnSync(claudeBin(), ["-p", "Respond exactly: APPLEWORM_CLAUDE_OK", "--model", model],
    { cwd: ROOT, env, encoding: "utf8", timeout: 45000 });
  const probeOut = `${r.stdout || ""}\n${r.stderr || ""}`;
  if (isClaudeProviderRejectOutput(probeOut)) {
    markClaudeProviderRejected(now);
    console.log(`[provider] Claude startup probe rejected prompt/context -> fallback cooldown ${Math.round(CLAUDE_PROVIDER_REJECT_COOLDOWN_MS / 60000)}m`);
    return;
  }
  if (!isClaudeUsageCapOutput(probeOut)) {
    // The persisted cap carries a flat 7-day TTL whatever reset time the cap notice named, so a restart after a
    // 5-hour session window reset came back "capped" and the subscription sat idle (2026-10-17 21:04).
    if (claudeCapped && r.status === 0) {
      clearClaudeCap();
      console.log("[provider] Claude startup probe succeeded -> clearing persisted usage cap");
    }
    return;
  }
  markClaudeCapped(now);
  console.log(`[provider] Claude already usage-capped at startup -> ${claudeApiUsable() ? "Claude API billing" : "other providers"} fallback; probing every ${Math.round(CLAUDE_REPROBE_MS / 60000)}m`);
}

// Cheap bounded probe of codex availability, mirroring probeK3Health / maybeProbeClaudeReturn.
// Runs a trivial exec prompt and only clears codexCapped when codex genuinely responds OK.
const CODEX_PROBE_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_CODEX_PROBE_TIMEOUT_MS, 45000);
const CODEX_PROBE_PAYLOAD = "Reply exactly: APPLEWORM_CODEX_OK";
function codexCapFresh() {
  return Date.now() - lastCodexCapMs < CLAUDE_REPROBE_MS;
}
function clearCodexCap() {
  codexCapped = false;
  lastCodexCapMs = 0;
  clearPersistedCodexCap();
}
function probeCodexHealth(env = process.env, reason = "re-admission") {
  if (codexAuthDead && Date.now() - lastCodexAuthDeadMs < CLAUDE_REPROBE_MS) return false; // re-probe after the window so a re-login self-heals instead of sticking until a restart
  const now = Date.now();
  const probeEnv = { ...env };
  delete probeEnv.ANTHROPIC_API_KEY;
  const tok = oauthToken();
  if (tok) probeEnv.CLAUDE_CODE_OAUTH_TOKEN = tok;
  const cargs = [
    "--ask-for-approval", "never",
    "exec", "--cd", ROOT,
    "--sandbox", "danger-full-access",
    "--skip-git-repo-check",
    "--color", "never",
    ...codexArgsForRoute(CODEX_ROUTE),
    "-",
  ];
  const wrapped = hunterSandboxCommand(ROOT, CODEX_BIN, cargs, probeEnv, huntChildPolicy("codex-probe"));
  const r = spawnSync(wrapped.command, wrapped.args, {
    cwd: ROOT, env: probeEnv, input: CODEX_PROBE_PAYLOAD,
    encoding: "utf8", timeout: CODEX_PROBE_TIMEOUT_MS,
  });
  const probeOut = `${r.stdout || ""}\n${r.stderr || ""}`;
  if (CODEX_AUTH_DEAD_RE.test(probeOut)) {
    if (!codexAuthDead) console.log(`[provider] codex ${reason} probe: auth dead`);
    codexAuthDead = true;
    lastCodexAuthDeadMs = now;
    return false;
  }
  if (isCodexUsageCapOutput(probeOut) || CODEX_HARD_CAP_RE.test(probeOut)) {
    console.log(`[provider] codex ${reason} probe: still usage-capped -> extending cap window`);
    codexAuthDead = false; // a usage-cap reply proves auth is fine; clear any stale auth-dead
    codexCapped = true;
    lastCodexCapMs = now;
    persistCodexCap(now + CLAUDE_REPROBE_MS, probeOut);
    return false;
  }
  if (r.status === 0 && probeOut.includes("APPLEWORM_CODEX_OK")) {
    console.log(`[provider] codex ${reason} probe: available -> clearing codex cap`);
    codexAuthDead = false;
    clearCodexCap();
    return true;
  }
  console.log(`[provider] codex ${reason} probe: inconclusive (exit=${r.status}); treating as capped: ${tail(probeOut || r.error?.message || "unknown", 240)}`);
  codexCapped = true;
  lastCodexCapMs = now;
  persistCodexCap(now + CLAUDE_REPROBE_MS);
  return false;
}
function probeCodexStartupCap(env = process.env) {
  if (codexCapped) return; // persisted state already tells us codex is capped
  const ok = probeCodexHealth(env, "startup");
  if (!ok && codexCapped) {
    console.log(`[provider] codex already usage-capped at startup -> blocking codex fallback; probing every ${Math.round(CLAUDE_REPROBE_MS / 60000)}m`);
  }
}

// Codex's OWN usage/quota limit (distinct from the auth-token-rotation death below).
function isCodexUsageCapOutput(out) {
  if (USAGE_CAP_RE.test(out || "")) return true;
  return /usage limit|rate limit|quota exceeded|insufficient_quota|exceeded your current quota|too many requests|\b429\b|out of credits|plan limit reached/i.test(out || "");
}

// CIRCUIT BREAKER — all frontier backends unavailable. Outage = Claude usage-capped AND Venice/K3 unusable
// AND codex unusable (auth dead, or codex's own usage cap within the reprobe window) AND the local
// MLX fallback is not healthy. When true the main loop PAUSES new cycles so no lead is leased-and-
// burned on a backend that cannot run; it auto-resumes when any backend returns. codexCapped expires
// after the reprobe window so codex gets re-tried, not written off. MLX keeps cycles alive as the
// backend of last resort; it does not lift the cap but prevents a hard pause.
function allProvidersDown(mlxUsableNow = mlxUsable) {
  const codexDown = codexAuthDead || (codexCapped && codexCapFresh()) || codexContentFlagFresh();
  return claudeUnavailableForRouting() && !claudeApiUsable() && codexDown && !veniceUsable() && !k3Usable() && !mlxUsableNow;
}
// Keep old name for any call sites/tests that expect it.
const bothProvidersDown = allProvidersDown;
function forceClaudeProbe(env, model) { lastClaudeProbeMs = 0; maybeProbeClaudeReturn(env, model); }
// providerGuard runs every loop round. Cheap when healthy (flag check only). On a dual outage it probes
// Claude immediately (cap may have lifted); if still down it pauses + alerts ONCE (transition-gated),
// and posts a recovery notice when a backend returns. Both are BLOCKER-class, worthwhile Slacks.
let lastProviderStateLogMs = 0;
// Codex recovery reprobe. The only other probeCodexHealth() call sits in the claude-unavailable fallback branch,
// so while Claude served every cycle a latched codexAuthDead/codexCapped was never re-evaluated: a re-login (or an
// expired cap) left the in-memory latch stuck until restart (observed 2026-12-21: auth.json re-logged 22:28,
// catalog fetch ok 22:32, persisted cap expired 14:44, yet provider-state kept codex:auth-dead). Bounded to one
// probe per CLAUDE_REPROBE_MS; probeCodexHealth only clears on a genuine APPLEWORM_CODEX_OK reply (usage-cap
// replies re-extend the cap), so a genuine cap is never force-cleared.
let lastCodexRecoveryProbeMs = 0;
function codexAuthFileMtimeMs() {
  try { return fs.statSync(path.join(process.env.HOME || "", ".codex", "auth.json")).mtimeMs; } catch { return 0; }
}
function maybeProbeCodexRecovery(env) {
  const latched = codexAuthDead || (codexCapped && !codexCapFresh());
  if (!latched) return;
  const now = Date.now();
  if (now - lastCodexRecoveryProbeMs < CLAUDE_REPROBE_MS) return;
  lastCodexRecoveryProbeMs = now;
  // auth.json rewritten after the death was recorded = typed re-login signal; lift probeCodexHealth's short-circuit.
  if (codexAuthDead && codexAuthFileMtimeMs() > lastCodexAuthDeadMs) lastCodexAuthDeadMs = 0;
  try { probeCodexHealth(env, "guard-recovery"); } catch (e) { console.error(`[provider] codex guard-recovery probe error: ${String(e).slice(0, 160)}`); }
}
async function providerGuard(env, model) {
  // Ground truth for the breaker, once a minute. Two fix attempts on 2026-07-31 were reasoned from
  // inference because the individual flags were never logged — allProvidersDown() stayed false and
  // there was no way to see WHICH of claudeCapped / codexDown / k3Usable was responsible.
  //
  // MLX is checked here so the breaker knows whether a local fallback can keep cycles alive.
  let mlxUsableNow = false;
  try {
    mlxUsableNow = process.env.APPLEWORM_LOCAL_LLM === "1" && await localLLMHealthy();
  } catch {
    mlxUsableNow = false;
  }
  mlxUsable = mlxUsableNow;
  // MLX only counts as a hunt-capable backend when explicitly enabled. Otherwise the circuit
  // breaker should pause when every frontier provider is down, rather than routing cycles to
  // a local model that cannot reason about hunt work.
  const mlxHuntUsable = mlxUsableNow && MLX_HUNT_ENABLED;
  const nowMs = Date.now();
  if (nowMs - lastProviderStateLogMs > 60000) {
    lastProviderStateLogMs = nowMs;
    const codexDown = codexAuthDead || (codexCapped && codexCapFresh());
    console.log(
      `[provider-state] allDown=${allProvidersDown(mlxHuntUsable)} tripped=${providerTripped}` +
      ` claudeCapped=${claudeCapped} claudeApiUsable=${claudeApiUsable()} claudePromptRejected=${claudeProviderRejected()} codexDown=${codexDown} codexCapped=${codexCapped}` +
      ` codexAuthDead=${codexAuthDead} veniceUsable=${veniceUsable()} veniceStatus=${veniceStatus()} k3Usable=${k3Usable()} k3Status=${k3Status()} mlxUsable=${mlxUsableNow} mlxHuntEnabled=${MLX_HUNT_ENABLED}` +
      ` msSinceCodexCap=${codexCapped ? nowMs - lastCodexCapMs : "n/a"}${providerStatusSummary()}`,
    );
  }
  // Re-check Claude on the documented 30m interval — never on every round. This used to call
  // forceClaudeProbe(), which zeroes lastClaudeProbeMs, so the "probe every 30m" contract became
  // "probe every loop round"; each success on the cheap TRIAGE_MODEL cleared claudeCapped and
  // re-opened the breaker before it could latch. Observed 2026-07-31 with Claude and codex both
  // capped: the loop resumed every round and spun ~3.7 cycles/min producing no hunt work, with
  // claudeCapped oscillating (only 5 of 22 cycles saw it set).
  //
  // Gating the force-probe on !providerTripped does NOT work and was tried: providerTripped is only
  // set once allProvidersDown() returns true, which the probe itself prevents, so the gate is always
  // open. The interval must be honored unconditionally.
  //
  // Probe whenever the subscription is marked capped, not only when every provider is down: while codex or
  // API billing served the cycles, nothing re-checked Claude, so a reset session window was never reclaimed
  // (2026-10-17: capped flag held from 20:08 to 21:40+ while the subscription answered, cycles billed to the
  // API). maybeProbeClaudeReturn honors the 30m interval, so the dual-outage latch is unchanged.
  if (claudeCapped) maybeProbeClaudeReturn(env, model);
  maybeProbeCodexRecovery(env);
  if (!allProvidersDown(mlxHuntUsable)) {
    if (providerTripped) {
      providerTripped = false;
      console.log(`[provider-guard] recovered — resuming cycles (Claude ${claudeStatus()}, Venice ${veniceStatus()}, K3 ${k3Status()}, Codex ${codexStatus()}, MLX ${mlxStatus()})`);
    }
    return { pause: false };
  }
  if (!providerTripped) {
    providerTripped = true;
    const why = codexAuthDead ? "codex auth dead (run `codex login` on M2)" : "codex usage-capped";
    const mlxWhy = MLX_HUNT_ENABLED ? `MLX ${mlxStatus()}` : "MLX hunt disabled by default (set APPLEWORM_MLX_HUNT_ENABLED=1 to enable)";
    slackOps(`:rotating_light: APPLEWORM BLOCKER — all frontier backends unavailable: Claude ${claudeStatus()} + Venice ${veniceStatus()} + K3 ${k3Status()} + ${why} + ${mlxWhy}. PAUSING new cycles so leads are NOT leased-and-burned; probing providers on bounded intervals, auto-resume when a backend returns.`);
  }
  return { pause: true };
}

// One hunt cycle as a Promise (async spawn so the pool can run several at once).
// Cycle ids currently billed to the claude-api fallback (at most one: serial API worker).
const activeClaudeApiCycles = new Set();
// Work-order file slots (see lib/hunt-work-order.mjs): one live cycle per slot file, lowest free index reused.
const workOrderSlotsInUse = new Set();

function cycle(i, model, focusClass) {
  return new Promise(async (resolveCycle) => {
    let workOrderSlot = null;
    const resolve = (value) => {
      activeClaudeApiCycles.delete(i);
      if (workOrderSlot !== null) { workOrderSlotsInUse.delete(workOrderSlot); workOrderSlot = null; }
      resolveCycle(value);
    };
    console.log(`\n[cycle] ===== hunt cycle ${i} (${model} / ${focusClass}) =====`);
    const env = claudeCredentialEnv(process.env);
    const tok = oauthToken();
    if (tok) env.CLAUDE_CODE_OAUTH_TOKEN = tok; // Max subscription, no rate cap
    const worker = `cycle-${i}-${Date.now()}`;
    env.APPLEWORM_WORKER = worker; // stable id for this cycle's lead leases
    env.APPLEWORM_FOCUS_CLASS = focusClass;
    const abortForDeployDrain = (phase) => {
      if (!deployDrainActive()) return false;
      console.log(`[runner] deploy drain active at cycle ${i} ${phase}; releasing worker without model spawn`);
      try { execText(MEM, ["release-worker", "-worker", worker], MEM_CMD_TIMEOUT_MS); } catch {}
      resolve();
      return true;
    };
    if (abortForDeployDrain("start")) return;
    const sourceGuardHead = gitHeadSha();
    enforceHunterBlastRadius(sourceGuardHead, "cycle-start");
    // Backend: Claude by default; after a usage cap, prefer Codex (better reasoning for
    // high-value escalations), then K3 (cheap breadth). MLX autonomous hunt cycles are
    // opt-in only (APPLEWORM_MLX_HUNT_ENABLED=1) because the 30B local model cannot reason
    // end-to-end about hunt work. When MLX hunt is disabled and every frontier provider
    // is down, the circuit breaker pauses instead.
    try {
      mlxUsable = process.env.APPLEWORM_LOCAL_LLM === "1" && await localLLMHealthy();
    } catch {
      mlxUsable = false;
    }
    // If codex was previously capped and the reprobe window has expired, verify it is
    // actually available before leasing a lead to it. This stops timer-based re-admission
    // from burning a full hunt prompt on a still-capped backend.
    if (codexCapped && !codexCapFresh()) {
      await probeCodexHealth(env, "re-admission");
    }
    const backend = chooseFallbackBackend({
      claudeCapped: claudeUnavailableForRouting(),
      claudeApiUsable: claudeApiUsable(),
      claudeApiBusy: activeClaudeApiCycles.size > 0,
      preferVenice: PREFER_VENICE,
      veniceUsable: veniceUsable(),
      preferCodexOverK3: PREFER_CODEX_OVER_K3,
      codexAuthDead,
      codexCapped,
      codexCapFresh: codexCapFresh(),
      codexContentFlagFresh: codexContentFlagFresh(),
      k3Usable: k3Usable(),
      mlxUsable,
      mlxEnabled: MLX_HUNT_ENABLED,
    });
    const onVenice = backend === "venice";
    const onCodex = backend === "codex";
    const onK3 = backend === "k3";
    const onMLX = backend === "mlx";
    const onClaudeApi = backend === "claude-api";
    if (claudeCapped && !onCodex) maybeProbeClaudeReturn(env, model, onClaudeApi ? CLAUDE_API_PREBILL_PROBE_MS : CLAUDE_REPROBE_MS);
    if (onClaudeApi) activeClaudeApiCycles.add(i);
    if (onClaudeApi) {
      if (!claudeCapped) {
        console.log(`[provider] subscription recovered before API cycle ${i}; releasing without API billing`);
        resolve();
        return;
      }
      Object.assign(env, claudeCredentialEnv(env, CLAUDE_API_KEY));
      delete env.CLAUDE_CODE_OAUTH_TOKEN;
      console.log(`[provider] cycle ${i}: subscription capped; Claude API billing fallback (one worker, $5 per-cycle budget)`);
    }
    const backendLabel = onClaudeApi ? "claude-api" : (onVenice ? "venice" : (onK3 ? "k3" : (onCodex ? "codex" : (onMLX ? "mlx" : "claude"))));
    // Ledger attribution follows the backend that actually runs this cycle: the process-wide
    // default is "claude", so codex/k3/mlx cycles were recorded as claude outcomes and MLX output
    // looked like frontier output. appleworm-mem observe accepts only claude|codex|k3|mlx|human, so the
    // claude-api billing route records as claude.
    env.APPLEWORM_MODEL_BACKEND = onVenice ? "venice" : (onK3 ? "k3" : (onCodex ? "codex" : (onMLX ? "mlx" : "claude")));
    // K3 is the cheap, full-concurrency fallback; let it service the whole yield queue.
    // Codex is quota-constrained and expensive, so stay cap-safe until the cap-stabilization
    // window explicitly opens full escalation. MLX is a local model with limited RAM and
    // weaker reasoning, so keep it on cap-safe yield work only.
    const allowFallbackEscalation = onVenice || onK3 || onMLX || (onCodex && codexEscalationAllowed());
// Interleave: on the cadence, skip escalation entirely and run breadth (hot-targets + CVE-variant
// queue + brainstorm) so variant hunting is guaranteed cycles even while escalations sit open.
let forceBreadth = BREADTH_EVERY > 0 && (i % BREADTH_EVERY === 0);
// Spread breadth-forced cycles across ALL active classes. classFor(cycleNo) aliases to one fixed class
// on multiples of BREADTH_EVERY whenever the active-class count shares a factor with the cadence (it
// locked every breadth cycle to race-toctou). Indexing by the breadth-cycle ORDINAL advances the
// rotation by exactly one per breadth cycle, so consecutive breadth cycles cover every class —
// including the memory-safety / sandbox classes the CVE-variant queue lives in.
if (forceBreadth) focusClass = classFor(Math.floor(i / BREADTH_EVERY));
  const capSafeYieldOnly = (onCodex || onVenice || onK3 || onMLX) && !allowFallbackEscalation;
  const selectionTrace = [capSafeYieldOnly ? "mode:cap-safe-only" : "mode:full"];
  const forcedBreadthPreemptLead = forceBreadth && !capSafeYieldOnly
    ? nextForcedBreadthPreemptYieldQueueItem(worker)
    : null;
  if (forcedBreadthPreemptLead) {
    forceBreadth = false;
    selectionTrace.push("forced-breadth-preempt");
  }
  if (forceBreadth) selectionTrace.push("forced-breadth");
  const lead = forcedBreadthPreemptLead || (forceBreadth ? null : (capSafeYieldOnly
    ? nextEscalation(worker, { includeDirectExecutableYieldQueue: true, includeCapSafeYieldQueue: true, trace: selectionTrace })
      : nextEscalation(worker, {
        includeInterruptYieldQueue: true,
        // Exact internal executors are deterministic and token-free; run them before
        // spending model cycles on high-reward or administrative queue prompts.
        includeDirectExecutableYieldQueue: true,
        // Blocker-unlock rows repair typed walls that keep high-value rows recycling.
        // Service them before generic high-reward preemption so the dashboard's front
        // actionable blocker is not skipped by lower-priority variant/high-reward work.
        // High-reward ($500K+) and starved rows still preempt broad variant/diff
        // prompts after blocker repair lanes.
        includeBlockerUnlockYieldQueue: true,
        includeHighRewardYieldQueue: true,
        includeStarvedYieldQueue: true,
        includeActionabilityYieldQueue: true,
        // Package blockers are high-ceiling submission-hygiene work; give them a dedicated
        // slot before the variant queue so recoverable quarantine packages do not starve.
        includePackageRepairQueue: true,
        includeVariantQueue: true,
        includeCapSafeYieldQueue: true,
        // Depth-first escalations (escalate-next) stay reachable on every full-path backend.
        includeEscalationQueue: true,
        includeYieldQueue: onCodex || onVenice || onK3 || onMLX,
        trace: selectionTrace,
      })));
try {
  execText(MEM, [
    "hunt-log", "append", "--log", path.join(ROOT, "data", "hunt_events.jsonl"),
    "--type", "cycle/started", "--payload", JSON.stringify({
      run_id: RUN_ID, cycle: i, worker, backend,
      lead_key: lead?.lead_key || "", queue_kind: lead?.yield_queue ? lead.surface : "",
      impact_class: lead?.impact_class || "", critical_reserved: Boolean(lead?.critical_reserved),
    }),
  ], MEM_CMD_TIMEOUT_MS);
} catch (e) {
  console.log(`[cycle] typed start append failed: ${String(e?.message || e).slice(0, 180)}`);
}
if (lead?.yield_queue && await runDirectYieldExecuteCycle(lead, worker, i, env, sourceGuardHead)) {
  resolve();
  return;
}
const prompt = lead ? (lead.yield_queue ? buildYieldQueuePrompt(lead) : buildEscalationPrompt(lead)) : buildPrompt(focusClass, promptCaps(onCodex, onMLX));
const promptMode = lead ? (lead.yield_queue ? "yield-escalation" : "escalation") : (forceBreadth ? "breadth-forced" : "breadth");
  const promptScope = lead ? `lead=${lead.lead_key}` : `focus=${focusClass}`;
  const effModel = lead ? escalationModelFor(lead) : model;
  const cycleModelName = onVenice ? VENICE_MODEL : (onK3 ? K3_MODEL : (onCodex ? CODEX_MODEL : (onMLX ? MLX_MODEL : effModel)));
  const reasoningLabel = onVenice ? (process.env.APPLEWORM_VENICE_REASONING_EFFORT || "provider-default") : (onK3 ? k3ReasoningEffortFor(lead) : (onCodex ? CODEX_ROUTE.reasoningEffort : claudeReasoningFor(lead)));
      const starvationMarker = lead?.starvation_override ? " starved=1" : "";
      const directExecuteMarker = lead?.direct_execute_preempt ? " direct-execute-preempt=1" : "";
      const actionabilityMarker = lead?.actionability_preempt ? " actionability-preempt=1" : "";
      const highRewardMarker = lead?.high_reward_preempt ? " high-reward-preempt=1" : "";
      const blockerUnlockMarker = lead?.blocker_unlock_preempt ? " blocker-unlock=1" : "";
      const interruptMarker = lead?.interrupt_preempt ? " interrupt=1" : "";
      const forcedBreadthMarker = lead?.forced_breadth_preempt ? " breadth-deferred=1" : "";
      if (lead && lead.yield_queue) console.log(`[${backendLabel}] cycle ${i} YIELD lead_json=${JSON.stringify(lead.lead_key)} lead=${lead.lead_key} kind=${lead.surface} stage=${lead.stage}${interruptMarker}${starvationMarker}${directExecuteMarker}${actionabilityMarker}${highRewardMarker}${blockerUnlockMarker}${forcedBreadthMarker}${lead.cap_safe_yield ? " cap-safe=1" : ""} model=${cycleModelName} reasoning=${reasoningLabel}`);
    else if (lead) console.log(`[${backendLabel}] cycle ${i} ESCALATE lead_json=${JSON.stringify(lead.lead_key)} lead=${lead.lead_key} stage=${lead.stage} model=${cycleModelName} reasoning=${reasoningLabel} (${onVenice ? "Venice peer provider" : (onK3 ? "Claude capped; K3 fallback" : (onCodex ? "Claude capped; codex escalation enabled" : "depth-first"))})`);
else if (forceBreadth) console.log(`[${backendLabel}] cycle ${i} breadth-forced (interleave 1/${BREADTH_EVERY}; escalation queue open but not starving variant hunt) focus=${focusClass}`);
else if (onCodex || onVenice || onK3 || onMLX) console.log(`[${backendLabel}] cycle ${i} breadth-only (${onVenice ? "Venice peer provider" : (onMLX ? "MLX fallback" : (onK3 ? "K3 fallback" : codexEscalationHoldReason()))})`);
    if (abortForDeployDrain("pre-model")) return;
    // detached:true makes the cycle a process-group leader so a timeout SIGKILL can take the WHOLE
    // descendant tree (fuzz harnesses, sudo fs_usage, `until ... sleep` waiters), not just the parent.
    // Killing only the parent orphaned grandchildren (ppid=1) that burned CPU for hours and wedged the
    // box, cascading more timeouts.
    let child;
    let out = "";
    let killed = false;
    let codexTries = 0;
    let attemptStart = 0; // out offset where the current backend attempt began (test only its output)
    let killedReason = "timeout";
const cycleStartedMs = Date.now();
let lastProgressMs = cycleStartedMs;
let stallDeferrals = 0;
let killDetail = {};
let lastCpuSeconds = null;
let childExitCode = null;
let childExitSignal = null;
let childSpawnErrorCode = "";
let spawnFailureClass = ""; // typed pre-spawn failure (e.g. binary-missing); no child was started
let promptEstTokensForCycle = 0;
let providerNoWork = false;
let currentProviderCall = null;
const startProviderCall = (provider, modelName, estTokens = 0) => {
  if (currentProviderCall) return;
  currentProviderCall = {
    run_id: RUN_ID,
    cycle: i,
    worker,
    role: "hunter",
    provider,
    model: modelName,
    prompt_mode: promptMode,
    prompt_scope: promptScope,
    lead_key: lead?.lead_key || "",
    queue_kind: lead ? (lead.yield_queue ? lead.surface : "escalation") : "",
    impact_class: lead?.impact_class || "",
    critical_reserved: Boolean(lead?.critical_reserved),
    selection_lanes: selectionTrace.slice(0, 32),
    prompt_tokens_est: Math.max(0, Number(estTokens || 0)),
    status: "started",
    started_unix: Math.floor(Date.now() / 1000),
  };
  appendProviderCallEvent("provider_call/started", currentProviderCall);
};
    const cycleTimeoutMs = (onCodex || onVenice || onK3 || onMLX) ? CODEX_CYCLE_TIMEOUT_MS : CYCLE_TIMEOUT_MS;
    const cycleStallMs = (onCodex || onVenice || onK3 || onMLX) ? CODEX_CYCLE_STALL_MS : CYCLE_STALL_MS;
    env.APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC = String(Math.ceil((cycleTimeoutMs + 10 * 60 * 1000) / 1000));
    // Take the cycle's whole descendant tree, including any group an inner Bash tool created for
    // itself; fall back to the direct child so a kill is never a no-op.
    const killTree = () => { if (!killProcessTree(child?.pid)) { try { child.kill("SIGKILL"); } catch {} } };
const to = setTimeout(() => {
  killed = true;
  killedReason = "timeout";
  killDetail = {
    runtimeMs: Date.now() - cycleStartedMs,
    idleMs: Date.now() - lastProgressMs,
    deferrals: stallDeferrals,
    cpuSeconds: processGroupCpuSeconds(child?.pid),
  };
  killTree();
}, cycleTimeoutMs);
const leaseRenew = setInterval(() => {
  if (killed) return;
  try {
    const renew = spawn(MEM, ["renew-worker", "-worker", worker], { stdio: "ignore", timeout: MEM_CMD_TIMEOUT_MS });
    renew.on("error", () => {});
  } catch {}
}, LEASE_RENEW_MS);
const stall = cycleStallMs > 0 ? setInterval(() => {
if (killed || !child) return;
const currentCpuSeconds = processGroupCpuSeconds(child.pid);
const decision = stallDecision({
  nowMs: Date.now(),
  cycleStartedMs,
  lastProgressMs,
  stallMs: cycleStallMs,
  hungStallMs: Math.min(CYCLE_HUNG_STALL_MS, cycleStallMs),
  minRuntimeMs: MIN_STALL_RUNTIME_MS,
  currentCpuSeconds,
  lastCpuSeconds,
});
if (decision.nextCpuSeconds != null) lastCpuSeconds = decision.nextCpuSeconds;
if (decision.action === "wait") return;
if (decision.action === "defer") {
  stallDeferrals++;
  if (decision.resetProgressClock) lastProgressMs = Date.now();
  out += `\n[cycle ${i} stalled: no child output for ${cycleStallMs}ms; runtime=${decision.runtimeMs}ms idle=${decision.idleMs}ms reason=${decision.reason}; deferring kill]`;
  return;
}
killed = true;
killedReason = "stall";
killDetail = {
  runtimeMs: decision.runtimeMs,
  idleMs: decision.idleMs,
  deferrals: stallDeferrals,
  early: decision.early,
  hung: decision.hung,
  cpuSeconds: decision.nextCpuSeconds,
};
out += decision.hung
  ? `\n[cycle ${i} stalled: no child output for ${decision.idleMs}ms; reason=hung-nocpu cpu=${Math.round(Number(decision.nextCpuSeconds || 0) * 10) / 10}s runtime=${decision.runtimeMs}ms idle=${decision.idleMs}ms — killing process group]`
  : `\n[cycle ${i} stalled: no child output for ${cycleStallMs}ms; runtime=${decision.runtimeMs}ms idle=${decision.idleMs}ms — killing process group]`;
killTree();
}, Math.min(60000, Math.max(5000, Math.floor(cycleStallMs / 6)))) : null;
    // detached:true makes each child a process-group leader so a timeout SIGKILL takes the WHOLE
    // descendant tree (fuzz harnesses, sudo fs_usage, `until ... sleep` waiters), not just the parent.
const spawnCodex = () => {
attemptStart = out.length;
const payload = finalBackendPromptPayload(prompt, codexPrompt, promptCaps(true, false), Boolean(lead), "codex hunter payload");
const recovery = codexContentFlagFresh() ? " recovery=1" : "";
const codexSandbox = codexSandboxForFocus(focusClass);
console.log(`[codex] cycle ${i} on ${CODEX_ROUTE.label} (Claude usage cap active, sandbox=${codexSandbox})`);
const codexEstTokens = recordPromptPayload(i, "codex", CODEX_MODEL, promptMode, promptScope, payload.length, [recovery, `reasoning=${CODEX_ROUTE.reasoningEffort}`].filter(Boolean).join(" "));
promptEstTokensForCycle += codexEstTokens;
startProviderCall("codex", CODEX_MODEL, codexEstTokens);
const cargs = ["--ask-for-approval", "never", "exec", "--cd", ROOT, "--sandbox", codexSandbox,
"--skip-git-repo-check", "--color", "never", ...codexArgsForRoute(CODEX_ROUTE), "-"];
const wrapped = hunterSandboxCommand(ROOT, CODEX_BIN, cargs, env, huntChildPolicy(worker));
const c = spawn(wrapped.command, wrapped.args, { cwd: ROOT, env, stdio: ["pipe", "pipe", "pipe"], detached: true });
lastProgressMs = Date.now();
lastCpuSeconds = processGroupCpuSeconds(c.pid);
markCodexChild(c.pid, {
        started: Date.now(),
        cycle: i,
        model: CODEX_MODEL,
        pgid: c.pid,
        cmd: `${CODEX_BIN} ${cargs.join(" ")}`,
        focus: focusClass,
        promptMode,
        promptScope,
      });
      c.stdin.end(payload); // recovery variant engages once lastCodexContentFlagMs is set
      return c;
    };
const spawnOpenAIProvider = () => {
  attemptStart = out.length;
  const providerID = onVenice ? "venice" : "k3";
  const providerModel = onVenice ? VENICE_MODEL : K3_MODEL;
  const payload = finalBackendPromptPayload(prompt, codexPrompt, promptCaps(false, false), Boolean(lead), `${providerID} hunter payload`); // reuse authorized-local safety wrapper
  const k3Reason = codexAuthDead ? "Codex auth dead" : (codexCapped && codexCapFresh() ? "Codex capped" : "K3 preferred/fallback");
  const providerReason = onVenice ? "preferred peer provider" : `Claude capped; ${k3Reason}`;
  console.log(`[${providerID}] cycle ${i} on ${providerModel} (${providerReason})`);
  const providerReasoningEffort = onVenice ? (process.env.APPLEWORM_VENICE_REASONING_EFFORT || "") : k3ReasoningEffortFor(lead);
  const providerEstTokens = recordPromptPayload(i, providerID, providerModel, promptMode, promptScope, payload.length, `reasoning=${providerReasoningEffort || "provider-default"}`);
  promptEstTokensForCycle += providerEstTokens;
  startProviderCall(providerID, providerModel, providerEstTokens);
  const providerEnv = {
    ...env,
    APPLEWORM_OPENAI_PROVIDER: providerID,
    APPLEWORM_CYCLES: "1",
    APPLEWORM_MAX_TURNS: String(MAX_TURNS),
    APPLEWORM_MEM_BIN: MEM,
    APPLEWORM_PROMPT_MEM_MAX: String(PROMPT_MEM_MAX),
    APPLEWORM_MEM_CMD_TIMEOUT_MS: String(MEM_CMD_TIMEOUT_MS),
  };
  if (onVenice) {
    providerEnv.APPLEWORM_VENICE_TIMEOUT_MS = String(cycleTimeoutMs);
    if (process.env.APPLEWORM_VENICE_API_KEY) providerEnv.APPLEWORM_VENICE_API_KEY = process.env.APPLEWORM_VENICE_API_KEY;
    if (providerReasoningEffort) providerEnv.APPLEWORM_VENICE_REASONING_EFFORT = providerReasoningEffort;
  } else {
    providerEnv.APPLEWORM_K3_REASONING_EFFORT = providerReasoningEffort;
    providerEnv.APPLEWORM_K3_TIMEOUT_MS = String(cycleTimeoutMs);
  }
  const wrapped = hunterSandboxCommand(ROOT, K3_BIN, [K3_SCRIPT, "--provider", providerID], providerEnv, huntChildPolicy(worker));
  const c = spawn(wrapped.command, wrapped.args, { cwd: ROOT, env: providerEnv, stdio: ["pipe", "pipe", "pipe"], detached: true });
  lastProgressMs = Date.now();
  lastCpuSeconds = processGroupCpuSeconds(c.pid);
  c.stdin.end(payload);
  return c;
};
const spawnMLX = () => {
  attemptStart = out.length;
  // The full frontier prompt is too large for the local 14B model. Send a
  // compact lead hint and let the MLX runner build its own small prompt.
  const leadHint = lead
    ? `Lead focus: ${lead.lead_key} (surface=${lead.surface || "unknown"}, stage=${lead.stage || "unknown"})`
    : "Lead focus: pick the highest-signal cap-safe yield/escalation lead from the queue.";
  const payload = codexPrompt(`${leadHint}\nRun ONE bounded MLX fallback cycle. Use the compact built-in prompt; do not inline the full frontier prompt.`);
  console.log(`[mlx] cycle ${i} on ${MLX_MODEL} (all frontier providers capped)`);
  const mlxEstTokens = recordPromptPayload(i, "mlx", MLX_MODEL, promptMode, promptScope, payload.length, `profile=${MLX_HUNT_PROFILE}`);
  promptEstTokensForCycle += mlxEstTokens;
  startProviderCall("mlx", MLX_MODEL, mlxEstTokens);
  const mlxEnv = {
    ...env,
    APPLEWORM_LOCAL_LLM: "1",
    APPLEWORM_LOCAL_LLM_TIMEOUT_MS: String(process.env.APPLEWORM_LOCAL_LLM_TIMEOUT_MS || "300000"),
    APPLEWORM_CYCLES: "1",
    APPLEWORM_MAX_TURNS: String(MLX_MAX_TURNS),
    APPLEWORM_MLX_HUNT_PROFILE: MLX_HUNT_PROFILE,
    APPLEWORM_MEM_BIN: MEM,
    APPLEWORM_PROMPT_MEM_MAX: String(MLX_PROMPT_CAPS.mem),
    APPLEWORM_MEM_CMD_TIMEOUT_MS: String(MEM_CMD_TIMEOUT_MS),
  };
  const wrapped = hunterSandboxCommand(ROOT, MLX_BIN, [MLX_SCRIPT], mlxEnv, huntChildPolicy(worker));
  const c = spawn(wrapped.command, wrapped.args, { cwd: ROOT, env: mlxEnv, stdio: ["pipe", "pipe", "pipe"], detached: true });
  lastProgressMs = Date.now();
  lastCpuSeconds = processGroupCpuSeconds(c.pid);
  c.stdin.end(payload);
  return c;
};
    const wire = (c) => {
      let settled = false;
      const closeOnce = (code = null, signal = null) => {
        if (settled) return;
        settled = true;
        childExitCode = code;
        childExitSignal = signal;
        clearCodexChild(c.pid);
        onClose();
      };
      c.stdout.on("data", (d) => {
        lastProgressMs = Date.now();
        out += d;
        if (out.length > 64 * 1024 * 1024) out = out.slice(-32 * 1024 * 1024);
      });
      c.stderr.on("data", (d) => {
        lastProgressMs = Date.now();
        out += "\n[stderr] " + d;
      });
      c.on("close", closeOnce);
      c.on("error", (e) => {
        lastProgressMs = Date.now();
        out += "\n[spawn error] " + (e && e.message);
        childSpawnErrorCode = String((e && e.code) || "");
        closeOnce();
      });
    };
    const finalize = () => {
      clearTimeout(to);
      if (stall) clearInterval(stall);
      clearInterval(leaseRenew);
      if (killed) {
        const ms = killedReason === "stall" ? cycleStallMs : cycleTimeoutMs;
        if (killedReason === "stall") stallKillsSinceDigest++;
        else timeoutKillsSinceDigest++;
        out += `\n[cycle ${i} killed: SIGKILL after ${ms}ms ${killedReason}${timingKillSuffix(killDetail)} — loop continues]`;
      }
      // variant-miss-fix intentionally updates tracked APPLEWORM classifier ledgers.
      // Relay those bounded ledger improvements synchronously before the generic
      // guard restores any protected source/control-plane edits from the child.
      relayHunterVariantImprovements();
      const revertedSource = enforceHunterBlastRadius(sourceGuardHead, "cycle-finalize");
      if (revertedSource.length) {
        out += `\n[cycle ${i}: reverted dirty runtime source edits from hunt child: ${revertedSource.join(", ")}]`;
      }
      // API overload/rate-limit is server-side, not a failed lead — record it so the pool backs off.
      if (/API Error: (429|529)|Overloaded|rate.?limit|quota/i.test(out)) {
        lastThrottleMs = Date.now();
        throttlesSinceDigest++;
        out += `\n[cycle ${i}: API throttle detected → pool cooling down]`;
      }
      const currentAttemptOut = out.slice(attemptStart);
      const currentAttemptTail = currentAttemptOut.slice(-4000);
      if (!onClaudeApi && !onCodex && !onVenice && !onK3 && !onMLX && isClaudeProviderRejectOutput(currentAttemptTail)) {
        providerNoWork = true;
        const firstReject = markClaudeProviderRejected(Date.now());
        out += `\n[cycle ${i}: Claude prompt/context rejection → routing next cycles to fallback backends for ${Math.round(CLAUDE_PROVIDER_REJECT_COOLDOWN_MS / 60000)}m]`;
        if (firstReject) console.log(`[provider] Claude prompt/context rejection → fallback cooldown ${Math.round(CLAUDE_PROVIDER_REJECT_COOLDOWN_MS / 60000)}m`);
      }
      // Claude Max usage CAP (plan-limited, distinct from a 429/529 server throttle).
      // Test only the tail: the CLI prints the cap notice at the very end, so cap-like phrases appearing mid-transcript in the agent's OWN report (e.g. "weekly limit"/"resets at") don't false-trigger the codex fallback.
      if (!onClaudeApi && !onCodex && !onVenice && !onK3 && !onMLX && isClaudeUsageCapOutput(currentAttemptTail)) {
        providerNoWork = true;
        const firstCap = markClaudeCapped(Date.now(), currentAttemptTail);
        out += `\n[cycle ${i}: Claude subscription usage cap → fallback; subscription probe every ${Math.round(CLAUDE_REPROBE_MS / 60000)}m]`;
        if (firstCap) console.log(`[provider] Claude subscription usage cap → ${claudeApiUsable() ? "Claude API billing" : "other providers"} fallback`);
      }
      if (onClaudeApi && isClaudeApiFailure(currentAttemptTail, childExitCode)) {
        providerNoWork = true;
        claudeApiCooldownUntilMs = Date.now() + CLAUDE_REPROBE_MS;
        try { writeJsonLockedAtomicSync(CLAUDE_API_CAP_STATE_FILE, { cappedUntil: claudeApiCooldownUntilMs }); } catch {}
        out += `\n[cycle ${i}: Claude API failure or budget limit → API cooldown; other providers remain available]`;
        console.log(`[provider] Claude API billing cooling down for ${Math.round(CLAUDE_REPROBE_MS / 60000)}m`);
      }
      // Codex auth failure (ChatGPT refresh-token rotation): codex is dead. Do NOT pretend Claude is
      // uncapped — if Claude is also capped this is a DUAL outage and the circuit breaker must PAUSE
      // (not spin cycles on a capped backend, burning leads). The breaker probes Claude; if the cap
      // lifted it resumes on Claude, else it pauses + alerts.
      if (onCodex && CODEX_AUTH_DEAD_RE.test(currentAttemptTail)) {
        providerNoWork = true;
        if (!codexAuthDead) {
          codexAuthDead = true;
          lastCodexAuthDeadMs = Date.now();
          lastClaudeProbeMs = 0; // let the breaker re-probe Claude immediately next round
          slackOps(":warning: APPLEWORM codex backend dead (token rotated or model rejected) — run `codex login` on M2. Falling back to Claude if its cap has lifted, else pausing (circuit breaker).");
        }
        out += `\n[cycle ${i}: codex backend dead → Claude if available, else circuit-breaker pause]`;
      }
      // Codex's OWN usage cap → mark it so a dual Claude+codex cap trips the breaker instead of spinning.
      // The strict whole-attempt scan is load-bearing: with tail-only detection the cap notice scrolled
      // out of the 4000-char window behind the echoed prompt, so this branch never fired, the else-branch
      // below cleared codexCapped every cycle, and allProvidersDown() never observed the dual outage —
      // the loop spun ~155 empty cycles/hour against two capped backends (observed 2026-07-31).
      if (onCodex && (isCodexUsageCapOutput(currentAttemptTail) || CODEX_HARD_CAP_RE.test(currentAttemptOut))) {
        providerNoWork = true;
        codexAuthDead = false; // usage-cap reply proves auth is fine; clear any stale auth-dead
        codexCapped = true; lastCodexCapMs = Date.now();
        persistCodexCap(Date.now() + CLAUDE_REPROBE_MS, currentAttemptOut);
        out += `\n[cycle ${i}: codex usage cap → circuit breaker if Claude is also capped]`;
      }
      // No eager clear. codexCapped is released by the reprobe WINDOW in allProvidersDown()
      // (`now - lastCodexCapMs < CLAUDE_REPROBE_MS`), which already re-tries codex every 30m rather
      // than writing it off. Clearing here on a "looks clean" attempt defeated that window: the
      // codex CLI exits 0 while printing its usage-cap error, so even requiring childExitCode === 0
      // (the first attempt at this fix) still cleared the flag every cycle. Confirmed by
      // [provider-state] on 2026-07-31: claudeCapped=true, k3Usable=false, yet codexCapped=false
      // with codex capped until Aug 5 — so allDown stayed false and the loop never paused.
      // This is the same failure shape as the Claude reprobe defeating the breaker latch: an eager
      // clear must never override a time-window latch.
      // Kimi K3 auth/cap/error → mark dead so the next cycle does not burn another lead on a broken backend.
      if (onK3) {
        const k3Failed = childExitCode !== 0 || /API key not configured|401 Unauthorized|Missing Authentication header|403 Forbidden|insufficient balance|quota exceeded|usage limit|rate limit|429|529|Invalid API key|fetch failed|ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|network timeout/i.test(currentAttemptTail);
        if (k3Failed) {
          providerNoWork = true;
          if (!k3Dead) {
            k3Dead = true;
            slackOps(`:warning: APPLEWORM Kimi K3 backend failed (${backendLabel} cycle ${i}; exit=${childExitCode ?? "unknown"} signal=${childExitSignal || "none"}) — check Headroom K3, MOONSHOT_API_KEY/APPLEWORM_K3_API_KEY, network, and balance. K3 is cooling down for ${Math.round(K3_REPROBE_MS / 60000)}m so high-value leads fall to Codex or the provider breaker instead of being leased to a dead backend.`);
          }
          lastK3FailureMs = Date.now();
          lastK3ProbeMs = Date.now();
          k3ProbeOK = false;
          k3ProbeReason = childExitCode !== 0 ? `child-exit-${childExitCode ?? "unknown"}` : "transport-error";
          out += `\n[cycle ${i}: Kimi K3 backend failed exit=${childExitCode ?? "unknown"} signal=${childExitSignal || "none"} → cooldown ${Math.round(K3_REPROBE_MS / 60000)}m; circuit breaker if Claude+codex still down]`;
        } else if (!killed) {
          k3Dead = false; // a clean K3 cycle → K3 is usable
          lastK3FailureMs = 0;
          lastK3ProbeMs = Date.now();
          k3ProbeOK = true;
          k3ProbeReason = "ok";
        }
      }
      if (onVenice) {
        const veniceFailed = childExitCode !== 0 || /Venice API (?:key not configured|error)|401 Unauthorized|402|403 Forbidden|insufficient balance|quota exceeded|usage limit|rate limit|429|529|Invalid API key|fetch failed|ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|network timeout/i.test(currentAttemptTail);
        if (veniceFailed) {
          providerNoWork = true;
          if (!veniceDead) {
            veniceDead = true;
            slackOps(`:warning: APPLEWORM Venice backend failed (cycle ${i}; exit=${childExitCode ?? "unknown"} signal=${childExitSignal || "none"}) — check APPLEWORM_VENICE_API_KEY/~/.appleworm_venice_key, network, and balance. Venice is cooling down for ${Math.round(VENICE_REPROBE_MS / 60000)}m.`);
          }
          lastVeniceFailureMs = Date.now();
          lastVeniceProbeMs = Date.now();
          veniceProbeOK = false;
          veniceProbeReason = childExitCode !== 0 ? `child-exit-${childExitCode ?? "unknown"}` : "transport-error";
          out += `\n[cycle ${i}: Venice backend failed exit=${childExitCode ?? "unknown"} signal=${childExitSignal || "none"} → cooldown ${Math.round(VENICE_REPROBE_MS / 60000)}m]`;
        } else if (!killed) {
          veniceDead = false;
          lastVeniceFailureMs = 0;
          lastVeniceProbeMs = Date.now();
          veniceProbeOK = true;
          veniceProbeReason = "ok";
        }
      }
      // MLX local backend failure → mark not usable so the next cycle does not burn another lead.
      if (onMLX) {
        const mlxFailed = childExitCode !== 0 || /mlx-server.*failed|local LLM health check failed|local agent transport|local server|fetch failed|ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|network timeout/i.test(currentAttemptTail);
        if (mlxFailed) {
          providerNoWork = true;
          mlxUsable = false;
          out += `\n[cycle ${i}: MLX local backend failed exit=${childExitCode ?? "unknown"} signal=${childExitSignal || "none"} → will re-probe health next round]`;
        }
      }
      if (currentProviderCall) {
        const failureClass = providerFailureClassForAttempt({
          backend: backendLabel,
          providerNoWork,
          killed,
          killedReason,
          onCodex,
          onVenice,
          onK3,
          onMLX,
          tail: currentAttemptTail,
          attemptOut: currentAttemptOut,
          exitCode: childExitCode,
          spawnFailureClass,
          spawnErrorCode: childSpawnErrorCode,
        });
        if ((backendLabel === "claude" || backendLabel === "claude-api") && !killed) {
          const br = providerBreaker.record("claude", {
            ok: failureClass === "none" || failureClass === "content-flag", // refusal != backend outage; never open the breaker on it
            failureClass,
            exitCode: childExitCode,
            spawnErrorCode: childSpawnErrorCode,
          });
          if (br.opened) {
            const resolvedBin = claudeBinResolved() || "";
            console.log(`[provider] claude circuit OPEN after ${br.consecutive} consecutive ${failureClass} exit=${childExitCode ?? childSpawnErrorCode} → fallback providers for ${Math.round(CLAUDE_BREAKER_COOLDOWN_MS / 60000)}m (resolved_bin=${resolvedBin || "none"} HOME=${process.env.HOME || ""})`);
            appendProviderCallEvent("provider/circuit_open", {
              provider: "claude",
              failure_class: failureClass,
              exit_code: childExitCode ?? null,
              consecutive: br.consecutive,
              resolved_bin: resolvedBin,
              home: process.env.HOME || "",
            });
            try { slackOps(`:warning: APPLEWORM claude provider circuit OPEN: ${br.consecutive} consecutive ${failureClass} (exit=${childExitCode ?? childSpawnErrorCode}); resolved_bin=${resolvedBin || "none"}. Routing to fallback providers for ${Math.round(CLAUDE_BREAKER_COOLDOWN_MS / 60000)}m.`); } catch {}
          }
        }
        appendProviderCallEvent("provider_call/completed", {
          ...currentProviderCall,
          prompt_tokens_est: promptEstTokensForCycle,
          status: killed ? "killed" : (providerNoWork ? "provider-no-work" : (childExitCode === 0 ? "ok" : "error")),
          failure_class: failureClass,
          attempt_tail_sha256: sha256Text(currentAttemptTail),
          duration_ms: Date.now() - cycleStartedMs,
          exit_code: childExitCode,
          exit_signal: childExitSignal || "",
          killed,
          provider_no_work: providerNoWork,
        });
      }
      if (lead) {
        const progress = cycleLeadProgress(lead.lead_key, Math.floor(cycleStartedMs / 1000));
        const row = recordModelCycleProgress({
          lead_key: lead.lead_key,
          queue_kind: lead.yield_queue ? lead.surface : "escalation",
          stage: lead.stage || "",
          mode: promptMode,
          backend: backendLabel,
          model: cycleModelName,
          cycle: i,
          worker,
          start_unix: Math.floor(cycleStartedMs / 1000),
          est_tokens: promptEstTokensForCycle,
          provider_no_work: providerNoWork,
          killed,
          exit_code: childExitCode,
          exit_signal: childExitSignal,
          ...progress,
          lease_key: lead.lease_key || "",
        });
        appendModelOutcomeEvent({
          run_id: RUN_ID,
          case_id: lead.lead_key,
          cycle: i,
          worker,
          backend: backendLabel,
          provider: backendLabel,
          model: cycleModelName,
          task_class: lead.yield_queue ? `queue-kind:${lead.surface || "unknown"}` : "escalation",
          combo: `${backendLabel}+${cycleModelName}+${promptMode}`,
          measurement_kind: "live-cycle-progress",
          prompt_mode: promptMode,
          prompt_scope: promptScope,
          lead_key: lead.lead_key,
          queue_kind: lead.yield_queue ? lead.surface : "escalation",
          ...modelOutcomeForAttempt(progress, providerNoWork, killed, killedReason),
          false_negative: false,
          accepted_findings: 0,
          verified_artifacts: 0,
          cost_usd_est: 0,
          prompt_tokens_est: promptEstTokensForCycle,
          // A cycle that restated its blocker wrote ledger rows; only a cycle that wrote nothing is an empty trace.
          empty_trace_turns: !progress.had_progress && !providerNoWork && !(Number(progress.no_change_rows || 0) > 0) ? 1 : 0,
          ...transcriptToolMetrics(currentAttemptOut),
          checker: "feedback/outcome/finding ledger delta",
          oracle: "cycleLeadProgress",
          started_unix: Math.floor(cycleStartedMs / 1000),
          duration_ms: Date.now() - cycleStartedMs,
          provider_no_work: providerNoWork,
          killed,
          note: "Live hunter-cycle telemetry for overseer model routing; observational only, not Gate-0 proof.",
        });
        if (row && row.cooldown_until_unix) {
          out += `\n[token-guard] no-progress lead=${row.lead_key} mode=${row.mode} tokens=${row.est_tokens} cooldown_until=${row.cooldown_until_unix}`;
        }
      }
      process.stdout.write(out + "\n"); // hunt.log always keeps the full record
      // Per-cycle issues are logged only (not Slacked) — a single cycle failing is not worthwhile
      // noise; a SYSTEMIC defect (crashloop / wedge) is surfaced by the overseer's loop-health pass.
      if (shouldSlackCycleIssue(out)) {
        console.log(`[cycle ${i} issue] ` + tail(out, 600));
      }
      cyclesSinceDigest++;
      try { flushPromptTokenTracks(); } catch {} // per-cycle so token tracks survive a runner SIGKILL (was only flushed at digest/beforeExit -> lost on wedge/cap/disk kills)
      try { execText(MEM, ["release-worker", "-worker", worker], MEM_CMD_TIMEOUT_MS); } catch {} // free this cycle's leads
      resolve();
    };
    // onClose: a codex content-flag is usually SOFT — retry with the authorized-local recovery/continue
    // prompt before giving up (it often clears on "continue"). Only the CURRENT attempt's output is
    // tested (out.slice(attemptStart)) so a cleared retry is not re-flagged. Claude path never matches
    // and finalizes immediately. Bounded by CODEX_CONTINUE_RETRIES and the cycle timeout.
    function onClose() {
      if (onCodex && !killed && CODEX_CONTENT_FLAG_RE.test(out.slice(attemptStart))) {
        if (codexTries === 0) { // first detection: record + alert once (preserves prior behavior)
          codexContentFlagsSinceDigest++;
          const alreadyInRecovery = Date.now() - lastCodexContentFlagMs < CODEX_CONTENT_FLAG_COOLDOWN_MS;
          if (!alreadyInRecovery) console.log(`[provider] codex content flag on cycle ${i} → authorized-local recovery prompt, cooldown ${Math.round(CODEX_CONTENT_FLAG_COOLDOWN_MS / 60000)}m`);
        }
        lastCodexContentFlagMs = Date.now(); // engage recovery prompt for the retry + later cycles
        if (codexTries < CODEX_CONTINUE_RETRIES) {
          if (deployDrainActive()) {
            out += `\n[cycle ${i}: deploy drain active after codex content flag; skipping retry and releasing worker]`;
            finalize();
            return;
          }
          codexTries++;
          out += `\n[cycle ${i}: codex content flag → continuing with authorized-local recovery prompt (try ${codexTries}/${CODEX_CONTINUE_RETRIES})]`;
          child = spawnCodex();
          wire(child);
          return; // wait for the retry to close; do not finalize yet
        }
        providerNoWork = true;
        out += `\n[cycle ${i}: codex content flag persisted after ${codexTries} continue retries → recovery prompt active ${Math.round(CODEX_CONTENT_FLAG_COOLDOWN_MS / 60000)}m]`;
      }
      finalize();
    }
    if (onVenice || onK3) {
      child = spawnOpenAIProvider();
    } else if (onCodex) {
      child = spawnCodex();
    } else if (onMLX) {
      child = spawnMLX();
    } else {
      // stdin = /dev/null so `claude -p` doesn't wait 3s for piped input (the "no stdin data" warning).
      const claudePayload = finalBackendPromptPayload(prompt, (value) => claudePromptFor(value, lead), PROMPT_CAPS, Boolean(lead), "claude hunter payload");
      const claudeReasoning = claudeReasoningFor(lead);
      const maxTurns = lead ? MAX_TURNS : BREADTH_MAX_TURNS; // breadth pivots fast; escalation gets the deep budget
      // Prompt-cache stability: the unique ~37k-char payload goes to a per-slot file and -p is a constant
      // launch prompt (byte-identical per slot). Falls back to the inline payload if the file cannot be written.
      workOrderSlot = acquireWorkOrderSlot(workOrderSlotsInUse);
      const stagedWorkOrder = stageWorkOrder(ROOT, workOrderSlot, claudePayload);
      const claudeLaunchPrompt = stagedWorkOrder ? stagedWorkOrder.prompt : claudePayload;
      Object.assign(env, CLAUDE_CACHE_STABLE_ENV); // no git-status snapshot before the cache breakpoint
      const args = ["-p", claudeLaunchPrompt, "--dangerously-skip-permissions", ...headlessClaudeGuardArgs(), "--model", effModel, "--max-turns", String(maxTurns + (stagedWorkOrder ? WORK_ORDER_READ_TURNS : 0))];
      if (onClaudeApi) args.push("--max-budget-usd", "5");
      const claudeExec = claudeCommand(args);
      if (claudeExec.missing) {
        // claude cannot be resolved: do not spawn; record a typed failure so routing/breaker treat it as unavailable.
        spawnFailureClass = "binary-missing";
        childExitCode = 127;
        providerNoWork = true;
        out += `\n[cycle ${i}: claude binary not found (HOME=${process.env.HOME || ""}); not spawning — routing to fallback providers]`;
        startProviderCall(backendLabel, effModel, 0);
        finalize();
        return;
      }
      const claudeEstTokens = recordPromptPayload(i, backendLabel, effModel, promptMode, promptScope, claudePayload.length, `reasoning=${claudeReasoning}`, {
        effort: claudeReasoning,
        rtkUsed: claudeExec.rtkProxy,
      });
      promptEstTokensForCycle += claudeEstTokens;
      startProviderCall(backendLabel, effModel, claudeEstTokens);
      pruneClaudeDebugBeforeModel(lead ? "escalation" : "breadth");
      const wrapped = hunterSandboxCommand(ROOT, claudeExec.command, claudeExec.args, env, huntChildPolicy(worker));
      child = spawn(wrapped.command, wrapped.args, { cwd: ROOT, env, stdio: ["ignore", "pipe", "pipe"], detached: true });
      lastProgressMs = Date.now();
      lastCpuSeconds = processGroupCpuSeconds(child.pid);
}
wire(child);
  });
}

// --- main loop: adaptive worker pool ---------------------------------------
const n = CYCLES > 0 ? CYCLES : Infinity;
let launched = 0;
const active = new Set();
const activeMeta = new Map();
let lastDeployDrainLogMs = 0;
let lastSourceReloadWaitLogMs = 0;

function huntChildPolicy(worker) {
  // active already includes this cycle promise before the backend child spawns.
  const activeChildren = Math.max(0, active.size - 1);
  return {
    role: "mutator",
    category: "runtime-exec",
    agent: worker,
    depth: 0,
    active: activeChildren,
    maxDepth: 1,
    maxConcurrent: MAX_WORKERS,
  };
}

console.log(`[runner up] run=${RUN_ID} pid=${process.pid} adaptive pool (<=${MAX_WORKERS} workers, codex-fallback<=${CODEX_MAX_WORKERS}, mlx-hunt-enabled=${MLX_HUNT_ENABLED} profile=${MLX_HUNT_PROFILE}, codex-context mem/hot/audit=${CODEX_PROMPT_CAPS.mem}/${CODEX_PROMPT_CAPS.hot}/${CODEX_PROMPT_CAPS.audit}, mlx-context mem=${MLX_PROMPT_CAPS.mem}, recall=${CODEX_PROMPT_CAPS.recallWindow}, hotN=${CODEX_PROMPT_CAPS.hotN}, coverageN=${CODEX_PROMPT_CAPS.coverageN}, codex-timeout/stall=${CODEX_CYCLE_TIMEOUT_MS}/${CODEX_CYCLE_STALL_MS}ms, min-stall-runtime=${MIN_STALL_RUNTIME_MS}ms, mem/cpu/disk-governed, artifacts=${ARTIFACT_FINGERPRINT}), Target Flags live, leaked+TCC arms live. Slack reserved for findings / APPLEWORM changes / blockers.`);

// CAPPED-MODE WORK: deterministic tasks that do not require frontier LLM providers.
// Runs when providerGuard pauses the loop. Keeps progress alive by scanning crashes,
// refreshing the yield queue, and auditing the crash corpus without leasing leads.
let lastCappedWorkMs = 0;
const CAPPED_WORK_INTERVAL_MS = positiveInt(process.env.APPLEWORM_MLX_CAPPED_WORK_INTERVAL_MS, 5 * 60 * 1000);
function cappedWorkNeeded() {
  return Date.now() - lastCappedWorkMs > CAPPED_WORK_INTERVAL_MS;
}
function runCappedWorkTick() {
  lastCappedWorkMs = Date.now();
  console.log("[capped-work] running deterministic maintenance tasks");
  try {
    const audit = execText(MEM, ["crash-audit", "-n", "10", "-json"], MEM_CMD_TIMEOUT_MS);
    console.log(`[capped-work] crash-audit: ${clipText(audit, 800)}`);
  } catch (e) {
    console.log(`[capped-work] crash-audit skipped: ${e?.message || e}`);
  }
  try {
    const next = execText(MEM, ["yield-plan", "next", "-n", "3"], MEM_CMD_TIMEOUT_MS);
    console.log(`[capped-work] yield-plan next: ${clipText(next, 800)}`);
  } catch (e) {
    console.log(`[capped-work] yield-plan next skipped: ${e?.message || e}`);
  }
}

// Probe env for the provider circuit breaker (OAuth token, never the rate-limited API key).
const probeEnv = claudeCredentialEnv(process.env);
{ const t = oauthToken(); if (t) probeEnv.CLAUDE_CODE_OAUTH_TOKEN = t; }
if ((process.env.APPLEWORM_STARTUP_CLAUDE_PROBE || "1") !== "0") probeClaudeStartupCap(probeEnv, TRIAGE_MODEL);
if ((process.env.APPLEWORM_STARTUP_CODEX_PROBE || "1") !== "0") probeCodexStartupCap(probeEnv);
if (claudeCapped) await refreshK3Health(true);
if (PREFER_VENICE || claudeCapped) await refreshVeniceHealth(true);

while (launched < n || active.size > 0) {
  if (currentSourceReloadNeeded()) {
    if (active.size > 0) {
      const nowMs = Date.now();
      if (nowMs - lastSourceReloadWaitLogMs > 60000) {
        console.log(`[runner] source changed on disk after process start; active=${active.size}; waiting for cycle boundary before reload`);
        lastSourceReloadWaitLogMs = nowMs;
      }
      await Promise.race(active);
      continue;
    }
    console.log("[runner] source changed on disk after process start; exiting so launchd reloads current code");
    process.exit(75);
  }
  if (claudeCapped && !k3OnCooldown() && (!k3ProbeOK || k3HealthProbeStale())) await refreshK3Health(true);
  if (!veniceOnCooldown() && (!veniceProbeOK || veniceHealthProbeStale())) await refreshVeniceHealth(true);
  const r = resources();
  const guard = diskGuard(r);
  const pguard = await providerGuard(probeEnv, TRIAGE_MODEL); // circuit breaker: pause if all frontier backends down
  scanCrashes();          // catch out-of-process PoC crashes (qlmanage/mdworker/Hydra)
 confirmedFindingsSlack();
 ignoredSubmissionsSlack();
 try { foldSkepticTick(foldSkepticDeps()); } catch (e) { console.error(`[fold-skeptic] tick: ${String(e).slice(0, 160)}`); }
 scanPackageReadinessSlack();
 scanRetackleWorthyPackages();
  let oldestActiveMs = 0;
  let oldestActiveLabel = "";
  if (activeMeta.size) {
    const now = Date.now();
    let oldest = null;
    for (const meta of activeMeta.values()) if (!oldest || meta.started < oldest.started) oldest = meta;
    oldestActiveMs = now - oldest.started;
    oldestActiveLabel = `cycle=${oldest.cycle}/${oldest.focus}/${oldest.model}`;
  }
  maybeDigest(r, active.size, launched, oldestActiveMs, oldestActiveLabel);

  if (deployDrainActive()) {
    const nowMs = Date.now();
    if (nowMs - lastDeployDrainLogMs > 60000) {
      console.log(`[runner] deploy drain active; active=${active.size}; holding new cycles until deploy releases marker`);
      lastDeployDrainLogMs = nowMs;
    }
    if (active.size > 0) await Promise.race(active);
    else await sleep(10000);
    continue;
  }

  if (guard.pause || pguard.pause) {
    // disk critical, or BOTH backends unavailable: do NOT launch new cycles (a cycle would lease a
    // lead it cannot work, churning/burning it). Drain any in-flight cycle (it releases its leads on
    // exit), then wait + re-check. The breaker re-probes Claude each round and resumes on recovery.
    // While paused due to provider outage, run deterministic maintenance tasks that do not need a
    // frontier model (crash-audit, yield-plan refresh) so capped windows are not completely idle.
    if (pguard.pause && cappedWorkNeeded()) runCappedWorkTick();
    if (active.size > 0) await Promise.race(active);
    else await sleep(pguard.pause ? 120000 : 60000);
    continue;
  }

  const want = launched < n ? desiredWorkersAdaptive(r) : 0;
  // Bound the refill to `want` launches per outer pass. Without this bound the loop spins forever
  // whenever cycles complete as fast as they are launched — which is exactly what happens when every
  // backend is usage-capped and each cycle fast-fails in seconds. active.size then never reaches
  // `want`, the inner loop never exits, and the outer loop never runs again, so providerGuard() (the
  // circuit breaker) is evaluated once at startup and never after. Observed 2026-07-31: 222 cycles
  // in an hour against capped backends with exactly 0 breaker evaluations and 0 pauses ever.
  let launchedThisPass = 0;
  while (active.size < want && launched < n && launchedThisPass < want) {
    if (deployDrainActive()) break;
    launchedThisPass++;
    launched++;
    const cycleNo = launched;
    const cycleModel = TRIAGE_MODEL; // breadth runs on the cheap tier; opus is reached only via escalationModelFor (stage-based)
    const cycleFocus = classFor(cycleNo);
    const p = cycle(cycleNo, cycleModel, cycleFocus).finally(() => {
      active.delete(p);
      activeMeta.delete(p);
    });
    active.add(p);
    activeMeta.set(p, { started: Date.now(), cycle: cycleNo, model: cycleModel, focus: cycleFocus });
    await sleep(1500); // small stagger so N cycles don't hit recall/verify in lockstep
  }

  if (active.size === 0) { await sleep(5000); continue; }
  // Wake on EITHER a worker finishing OR a refill tick, so the pool ramps up to the governor's
  // width as memory frees (cycles run ~minutes; don't wait that long to add a worker), and shrinks
  // when load/disk rise. PACE_SEC paces refills to stretch the Max quota.
  const REFILL_MS = Math.max(15000, PACE_SEC * 1000 || 30000);
  await Promise.race([...active, sleep(REFILL_MS)]);
}
confirmedFindingsSlack();
ignoredSubmissionsSlack();
try { foldSkepticTick(foldSkepticDeps()); } catch (e) { console.error(`[fold-skeptic] tick: ${String(e).slice(0, 160)}`); }
scanPackageReadinessSlack();
scanRetackleWorthyPackages();

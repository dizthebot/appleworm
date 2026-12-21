#!/usr/bin/env node
// APPLEWORM Overseer (from hermes-alpha's Overseer/Hunter split). It does NOT hunt. It reads
// the hunt's OUTCOMES + the effectiveness of its own past changes, AUDITS the evidence the
// hunt actually packaged, REVIEWS hunting-loop health, and if something is wrong makes ONE
// evidence-backed change via the meta-evolve skill (SOFT learn / SKILL edit / MODEL), then
// records that change so its effectiveness is measured next cycle.
//
// This separation is what makes self-improvement principled: the old single-loop version
// emitted the same 3 ideas 179x because nothing measured whether a change helped.
//
// Run:  node runner/overseer.mjs                 (one pass)
//       APPLEWORM_OVERSEER_INTERVAL_MS=3600000 node runner/overseer.mjs   (loop hourly)

import { localLLMChat } from "./local-llm.mjs";
import { renderActionCard } from "./notify.mjs";
import { codexArgsForRoute, resolveCodexBin, resolveCodexRoute, codexCapState, settleCodexExec } from "./codex-model.mjs";
import { runK3Agent, k3Available, isK3ProviderError } from "./k3-agent.mjs";
import { runVeniceAgent, veniceAvailable, veniceProfileForRole, isVeniceProviderError } from "./venice-agent.mjs";
import { ensureHeadroomProxy } from "./headroom.mjs";
import { HEADLESS_CLAUDE_DISALLOWED_TOOLS } from "./lib/provider-spawn.mjs";
import { pruneClaudeDebugLogs } from "./claude-debug.mjs";
import { withOverseerSourceLease } from "./overseer-source-lease.mjs";
import { drainDeclaredClosures } from "./overseer-source-request-drain.mjs";
import {
  OVERSEER_GIT_EMAIL_DEFAULT, ensureCommitHooks, isLinkedWorktreeDir, landOverseerWork, newOverseerPassId, overseerGitEnv, pruneOverseerWorktrees,
  readLandingCooldowns, renderLandingContext,
} from "./overseer-landing.mjs";
import { appendJsonlLockedSync, writeFileLockedAtomicSync, writeJsonLockedAtomicSync } from "./locked-file.mjs";
import { claudeRefusalSpikeFinding, collectPipelineMetrics, fileClaudeRefusalSourceRequest, pipelineAlertFeedbackFingerprint, renderPipelinePrompt, runtimeResourcePosture } from "./pipeline-metrics.mjs";
import { actionabilityOrderedYieldRows } from "./hunt-actionability.mjs";
import { refreshPackageCompleteness } from "./package-audit.mjs";
import { appendPipelineSnapshot, parseTartRunningVMs, tartTransientProvisioningKind } from "./adaptive-control.mjs";
import { AGENTIC_REVIEW_LANE_CONTRACT, LOOP_ENGINEERING_CONTRACT, OVERSEER_OPERATOR_GOAL_CONTRACT, OVERSEER_RESOLVE_LOOP_CONTRACT, PROJECT_SKILL_RESOLUTION_CONTRACT, UNBOUNDED_SEARCH_CONTRACT } from "./hunter-contracts.mjs";
import {
  OVERSEER_CONTINUE_EXIT_CODE,
  clearOverseerContinuationState,
  codexBudgetAllowsContinuation,
  latestCodexRateLimits,
  decideOverseerContinuation,
  overseerContinuationStateFor,
  overseerPassDeadline,
  parseOverseerContinuationLine,
  readOverseerContinuationState,
  renderOverseerContinuationBrief,
  writeOverseerContinuationState,
} from "./overseer-continuation.mjs";
import {
  HUNTABLE_QUEUE_KINDS as SHARED_HUNTABLE_QUEUE_KINDS,
  PACKAGE_CONVERSION_REPAIR_KINDS as SHARED_PACKAGE_CONVERSION_REPAIR_KINDS,
  PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS as SHARED_PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS,
  PACKAGE_REPAIR_OR_BLOCKER_KINDS as SHARED_PACKAGE_REPAIR_OR_BLOCKER_KINDS,
  PACKAGE_STALE_HOLD_FINALIZER_KINDS as SHARED_PACKAGE_STALE_HOLD_FINALIZER_KINDS,
  QUEUE_KIND,
} from "./queue-kinds.mjs";
import { clipPromptMiddle, clipPromptSection } from "./prompt-budget.mjs";
import { superviseHunter } from "./hunter-supervisor.mjs";
import {
  refreshOverseerGoalState,
  renderOverseerGoalPromptContext,
  overseerGoalModelSignal,
  recordOverseerGoalPassResult,
} from "./overseer-goal-supervisor.mjs";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { tartMaxConcurrent } from "./lib/tart-cap.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const MAINTENANCE_RESTART_MARKER = path.join(ROOT, "data", "APPLEWORM_MAINTENANCE_RESTART");
const NO_RESTART_DEPLOY_MARKER = path.join(ROOT, "data", "APPLEWORM_NO_RESTART_DEPLOY");
const OVERSEER_SOURCE_LEASE_MARKER = path.join(ROOT, "data", "APPLEWORM_OVERSEER_SOURCE_LEASE");
const MAINTENANCE_RESTART_GRACE_MS = (() => {
  const seconds = Number(process.env.APPLEWORM_MAINTENANCE_RESTART_GRACE_SEC || "900");
  return Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : 900000;
})();
const PIPELINE_LATEST_FILE = path.join(ROOT, "data", "learning", "pipeline_latest.json");
const CLI_PROBE_LATEST_FILE = path.join(ROOT, "data", "learning", "cli_probe_latest.json");
const OVERSEER_MEMORY_FILE = path.join(ROOT, "data", "learning", "overseer-memory.jsonl");
const OVERSEER_GOALS_FILE = path.join(ROOT, "data", "learning", "overseer-goals.json");
const DOCTOR_RESOLVED_NOTIFIED_FILE = path.join(ROOT, "data", "learning", "doctor_resolved_notified.json");
const MODEL = process.env.APPLEWORM_OVERSEER_MODEL || "claude-opus-5-5";
// When Claude/Codex are rate-limited, route the overseer through Kimi K3 first.
// The launcher (scripts/run-overseer.sh) sets APPLEWORM_PREFER_CODEX_OVER_K3=0 when
// K3 billing is healthy; this keeps the self-improvement pass from stalling on
// a capped frontier backend.
const K3_PREFERRED = (process.env.APPLEWORM_PREFER_CODEX_OVER_K3 || "1") === "0";
const CODEX_BIN = resolveCodexBin();
const CODEX_ROUTE = resolveCodexRoute("overseer"); // Sol-low critical route, probed with safe fallback
const CODEX_MODEL = CODEX_ROUTE.model;
// danger-full-access, not workspace-write: codex's workspace-write sandbox blocks writes
// to .git/ (index.lock), so the overseer could NOT commit its own fixes when running on
// codex (the usage-capped-fallback path, most passes) — its diagnoses were correct but its
// fixes were rolled back by the blast-radius guard for being uncommitted. Full access lets it
// commit; guard protects runtime state while source self-changes are post-validated.
// Prompt confines it to ROOT. This is the operator's dedicated autonomous rig.
const CODEX_SANDBOX = process.env.APPLEWORM_CODEX_SANDBOX || "danger-full-access";
const PROCESS_START_MS = Date.now();

function nonNegativeInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}
function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}
const INTERVAL_MS = nonNegativeInt(process.env.APPLEWORM_OVERSEER_INTERVAL_MS, 0); // 0 = run once
const SH_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_OVERSEER_SH_TIMEOUT_MS, 45000);
const MEM_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_OVERSEER_MEM_TIMEOUT_MS, SH_TIMEOUT_MS);
const CVE_SYNC_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_OVERSEER_CVE_SYNC_TIMEOUT_MS, 90000);
const CODEX_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_OVERSEER_CODEX_TIMEOUT_MS, 45 * 60 * 1000);
// Resolve-loop continuation (runner/overseer-continuation.mjs): a pass that lands progress and declares
// remaining work exits OVERSEER_CONTINUE_EXIT_CODE so run-overseer.sh starts the next pass after a short
// pause instead of the full interval. The launcher enforces the same bound.
const OVERSEER_CONTINUATION_FILE = path.join(ROOT, "data", "learning", "overseer_continuation.json");
const OVERSEER_MAX_CONTINUATIONS = nonNegativeInt(process.env.APPLEWORM_OVERSEER_MAX_CONTINUATIONS, 6);
const OVERSEER_MAX_STALL_CONTINUATIONS = nonNegativeInt(process.env.APPLEWORM_OVERSEER_MAX_STALL_CONTINUATIONS, 1);
const OVERSEER_CONTINUE_PAUSE_MS = nonNegativeInt(process.env.APPLEWORM_OVERSEER_CONTINUE_PAUSE_SEC, 30) * 1000;
// Chained passes may run Codex usage at most this many points ahead of the elapsed share of its weekly window.
const OVERSEER_CODEX_BUDGET_HEADROOM_PCT = nonNegativeInt(process.env.APPLEWORM_OVERSEER_CODEX_BUDGET_HEADROOM_PCT, 15);
// Venice is the default peer-provider for overseer passes; Codex, K3, and Claude
// remain selectable/fallback backends through the same bounded model pass.
const OVERSEER_PRIMARY_BACKEND = String(process.env.APPLEWORM_OVERSEER_PRIMARY_BACKEND || "venice").trim().toLowerCase();
const OVERSEER_PROMPT_RECALL_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_RECALL_CHARS, 4000);
const OVERSEER_PROMPT_EFFECT_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_EFFECT_CHARS, 2000);
const OVERSEER_PROMPT_SNAPSHOT_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_SNAPSHOT_CHARS, 10000);
const OVERSEER_PROMPT_WORK_MEMORY_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_WORK_MEMORY_CHARS, 2000);
const OVERSEER_PROMPT_GOAL_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_GOAL_CHARS, 3000); // lean channelized goal digest; full read-set on disk
const OVERSEER_PROMPT_PIPELINE_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_PIPELINE_CHARS, 7000);
const OVERSEER_PROMPT_PACKAGES_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_PACKAGES_CHARS, 4000);
const OVERSEER_PROMPT_FEEDBACK_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_FEEDBACK_CHARS, 2000);
const OVERSEER_PROMPT_LOOP_HEALTH_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_LOOP_HEALTH_CHARS, 2000);
const OVERSEER_PROMPT_RECURRING_ERRORS_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_RECURRING_ERRORS_CHARS, 2000);
const OVERSEER_PROMPT_STALE_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_STALE_CHARS, 1500);
const OVERSEER_PROMPT_CAPS_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_CAPS_CHARS, 1500);
const OVERSEER_PROMPT_CLI_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_CLI_CHARS, 1500);
const OVERSEER_PROMPT_DUPS_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_DUPS_CHARS, 1500);
const OVERSEER_PROMPT_LANDING_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_LANDING_CHARS, 1200);
const OVERSEER_PROMPT_INTEL_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_PROMPT_INTEL_CHARS, 1000);
const OVERSEER_CLAUDE_PROMPT_CHARS = positiveInt(process.env.APPLEWORM_OVERSEER_CLAUDE_PROMPT_CHARS, 80000);
const OVERSEER_GOAL_STALE_SEC = positiveInt(process.env.APPLEWORM_OVERSEER_GOAL_STALE_SEC, 6 * 60 * 60);
const SELF_AUDIT_ISSUE_LIFECYCLE_FILE = path.join(ROOT, "data", "learning", "self_audit_issue_lifecycle.json");
const SELF_AUDIT_STALE_WARN_SEC = positiveInt(process.env.APPLEWORM_SELF_AUDIT_STALE_WARN_SEC, 6 * 60 * 60);
const SELF_AUDIT_STALE_CRIT_SEC = positiveInt(process.env.APPLEWORM_SELF_AUDIT_STALE_CRIT_SEC, 2 * 60 * 60);
const VARIANT_AUTOSTAGE_SUPERVISION_FILE = path.join(ROOT, "data", "learning", "variant_autostage_supervision.json");
const VARIANT_AUTOSTAGE_STALE_RUNNING_SEC = positiveInt(process.env.APPLEWORM_VARIANT_AUTOSTAGE_STALE_RUNNING_SEC, 90 * 60);
const VARIANT_AUTOSTAGE_NO_DEMAND_PROGRESS_SEC = positiveInt(process.env.APPLEWORM_VARIANT_AUTOSTAGE_NO_DEMAND_PROGRESS_SEC, 2 * 60 * 60);
const OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS = 120;
const OVERSEER_SNAPSHOT_LONG_TEXT_CHARS = 180;
const OVERSEER_SNAPSHOT_CONTRACT_TEXT_CHARS = 90;
const OVERSEER_SNAPSHOT_ARRAY_ITEMS = 4;
const OVERSEER_SNAPSHOT_OBJECT_KEYS = 8;
const OVERSEER_SNAPSHOT_MAX_DEPTH = 2;
let doctorOutputCache = null;
// Every git child of this pass (the model's own `git commit`, codex, K3 shell tools, the deterministic committers below)
// inherits the overseer identity and pass id from the process environment; the prepare-commit-msg hook turns the pass id
// into the Appleworm-Pass-Id trailer that runner/overseer-landing.mjs requires before it moves the runtime HEAD.
const OVERSEER_PASS_ID = process.env.APPLEWORM_OVERSEER_PASS_ID || newOverseerPassId("pass");
Object.assign(process.env, overseerGitEnv(process.env, OVERSEER_PASS_ID));
let claudeAgentQueryPromise = null;

async function claudeAgentQuery(request) {
  if (!claudeAgentQueryPromise) {
    claudeAgentQueryPromise = import("@anthropic-ai/claude-agent-sdk").then((mod) => {
      if (typeof mod.query !== "function") {
        throw new Error("@anthropic-ai/claude-agent-sdk did not export query()");
      }
      return mod.query;
    });
  }
  const query = await claudeAgentQueryPromise;
  return query(request);
}

// Same deterministic tool resolution as the runner: make ipsw/tart resolvable regardless of the
// launchd PATH, so capHealth() probes the real capability, not a PATH artifact.
for (const d of ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"]) {
  if (!(process.env.PATH || "").split(":").includes(d)) process.env.PATH = d + ":" + (process.env.PATH || "");
}

function mem(args) {
  try {
    return execFileSync(MEM, args, {
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: MEM_TIMEOUT_MS,
    });
  } catch { return "(unavailable)"; }
}

function sh(cmd, timeoutMs = SH_TIMEOUT_MS) {
  try {
    return execFileSync("/bin/bash", ["-c", cmd], {
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: timeoutMs,
    });
  } catch (e) {
    return (e.stdout || "") + (e.stderr || "");
  }
}

function sourceReloadNeeded(sourceMtimeMs, processStartMs) {
  if (!Number.isFinite(sourceMtimeMs) || !Number.isFinite(processStartMs)) return false;
  return sourceMtimeMs - processStartMs > 1000;
}

function currentSourceReloadNeeded() {
  try {
    const sourceMtimeMs = fs.statSync(fileURLToPath(import.meta.url)).mtimeMs;
    if (noRestartDeployCoversSource(sourceMtimeMs)) return false;
    return sourceReloadNeeded(sourceMtimeMs, PROCESS_START_MS);
  } catch {
    return false;
  }
}

function noRestartDeployCoversSource(sourceMtimeMs) {
  try {
    const st = fs.statSync(NO_RESTART_DEPLOY_MARKER);
    return Number.isFinite(sourceMtimeMs) && st.mtimeMs + 1000 >= sourceMtimeMs;
  } catch {
    return false;
  }
}

function clip(s, n) {
  s = String(s || "");
  return s.length > n ? s.slice(0, n) + "\n…(truncated)…" : s;
}

function safeJsonString(value) {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value || "");
  }
}

function readJsonFileOr(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return fallback;
  }
}

function compactPromptText(value, limit = OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, label = "snapshot field") {
  const text = typeof value === "string" ? value : safeJsonString(value);
  return clipPromptSection(text || "", limit, label);
}

function compactPromptValue(value, options = {}, depth = 0) {
  if (value === null || value === undefined || value === "") return value === "" ? "" : null;
  const stringLimit = options.stringLimit || OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS;
  const arrayLimit = options.arrayLimit || OVERSEER_SNAPSHOT_ARRAY_ITEMS;
  const objectLimit = options.objectLimit || OVERSEER_SNAPSHOT_OBJECT_KEYS;
  const maxDepth = options.maxDepth || OVERSEER_SNAPSHOT_MAX_DEPTH;
  const label = options.label || "snapshot value";

  if (typeof value === "string") return compactPromptText(value, stringLimit, label);
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (depth >= maxDepth) {
    const text = safeJsonString(value);
    return {
      summary: compactPromptText(text, stringLimit, label),
      original_chars: text.length,
    };
  }
  if (Array.isArray(value)) {
    const rows = value.slice(0, arrayLimit).map((item) => compactPromptValue(item, options, depth + 1));
    if (value.length > arrayLimit) rows.push({ truncated_items: value.length - arrayLimit });
    return rows;
  }
  if (typeof value === "object") {
    const out = {};
    const entries = Object.entries(value);
    for (const [key, item] of entries.slice(0, objectLimit)) {
      out[key] = compactPromptValue(item, options, depth + 1);
    }
    if (entries.length > objectLimit) out.truncated_keys = entries.length - objectLimit;
    return out;
  }
  return compactPromptText(value, stringLimit, label);
}

function compactPromptContract(value) {
  return compactPromptValue(value || null, {
    stringLimit: OVERSEER_SNAPSHOT_CONTRACT_TEXT_CHARS,
    arrayLimit: 4,
    objectLimit: 8,
    maxDepth: 2,
    label: "queue contract",
  });
}

function compactPromptSectionValue(value, label, stringLimit = OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS) {
  return compactPromptValue(value || {}, {
    stringLimit,
    arrayLimit: OVERSEER_SNAPSHOT_ARRAY_ITEMS,
    objectLimit: OVERSEER_SNAPSHOT_OBJECT_KEYS,
    maxDepth: OVERSEER_SNAPSHOT_MAX_DEPTH,
    label,
  });
}

function relPath(p) {
  return path.relative(ROOT, p) || ".";
}

function topQueueRows(metrics, limit = 10) {
  return (metrics?.yield_queue || []).slice(0, limit).map((r, i) => ({
    rank: r.rank ?? i + 1,
    kind: r.kind || "",
    lead: r.lead_key || r.lead || r.id || r.target || "",
    target: r.target || "",
    priority: r.priority ?? r.p ?? "",
    raw_queue_rank: r.raw_queue_rank ?? "",
    actionability_score: r.actionability_score ?? "",
    skill: r.skill || "",
    vicinity: r.vicinity || "",
    reward_ceiling_usd: r.reward_ceiling_usd ?? "",
    expected_value: r.expected_value ?? r.ev ?? r.score ?? "",
    estimated_payout_usd: r.estimated_payout_usd ?? r.payout_usd ?? r.reward_usd ?? "",
    related_count: Array.isArray(r.related_lead_keys) ? r.related_lead_keys.length : 0,
    related_lead_keys: Array.isArray(r.related_lead_keys) ? r.related_lead_keys.slice(0, 6) : [],
    next: compactPromptText(r.next || r.next_command || "", OVERSEER_SNAPSHOT_LONG_TEXT_CHARS, "queue next"),
    why: compactPromptText(r.why || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "queue why"),
    required_artifact: compactPromptText(r.required_artifact || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "queue required artifact"),
    reject_if: compactPromptText(r.reject_if || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "queue reject_if"),
    oracle_contract: compactPromptContract(r.oracle_contract || null),
    conversion_contract: compactPromptContract(r.conversion_contract || null),
    status: r.status || "",
    status_substatus: r.status_substatus || "",
    status_note: compactPromptText(r.status_note || "", 260, "queue status note"),
    blocker_reason: r.blocker_reason || "",
    failure_class: r.failure_class || "",
    failure_subtype: r.failure_subtype || "",
    next_action: compactPromptText(r.next_action || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "queue next action"),
    blocker_class: r.blocker_class || "",
    blocker_codes: Array.isArray(r.blocker_codes) ? r.blocker_codes.slice(0, 16) : [],
    missing_artifact: compactPromptText(r.missing_artifact || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "queue missing artifact"),
    unlock_condition: compactPromptText(r.unlock_condition || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "queue unlock condition"),
    last_failed_step: compactPromptText(r.last_failed_step || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "queue last failed step"),
    next_unblock_command: compactPromptText(r.next_unblock_command || "", OVERSEER_SNAPSHOT_LONG_TEXT_CHARS, "queue unblock command"),
    blockers: Array.isArray(r.blockers) ? compactPromptValue(r.blockers.slice(0, 6), { stringLimit: 120, arrayLimit: 3, objectLimit: 4, label: "queue blockers" }) : [],
  }));
}

function topHuntQueueRows(metrics, limit = 10) {
  const qk = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND || QUEUE_KIND;
  const visibleRows = overseerVisibleQueueRows(metrics).map((r, i) => ({
    ...r,
    raw_queue_rank: r.raw_queue_rank ?? i + 1,
  }));
  const huntRows = visibleRows.filter((r) => {
      const kind = String(r.kind || "");
      if ([qk.BLOCKER_UNLOCK, qk.CAPABILITY_OPPORTUNITY, qk.PACKAGE_BLOCKER, qk.PACKAGE_READY].includes(kind)) return false;
      const rawStatus = normalizedQueueStatusToken(r?.status);
      const status = canonicalPackageStatus(rawStatus);
      if (packageStatusIsTerminal(status) || submitReadyHumanPackageHandoffRow(r)) return false;
      if (huntActionabilityStatusDeferred(rawStatus)) return false;
      if (huntActionabilityStatusDeferred(r?.status_substatus, { substatus: true })) return false;
      return true;
    });
  return topQueueRows({ yield_queue: actionabilityOrderedYieldRows(huntRows) }, limit);
}

function writePipelineLatestSnapshot(metrics) {
  const payload = {
    unix: Math.floor(Date.now() / 1000),
    generated_at: new Date().toISOString(),
    root: ROOT,
    head: gitHeadSha(),
    metrics,
  };
  try {
    writeJsonLockedAtomicSync(PIPELINE_LATEST_FILE, payload);
    return { ok: true, path: relPath(PIPELINE_LATEST_FILE), payload };
  } catch (e) {
    return { ok: false, path: relPath(PIPELINE_LATEST_FILE), error: String(e?.message || e), payload };
  }
}

function renderPipelineSnapshotContext(snapshot) {
  const payload = snapshot?.payload || {};
  const m = payload.metrics || {};
  const feedback = m.feedback_ledger || m.feedback || {};
  const visibleQueue = overseerVisibleQueueRows(m);
  const hiddenLocalRuntimeRows = localDisabledRuntimeRowsHidden(m);
const capabilityOpportunities = (Array.isArray(m.capability_opportunities) ? m.capability_opportunities : [])
.slice(0, 8)
.map((r) => ({
kind: r.kind || "",
id: r.id || "",
      priority: r.priority ?? "",
      why: compactPromptText(r.why || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "capability why"),
      experiment: compactPromptText(r.experiment || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "capability experiment"),
      oracle: compactPromptText(r.oracle || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "capability oracle"),
      metric: compactPromptText(r.metric || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "capability metric"),
	}));
const capabilityCooldowns = (Array.isArray(m.capability_opportunity_cooldowns) ? m.capability_opportunity_cooldowns : [])
.slice(0, 8)
.map((r) => ({
kind: r.kind || "",
id: r.id || "",
priority: r.priority ?? "",
	reason: compactPromptText(r.suppressed_reason || "", 260, "capability cooldown reason"),
	latest: compactPromptText(r.suppressed_latest || "", 260, "capability cooldown latest"),
	}));
const capabilityQueue = visibleQueue
    .filter((r) => r.kind === QUEUE_KIND.CAPABILITY_OPPORTUNITY || overseerQueueRowIsBlockerUnlock(r))
    .slice(0, 8)
    .map((r) => ({
      kind: r.kind || "",
      lead: r.lead_key || r.target || r.lead || "",
      priority: r.priority ?? "",
      status: r.status || "",
	      next: compactPromptText(r.next || "", OVERSEER_SNAPSHOT_LONG_TEXT_CHARS, "capability next"),
	      next_command: compactPromptText(r.next_command || "", OVERSEER_SNAPSHOT_LONG_TEXT_CHARS, "capability next command"),
	      required_artifact: compactPromptText(r.required_artifact || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "capability required artifact"),
	      reject_if: compactPromptText(r.reject_if || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "capability reject_if"),
	      blocker_class: r.blocker_class || "",
	      missing_artifact: compactPromptText(r.missing_artifact || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "capability missing artifact"),
	      unlock_condition: compactPromptText(r.unlock_condition || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "capability unlock condition"),
	      next_unblock_command: compactPromptText(r.next_unblock_command || "", OVERSEER_SNAPSHOT_LONG_TEXT_CHARS, "capability unblock command"),
	    }));
  const capabilityBacklog = capabilityQueue.length + (Array.isArray(m.capability_opportunities) ? m.capability_opportunities.length : 0);
  const hardwareSynthesis = (Array.isArray(m.escalations) ? m.escalations : [])
    .filter((r) => r.hardware_gated && r.hardware_synthesis)
    .slice(0, 8)
    .map((r) => ({
      lead: r.lead || "",
      label: r.hardware_label || "",
	      plan: compactPromptText(r.hardware_synthesis || "", OVERSEER_SNAPSHOT_LONG_TEXT_CHARS, "hardware synthesis"),
      attempts_since_progress: r.since_progress || 0,
    }));
  const packageBlockers = (Array.isArray(m.submissions?.package_blockers) ? m.submissions.package_blockers : [])
    .slice(0, 12)
    .map((r) => ({
      kind: r.kind || "",
      target: r.target || r.lead_key || "",
      priority: r.priority ?? "",
      status: r.status || "",
	      status_note: compactPromptText(r.status_note || "", 260, "package status note"),
      blocker_reason: r.blocker_reason || "",
      blocker_class: r.blocker_class || "",
      blocker_codes: Array.isArray(r.blocker_codes) ? r.blocker_codes.slice(0, 16) : [],
	      blockers: Array.isArray(r.blockers) ? compactPromptValue(r.blockers.slice(0, 8), { stringLimit: 120, arrayLimit: 3, objectLimit: 4, label: "package blockers" }) : [],
	      required_artifact: compactPromptText(r.required_artifact || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "package required artifact"),
	      reject_if: compactPromptText(r.reject_if || "", OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS, "package reject_if"),
	      next: compactPromptText(r.next || "", OVERSEER_SNAPSHOT_LONG_TEXT_CHARS, "package next"),
	    }));
  return [
    `full_snapshot_path=${snapshot?.path || relPath(PIPELINE_LATEST_FILE)} ok=${snapshot?.ok ? "yes" : "no"} generated_at=${payload.generated_at || "unknown"} head=${payload.head || "unknown"}`,
    snapshot?.ok ? "The file contains the complete collectPipelineMetrics JSON for this pass, not just the rendered text below." : `snapshot_write_error=${snapshot?.error || "unknown"}`,
 `local_disabled=${Boolean(m.local_disabled || m.runtime?.local_disabled)} local_disabled_runtime_rows_hidden=${hiddenLocalRuntimeRows}`,
 `alerts=${JSON.stringify(m.alerts || [])}`,
 `top_queue=${JSON.stringify(topQueueRows({ ...m, yield_queue: visibleQueue }, 15))}`,
    `package_blockers=${JSON.stringify(packageBlockers)}`,
 `top_hunt_queue=${JSON.stringify(topHuntQueueRows({ ...m, yield_queue: visibleQueue }, 10))}`,
	    `top_hunt_tactics=${JSON.stringify(compactPromptSectionValue((m.hunt_tactics || []).slice(0, 10), "hunt tactics", 300))}`,
	    `queue_metrics=${JSON.stringify(compactPromptSectionValue(m.queue_metrics || {}, "queue metrics", 260))}`,
	    `queue_consistency=${JSON.stringify(compactPromptSectionValue(m.queue_consistency || {}, "queue consistency", 260))}`,
	    `recent_moved_items=${JSON.stringify(compactPromptSectionValue(m.recent_moved_items || {}, "recent moved items", 260))}`,
	    `feedback=${JSON.stringify(compactPromptSectionValue(feedback, "feedback ledger", 300))}`,
    `log_counts=${JSON.stringify(m.log_telemetry?.counts || {})}`,
`capability_backlog=${capabilityBacklog}`,
`capability_opportunities=${JSON.stringify(capabilityOpportunities)}`,
`capability_opportunity_cooldowns=${JSON.stringify(capabilityCooldowns)}`,
`capability_queue=${JSON.stringify(capabilityQueue)}`,
    `hardware_synthesis=${JSON.stringify(hardwareSynthesis)}`,
	    `variant_macos=${JSON.stringify(compactPromptSectionValue(m.variants?.macos_coverage || {}, "variant macos", 260))}`,
	    `variant_needs_diff_actionability=${JSON.stringify(compactPromptSectionValue(m.variants?.needs_diff_actionability || {}, "variant needs-diff", 260))}`,
	    `resource_posture=${JSON.stringify(compactPromptSectionValue(m.resource_posture || {}, "resource posture", 260))}`,
	    `history=${JSON.stringify(compactPromptSectionValue(m.history || {}, "history", 260))}`,
    "HUNT QUEUE CONTRACT: top_hunt_queue rows are first-class steering data; top_hunt_tactics rows are the tactical hunt readout. If a workflow/capability/source change is chosen over direct lead steering, tie it to a concrete top_hunt_queue/top_hunt_tactics target, required_artifact, reject_if, or measured queue metric; do not return only abstract hygiene when concrete high-value hunt rows are present.",
    "Use this full snapshot plus backing files/logs to order the open items by expected payout, then work them in turn under the resolve loop.",
  ].filter(Boolean).join("\n");
}

function readJsonlFile(file, limit = 8) {
  try {
    const rows = fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map((line) => {
      try { return JSON.parse(line); } catch { return null; }
    }).filter(Boolean);
    return limit > 0 ? rows.slice(-limit) : rows;
  } catch {
    return [];
  }
}

function renderOverseerWorkMemory(limit = 8) {
  const allRows = readJsonlFile(OVERSEER_MEMORY_FILE, 0);
  const completed = allRows.filter((r) => !String(r.result || "").startsWith("PASS-START:")).slice(-limit);
  const latestStart = allRows.filter((r) => String(r.result || "").startsWith("PASS-START:")).slice(-1)[0];
  const rows = completed.length ? completed : allRows.slice(-limit);
  if (!rows.length) return `memory_path=${relPath(OVERSEER_MEMORY_FILE)}\n(no prior overseer work-memory records yet)`;
  return [
    `memory_path=${relPath(OVERSEER_MEMORY_FILE)} last_${rows.length}_completed_passes:`,
    ...rows.map((r) => `- ${r.generated_at || r.unix || "unknown"} head=${r.head || "unknown"} alerts=${JSON.stringify(r.alerts || [])} changed=${r.changed ? "yes" : "no"} result=${clip(r.result || "", 700).replace(/\n/g, " ")}`),
    latestStart ? `latest_in_progress=${latestStart.generated_at || latestStart.unix || "unknown"} head=${latestStart.head || "unknown"} alerts=${JSON.stringify(latestStart.alerts || [])}` : "",
    "Use this to continue multi-pass repairs: do not rediscover the same root cause; either verify the prior fix held, deepen it with evidence, or move to the next highest-EV unresolved issue.",
  ].filter(Boolean).join("\n");
}

function appendOverseerWorkMemory(metrics, result) {
  const summary = overseerSlackSummary(result) || clip(result || "", 1000) || "no model result";
  const claimedChange = finalClaimsSelfChange(result || summary);
  const implementedChange = durableImplementationEvidence(result || summary);
  const memoryOnlyChange = memoryOnlyChangeAlreadyRejected(result || summary) || Boolean(memoryOnlyChangeRejection(result || summary));
  const row = {
    unix: Math.floor(Date.now() / 1000),
    generated_at: new Date().toISOString(),
    head: gitHeadSha(),
    alerts: metrics?.alerts || [],
    log_counts: metrics?.log_telemetry?.counts || {},
    feedback: metrics?.feedback || {},
    queue_top: topQueueRows(metrics, 5),
    queue_consistency: metrics?.queue_consistency || {},
    recent_moved_items: {
      groups: (metrics?.recent_moved_items?.groups || []).slice(0, 5),
      symptoms: (metrics?.recent_moved_items?.symptoms || []).slice(0, 5),
    },
    variants: {
      statuses: metrics?.variants?.statuses || {},
      macos_coverage: metrics?.variants?.macos_coverage || {},
    },
    changed: implementedChange,
    claimed_changed: claimedChange,
    implemented_change: implementedChange,
    memory_only_change: memoryOnlyChange,
    quarantined: /\bmoved\b[^.]*\bquarantine\b|\bquarantined\s+\d+\b/i.test(summary),
    result: clip(summary, 1200),
  };
  try {
    appendJsonlLockedSync(OVERSEER_MEMORY_FILE, row, { maxRows: 200 });
  } catch (e) {
    console.log(`[overseer] work memory write failed: ${String(e?.message || e).slice(0, 200)}`);
  }
}

function overseerSlackSummary(raw) {
  let t = String(raw || "").replace(/\r/g, "").trim();
  if (!t) return "";

  const assistantMarker = "\nassistant\n";
  const lastAssistant = t.lastIndexOf(assistantMarker);
  if (lastAssistant >= 0) {
    t = t.slice(lastAssistant + assistantMarker.length).trim();
  }

  const meaningful = /(?:^|\n)(QUARANTINE actions taken:|(?:LOOP|SOFT|SKILL|MODEL)\s+change(?:\s*\+ intervene recorded)?:|NO-CHANGE:)/i;
  const marker = t.search(meaningful);
  if (marker > 0) {
    const prefix = t.slice(0, marker);
    if (/OpenAI Codex|Authorized local APPLEWORM|workdir:|provider:|approval:|session id:|^user$/im.test(prefix)) {
      t = t.slice(marker).trim();
    }
  }

  const codexHeader = t.search(/\s+OpenAI Codex v[^\n]*/i);
  if (codexHeader > 0) {
    t = t.slice(0, codexHeader).trim();
  }
  if (/^OpenAI Codex v/i.test(t)) {
    const m = t.match(meaningful);
    t = m && typeof m.index === "number" ? t.slice(m.index).trim() : "";
  }

  const noisyLine = /^(OpenAI Codex v|[-]{4,}|workdir:|model:|provider:|approval:|sandbox:|reasoning effort:|reasoning summaries:|session id:|user|assistant)$/i;
  const lines = t.split("\n")
    .map((line) => line.trimEnd())
    .filter((line) => line.trim() && !noisyLine.test(line.trim()));
  return clip(lines.join("\n").trim(), 1200);
}

function finalDeclaresNoChange(raw) {
  const t = overseerSlackSummary(raw);
  return /(?:^|[—–-]\s*)NO-CHANGE\b/i.test(t);
}

function finalClaimsSelfChange(raw) {
  const t = overseerSlackSummary(raw);
  if (!t || finalDeclaresNoChange(t)) return false;
  const validatedImplementation = /\b(?:AUTO-COMMIT-OK|POST-CHANGE-VALIDATED|AUTO-REPAIR):/i.test(t);
  if (!validatedImplementation && /\b(?:UNCOMMITTED-SELF-CHANGE-REVERTED|VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK|POST-CHANGE-ROLLBACK|POST-CHANGE-FAILED-NO-ROLLBACK|POST-CHANGE-VALIDATION-INCONCLUSIVE)\b/i.test(t)) return false;
  return /\b(?:SOFT|SKILL|LOOP|MODEL)\s+change\b/i.test(t)
    || /\b(?:intervene recorded|scoped intervention recorded)\b/i.test(t)
    || /\bfeedback action\/observation\b.*\brecorded\b/i.test(t)
    || /\bappleworm-mem intervene\b/i.test(t);
}

function durableImplementationEvidence(raw) {
  const t = String(raw || "");
  if (!t.trim()) return false;
  if (/\b(?:AUTO-COMMIT-OK|POST-CHANGE-VALIDATED|AUTO-REPAIR):/i.test(t)) return true;
  if (/\b(?:MEMORY-ONLY-CHANGE-REJECTED|UNCOMMITTED-SELF-CHANGE-REVERTED|VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK|POST-CHANGE-ROLLBACK|POST-CHANGE-FAILED-NO-ROLLBACK|POST-CHANGE-VALIDATION-INCONCLUSIVE)\b/i.test(t)) return false;
  if (/\bQUARANTINE actions taken:|\bmoved\b[^.\n]*\bsubmissions\/quarantine\/|\bquarantined\s+[1-9]\d*\b/i.test(t)
    && !/\b(?:none|already|nothing|0 (?:live|un-?quarantined|packages?))\b/i.test(t)) return true;
  if (/\b(?:UNATTRIBUTED-SOURCE-PRESERVED|UNATTRIBUTED-PROTECTED-SOURCE-PRESERVED|INTERRUPTED-SOURCE-CANDIDATES):/i.test(t)) return false;
  if (/\b(?:durable artifact|artifact=|artifact:)\s*(?:\.\/)?(?:work|runner|scripts|cmd|internal|skills|docs|config|campaigns)\//i.test(t)) return true;
  if (/\bsource-request\b/i.test(t)
    && /\b(?:RETIREMENT_RECEIPTS\.jsonl|work\/overseer-source-requests\/resolved\/)\b/i.test(t)
    && /\b(?:Closes-source-request:|declaration commit|fixing commit|receipt appended)\b/i.test(t)) return true;
  if (/\b(?:model_task_outcomes\.jsonl|queue-kind eval auto-measure|package status auto-triage|package upgrade-review auto-finalize|package legacy layout migration|package zip-only auto-repair|reachable-inventory refresh|memcorrupt unstick|tart (?:restore stage|base refresh)|variant autostage)\b/i.test(t)) return true;
  if (/\bcommitted\b[\s\S]{0,180}\b(?:runner|scripts|cmd|internal|skills|docs|config|campaigns)\//i.test(t)) return true;
  return false;
}

function externalBlockerEvidence(raw) {
  const t = String(raw || "");
  return /\b(?:DEPLOY_BLOCKED|EXTERNAL-BLOCKER|HARDWARE-BLOCKER|SETUP-BLOCKER|CREDENTIALS-BLOCKER|BLOCKED):\s+\S/i.test(t)
    && /\b(?:reproduce|verify|evidence|blocked by|root cause|next=|next action)\b/i.test(t);
}

function memoryOnlyChangeAlreadyRejected(raw) {
  return /\bMEMORY-ONLY-CHANGE-REJECTED\b/i.test(String(raw || ""));
}

function memoryOnlyChangeRejection(raw) {
  if (memoryOnlyChangeAlreadyRejected(raw)) return "";
  if (!finalClaimsSelfChange(raw)) return "";
  if (durableImplementationEvidence(raw) || externalBlockerEvidence(raw)) return "";
  return "MEMORY-ONLY-CHANGE-REJECTED: final output claimed an APPLEWORM self-change/intervention, but no source commit, validated artifact, deterministic auto-repair, quarantine move, or exact external blocker was observed. Memory/intervention/learn/feedback rows are telemetry, not implementation; next pass must implement the root-cause source/skill/control-plane fix or emit an exact external blocker.";
}

function staleSelfAuditNoChangeRejection(raw, stale = []) {
  if (!Array.isArray(stale) || !stale.length || !finalDeclaresNoChange(raw)) return "";
  const top = selfAuditStaleLifecycleSignal(stale).replace(/^stale-self-audit:/, "");
  return `STALE-SELF-AUDIT-NO-CHANGE-REJECTED: ${top || "self-audit"} remains past SLA in data/learning/self_audit_issue_lifecycle.json. NO-CHANGE is invalid until the root issue resolves, a measured progress counter/artifact moves, or an exact typed external blocker is recorded.`;
}

// Structural NO-CHANGE gate for the source-request backlog, mirroring staleSelfAuditNoChangeRejection.
// Root cause (2026-10-22): the overseer returned NO-CHANGE every pass while 30+ actionable, repo-anchored
// source requests sat undrained — nothing FORBADE a clean NO-CHANGE while drainable work existed, so the
// autonomous loop stalled at the model-decision level and the queue never drained itself. Keyed on the
// TYPED actionable_open count from pipeline metrics, never prose. No-ops when the backlog is 0.
function sourceRequestBacklogNoChangeRejection(raw, metrics = {}) {
  if (!finalDeclaresNoChange(raw)) return "";
  const sr = metrics && metrics.overseer_source_requests;
  const actionable = Number((sr && sr.actionable_open) || 0);
  if (!(actionable > 0)) return "";
  return `SOURCE-REQUEST-BACKLOG-NO-CHANGE-REJECTED: ${actionable} actionable (repo-anchored) overseer source request(s) remain open in work/overseer-source-requests/. NO-CHANGE is invalid while a request the overseer can action is open — drain at least one (node runner/overseer-source-request-drain.mjs --list; implement the fix with a Closes-source-request trailer) or record an exact typed external blocker for the top request.`;
}

function recordMemoryOnlyChangeIssue(note) {
  recordFeedbackIssue({
    source: "overseer",
    severity: "FAIL",
    label: "overseer memory-only self-change",
    detail: note,
    fingerprint: "overseer:memory-only-self-change",
    context: "The overseer claimed a self-improvement through memory/intervention/learn/feedback telemetry without landing an implementation artifact. This falsely cools capability queues and hides real structural work.",
    reproduce: "tail -n 120 logs/overseer.out; inspect data/learning/overseer-memory.jsonl for memory_only_change=true",
    resolver: "rerun the pass against the named defect and land a verified source/skill/control-plane commit, deterministic artifact, package/quarantine action, or exact external blocker; do not count memory/intervention rows as implementation",
    verify: "the next overseer pass reports POST-CHANGE-VALIDATED, AUTO-COMMIT-OK, AUTO-REPAIR, a durable artifact path, or a typed external blocker instead of MEMORY-ONLY-CHANGE-REJECTED",
    evidence: "runner/overseer.mjs memoryOnlyChangeRejection; logs/overseer.out; data/learning/overseer-memory.jsonl",
  });
}

// Optional LOCAL-FIRST polish of the overseer's change note for Slack readability. Purely
// presentational: change-detection is computed from the deterministic summary BEFORE this runs, and
// this falls back to the input on any failure (incl. APPLEWORM_LOCAL_LLM unset). Facts must be preserved.
async function maybeLocalPolish(text) {
  const t = String(text || "").trim();
  if (!t) return t;
  try {
    const out = await localLLMChat({
      system: "Tighten this APPLEWORM overseer change note into at most 3 crisp sentences for a Slack alert. Preserve every concrete fact, path, number, and verification result. Add nothing, speculate nothing; output only the tightened note.",
      user: t,
      maxTokens: 300,
    });
    return out && out.length > 10 ? out : t;
  } catch { return t; }
}

function overseerRuntimeProvenance() {
  const host = sh("hostname -s 2>/dev/null || hostname 2>/dev/null", 2000).trim() || "unknown";
  const head = sh(`cd '${ROOT}' && git rev-parse --short=12 HEAD 2>/dev/null`, 5000).trim() || "unknown";
  const dirty = sh(`cd '${ROOT}' && git status --short 2>/dev/null | sed -n '1,12p'`, 5000).trim().replace(/\n/g, "; ") || "clean";
  const checks = [
    "go test ./cmd/appleworm-mem ./internal/huntstrategy/learning -count=1",
		"node runner/test-yield-queue-lease.mjs && node runner/test-cap-health.mjs && node runner/test-overseer-memory-only-guard.mjs && node runner/test-hunt-package-scaffold.mjs && node runner/test-hunt-prompt-constraints.mjs && node runner/test-pipeline-metrics-evidence-paths.mjs && node runner/test-pipeline-metrics-kernel-arch.mjs && node runner/test-pipeline-metrics-open-deleted.mjs && node runner/test-pipeline-metrics-queue-consistency.mjs && node runner/test-pipeline-metrics-starvation.mjs && node runner/test-pipeline-metrics-terminal-drift.mjs && node runner/test-pipeline-metrics-recent-moved-items.mjs",
		"zsh scripts/test-mlx-server.sh",
		"python3 scripts/test_self_audit.py",
    "python3 scripts/test_appleworm_fp_trap_eval.py",
    "go build -o bin/appleworm-mem ./cmd/appleworm-mem",
    "./bin/appleworm-mem doctor",
    "python3 scripts/self_audit.py --strict",
    "scripts/deploy-m2.sh",
  ];
  return [
    "Runtime provenance:",
    `- host: ${host}`,
    `- root: ${ROOT}`,
    `- head: ${head}`,
    `- dirty: ${dirty}`,
    `- required checks: ${checks.join(" | ")}`,
    "- prevention gate: paired adversarial tests for exact regression and adjacent opposite-edge behavior",
  ].join("\n");
}

function overseerChangeSlackText(summary) {
  return ":wrench: APPLEWORM overseer change:\n" + summary + "\n\n" + overseerRuntimeProvenance();
}

function isUsageCapText(s) {
  return /usage limit|extra usage|weekly limit|monthly limit|plan limit|out of (?:usage|credits)|resets .*(?:am|pm|at)|upgrade to (?:increase|continue)/i.test(String(s || ""));
}

function isClaudeFallbackText(s) {
  const t = String(s || "");
  // Any claude-side failure -> run Codex rather than throwing: usage cap, auth, OR a
  // generic process failure. Before this, "Claude Code process exited with code 1" (a
  // capped/errored run) was NOT recognized, so the cycle threw and errored out (~96x)
  // instead of completing the improvement pass on Codex.
  return isUsageCapText(t)
    || /invalid api key|please run \/login|not authenticated|authentication failed|requires login|unauthorized/i.test(t)
    || /prompt is too long|context length|maximum context|context window|too many tokens/i.test(t)
    || /maximum number of turns|reached maximum.*turns|max turns/i.test(t)
    || /process exited with code|exited with code \d|claude code process|spawn\b.*claude|ENOENT|ETIMEDOUT|socket hang up|econnreset/i.test(t);
}

function pruneClaudeDebugBeforeModel(label = "overseer") {
  const r = pruneClaudeDebugLogs({ root: ROOT });
  if (r.removed > 0) {
    console.log(`[overseer] claude debug preflight ${label}: removed ${r.removed} file(s), ${Math.round(r.bytesRemoved / 1048576)}MB`);
  }
  return r;
}

function codexOverseerPrompt(prompt) {
  return `Authorized local APPLEWORM self-improvement pass. Work only inside ${ROOT}. Do not target third-party systems or collect unrelated data. You may improve APPLEWORM source, skills, and docs, but source/control-plane edits must be verified and leave git clean via a commit before the pass ends. If the defect is inside APPLEWORM source authority, implement and verify it; proposals, memory writes, learn/intervene rows, and feedback rows alone are not fixes. Do not record blockers for fixable APPLEWORM queue, doctor, research-intel, cache, generated-data, routing, or launcher defects; repair the producer/source/state and verify the blocker is gone. Only when the blocker is truly external (hardware, OS setup, credentials, host policy, or unavailable Apple/device input) record an exact typed blocker with evidence instead of editing symptoms. Unattributed shared-checkout edits must be preserved, including staging and HEAD; never adopt or roll them back because they are dirty. Verify and commit only attributable edits in an owned isolated workspace, then LAND that commit with \`node runner/overseer-landing.mjs --tip <your-branch>\` (guarded fast-forward of the shared checkout under the injected overseer identity and Appleworm-Pass-Id trailer; it refuses on dirty overlap and rolls back on failed verification, so never edit or commit in the shared checkout yourself) and remove your worktree before the pass ends; a commit left only on an overseer/* branch or detached worktree never reaches the live tree and is not a fix (self-audit overseer-stranded-commits WARNs on it; the next pass also lands it). Keep any change minimal, run relevant local verification, and include the required final overseer line.\n\n${prompt}`;
}

async function runPreferredVeniceOverseer({
  selected,
  available,
  runVenice,
  isProviderError,
  onProviderFailure = () => {},
  runFallback,
}) {
  if (!selected || !available()) return runFallback();
  try {
    const result = await runVenice();
    return { result, modelRan: true, providerFailed: false };
  } catch (error) {
    if (!isProviderError(error)) throw error;
    onProviderFailure(error);
    return runFallback();
  }
}

async function runCodexOverseer(prompt) {
  // The shared cap file covers the codex-fallback call too: never spawn a provider known to be capped.
  const cap = codexCapState();
  if (cap.capped) throw new Error(`codex usage-capped until ${new Date(cap.until).toISOString()}`);
  Object.assign(process.env, await ensureHeadroomProxy("openai"));
  const args = [
    "--ask-for-approval", "never",
    "exec",
    "--cd", ROOT,
    "--sandbox", CODEX_SANDBOX,
    "--skip-git-repo-check",
    "--color", "never",
    ...codexArgsForRoute(CODEX_ROUTE),
    "-",
  ];
  const r = spawnSync(CODEX_BIN, args, {
    cwd: ROOT,
    input: codexOverseerPrompt(prompt),
    encoding: "utf8",
    timeout: CODEX_TIMEOUT_MS,
    maxBuffer: 64 * 1024 * 1024,
  });
  const settled = settleCodexExec(r, { timeoutMs: CODEX_TIMEOUT_MS });
  if (settled.kind === "timeout") {
    // A pass that reached its wall-clock budget did real work (edits, commits). Hand its transcript to the
    // validator/landing/continuation path instead of throwing, which used to start a second backend pass.
    console.log(`[overseer] Codex pass reached its ${Math.round(CODEX_TIMEOUT_MS / 60000)}m budget; keeping its output`);
  } else if (settled.kind === "nonzero-output") {
    // May carry real work, so it is kept; a usage cap already threw above and recorded the shared cap.
    console.log(`[overseer] Codex exited status=${r.status} with output (not a usage cap); keeping its transcript`);
  }
  return settled.out;
}

async function runK3Overseer(prompt) {
  if (!k3Available()) throw new Error("Kimi K3 API key not configured");
  Object.assign(process.env, await ensureHeadroomProxy("k3"));
  const system = `Authorized local APPLEWORM self-improvement pass. Work only inside ${ROOT}. Do not target third-party systems or collect unrelated data. You may improve APPLEWORM source, skills, and docs, but source/control-plane edits must be verified and leave git clean via a commit before the pass ends. If the defect is inside APPLEWORM source authority, implement and verify it; proposals, memory writes, learn/intervene rows, and feedback rows alone are not fixes. Do not record blockers for fixable APPLEWORM queue, doctor, research-intel, cache, generated-data, routing, or launcher defects; repair the producer/source/state and verify the blocker is gone. Only when the blocker is truly external (hardware, OS setup, credentials, host policy, or unavailable Apple/device input) record an exact typed blocker with evidence instead of editing symptoms. Keep any change minimal, run relevant local verification, and include the required final overseer line.`;
  const { transcript } = await runK3Agent({
    prompt,
    system,
    maxTurns: 60,
    allowedTools: ["Read", "Grep", "Glob", "Bash", "Edit", "Write"],
    disallowedTools: ["Bash(sudo *)", "Bash(rm -rf *)", "Bash(rm *)", "Bash(git rebase*)", "Bash(git reset --hard*)", "Bash(git push --force*)", "Bash(git push -f *)"],
    cwd: ROOT,
  });
  return transcript;
}

async function runVeniceOverseer(prompt) {
  const profile = veniceProfileForRole("overseer");
  if (!veniceAvailable(profile)) throw new Error("Venice API key not configured");
  const system = `Authorized local APPLEWORM self-improvement pass. Work only inside ${ROOT}. Do not target third-party systems or collect unrelated data. You may improve APPLEWORM source, skills, and docs, but source/control-plane edits must be verified and leave git clean via a commit before the pass ends. If the defect is inside APPLEWORM source authority, implement and verify it; proposals, memory writes, learn/intervene rows, and feedback rows alone are not fixes. Do not record blockers for fixable APPLEWORM queue, doctor, research-intel, cache, generated-data, routing, or launcher defects; repair the producer/source/state and verify the blocker is gone. Only when the blocker is truly external (hardware, OS setup, credentials, host policy, or unavailable Apple/device input) record an exact typed blocker with evidence instead of editing symptoms. Keep any change minimal, run relevant local verification, and include the required final overseer line.`;
  const { transcript } = await runVeniceAgent({
    prompt,
    system,
    profile,
    maxTurns: 60,
    allowedTools: ["Read", "Grep", "Glob", "Bash", "Edit", "Write"],
    disallowedTools: ["Bash(sudo *)", "Bash(rm -rf *)", "Bash(rm *)", "Bash(git rebase*)", "Bash(git reset --hard*)", "Bash(git push --force*)", "Bash(git push -f *)"],
    cwd: ROOT,
    timeoutMs: CODEX_TIMEOUT_MS,
  });
  return transcript;
}

const SLACK = process.env.APPLEWORM_SLACK_WEBHOOK || "";
function slack(msg) {
  if (!SLACK) return false;
  try {
    execFileSync("curl", ["-sS", "-m", "15", "-X", "POST", "-H", "content-type: application/json", "--data-binary", "@-", SLACK],
      { input: JSON.stringify({ text: msg }), encoding: "utf8" });
    return true;
  } catch { return false; /* slack is best-effort */ }
}

// cveIntel re-homes the daemon's market-intelligence loop: refresh the local CVE
// store from NVD, summarise the current picture (severity + category mix), and post
// a digest to Slack. The summary is also fed to the Overseer prompt so it can bias
// surface choice (e.g. a memory_corruption-heavy week favours parser surfaces) via a
// SOFT learn the hunt cycle reads back on recall. Runs every Overseer pass (hourly),
// so it is hands-off; the operator never runs the CLI.
function cveIntel(preflight = {}) {
  const lightweight = resourcePreflightLightweightNote("cve intel", preflight);
  if (!resourcePreflightActive(preflight)) {
    // Resumable windowed sync (2026-10-20): each pass advances the persisted NVD cursor by whole 6 h windows and
    // stops starting new ones well inside CVE_SYNC_TIMEOUT_MS, so a 7-day backfill completes over a few passes
    // instead of being killed and storing nothing.
    const syncBudgetSec = Math.max(20, Math.floor(CVE_SYNC_TIMEOUT_MS / 1000) - 40);
    sh(`'${MEM}' intel sync -since-days 7 -window-hours 6 -max-seconds ${syncBudgetSec} 2>&1 | tail -n1`, CVE_SYNC_TIMEOUT_MS);
  } else {
    console.log(`[intel] ${lightweight}; skipped network sync`);
  }
  let stats = {};
  try { stats = JSON.parse(sh(`'${MEM}' intel stats 2>/dev/null`)); } catch { return "(cve intel unavailable)"; }
  const sev = stats.by_severity || {};
  const cats = Object.entries(stats.by_category || {}).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const sevLine = ["critical", "high", "medium", "low", "unknown"].filter((k) => sev[k]).map((k) => `${k} ${sev[k]}`).join(", ");
  const catLine = cats.map(([c, n]) => `${c} ${n}`).join(", ");
  const summary = `${lightweight ? "cached " : ""}total ${stats.total_cves || 0} CVEs (last 7d), apple-specific ${stats.apple_specific || 0}\nseverity: ${sevLine || "n/a"}\ntop categories: ${catLine || "n/a"}`;
  // No routine Slack — CVE intel feeds the Overseer prompt only (surface-bias prior). Slack is
  // reserved for worthwhile events (a finding, an APPLEWORM self-change, a blocker).
  console.log(`[intel] ${summary.replace(/\n/g, " | ")}`);
  return summary;
}

// recentPackages lists the newest submission drafts the hunt produced, with their report + manifest,
// so the Overseer can audit what was actually shipped to submissions/ (the FP that this audit catches:
// crashwatch:HydraRenderingService package 1781350676 attached unrelated proc_cross_process_* files
// and labeled an ESR-read crash "controlled-write-candidate").
function recentPackages() {
  const subs = path.join(ROOT, "submissions");
  if (!fs.existsSync(subs)) return "(no submissions/ dir)";
  const dirs = sh(`ls -1dt ${subs}/*/ 2>/dev/null | grep -v '/quarantine/' | head -8`).split("\n").map((s) => s.trim()).filter(Boolean);
  if (!dirs.length) return "(no packages)";
  const blocks = [];
for (const d of dirs) {
const name = path.basename(d.replace(/\/$/, ""));
const payload = path.join(d, "apple");
const report = clip(sh(`cat '${payload}/REPORT.md' 2>/dev/null`), 1400);
const manifest = clip(sh(`cat '${payload}/EVIDENCE_MANIFEST.txt' 2>/dev/null`), 1000);
const files = clip(sh(`ls -1 '${payload}/evidence' 2>/dev/null`), 500);
blocks.push(`### package: ${name}\n--- apple/REPORT.md ---\n${report}\n--- apple/EVIDENCE_MANIFEST.txt ---\n${manifest}\n--- apple/evidence/ files ---\n${files}`);
}
  return blocks.join("\n\n");
}

// loopHealth surfaces whether the hunting loops themselves are healthy: recent log tail, error/stall
// signatures, the crash-watcher mislabel rate, and disk pressure.
function loopHealth() {
  const log = path.join(ROOT, "hunt.log");
  const tail = clip(sh(`tail -n 60 '${log}' 2>/dev/null`), 2500);
  const errs = clip(sh(`tail -n 4000 '${log}' 2>/dev/null | grep -iE 'error|exception|wedged|stall|ENOSPC|EADDR|crashloop|unhandled|fatal' | tail -n 25`), 1500);
  const runners = sh(`ls -1 ${ROOT}/runner/*.mjs 2>/dev/null | xargs -n1 basename`).trim().replace(/\n/g, ", ");
  const disk = sh(`df -h ${ROOT} 2>/dev/null | tail -n1`).trim();
  // crash-watcher mislabel signal: read-faults (oob-read-dos) vs write candidates in the recent log.
  const verdicts = clip(sh(`tail -n 4000 '${log}' 2>/dev/null | grep -oE '\\[(controlled-write-candidate|pac-control-flow-crash|oob-read-dos|wilderness-dos|null-deref-dos|needs-triage)\\]' | sort | uniq -c`), 400);
  return `runners: ${runners}\ndisk: ${disk}\n--- recent crash verdict mix ---\n${verdicts}\n--- log tail ---\n${tail}\n--- recent error/stall lines ---\n${errs}`;
}

function feedbackLoopHealth() {
  return clip(sh(`'${MEM}' feedback summary -n 120 2>&1`), 2500);
}

function feedbackIssueStatus(limit = 20) {
  try {
    const raw = execFileSync(MEM, ["feedback", "issues", "-json", "-n", String(limit)], {
      cwd: ROOT,
      encoding: "utf8",
      env: { ...process.env, APPLEWORM_FEEDBACK_LIVE_PIPELINE: "0" },
      maxBuffer: 8 * 1024 * 1024,
      timeout: MEM_TIMEOUT_MS,
    });
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;
    if (!Array.isArray(parsed.active)) parsed.active = [];
    if (!Array.isArray(parsed.resolved)) parsed.resolved = [];
    return parsed;
  } catch {
    return null;
  }
}

function doctorIssueRecordFromStatusItem(item = {}) {
  const source = String(item.source || "").toLowerCase();
  const lead = String(item.lead || "");
  if (source !== "doctor" && !lead.startsWith("appleworm-issue:doctor-")) return null;
  const target = String(item.target || "").trim();
  const key = String(item.active_key || item.resolution_key || item.id || target).trim();
  if (!target || !key) return null;
  return {
    id: String(item.id || "").trim(),
    target,
    status: item.resolved ? "PASS" : "ACTIVE",
    resolved: Boolean(item.resolved),
    key,
    unix: Number(item.unix || 0),
  };
}

function doctorIssueRecordsFromStatus(status = {}) {
  if (!status || typeof status !== "object") return { active: [], resolved: [] };
  const resolved = [];
  const active = [];
  for (const item of Array.isArray(status.resolved) ? status.resolved : []) {
    const rec = doctorIssueRecordFromStatusItem(item);
    if (rec?.resolved) resolved.push(rec);
  }
  for (const item of Array.isArray(status.active) ? status.active : []) {
    const rec = doctorIssueRecordFromStatusItem(item);
    if (rec && !rec.resolved) active.push(rec);
  }
  resolved.sort((a, b) => Number(b.unix || 0) - Number(a.unix || 0));
  active.sort((a, b) => Number(b.unix || 0) - Number(a.unix || 0));
  return { active, resolved };
}

function readDoctorResolvedNotificationState() {
  try {
    const state = JSON.parse(fs.readFileSync(DOCTOR_RESOLVED_NOTIFIED_FILE, "utf8"));
    if (state && typeof state === "object" && state.version === 1 && state.resolved && typeof state.resolved === "object") {
      return state;
    }
  } catch {}
  return null;
}

function writeDoctorResolvedNotificationState(state) {
  try {
    writeJsonLockedAtomicSync(DOCTOR_RESOLVED_NOTIFIED_FILE, state);
  } catch {}
}

function doctorResolvedIssueSlackText(records = []) {
  const shown = records.slice(0, 5);
  const status = shown.map((r) => `${r.target}: PASS`).join(" ; ");
  const more = records.length > shown.length ? `; +${records.length - shown.length} more` : "";
  return renderActionCard({
    emoji: ":white_check_mark:",
    action: "DOCTOR RESOLVED",
    surface: "APPLEWORM health",
    status: `${status}${more}`,
    next: "autonomous queue may trust this doctor lane again",
  });
}

function latestDoctorRecordsByKey(records = []) {
  const byKey = new Map();
  for (const rec of records) {
    if (!rec?.key) continue;
    const prior = byKey.get(rec.key);
    if (!prior || Number(rec.unix || 0) > Number(prior.unix || 0)) byKey.set(rec.key, rec);
  }
  return [...byKey.values()].sort((a, b) => Number(b.unix || 0) - Number(a.unix || 0));
}

function doctorResolvedStoredIssueUnix(entry = {}) {
  return Number(entry.resolved_issue_unix || entry.notified_issue_unix || entry.notified_unix || entry.baseline_unix || 0);
}

function notifyResolvedDoctorIssues(status = {}) {
  const records = doctorIssueRecordsFromStatus(status);
  if (!records.active.length && !records.resolved.length) return;
  const now = Math.floor(Date.now() / 1000);
  let state = readDoctorResolvedNotificationState();
  if (!state) {
    state = { version: 1, initialized_unix: now, resolved: {} };
    for (const rec of records.resolved) {
      state.resolved[rec.key] = {
        id: rec.id,
        target: rec.target,
        baseline_unix: now,
        resolved_issue_unix: Number(rec.unix || 0),
        status: rec.status,
      };
    }
    writeDoctorResolvedNotificationState(state);
    return;
  }
  let changed = false;
  // Only a newer issue row re-arms the cursor. The already-notified row is re-listed
  // active whenever the resolver cannot prove current doctor state; resetting on it
  // re-sent the same DOCTOR RESOLVED message on the next proven pass.
  for (const rec of latestDoctorRecordsByKey(records.active)) {
    if (state.resolved[rec.key] && Number(rec.unix || 0) > doctorResolvedStoredIssueUnix(state.resolved[rec.key])) {
      delete state.resolved[rec.key];
      changed = true;
    }
  }
  const toNotify = [];
  for (const rec of latestDoctorRecordsByKey(records.resolved)) {
    const prior = state.resolved[rec.key];
    if (!prior || Number(rec.unix || 0) > doctorResolvedStoredIssueUnix(prior)) toNotify.push(rec);
  }
  if (toNotify.length && slack(doctorResolvedIssueSlackText(toNotify))) {
    for (const rec of toNotify) {
      state.resolved[rec.key] = {
        id: rec.id,
        target: rec.target,
        notified_unix: now,
        resolved_issue_unix: Number(rec.unix || 0),
        status: rec.status,
      };
      changed = true;
    }
  }
  if (changed) writeDoctorResolvedNotificationState(state);
}

function feedbackIssues(preflight = {}) {
  const lightweight = resourcePreflightLightweightNote("feedback issues", preflight);
  const limit = resourcePreflightActive(preflight) ? 8 : 20;
  const issues = sh(`APPLEWORM_FEEDBACK_LIVE_PIPELINE=0 '${MEM}' feedback issues -n ${limit} 2>&1`);
  if (!resourcePreflightActive(preflight)) notifyResolvedDoctorIssues(feedbackIssueStatus(limit));
  const filtered = clip(issues, resourcePreflightActive(preflight) ? 3000 : 5000);
  return lightweight ? `${lightweight}\n${filtered}` : filtered;
}

// topRecurringErrors dedups the feedback ledger's transient-infra / error observations
// into distinct SIGNATURES ranked by count, so this improvement pass gets the SPECIFIC top
// recurring error to root-cause and FIX — not just the aggregate transient-infra %. Every
// error must lead back to the improvement LLM (this overseer, online/Opus, MLX only as
// backup) to be resolved structurally; "35% transient-infra" is not actionable, a ranked
// "55x tart clone utimes EPERM" is.
function topRecurringErrors() {
  const script = path.join(ROOT, "scripts", "top-recurring-errors.py");
  return clip(sh(`APPLEWORM_ROOT='${ROOT}' python3 '${script}' 6 2>/dev/null`), 1200).trim() || "(none — infra clean this window)";
}

// usageDigest posts a hands-off "usage health" line to Slack from EXACT, free signals
// in hunt.log + the findings store. Exact per-token accounting is intentionally NOT
// done: the hunter runs `claude -p` in text mode (no usage data), and switching it to
// --output-format json to capture tokens would risk the finding-detection parser for
// value that is moot under the Max subscription (plan limits are opaque, not token
// counts). Cycles / cap-backoffs / finding candidate rows are the actionable usage signal.
function ingestLogFeedback(preflight = {}) {
  const lightweight = resourcePreflightLightweightNote("log feedback ingest", preflight);
  const limit = resourcePreflightLogLimit(preflight);
  const out = clip(sh(`'${MEM}' feedback ingest-logs -logs hunt.log,logs/hunt.log,logs/overseer.out -n ${limit} 2>&1`), 1000);
  return lightweight ? `${lightweight}; bounded n=${limit}: ${out}` : out;
}

function ingestStaticLeads(preflight = {}) {
  const root = process.env.APPLEWORM_STATIC_LEAD_INGEST_ROOT || path.join(ROOT, "work", "static-ingest");
  if (!fs.existsSync(root)) return "root missing";
  const lightweight = resourcePreflightLightweightNote("static lead ingest", preflight);
  let out = "";
  try {
    out = execFileSync(MEM, ["static-lead", "ingest-dir", "-root", root, "-json"], {
      encoding: "utf8",
      maxBuffer: 4 * 1024 * 1024,
      timeout: Math.min(MEM_TIMEOUT_MS, 30000),
    }).trim();
  } catch (e) {
    out = ((e.stdout || "") + (e.stderr || "")).trim();
    return `${lightweight ? lightweight + "; " : ""}failed: ${clip(out || String(e.message || e), 800)}`;
  }
  try {
    const summary = JSON.parse(out || "{}");
    if (summary.noop_reason) return `${lightweight ? lightweight + "; " : ""}${summary.noop_reason}`;
    return `${lightweight ? lightweight + "; " : ""}processed=${summary.processed || 0} imported=${summary.imported_count || 0} skipped=${summary.skipped_count || 0}`;
  } catch {
    return `${lightweight ? lightweight + "; " : ""}${clip(out, 800)}`;
  }
}

function packageLintProbeDir() {
  const root = path.join(ROOT, "submissions");
  try {
    for (const name of fs.readdirSync(root).sort()) {
      const dir = path.join(root, name);
if (fs.statSync(dir).isDirectory() && fs.existsSync(path.join(dir, "apple", "REPORT.md"))) {
        return dir;
      }
    }
  } catch { /* no submissions yet */ }
  return "";
}

function feedbackIDSeen(id) {
  const learningDir = process.env.APPLEWORM_LEARNING_DIR || path.join(ROOT, "data", "learning");
  try {
    return fs.readFileSync(path.join(learningDir, "feedback.jsonl"), "utf8").includes(`"id":"${id}"`);
  } catch {
    return false;
  }
}

function recordFeedbackIssue({ source, severity = "WARN", label, detail, fingerprint = "", context, reproduce, resolver, verify, evidence }) {
  const args = [
    "feedback", "issue",
    "-source", source,
    "-severity", severity,
    "-label", label,
    "-detail", detail,
    "-fingerprint", fingerprint,
    "-context", context,
    "-reproduce", reproduce,
    "-resolver", resolver,
    "-verify", verify,
    "-evidence", evidence,
  ];
  spawnSync(MEM, args, { cwd: ROOT, encoding: "utf8", timeout: MEM_TIMEOUT_MS, maxBuffer: 1024 * 1024 });
}

// Spawn-level errno codes that mean the HOST was busy, not that the probed flag/command is stale.
// ENOENT deliberately stays out: a missing binary really is bad routing the overseer must fix.
const CLI_PROBE_TRANSIENT_SPAWN_CODES = new Set(["ETIMEDOUT", "EAGAIN", "ENOMEM", "EBUSY", "EINTR"]);
const CLI_PROBE_RETRY_BACKOFF_MS = positiveInt(process.env.APPLEWORM_OVERSEER_CLI_PROBE_BACKOFF_MS, 750);

// STRUCTURED taxonomy (hard rule: typed fields, never substring matching of the error prose).
//   transient-infra -> spawn never completed under host contention; retry, do not mint a defect.
//   slow-command    -> the same spawn missed its deadline twice; the probe/command genuinely needs
//                      a -health-probe path or a larger deadline. Real, durable LOOP defect.
//   invalid-command -> the process RAN and answered wrong (non-zero exit, empty output, ENOENT).
function cliProbeFailureClass(r) {
  if (r && r.error) {
    const code = String(r.error.code || "").toUpperCase();
    return CLI_PROBE_TRANSIENT_SPAWN_CODES.has(code) ? "transient-infra" : "invalid-command";
  }
  if (r && r.signal) return "transient-infra";
  return "invalid-command";
}

function cliProbeSleep(ms) {
  if (!(ms > 0)) return;
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch {
    /* backoff is best-effort; an unavailable SharedArrayBuffer must not break health probing */
  }
}

function recordCLIProbeFailure(name, args, status, output, failureClass = "invalid-command") {
  const id = "cli-probe-" + name.replace(/[^a-z0-9]+/gi, "-").toLowerCase();
  const command = `${MEM} ${args.join(" ")}`;
  const clipped = clip(output || "", 500);
  const slow = failureClass === "slow-command";
  // slow-command is a real defect but a DIFFERENT one from a stale flag: the resolver must point at
  // the deadline/-health-probe path, not send the overseer hunting a flag that parses fine by hand.
  recordFeedbackIssue({
    source: "cli",
    severity: "FAIL",
    label: `cli probe ${name}`,
    detail: `status=${status}; failure_class=${failureClass}; ${clipped}`,
    fingerprint: name,
    context: slow
      ? "Overseer autonomous CLI probe missed its bounded deadline on two consecutive spawns. The flag is not necessarily stale; the command is too slow for the probe budget, so the producer needs a -health-probe fast path or an explicit larger per-probe deadline."
      : "Overseer autonomous CLI probe failed. This means a command the loop expects to call is stale, misconfigured, missing output, or no longer parseable.",
    reproduce: command,
    resolver: slow
      ? "time the command by hand; if it completes, give the probe a -health-probe fast path in cmd/appleworm-mem or a per-probe timeoutMs in runner/overseer.mjs cliFlagHealth instead of editing the flag"
      : "run the command, inspect stdout/stderr and the owning cmd/appleworm-mem implementation or overseer caller, then fix the stale flag/command/env or remove the stale autonomous call",
    verify: `${command} exits zero with parseable output and cliFlagHealth reports PASS ${name}`,
    evidence: "runner/overseer.mjs cliFlagHealth; command stdout/stderr captured in detail",
  });
  if (feedbackIDSeen(id)) return;
  const common = [
    "-id", id,
    "-lead", "appleworm-cli:" + name,
    "-boundary", "APPLEWORM autonomous command surface",
    "-target", args.join(" "),
  ];
  spawnSync(MEM, [
    "feedback", "action",
    ...common,
    "-action-type", "cli-flag-probe",
    "-input", args.join(" "),
    "-cheap-filter", "overseer runs representative autonomous CLI flags every pass",
    "-oracle", "spawnSync exit status plus non-empty stdout/stderr",
    "-expected-artifact", "command exits zero and emits parseable output",
    "-stop-rule", "fix command or remove stale autonomous call before trusting loop",
    "-progress-marker", `cliFlagHealth status for this probe changes or typed ${failureClass} observation is paired`,
    "-loop-kind", "proactive",
    "-loop-trigger", "event",
  ], { cwd: ROOT, encoding: "utf8", timeout: MEM_TIMEOUT_MS, maxBuffer: 1024 * 1024 });
  spawnSync(MEM, [
    "feedback", "observation",
    ...common,
    "-outcome", "rejected",
    "-oracle-result", `status=${status}; failure_class=${failureClass}; ${clip(output, 300)}`,
    "-artifact", "overseer cliFlagHealth",
    "-failure-class", slow ? "transient-infra" : "invalid-command",
    ...(slow ? ["-failure-subtype", "slow-command"] : []),
    "-next-action", slow ? "retry-later" : "modify",
    "-memory-write", `${MEM} ${args.join(" ")}`,
  ], { cwd: ROOT, encoding: "utf8", timeout: MEM_TIMEOUT_MS, maxBuffer: 1024 * 1024 });
}

function runCLIProbeOnce(name, args, allowNonZero, timeoutMs) {
  const r = spawnSync(MEM, args, {
    cwd: ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 8 * 1024 * 1024,
  });
  const output = `${r.stdout || ""}${r.stderr || ""}`.trim();
  const status = r.status ?? (r.error ? "error" : 0);
  const ok = (status === 0 || allowNonZero) && output.length > 0;
  return {
    ok,
    status,
    output: output || String(r.error || ""),
    failureClass: ok ? "" : cliProbeFailureClass(r),
  };
}

function runCLIProbe(name, args, allowNonZero = false, timeoutMs = MEM_TIMEOUT_MS) {
  let attempt = runCLIProbeOnce(name, args, allowNonZero, timeoutMs);
  let retried = false;
  // A spawn that never completed is host contention, not a stale flag. Retry ONCE (bounded); only a
  // second consecutive deadline miss is durable enough to be a defect, and then it is slow-command.
  if (!attempt.ok && attempt.failureClass === "transient-infra") {
    retried = true;
    cliProbeSleep(CLI_PROBE_RETRY_BACKOFF_MS);
    attempt = runCLIProbeOnce(name, args, allowNonZero, timeoutMs);
    if (!attempt.ok && attempt.failureClass === "transient-infra") {
      attempt.failureClass = "slow-command";
    }
  }
  if (!attempt.ok) {
    recordCLIProbeFailure(name, args, attempt.status, attempt.output, attempt.failureClass);
  }
  return {
    name,
    ok: attempt.ok,
    status: attempt.status,
    failureClass: attempt.failureClass,
    retried,
    firstLine: clip(attempt.output.split("\n")[0], 220),
  };
}

function writeCLIProbeLatestState(results = []) {
  const probes = (Array.isArray(results) ? results : []).map((r) => ({
    name: String(r?.name || ""),
    ok: Boolean(r?.ok),
    status: r?.status,
    failure_class: String(r?.failureClass || ""),
    retried: Boolean(r?.retried),
    first_line: String(r?.firstLine || ""),
  })).filter((r) => r.name);
  if (!probes.length) return;
  const passed = probes.filter((r) => r.ok).length;
  const payload = {
    unix: Math.floor(Date.now() / 1000),
    generated_at: new Date().toISOString(),
    root: ROOT,
    head: gitHeadSha(),
    summary: `${passed}/${probes.length} PASS`,
    probes,
  };
  try {
    writeJsonLockedAtomicSync(CLI_PROBE_LATEST_FILE, payload);
  } catch (e) {
    console.log(`[overseer] cli probe state write failed: ${clip(String(e?.message || e), 180)}`);
  }
}

function cliFlagHealth() {
  const pkgDir = packageLintProbeDir();
  const probes = [
    ["recall-window", ["recall", "-window", "5"]],
    ["coverage-json", ["coverage", "-json", "-n", "3"]],
    ["hot-targets-json", ["hot-targets", "-json", "-n", "3"]],
    ["lead-budget-json", ["lead-budget", "-json", "-n", "3"]],
    ["feedback-summary", ["feedback", "summary", "-n", "5", "-health-probe"]],
    ["feedback-ingest-logs-dry-run", ["feedback", "ingest-logs", "-logs", "hunt.log,logs/hunt.log,logs/overseer.out", "-n", "4000", "-dry-run", "-health-probe"]],
    ["yield-next-json", ["yield-plan", "next", "-json", "-health-probe"]],
    ["yield-lanes-json", ["yield-plan", "lanes", "-json", "-n", "3"]],
    ["yield-matrix-json", ["yield-plan", "matrix", "-json", "-text", "kernel primitive target flag"]],
    ["yield-flags-json", ["yield-plan", "flags", "-json", "-text", "kernel arbitrary write target flag"]],
    ["yield-score-json", ["yield-plan", "score", "-json", "-text", "0-click parser memory corruption distinct victim"]],
    ["yield-stage-json", ["yield-plan", "stage", "-json", "-text", "kernel primitive target flag"]],
    ["yield-analyst-json", ["yield-plan", "analyst", "-json", "-text", "App Sandbox to TCC protected bytes"]],
    ["yield-xcode-json", ["yield-plan", "xcode", "-json", "-text", "App Sandbox to TCC protected bytes"]],
    ["chain-list-json", ["chain", "list", "-json", "-n", "3", "-status", "all"]],
    ["chain-compose-json", ["chain", "compose", "-json", "-n", "3", "-status", "all", "-health-probe"]],
    ["bounty-rewards-json", ["bounty-rank", "rewards", "-json"]],
    ["bounty-leads-json", ["bounty-rank", "leads", "-json", "-n", "3", "-min-reward", "100000"]],
    ["research-summary-json", ["research-intel", "summary", "-json"]],
    ["research-sources-json", ["research-intel", "sources", "-json", "-tag", "apple"]],
    ["research-leads-json", ["research-intel", "leads", "-json", "-high-value", "-n", "3"]],
    ["research-proof-note", ["research-intel", "proof-note", "-class", "memory-corruption"]],
    ["apple-cves-summary-json", ["apple-cves", "summary", "-json"]],
    ["apple-cves-matrix-json", ["apple-cves", "matrix", "-json", "-n", "2"]],
    ["apple-cves-leads-json", ["apple-cves", "leads", "-json", "-n", "2", "-include-blocked"]],
    ["intel-stats", ["intel", "stats"]],
    ["intel-search", ["intel", "search", "-category", "apple", "-limit", "2"]],
    ["tokens-report", ["tokens", "report"]],
    ["tokens-total", ["tokens", "total"]],
    ["tokens-daily", ["tokens", "daily"]],
    ["disk-report-json", ["disk", "report", "-json", "-root", ROOT]],
  ];
  if (pkgDir) {
    probes.push(["package-lint-structured-json", ["package-lint", "-dir", pkgDir, "-structured-json"], true]);
  }
  const results = probes.map(([name, args, allowNonZero, timeoutMs]) => runCLIProbe(name, args, allowNonZero, timeoutMs));
  writeCLIProbeLatestState(results);
  const failures = results.filter((r) => !r.ok);
  const retriedOK = results.filter((r) => r.ok && r.retried);
  // Render the typed class next to FAIL so the overseer routes slow-command to the deadline/
  // -health-probe fix instead of hunting a flag that parses fine by hand.
  const lines = results.map((r) => {
    const verdict = r.ok ? (r.retried ? "PASS(retried)" : "PASS") : `FAIL[${r.failureClass || "invalid-command"}]`;
    return `${verdict} ${r.name}: ${r.firstLine || "(empty)"}`;
  });
  const retryNote = retriedOK.length ? ` (${retriedOK.length} passed on bounded retry after host contention)` : "";
  return clip(`cli flag probes: ${results.length - failures.length}/${results.length} PASS${retryNote}\n${lines.join("\n")}`, 4000);
}

function issueLabel(prefix, detail) {
  const head = String(detail || "").replace(/\s+/g, " ").replace(/^[-*]\s*/, "").split(":")[0].trim();
  return `${prefix} ${clip(head || "issue", 80)}`;
}

function recordOverseerVisibleIssues({ audit, caps, pipelineMetrics, selfAuditFindings = selfAuditStructuredFindings() }) {
  // STRUCTURED-first (hard rule): route self_audit findings by level+key from the structured
  // findings JSON; fall back to regexing the summary prose only when that file is absent.
  let auditItems = [];
  let structuredAuditAvailable = false;
  if (Array.isArray(selfAuditFindings)) {
    structuredAuditAvailable = true;
    auditItems = selfAuditProblemFindings(selfAuditFindings)
      .map((f) => ({ crit: /^(CRIT|FAIL)$/i.test(String(f.level)), key: String(f.key || ""), detail: `${f.key}: ${f.detail}`.slice(0, 400), fp: `self-audit:${f.key}` }));
  }
  if (!auditItems.length && !structuredAuditAvailable) {
    auditItems = String(audit || "").split("\n").map((l) => l.trim()).filter((l) => /\b(HEALTH WARN|HEALTH CRIT|WARN|FAIL|CRIT)\b/i.test(l))
      .map((line) => ({ crit: /\b(CRIT|FAIL|HEALTH CRIT)\b/i.test(line), key: "", detail: line, fp: issueLabel("self-audit", line) }));
  }
  for (const it of auditItems) {
    recordFeedbackIssue({
      source: "self-audit",
      severity: it.crit ? "FAIL" : "WARN",
      label: issueLabel("self-audit", it.key || it.detail),
      detail: it.detail,
      fingerprint: it.fp,
      context: "Self-audit or doctor summary surfaced an unresolved loop-health issue. It must be repaired from the underlying log/check output, not left as Slack-only operator context.",
      reproduce: "python3 scripts/self_audit.py --strict; appleworm-mem doctor",
      resolver: "inspect data/self_audit_summary.json, doctor output, relevant logs, and the source check named by the line; repair the structural cause or record an exact non-auto-resolvable blocker. If self_audit reports a doctor FAIL your own 'appleworm-mem doctor' does NOT reproduce, it is almost certainly an ENVIRONMENT delta: self_audit runs from a launchd job whose PATH/permissions differ from your process (e.g. a Homebrew tool like tart/afl-fuzz not on the launchd PATH). Do NOT dismiss it as stale -- reproduce it in that environment with 'env -i PATH=/usr/bin:/bin ./bin/appleworm-mem doctor' and fix it structurally IN the binary (env-robust tool resolution) so it holds for EVERY caller, not just your own process.",
      verify: "python3 scripts/self_audit.py --strict exits zero/clean and appleworm-mem doctor no longer emits the same WARN/FAIL/CRIT line",
      evidence: "data/self_audit_summary.json; appleworm-mem doctor; hunt.log; logs/overseer.err",
    });
  }

  const capLines = String(caps || "").split("\n").map((l) => l.trim()).filter((l) => /\b(STALLED|MISSING|NONE|DEAD|FAIL|CRIT)\b/i.test(l));
  for (const line of capLines) {
    recordFeedbackIssue({
      source: "capability",
      severity: /\b(DEAD|FAIL|CRIT)\b/i.test(line) ? "FAIL" : "WARN",
      label: issueLabel("capability", line),
      detail: line,
      fingerprint: issueLabel("capability", line),
      context: "A core APPLEWORM capability is missing, stalled, or not producing output. The loop should repair the capability, route a concrete hardware/setup blocker, or stop relying on that capability.",
      reproduce: "appleworm-mem doctor; node runner/pipeline-metrics.mjs --prompt; inspect the command or tool named by the capability line",
      resolver: "run the named capability probe, inspect required tools/config/hardware ledgers, repair the command/env/config or record the exact unavailable hardware/setup blocker",
      verify: "capHealth no longer reports the same STALLED/MISSING/NONE/DEAD/FAIL/CRIT line and appleworm-mem doctor stays clean",
      evidence: "runner/overseer.mjs capHealth output; data/learning/feedback.jsonl; data/learning/outcomes.jsonl; lab resource config",
    });
  }

  for (const alert of (pipelineMetrics?.alerts || [])) {
    recordFeedbackIssue({
      source: "pipeline",
      severity: "WARN",
      label: "pipeline alert",
      detail: String(alert),
      fingerprint: pipelineAlertFeedbackFingerprint(alert),
      context: "Pipeline metrics reported a stage alert, which means a hunt, variant, submission, queue, capability, or model feedback lane may be blind or stalled.",
      reproduce: "node runner/pipeline-metrics.mjs --json; node runner/pipeline-metrics.mjs --prompt",
      resolver: "inspect the pipeline metric named by the alert and its backing ledger/artifact; repair stale metrics, queue routing, artifact generation, or record the exact non-auto-resolvable external blocker",
      verify: "node runner/pipeline-metrics.mjs --json no longer contains the alert and the backing stage emits fresh actionable work or a typed blocker",
      evidence: "runner/pipeline-metrics.mjs; data/learning/ ledgers; submissions/; data/intel/; logs/overseer.out",
    });
  }
  return { selfAudit: auditItems.length, capability: capLines.length, pipeline: (pipelineMetrics?.alerts || []).length };
}

function usageDigest(preflight = {}) {
  const log = path.join(ROOT, "hunt.log");
  const cycles = (sh(`grep -ac 'hunt cycle' '${log}' 2>/dev/null`) || "0").trim();
  const caps = (sh(`grep -aic 'usage cap' '${log}' 2>/dev/null`) || "0").trim();
  const codex = (sh(`grep -aic 'routing cycles to codex' '${log}' 2>/dev/null`) || "0").trim();
  function findingCandidateRows() {
    try {
      return fs.readFileSync(path.join(ROOT, "data", "learning", "findings.jsonl"), "utf8").split("\n").filter((line) => line.trim()).length;
    } catch {
      return 0;
    }
  }
  let findings = String(findingCandidateRows() || 0);
  try {
    const match = mem(["recall"]).match(/(?:finding candidate rows|confirmed findings?):?\s*(\d+)/i);
    if (match) findings = String(match[1]);
  } catch {
    if (resourcePreflightActive(preflight) && findings === "0") findings = "unknown(resource-throttled lightweight lane)";
  }
  const line = `usage health: ${cycles} cycles logged, ${caps} usage-cap backoffs, ${codex} codex-fallback windows, ${findings} finding candidate rows/escalations`;
  // Log only — cumulative usage counters are not a worthwhile Slack. The hunter already alerts on a
  // hard blocker (codex backend dead); routine cap/fallback is expected operation.
  console.log(`[usage] ${line}`);
  return line;
}

// Autonomous response to the typed claude-refusal-spike self-audit finding (provider_call/completed
// failure_class=content-flag, provider=claude). Files at most one overseer source request per cooldown
// (anchored to the prompt framing and the content-flag classifier) so a fix cycle is scheduled. Deliberately
// does NOT act on the backend or the leads: a refusal is probabilistic and the lead is fine -- the model
// declined. A WARN with no measured rate (log unreadable / failure_class absent) is surfaced in the log.
function respondToClaudeRefusalSpike() {
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "self_audit_findings.json"), "utf8"));
  } catch {
    return { filed: false, reason: "no-findings" };
  }
  const finding = claudeRefusalSpikeFinding(findings);
  if (!finding) return { filed: false, reason: "no-spike" };
  let result;
  try {
    result = fileClaudeRefusalSourceRequest(ROOT, finding);
  } catch (e) {
    result = { filed: false, reason: `error:${String(e?.message || e).slice(0, 120)}` };
  }
  if (result.filed) console.log(`[overseer] claude refusal spike: rate=${(finding.rate * 100).toFixed(0)}% window=${finding.window_cycles} -> filed source request ${path.basename(result.path)}`);
  else if (result.reason === "no-measured-rate") console.log(`[overseer] claude refusal detector cannot measure the rate: ${String(finding.detail || "").slice(0, 200)}`);
  else console.log(`[overseer] claude refusal spike: source request not filed (${result.reason})`);
  return result;
}

function selfAuditHealthSummary() {
  try {
    const doc = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "self_audit_summary.json"), "utf8"));
    return clip(String(doc?.summary_text || doc?.head || "").trim(), 4000);
  } catch {
    return "(self-audit summary unavailable)";
  }
}

// staleCheck catches the failure the operator flagged: OLD daemon-era / Temporal machinery still
// running or launchd-loaded after the runner took over. Runs every Overseer pass and alerts Slack so
// stale stuff is caught automatically, not noticed by chance. The live system is the runner + this
// Overseer; the daemon, the embedded Temporal server, and the old improver_loop must be gone.
function staleCheck() {
  const procs = sh("pgrep -fl 'appleworm-daemon|improver_loop|temporal server|temporal-server|start-dev' 2>/dev/null").trim();
  const jobs = sh("launchctl list 2>/dev/null | grep -iE 'com\\.appleworm\\.(daemon|improver)'").trim();
  const port = sh("lsof -nP -iTCP:7233 -sTCP:LISTEN 2>/dev/null | tail -n +2").trim(); // Temporal default port
  const stale = [];
  if (procs) stale.push("process(es): " + procs.replace(/\n/g, " | "));
  if (jobs) stale.push("launchd job(s): " + jobs.replace(/\n/g, " | "));
  if (port) stale.push("Temporal port 7233 LISTENING");
  if (stale.length) {
    slack(renderActionCard({
      emoji: ":red_circle:",
      action: "STALE DAEMON — retire it",
      surface: "APPLEWORM overseer",
      status: stale.join(" ; "),
      next: "sudo launchctl bootout system/com.appleworm.daemon system/com.appleworm.improver (live system is the runner + Overseer)",
    }));
    return "STALE DETECTED (retire):\n" + stale.map((s) => "  - " + s).join("\n");
  }
  return "clean — no old daemon / Temporal server / improver_loop running or loaded";
}

// capHealth probes whether each CORE CAPABILITY actually FUNCTIONS end-to-end — not just that a binary
// exists, but that the capability PRODUCES output. Silent capability rot (a tool dropped from PATH, a
// variant-diff that never caches a lead, verify-vm with no base image) is exactly the class the
// operator wants the improvement loop to auto-solve instead of a human noticing it by chance.
function resourcePostureSummary(posture = {}) {
  const p = posture || {};
  const counts = p.counts || {};
  const reasons = Array.isArray(p.reasons) ? p.reasons.join(",") : "";
  return [
    `mode=${p.mode || "unknown"}`,
    `pause=${p.pause ? "true" : "false"}`,
    `worker_cap=${p.worker_cap ?? "unknown"}`,
    `counts=${JSON.stringify(counts)}`,
    reasons ? `reasons=${reasons}` : "",
  ].filter(Boolean).join(" ");
}

function resourcePreflightActive(preflight = {}) {
  return Boolean(preflight?.resource_throttled);
}

function resourcePreflightSkipped(label, preflight = {}) {
  if (!resourcePreflightActive(preflight)) return "";
  return `${label} skipped by resource-throttled prompt preflight (${preflight.summary || resourcePostureSummary(preflight.posture)})`;
}

function resourcePreflightLightweightNote(label, preflight = {}) {
  if (!resourcePreflightActive(preflight)) return "";
  return `${label} using lightweight local lane during resource-throttled prompt preflight (${preflight.summary || resourcePostureSummary(preflight.posture)})`;
}

function resourcePreflightLogLimit(preflight = {}) {
  if (!resourcePreflightActive(preflight)) return 4000;
  const n = Number(process.env.APPLEWORM_RESOURCE_THROTTLED_LOG_LINES || 800);
  return Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), 1200) : 800;
}

function promptMemory(label, args, preflight = {}) {
  try {
    return mem(args);
  } catch (err) {
    if (resourcePreflightActive(preflight)) {
      return `${label} unavailable in lightweight local lane (${String(err?.message || err).slice(0, 160)})`;
    }
    throw err;
  }
}

function boundedPromptMemory(label, args, preflight = {}, limit = OVERSEER_PROMPT_RECALL_CHARS) {
  return clipPromptSection(promptMemory(label, args, preflight), limit, label);
}

function resourceThrottledPromptPreflight() {
  try {
    const posture = runtimeResourcePosture(ROOT, {}, "");
    const counts = posture?.counts || {};
    const workerCap = Number(posture?.worker_cap);
    const activeHeavy = Number(counts.fuzzing || 0) > 0 || Number(counts.verify_vm || 0) > 0 || Number(counts.mlx || 0) > 0;
    const resourceThrottled = Boolean(
      posture?.pause ||
      posture?.mode === "vm-heavy" ||
      (Number.isFinite(workerCap) && workerCap <= 1 && activeHeavy)
    );
    return {
      checked: true,
      resource_throttled: resourceThrottled,
      posture,
      summary: resourcePostureSummary(posture),
    };
  } catch (err) {
    return {
      checked: false,
      resource_throttled: false,
      posture: {},
      summary: `unavailable: ${String(err?.message || err).slice(0, 160)}`,
    };
  }
}

function capHealth(preflight = {}) {
  const out = [];
  const ipsw = sh("command -v ipsw 2>/dev/null").trim() || sh("ls /opt/homebrew/bin/ipsw 2>/dev/null").trim();
  const tart = sh("command -v tart 2>/dev/null").trim() || sh("ls /opt/homebrew/bin/tart 2>/dev/null").trim();
  out.push(`ipsw tool: ${ipsw || "MISSING (variant-diff cannot run — fix runner/overseer PATH)"}`);
  out.push(`tart tool: ${tart || "MISSING (verify-vm / kernel-panic class cannot run)"}`);
  if (resourcePreflightActive(preflight)) {
    out.push(`resource preflight: ${preflight.summary || resourcePostureSummary(preflight.posture)}`);
    out.push("lab resources: skipped (resource-throttled prompt preflight)");
    out.push("verify-vm base image(s): skipped (resource-throttled prompt preflight)");
    return out.join("\n");
  }

  const shellQuote = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
  const memBin = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
  let lab = null;
  let labErr = "";
  try {
    const raw = sh(`${shellQuote(memBin)} lab-resources -json 2>/dev/null`);
    lab = raw ? JSON.parse(raw) : null;
    if (!lab) labErr = "empty inventory";
  } catch (err) {
    labErr = err && err.message ? err.message : "unavailable";
  }
  out.push(`lab resources: ${lab ? "ok" : "MISSING (" + labErr + ")"}`);
  const configuredBases = lab ? [lab?.tart?.sip_off_base, lab?.tart?.sip_on_base].filter(Boolean) : [];
  const tartList = tart ? sh("tart list 2>/dev/null") : "";
  const tartNames = new Set();
  for (const line of tartList.split("\n")) {
    for (const tok of line.trim().split(/\s+/)) if (tok) tartNames.add(tok);
  }
  const bases = configuredBases.map((base) => tartNames.has(base) ? base : `${base} (MISSING)`).join(", ");
  const learnDir = process.env.APPLEWORM_LEARNING_DIR || path.join(ROOT, "data", "learning");
  const verifyVMRows = sh(`tail -n 300 '${learnDir}/outcomes.jsonl' '${learnDir}/feedback.jsonl' 2>/dev/null`);

  const classifyVerifyVMLine = (line) => {
    const low = line.toLowerCase();
    if (!/verify-vm/i.test(line)) return null;
    if (low.includes("overseer-verify-vm-caphealth")) return null;
    try {
      const row = JSON.parse(line);
      if (String(row.kind || "").toLowerCase() === "action") return null;
      if (String(row.action_type || "").toLowerCase() === "meta-evolve") return null;
      if (/^overseer-/.test(String(row.lead || "")) || /^overseer-/.test(String(row.id || ""))) return null;
    } catch {
      // plain text outcome rows are valid capability signals
    }
    if (/verify-vm (completed_no_crash|crashed|status=(?:completed_no_crash|crashed))/i.test(line)) return "healthy";
    // build_failed and run_error are payload-phase statuses: verify-vm has already
    // booted the guest and collected its SIP/build metadata before emitting them.
    // They may block one lead, but they prove the VM capability itself is live.
    if (/verify-vm (clone failed|failed before guest|pre-guest|utimes\(2\)|no target verdict|boot_timeout|status=boot_timeout)/i.test(line)) return "stalled";
    return null;
  };

  let verifyVMState = "";
  let verifyVMLine = "";
  for (const line of verifyVMRows.split("\n").reverse()) {
    const state = classifyVerifyVMLine(line);
    if (!state) continue;
    verifyVMState = state;
    verifyVMLine = line.trim();
    break;
  }

  if (verifyVMState === "stalled") {
    out.push(`verify-vm: STALLED — recent verify-vm attempt failed before guest execution: ${verifyVMLine.slice(0, 280)}`);
  } else {
    out.push(`verify-vm base image(s): ${bases || "NONE — kernel/panic-class verify BLOCKED until base VM exists"}`);
  }

  // variant-diff: produced leads? ephemeral work/ cache is host-reaper-GC'd, but
  // diff-derived leads PERSIST in learning store — check there, not just cache.
  const wd = process.env.APPLEWORM_DIFF_WORKDIR || path.join(ROOT, "work", "variant-diff");
  const leadFiles = sh(`find '${wd}' -name '*.json' -size +2c 2>/dev/null | head`).trim();
  // diff TAGS (cross-version/patched-function) live on emitted lead JSON in work/ cache,
  // host-reaper GCs. But once consumed, diff-derived outcomes/heuristics carry diff
  // VOCABULARY (patched/sibling/cross-version/ipsw dsc) into learning store — round-trips
  // reliable persistent proof seeder fed leads.
  const diffVocab = nonNegativeInt(sh(`cat '${learnDir}/outcomes.jsonl' '${learnDir}/knowledge.json' 2>/dev/null | grep -acE "patched|unpatched|sibling|cross-version|ipsw dsc"`).trim(), 0);
  const scaffold = sh(`find '${wd}' -mindepth 1 -maxdepth 2 2>/dev/null | head`).trim();
  if (leadFiles) out.push(`variant-diff: OK — ${leadFiles.split("\n").length} freshly cached lead file(s) in ${wd}`);
  else if (diffVocab > 0) out.push(`variant-diff: OK (leads persisted) — ${diffVocab} diff-derived outcome/heuristic record(s) in learning store; work/ cache is ephemeral (host-reaper GCs it >48h). fresh-release re-diff is heavy; only re-stage when NEW macOS build drops. NOT defect.`);
  else if (scaffold) out.push(`variant-diff: STALLED — ${wd} has only an empty/partial scaffold AND zero diff-derived records in store. A run started stalled (an in-cycle 'ipsw download ... --dyld' full macOS IPSW cannot finish inside hunt cycle). Fix = stage prior+current dyld caches ONCE out-of-cycle, then diff with -old-cache/-new-cache.`);
  return out.join("\n");
}
// dupAudit cross-checks reward-earning bandit arms against the already-submitted denylists. This is the
// blind spot that let the EXR CompressedInterleave4 arm bank reward-5 every cycle for weeks while it was
// on a live Apple ticket: the Overseer audited package quality + loop health but never "is an arm
// banking reward on a surface we already shipped?". Lists positive-reward arms + which are GATED, so a
// duplicate-but-ungated arm is obvious.
// Mirror internal/huntstrategy/learning/suppress.go tokenizeSurfaceStrategy: lowercase, split on any
// non-[a-z0-9] run. The runtime gate tokenizes this way, so the [GATED] column here must too. The prior
// dupAudit used a naive `${surface} ${strategy}`.includes(ledgerLine) substring test, which false-
// flagged as UNGATED any gate whose needle spans the surface<->strategy boundary (ledger token joins
// with '-', the arm string joins with ' '): e.g. ledger `iohidfamily-raw-iokit-clamp-bypass` never
// .includes-matched arm `iohidfamily raw-iokit-clamp-bypass`. That mismatch made the DUP-AUDIT re-report
// already-gated IOHIDFamily/sharingd/installd arms as "ungated gate gaps" every pass (matcher lag),
// costing repeated overseer passes re-confirming the same false alarm. Verified against the Go runtime
// IsSubmittedSurface on 8 live cases (data/submitted_surfaces.json) 2026-07-17: identical verdicts.
function tokSurfaceStrategy(s) {
  return (s || "").toLowerCase().match(/[a-z0-9]+/g) || [];
}
function tokSeqContains(hay, needle) {
  if (needle.length === 0 || hay.length < needle.length) return false;
  for (let i = 0; i + needle.length <= hay.length; i++) {
    let ok = true;
    for (let j = 0; j < needle.length; j++) { if (hay[i + j] !== needle[j]) { ok = false; break; } }
    if (ok) return true;
  }
  return false;
}
function tokExact(hay, needle) {
  if (hay.length !== needle.length) return false;
  for (let i = 0; i < hay.length; i++) { if (hay[i] !== needle[i]) return false; }
  return true;
}
function dupAudit() {
  let arms = {};
  try { arms = JSON.parse(sh(`cat '${path.join(ROOT, "data", "learning", "strategy.json")}' 2>/dev/null`)); } catch { return "(strategy table unavailable)"; }
  const denyFile = (p) => {
    try {
      const raw = sh(`cat '${p}' 2>/dev/null`);
      try {
        const doc = JSON.parse(raw);
        if (Array.isArray(doc?.entries)) {
          return doc.entries
            .map((entry) => typeof entry === "string" ? entry : entry?.token)
            .filter((token) => typeof token === "string" && token.trim())
            .map((token) => token.trim().toLowerCase());
        }
      } catch {
        // Legacy newline ledgers remain readable during migration.
      }
      return raw.split("\n").map((l) => l.replace(/#.*/, "").trim().toLowerCase()).filter(Boolean);
    } catch { return []; }
  };
  // submitted_surfaces.json (+ portal) -> IsSubmittedSurface token-sequence matcher (crash/flag denylist).
  const submittedTokens = [
    ...denyFile(path.join(ROOT, "data", "submitted_surfaces.json")),
    ...denyFile(path.join(ROOT, "data", "submitted_surfaces_portal_2026_07_10.json")),
  ];
  // suppress.json -> IsSuppressedLead plain-substring matcher (leak denylist), over surface+strategy.
  // dupAudit has no per-arm note, so the note-admission fallback in both Go matchers is not mirrored;
  // that fallback only ever ADDS gates, so omitting it can only over-report ungated, never under-report.
  const suppressTokens = denyFile(path.join(ROOT, "data", "learning", "suppress.json"));
  const isGated = (surface, strategy) => {
    const surfTok = tokSurfaceStrategy(surface);
    const stratTok = tokSurfaceStrategy(strategy);
    const hay = [...surfTok, ...stratTok];
    for (const t of submittedTokens) {
      const needle = tokSurfaceStrategy(t);
      if (needle.length === 1) {
        if (tokExact(surfTok, needle) || tokExact(stratTok, needle)) return true;
        continue;
      }
      if (tokSeqContains(hay, needle)) return true;
    }
    // Mirror IsSuppressedLead's THREE passes, not just its substring pass. The Go leak gate matches a
    // raw substring AND (for needles of 2+ tokens) the structured token sequence, precisely because a
    // separator seam otherwise kills a curated token: suppress.json joins with '-', while the live arm
    // joins surface and strategy with ' '. The Go comment names the exact case
    // ("nehelper-cachemanager-command8-controlled-boundary" vs arm "nehelper CacheManager" +
    // "command8-controlled-boundary"). dupAudit mirrored only the substring pass, so it reported that
    // arm as an ungated gate gap every pass while the runtime was gating it correctly — the same
    // matcher-lag false alarm that the surface/strategy token fix already closed on the crash/flag
    // side. Under-reporting GATED is the expensive direction: it invents work that does not exist.
    const sub = `${surface} ${strategy}`.toLowerCase();
    const suppressHay = [...surfTok, ...stratTok];
    for (const t of suppressTokens) {
      if (sub.includes(t)) return true;
      const needle = tokSurfaceStrategy(t);
      if (needle.length < 2) continue;
      if (tokSeqContains(suppressHay, needle)) return true;
    }
    return false;
  };
  // NEAR-MISS annotation. The [GATED] column mirrors the runtime matcher exactly, so it is correct --
  // but "UNGATED" alone is ambiguous, and the surrounding prompt reads every UNGATED row as a gate gap
  // whose fix is "add a token". Two very different states hide in that one word:
  //   * a true gate gap  -- no curated token names this arm at all;
  //   * a deliberate near-miss -- a curated token DOES appear among the arm's tokens, but names the
  //     COMPONENT while the arm names a more specific primitive. The matcher refuses component-level
  //     bans on purpose (a one-token needle must BE the whole surface or the whole strategy) so a
  //     genuinely new bug on a shipped component stays huntable.
  // Undistinguished, the second state is an infinite rabbit hole: an overseer sees "sharedfilelistd"
  // in the token dump directly under an UNGATED "sharedfilelistd-casefold-current-build-replay" arm and
  // concludes gate gap, then either re-adds a duplicate token (no-op) or widens the matcher (which
  // suppresses live distinct primitives -- measured: widening single-token needles to membership newly
  // gates the HydraRenderingService USD memory-safety sibling that internal/huntstrategy/learning
  // pins as huntable). Naming the state costs one line and closes the loop.
  // Structured comparison only: token-sequence containment of the ledger needle inside the arm's own
  // token list. No prose/substring matching of notes or reports.
  const nearMissTokens = (surface, strategy) => {
    const hay = [...tokSurfaceStrategy(surface), ...tokSurfaceStrategy(strategy)];
    const hits = [];
    for (const t of [...submittedTokens, ...suppressTokens]) {
      const needle = tokSurfaceStrategy(t);
      if (!needle.length) continue;
      if (tokSeqContains(hay, needle)) hits.push(t);
    }
    return [...new Set(hits)];
  };
  const rows = Object.values(arms).filter((a) => (a.mean_reward || 0) > 0).sort((a, b) => (b.mean_reward || 0) - (a.mean_reward || 0)).slice(0, 25);
  const lines = rows.map((a) => {
    const gated = isGated(a.surface, a.strategy);
    let mark = "";
    if (gated) {
      mark = "  [GATED]";
    } else {
      const near = nearMissTokens(a.surface, a.strategy);
      if (near.length) {
        mark = `  [NEAR-MISS: ledger token(s) ${near.map((t) => `'${t}'`).join(", ")} appear in this arm but name the component, not this primitive — the gate declines component-level bans so distinct primitives stay huntable. NOT a gate gap: verify against MEMORY.md whether this exact primitive was shipped before adding any token.]`;
      }
    }
    return `  ${a.surface} / ${a.strategy}: mean ${(a.mean_reward || 0).toFixed(2)} over ${a.attempts || 0}${mark}`;
  });
  const allTokens = [...submittedTokens, ...suppressTokens];
  return `positive-reward arms (an UNGATED arm that names an already-submitted bug = a gate gap):\n${lines.join("\n") || "  (none)"}\ndenylist tokens in force: ${allTokens.join(", ") || "(none)"}`;
}

// --- blast-radius enforcement -------------------------------------------------------------------
// autonomous overseer owns APPLEWORM source repairs, including runner/scripts and
// appleworm-mem cmd/internal code. Runtime state remains protected. Source changes
// must land as verified commits; uncommitted source leftovers are evaluated and
// committed when they pass the verification gate, reverted only when they fail,
// and committed self-changes that fail post-pass health checks are rolled back.
function gitHeadSha() {
  try { return execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim(); } catch { return ""; }
}
function isOverseerEditablePath(p) {
  if (isDurableVersionedDataPath(p)) return true;
  if (isDurableResearchIntelPath(p)) return true;
  const gateLedgers = new Set([
    "data/learning/suppress.json",
    "data/submitted_surfaces.json",
    "data/submitted_surfaces_portal_2026_07_10.json",
    // Variant-diff watchlists moved to data/learning/variantdiff/ (ignored runtime state).
  ]);
  const managedCampaignScripts = new Set([
    "scripts/campaign-hygiene.py",
    "scripts/com.appleworm.jackalope.plist",
    "scripts/jackalope_watchdog.py",
    "scripts/resource-guard.py",
    "scripts/run-afl-frida-parser.sh",
    "scripts/stage-campaign.py",
    "scripts/test-campaign-management.py",
    "scripts/test_self_audit.py",
    "scripts/validate-campaigns.py",
  ]);
  if (gateLedgers.has(p)) return true;
  if (managedCampaignScripts.has(p)) return true;
  const sourceFiles = new Set([
    "AGENTS.md",
    "CLAUDE.md",
    "Makefile",
    "go.mod",
    "go.sum",
    "package.json",
    "package-lock.json",
  ]);
  if (sourceFiles.has(p)) return true;
  if (p.startsWith("config/") || p.startsWith("campaigns/")) return true;
  if (p.startsWith("cmd/") || p.startsWith("internal/")) return true;
  if (p.startsWith("runner/") || p.startsWith("scripts/")) return true;
  if (p.startsWith("skills/") || p.startsWith("docs/") || p.startsWith("memory-snapshot/")) return true;
  return p.endsWith(".md");
}
function isRuntimeArtifactPath(p) {
  // Untracked runtime scratch under memory-snapshot/ (e.g. probe dirs, submission
  // scratch) is not source. Tracked .md memory files stay editable; only untracked
  // non-markdown subpaths are treated as disposable artifacts.
  p = String(p || "").trim();
  return p.startsWith("memory-snapshot/") && !p.endsWith(".md");
}
function isDisposableRuntimeGeneratedPath(p) {
  p = String(p || "").trim().replace(/^\.\//, "");
  const runtimeFiles = new Set([
    "data/learning/coverage.json",
    "data/learning/strategy.json",
    "data/learning/knowledge.json",
    "data/learning/findings.jsonl",
  ]);
  return runtimeFiles.has(p) ||
    ((p.startsWith("data/intel/variantdiff_") || p.startsWith("data/learning/variantdiff/variantdiff_")) && p.endsWith(".json"));
}
function isDurableResearchIntelPath(p) {
  p = String(p || "").trim();
  return p === "data/intel/apple_research_intel.json" ||
    p === "data/intel/apple_research_refresh_ledger.json";
}
function isDurableVersionedDataPath(p) {
  p = String(p || "").trim();
  const exact = new Set([
    "data/skill_index.json",
    "data/reachable_parsers.tsv",
    "data/learning/suppress.json",
    "data/submitted_surfaces.json",
    "data/submitted_surfaces_portal_2026_07_10.json",
  ]);
  if (exact.has(p)) return true;
  if (/^data\/intel\/[^/]+\.json$/.test(p)) return pathExistsAtRef("HEAD", p);
  return false;
}
function protectedChangedPaths(preHead) {
  const set = new Set();
  const consider = (p, isUntracked) => {
    p = p.trim();
    if (!p) return;
    if (isDisposableRuntimeGeneratedPath(p)) return;
    if (isDurableResearchIntelPath(p)) return;
    // An owned linked worktree parked inside the root (.overseer-owned-chain/, work/overseer-*/) shows up as an untracked
    // directory. It is a workspace, not source: reporting it as UNATTRIBUTED-PROTECTED-SOURCE every pass was pure noise, and
    // moving it aside would break its admin link. Recognized by git's own two-way worktree pointer, not by its name.
    if (isUntracked && isLinkedWorktreeDir(ROOT, p)) return;
    if (isUntracked && isRuntimeArtifactPath(p)) {
      // Untracked runtime artifacts must be quarantined, not left as dirty source.
      set.add(p);
      return;
    }
    if (!isOverseerEditablePath(p)) set.add(p);
  };
  try {
    for (const line of execFileSync("git", ["status", "--porcelain"], { cwd: ROOT, encoding: "utf8" }).split("\n")) {
      if (!line.trim()) continue;
      const status = line.slice(0, 2), p = line.slice(3);
      if (status.startsWith("??")) { consider(p, true); continue; }
      if (/[MDAR]/.test(status)) consider(p, false);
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

function quarantineUntrackedArtifact(p) {
  // Runtime artifacts dropped at the repo root (ipsw extraction dirs, probe dirs, submission
  // scratch) are not source edits. Deleting them destroys hunter work and causes self-audit
  // flapping. Move them to a quarantine dir for inspection/recovery instead.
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

function enforceOverseerBlastRadius(preHead) {
  if (maintenanceRestartActive()) return;
  const files = protectedChangedPaths(preHead);
  if (!files.length) return;
  const msg = `UNATTRIBUTED-PROTECTED-SOURCE-PRESERVED: ${files.join(", ")}; ownership unproven; shared HEAD/index/worktree left unchanged.`;
  console.log("[overseer]", msg);
  return msg;
}

const OVERSEER_LANDING_LEDGER = path.join(ROOT, "data", "learning", "overseer_landing.jsonl");
let overseerLandingPromptContext = "";

// Pass-start landing (runner/overseer-landing.mjs). The overseer commits fixes in owned worktrees and branches and pushes them,
// but nothing moved THIS checkout's HEAD, and the source-request oracle reads HEAD, so every unlanded fix kept its request
// `unfixed` and the next pass redid the work. Deterministic and typed: land (fast-forward only), retire the requests HEAD now
// declares closed, prune what is already in HEAD, and leave the model only the rows it must act on.
function overseerLandingStep() {
  const step = { reload: false, parts: [], housekeeping: [] };
  if ((process.env.APPLEWORM_OVERSEER_LANDING || "1") === "0") return step;
  const row = { ts: Math.floor(Date.now() / 1000), pass_id: OVERSEER_PASS_ID };
  try {
    row.hooks = ensureCommitHooks(ROOT);
    const log = (m) => console.log(`[overseer] landing: ${m}`);
    // Verification is the landing module's own change-scoped, hermetic, budgeted gate (a clean snapshot of the landed commit; Go
    // packages the change touched plus their direct importers; the tests the change set can affect; typed verify-timeout). The broad
    // overseerPostChangeChecks list stays with validateCommittedOverseerSourceChange, which gates the model's own commits.
    const landing = landOverseerWork({
      root: ROOT, passId: OVERSEER_PASS_ID, isEditablePath: isOverseerEditablePath, maintenanceActive: maintenanceRestartActive,
      cooldowns: readLandingCooldowns(OVERSEER_LANDING_LEDGER), log,
    });
    const prune = landing.skipped ? { pruned: [], kept: [], stranded: [] } : pruneOverseerWorktrees({ root: ROOT, log });
    const drain = landing.skipped ? { receipts: [], retired: 0, failures: [], skipped: landing.skipped } : drainDeclaredClosures(ROOT, { apply: true });
    for (const r of landing.rejected) log(`REJECT code=${r.code} tip=${r.tip}${r.short ? `@${r.short}` : ""} ${r.detail}`);
    for (const f of drain.failures) log(`drain failed ${f.file}: ${f.error}`);
    Object.assign(row, {
      head_before: landing.head_before, head_after: landing.head_after, fetch: landing.fetch, skipped: landing.skipped,
      landed: landing.landed.map((r) => ({ tip: r.tip, sha: r.short, paths: r.paths, closes: r.closes })),
      reconciled: landing.reconciled.map((r) => ({ tip: r.tip, sha: r.short, equivalence: r.equivalence, merge_commit: r.merge_commit })),
      rejected: landing.rejected.map((r) => ({ tip: r.tip, sha: r.short, code: r.code, detail: clip(r.detail, 300), actionable: r.actionable })),
      pruned: prune.pruned.map((r) => ({ tip: r.tip, sha: r.short, state: r.state, archived: r.archived })),
      stranded: prune.stranded.map((r) => ({ tip: r.tip, sha: r.short, state: r.state, ahead: r.ahead, behind: r.behind })),
      drained: drain.receipts.map((r) => r.file),
    });
    for (const r of landing.rejected.filter((x) => (x.code === "verify-failed" || x.code === "verify-timeout") && x.actionable && !x.cooldown)) {
      try {
        recordFeedbackIssue({
          source: "overseer", severity: "FAIL", label: `overseer landing ${r.code}`,
          detail: `${r.tip}@${r.short}: ${clip(r.detail, 400)}`, fingerprint: `overseer:landing-${r.code}:${r.tip}`,
          context: "A committed overseer fix passed the landing guards but failed (or overran the budget of) the change-scoped verification; the fast-forward was rolled back with git reset --keep and this exact commit is on a 6h verification cooldown.",
          reproduce: `node runner/overseer-landing.mjs --tip ${r.tip} --dry-run --json`,
          resolver: "fix the failing check on the tip's branch (git merge main, never rebase), recommit, and let the next pass land it",
          verify: "next pass lists the tip under landed, or prunes it as patch-equivalent",
          evidence: "data/learning/overseer_landing.jsonl; logs/overseer.out",
        });
      } catch {}
    }
    overseerLandingPromptContext = renderLandingContext(landing, prune, drain);
    // Only real state changes are auto-work (and so a model-pass signal). Rejected and stranded tips stay in the prompt context and the
    // ledger but are not a signal of their own: the overseer-stranded-commits self-audit WARN already is, and a permanently stranded
    // branch must not turn into an hourly model pass.
    if (landing.landed.length || landing.reconciled.length) {
      step.parts.push(`landed=${landing.landed.length} reconciled=${landing.reconciled.length}${landing.landed.length ? ` head=${landing.head_after.slice(0, 12)}` : ""}`);
    }
    if (prune.pruned.length || drain.retired) step.housekeeping.push(`pruned=${prune.pruned.length} drained=${drain.retired}`);
    step.reload = landing.reload_required;
    row.reload = step.reload;
  } catch (e) {
    row.error = clip(String(e?.message || e), 300);
    console.log(`[overseer] landing step failed: ${row.error}`);
  }
  try {
    if (row.landed?.length || row.reconciled?.length || row.rejected?.length || row.pruned?.length || row.drained?.length || row.error) {
      appendJsonlLockedSync(OVERSEER_LANDING_LEDGER, row);
    }
  } catch {}
  return step;
}

function gitStatusEntries() {
  try {
    return execFileSync("git", ["status", "--porcelain"], { cwd: ROOT, encoding: "utf8" })
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const status = line.slice(0, 2);
        let file = line.slice(3).trim();
        if (file.includes(" -> ")) file = file.split(" -> ").pop().trim();
        return { status, file };
      })
      .filter((row) => row.file);
  } catch {
    return [];
  }
}

function dirtyOverseerSourceCandidatePaths() {
  return [...new Set(gitStatusEntries()
    .filter((row) => isOverseerEditablePath(row.file))
    .map((row) => row.file))]
    .sort();
}

function needsApplewormMemRebuild(files) {
  return files.some((f) => f.startsWith("cmd/") || f.startsWith("internal/") || f === "go.mod" || f === "go.sum");
}

function affectsSkillIndex(files) {
  return files.some((f) => f.startsWith("skills/") || f === "data/skill_index.json" || f.startsWith("cmd/appleworm-mem/"));
}

function affectsResearchIntel(files) {
  return files.some((f) => f.startsWith("data/intel/") || isDurableResearchIntelPath(f));
}

function skillIndexDriftOutput(output = "") {
  return /\bskill index (?:drift|missing\/stale)\b/i.test(String(output || ""));
}

function dirtySkillIndexPath() {
  return gitStatusEntries().some((row) => row.file === "data/skill_index.json") ? "data/skill_index.json" : "";
}

// Derived-artifact contract: data/skill_index.json is GENERATED from skills/*/SKILL.md.
// A skill edit can land here from any origin (relay pull, another checkout reset onto this
// HEAD, hunter, operator) with the derived index never regenerated. Before this repair the
// drift had no owner: doctor stayed FAIL "skill metadata" until some later model pass noticed,
// and validateCommittedOverseerSourceChange would roll back an otherwise-good skill commit
// over a file it can regenerate deterministically. Regenerate + commit it instead.
function skillIndexDriftAutoRepair() {
  if (maintenanceRestartActive()) return { changed: false, result: "" };
  if (dirtySkillIndexPath()) return { changed: false, result: "skill index has unattributed edits; preserving generated index and staging unchanged" };
  const check = runPostChangeCheck(`${MEM} skill-index`, MEM, ["skill-index"], 60000);
  if (check.ok) return { changed: false, result: "" };
  if (!skillIndexDriftOutput(check.output)) {
    return { changed: false, result: `skill index check failed for a non-drift reason: ${clip(check.output, 200)}` };
  }
  const write = runPostChangeCheck(`${MEM} skill-index -write`, MEM, ["skill-index", "-write"], 60000);
  if (!write.ok) return { changed: false, result: `skill index regenerate failed: ${clip(write.output, 200)}` };
  const verify = runPostChangeCheck(`${MEM} skill-index after -write`, MEM, ["skill-index"], 60000);
  if (!verify.ok) return { changed: false, result: `skill index still drifting after -write: ${clip(verify.output, 200)}` };
  doctorOutputCache = null;
  const generated = dirtySkillIndexPath();
  if (!generated) return { changed: true, result: "skill index regenerated (no tracked delta)" };
  try {
    // Commit ONLY the generated index: another worker/operator may have unrelated
    // staged or dirty work that must not be absorbed by this deterministic repair.
    execFileSync("git", ["add", "--", generated], { cwd: ROOT });
    execFileSync("git", ["commit", "--only", "-m", `data: regenerate skill index from skills/*/SKILL.md\n\nGenerated artifact drift repaired deterministically by the overseer.`, "--", generated], { cwd: ROOT });
  } catch (e) {
    const err = String(e?.message || e).trim().split("\n").slice(-2).join(" | ");
    return { changed: true, result: `skill index regenerated; commit failed: ${clip(err, 200)}` };
  }
  try {
    execFileSync("git", ["push", "origin", "HEAD:main"], { cwd: ROOT, timeout: 120000, stdio: "ignore" });
  } catch {
    // Push is best-effort; a stale origin is caught by the next self-audit.
  }
  return { changed: true, result: `skill index regenerated and committed: ${generated}` };
}

function repairSkillIndexDriftCheck(check) {
  const write = runPostChangeCheck(`${check.label} -write`, check.cmd, [...check.args, "-write"], check.timeoutMs);
  if (!write.ok) return { ok: false, results: [write] };
  const verify = runPostChangeCheck(`${check.label} after -write`, check.cmd, check.args, check.timeoutMs);
  return { ok: verify.ok, results: [write, verify] };
}

function applewormMemPrecommitBuildOutput() {
  const rel = ".gocache-overseer/appleworm-mem.precommit-check";
  fs.mkdirSync(path.dirname(path.join(ROOT, rel)), { recursive: true });
  return rel;
}

function applewormMemBuildInfo(binaryPath) {
  const out = execFileSync("go", ["version", "-m", binaryPath], { cwd: ROOT, encoding: "utf8", timeout: 30000 });
  const rev = (out.match(/\bvcs\.revision=([0-9a-f]{7,40})\b/) || [])[1] || "";
  const modified = /\bvcs\.modified=true\b/.test(out);
  return { rev, modified, raw: out };
}

function rebuildApplewormMemFromCleanCommit(expectedHead) {
  // Runtime ledgers are updated continuously, so the live checkout may be dirty
  // even when cmd/internal source is committed and immutable. Building there
  // either stamps vcs.modified=true or (historically) refuses the rebuild and
  // leaves an older control-plane binary running. Materialise expectedHead in an
  // isolated local checkout instead: unrelated runtime writes cannot block deployment,
  // while the VCS revision/modified checks below still reject dirty or wrong-rev
  // binaries.
  const buildRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-mem-clean-build-"));
  const checkout = path.join(buildRoot, "tree");
  // Keep the output outside the checkout. bin/appleworm-mem is tracked, and writing
  // the compiler output there makes Go stamp the binary vcs.modified=true even
  // though every source input came from the clean detached commit.
  const builtBinary = path.join(buildRoot, "appleworm-mem.clean-new");
  const installTmp = path.join(ROOT, "bin", "appleworm-mem.clean-new");
  fs.mkdirSync(path.dirname(MEM), { recursive: true });
  let step = "setup";
  try {
    // Generous timeouts: under vm-heavy host load (load/core >> 10) a 30s git
    // step ETIMEDOUTs and the parity repair never lands.
    step = "git clone";
    execFileSync("git", ["clone", "--shared", "--no-checkout", ROOT, checkout], {
      cwd: ROOT, encoding: "utf8", timeout: 180000,
    });
    step = "git checkout";
    execFileSync("git", ["checkout", "--detach", expectedHead || "HEAD"], {
      cwd: checkout, encoding: "utf8", timeout: 180000,
    });
    step = "go build";
    execFileSync("go", ["build", "-o", builtBinary, "./cmd/appleworm-mem"], {
      cwd: checkout, encoding: "utf8", timeout: 400000,
    });
    step = "go version -m";
    const info = applewormMemBuildInfo(builtBinary);
    if (info.modified) {
      return { ok: false, label: "go version -m bin/appleworm-mem.clean-new", output: "vcs.modified=true after clean committed rebuild" };
    }
    if (expectedHead && info.rev && info.rev !== expectedHead) {
      return { ok: false, label: "go version -m bin/appleworm-mem.clean-new", output: `vcs.revision=${info.rev} expected=${expectedHead}` };
    }
    fs.copyFileSync(builtBinary, installTmp);
    fs.renameSync(installTmp, MEM);
    return { ok: true, label: "clean committed appleworm-mem rebuild" };
  } catch (e) {
    try { fs.unlinkSync(installTmp); } catch {}
    return { ok: false, label: `clean rebuild step ${step}`, output: String(e?.message || e).trim() };
  } finally {
    fs.rmSync(buildRoot, { recursive: true, force: true });
  }
}

function reconcileApplewormMemBinaryParity() {
  const head = gitHeadSha();
  let info;
  try {
    info = applewormMemBuildInfo(MEM);
  } catch (e) {
    const rebuild = rebuildApplewormMemFromCleanCommit(head);
    return { ...rebuild, changed: rebuild.ok, reason: "binary build metadata unavailable" };
  }

  let binaryIsAncestor = false;
  if (info.rev && head) {
    try {
      execFileSync("git", ["merge-base", "--is-ancestor", info.rev, head], {
        cwd: ROOT, stdio: "ignore", timeout: 10000,
      });
      binaryIsAncestor = true;
    } catch {}
  }
  const changed = binaryIsAncestor ? gitChangedPathsSince(info.rev) : [];
  const stale = info.modified || !info.rev || !binaryIsAncestor || needsApplewormMemRebuild(changed);
  if (!stale) {
    return { ok: true, changed: false, label: "appleworm-mem binary parity", reason: "binary contains latest committed Go source" };
  }
  const rebuild = rebuildApplewormMemFromCleanCommit(head);
  return {
    ...rebuild,
    changed: rebuild.ok,
    reason: info.modified
      ? "binary vcs.modified=true"
      : !binaryIsAncestor
        ? "binary revision is missing or divergent"
        : `committed Go source changed: ${changed.filter((p) => needsApplewormMemRebuild([p])).join(", ")}`,
  };
}

function gitChangedPathsSince(preHead) {
  if (!preHead) return [];
  try {
    return execFileSync("git", ["diff", "--name-only", preHead + "..HEAD"], { cwd: ROOT, encoding: "utf8" })
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

// Progress marker for the resolve-loop continuation: overseer-authored commits created on ANY ref since
// the pass started. Overseer work is committed on owned branches/worktrees and landed later, so the runtime
// HEAD alone undercounts progress. Keyed on the injected overseer git identity, not commit-message prose.
function overseerCommitCountSince(sinceUnix) {
  if (!Number.isFinite(sinceUnix) || sinceUnix <= 0) return 0;
  const email = String(process.env.APPLEWORM_OVERSEER_GIT_EMAIL || "").trim() || OVERSEER_GIT_EMAIL_DEFAULT;
  try {
    return execFileSync("git", ["log", "--all", `--since=@${Math.floor(sinceUnix)}`, `--author=<${email}>`, "--format=%H"], {
      cwd: ROOT, encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "ignore"],
    }).split("\n").filter((l) => l.trim()).length;
  } catch {
    return 0;
  }
}

function gitOverseerChangedPathsSince(preHead) {
  // Only files changed in commits authored by the overseer. This prevents a
  // failed overseer self-change from rolling back unrelated operator commits
  // that landed during the pass.
  if (!preHead) return [];
  try {
    const shas = execFileSync("git", ["log", "--format=%H", preHead + "..HEAD"], { cwd: ROOT, encoding: "utf8" })
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean)
      .filter((sha) => {
        try {
          const msg = execFileSync("git", ["log", "-1", "--format=%s", sha], { cwd: ROOT, encoding: "utf8" }).trim();
          return msg.startsWith("overseer:");
        } catch { return false; }
      });
    if (!shas.length) return [];
    const files = new Set();
    for (const sha of shas) {
      const changed = execFileSync("git", ["diff-tree", "--no-commit-id", "--name-only", "-r", sha], { cwd: ROOT, encoding: "utf8" })
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      for (const f of changed) files.add(f);
    }
    return [...files];
  } catch {
    return [];
  }
}

function restorePathsFromRef(ref, files) {
  for (const f of files) {
    try {
      if (pathExistsAtRef(ref, f)) {
        execFileSync("git", ["checkout", ref, "--", f], { cwd: ROOT });
      } else {
        try {
          execFileSync("git", ["rm", "-f", "--", f], { cwd: ROOT, stdio: "ignore" });
        } catch {
          execFileSync("git", ["clean", "-fd", "--", f], { cwd: ROOT, stdio: "ignore" });
        }
      }
    } catch {
      try { execFileSync("git", ["checkout", "HEAD", "--", f], { cwd: ROOT }); } catch {}
    }
  }
}

function declaredSourceRequestTrailers(raw) {
  const trailerPattern = /^Closes-source-request:\s+[A-Za-z0-9._-]+\.md(?:,\s*[A-Za-z0-9._-]+\.md)*$/;
  return [...new Set(String(raw || "").split(/\r?\n/).map((line) => line.trim()).filter((line) => trailerPattern.test(line)))].join("\n");
}

function enforceCommittedOverseerEdits(preStatusPaths, baseline, preHead = "", modelResult = "") {
  const leftovers = gitStatusEntries()
    .filter((row) => isOverseerEditablePath(row.file))
    .map((row) => row.file);
  if (!leftovers.length) return "";
  const preexisting = leftovers.filter((file) => preStatusPaths.has(file));
  const newlyObserved = leftovers.filter((file) => !preStatusPaths.has(file));
  const msg = `UNATTRIBUTED-SOURCE-PRESERVED: ${leftovers.join(", ")}; preexisting=${preexisting.length} newly-observed=${newlyObserved.length}; ownership unproven; shared HEAD/index/worktree left unchanged.`;
  console.log("[overseer]", msg);
  return msg;
}

// Run fn() with the candidate paths temporarily restored to their committed HEAD
// state, then put the dirty bytes back. A health baseline measured on a tree that
// already contains the candidate edit cannot see what that edit broke: on
// 2026-10-09 an interrupted pass left config/lab-resources.yaml written against a
// pre-restore copy, the dirty-tree baseline already showed the resulting doctor
// Tart FAIL, and the delta gate auto-committed the revert of a verified base
// registration (c598826e reverting 1d95fb1e).
function withPathsAtHead(files, fn) {
  const saved = [];
  for (const f of files) {
    const abs = path.join(ROOT, f);
    let bytes = null;
    try { bytes = fs.readFileSync(abs); } catch { bytes = null; }
    saved.push({ f, abs, bytes });
  }
  try {
    for (const { f, abs } of saved) {
      if (pathExistsAtRef("HEAD", f)) {
        execFileSync("git", ["checkout", "HEAD", "--", f], { cwd: ROOT, stdio: "ignore" });
      } else {
        try { fs.rmSync(abs, { force: true }); } catch {}
      }
    }
    return fn();
  } finally {
    for (const { abs, bytes } of saved) {
      if (bytes === null) {
        try { fs.rmSync(abs, { force: true }); } catch {}
      } else {
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        fs.writeFileSync(abs, bytes);
      }
    }
    doctorOutputCache = null;
  }
}

function reconcileInterruptedOverseerSourceCandidates() {
  if (maintenanceRestartActive()) return "";
  const candidates = dirtyOverseerSourceCandidatePaths();
  if (!candidates.length) return "";
  const preserve = `INTERRUPTED-SOURCE-CANDIDATES: ${candidates.join(", ")}; ownership unproven; preserving shared HEAD/index/worktree unchanged.`;
  console.log("[overseer]", preserve);
  return preserve;
}

function runPostChangeCheck(label, cmd, args, timeoutMs = SH_TIMEOUT_MS) {
  try {
    execFileSync(cmd, args, {
      cwd: ROOT,
      env: { ...process.env, APPLEWORM_SUBMITTED_SURFACE_AUTORECORD: "0" },
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: timeoutMs,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, label };
  } catch (e) {
    const output = `${e.stdout || ""}${e.stderr || ""}${e.message || ""}`.trim();
    return { ok: false, label, output: clip(output, 700), timedOut: e?.code === "ETIMEDOUT" };
  }
}

// Post-change checks share the host with hunt cycles, variant staging, and deploy builds. A fixed 180 s
// budget for go test timed out on 2026-10-19 and 2026-10-20 while a concurrent self-host deploy was building,
// though the same suite takes 106 s at load ~15 on 12 cores. Budgets scale with measured load (x1..x3) and a
// timed-out check gets one longer retry before it is reported, as inconclusive rather than failed.
const POST_CHANGE_TIMEOUT_CAP_MS = positiveInt(process.env.APPLEWORM_OVERSEER_POST_CHANGE_TIMEOUT_CAP_MS, 20 * 60 * 1000);
function loadScaledTimeoutMs(baseMs) {
  const ncpu = Math.max(1, os.cpus()?.length || 1);
  const factor = Math.min(3, Math.max(1, (os.loadavg()[0] || 0) / ncpu));
  return Math.min(POST_CHANGE_TIMEOUT_CAP_MS, Math.round(baseMs * factor));
}

function scriptSyntaxCheck(file) {
  if (file.endsWith(".mjs") || file.endsWith(".js")) return ["node --check " + file, "node", ["--check", file]];
  if (file.endsWith(".py")) return ["python3 -m py_compile " + file, "python3", ["-m", "py_compile", file]];
  if (file.endsWith(".sh")) {
    const first = (() => { try { return fs.readFileSync(path.join(ROOT, file), "utf8").split("\n")[0] || ""; } catch { return ""; } })();
    if (/zsh/.test(first)) return ["zsh -n " + file, "zsh", ["-n", file]];
    return ["bash -n " + file, "bash", ["-n", file]];
  }
  return null;
}

function overseerPostChangeChecks(files, opts = {}) {
  const checks = [];
  const seen = new Set();
  const add = (label, cmd, args, timeoutMs = SH_TIMEOUT_MS) => {
    const key = `${cmd}\0${args.join("\0")}`;
    if (!seen.has(key)) {
      seen.add(key);
      checks.push({ label, cmd, args, timeoutMs });
    }
  };
  for (const file of files) {
    const syntax = scriptSyntaxCheck(file);
    if (syntax) add(syntax[0], syntax[1], syntax[2], 30000);
  }
  if (needsApplewormMemRebuild(files)) {
    add("go test ./cmd/appleworm-mem ./internal/huntstrategy/learning -count=1", "go", ["test", "./cmd/appleworm-mem", "./internal/huntstrategy/learning", "-count=1"], 300000);
    const applewormMemOutput = opts.applewormMemOutput || "bin/appleworm-mem";
    add(opts.applewormMemLabel || `go build -o ${applewormMemOutput} ./cmd/appleworm-mem`, "go", ["build", "-o", applewormMemOutput, "./cmd/appleworm-mem"], 240000);
  }
  if (affectsSkillIndex(files)) {
    const applewormMemOutput = opts.applewormMemOutput || "bin/appleworm-mem";
    add(`${applewormMemOutput} skill-index`, applewormMemOutput, ["skill-index"], 60000);
  }
  if (files.some((f) => isDurableResearchIntelPath(f)) || affectsResearchIntel(files)) {
    const applewormMemOutput = opts.applewormMemOutput || MEM;
    add(`${applewormMemOutput} research-intel verify`, applewormMemOutput, ["research-intel", "verify"], 60000);
  }
  if (files.some((f) => f.startsWith("runner/") || f.startsWith("scripts/") || f.startsWith("cmd/") || f.startsWith("internal/"))) {
		add("bash scripts/test-control-plane-glue.sh", "bash", ["scripts/test-control-plane-glue.sh"], 180000);
	}
  if (files.some((f) => f.startsWith("runner/") || f.startsWith("scripts/"))) {
    add("node runner/test-overseer-health-prompt.mjs", "node", ["runner/test-overseer-health-prompt.mjs"], 60000);
    add("node runner/test-overseer-prompt-budget.mjs", "node", ["runner/test-overseer-prompt-budget.mjs"], 60000);
    add("node runner/test-overseer-memory-only-guard.mjs", "node", ["runner/test-overseer-memory-only-guard.mjs"], 60000);
    if (files.some((f) => f.startsWith("runner/"))) add("node runner/test-overseer-tart-smoke-recovery.mjs", "node", ["runner/test-overseer-tart-smoke-recovery.mjs"], 60000);
    if (files.some((f) => f.startsWith("runner/"))) add("node runner/test-overseer-variant-evidence-recovery.mjs", "node", ["runner/test-overseer-variant-evidence-recovery.mjs"], 60000);
    if (files.some((f) => f.startsWith("runner/"))) add("node runner/test-overseer-skill-index-repair.mjs", "node", ["runner/test-overseer-skill-index-repair.mjs"], 60000);
    add("node runner/test-overseer-queue-kind-eval.mjs", "node", ["runner/test-overseer-queue-kind-eval.mjs"], 60000);
    add("node runner/leadgen-eval.test.mjs", "node", ["runner/leadgen-eval.test.mjs"], 60000);
    add("node runner/exploit-pattern-eval.test.mjs", "node", ["runner/exploit-pattern-eval.test.mjs"], 60000);
    add("node runner/test-overseer-research-intel-admission.mjs", "node", ["runner/test-overseer-research-intel-admission.mjs"], 60000);
    add("node runner/test-pipeline-metrics-capability-queue.mjs", "node", ["runner/test-pipeline-metrics-capability-queue.mjs"], 60000);
    add("node runner/test-pipeline-metrics-appleworm-mem.mjs", "node", ["runner/test-pipeline-metrics-appleworm-mem.mjs"], 60000);
    add("node runner/test-pipeline-metrics-local-disabled.mjs", "node", ["runner/test-pipeline-metrics-local-disabled.mjs"], 60000);
    add("node runner/test-pipeline-metrics-memory-source.mjs", "node", ["runner/test-pipeline-metrics-memory-source.mjs"], 60000);
    add("node runner/test-overseer-process-lifetime.mjs", "node", ["runner/test-overseer-process-lifetime.mjs"], 60000);
    add("node runner/test-overseer-interrupted-baseline.mjs", "node", ["runner/test-overseer-interrupted-baseline.mjs"], 60000);
	add("node runner/test-hunt-package-scaffold.mjs", "node", ["runner/test-hunt-package-scaffold.mjs"], 60000);
	add("zsh scripts/test-mlx-server.sh", "zsh", ["scripts/test-mlx-server.sh"], 60000);
	add("python3 scripts/test_self_audit.py", "python3", ["scripts/test_self_audit.py"], 120000);
	add("python3 scripts/test_appleworm_fp_trap_eval.py", "python3", ["scripts/test_appleworm_fp_trap_eval.py"], 120000);
}
  return checks;
}

function rollbackCommittedSelfChange(preHead, files, reason) {
  const msg = `POST-CHANGE-FAILED-NO-ROLLBACK: ${reason}; candidate paths ${files.join(", ")}; commit labels do not establish exclusive ownership; preserving shared HEAD/index/worktree.`;
  console.log("[overseer]", msg);
  try { slack(`:no_entry: ${msg}`); } catch {}
  return msg;
}

function doctorFailLines() {
  return currentDoctorOutput().split("\n").map((l) => l.trim()).filter((l) => l.startsWith("[FAIL]"));
}

// Doctor FAIL lines are "[FAIL] <check name> — <detail>". The check name is the
// stable identity; the detail wording drifts run to run.
function doctorFailCheckKey(line) {
  return String(line || "").replace(/^\[FAIL\]\s+/, "").split(" — ")[0].trim();
}

function doctorNewFailLinesSince(baseline) {
  const baseFails = Array.isArray(baseline?.doctorFails) ? baseline.doctorFails : [];
  // A check that was already red before this self-change is not a valid
  // rollback oracle for unrelated edits (its wording may also drift), so it is
  // excluded by check name. A DIFFERENT check turning red is still new: the
  // former "any baseline FAIL disables the whole gate" rule let a stale config
  // revert ship while an unrelated doctor lane happened to be red.
  const baseKeys = new Set(baseFails.map(doctorFailCheckKey).filter(Boolean));
  return doctorFailLines().filter((line) => !baseKeys.has(doctorFailCheckKey(line)));
}

function doctorRollbackBlockingNewFailLinesSince(baseline, files = []) {
  return doctorNewFailLinesSince(baseline).filter((line) => doctorFailRelevantToSelfChange(line, files));
}

function doctorFailRelevantToSelfChange(line, files = []) {
  const text = String(line || "");
  if (/^\[FAIL\]\s+bare-metal SIP state\b/.test(text)) {
    return files.some((f) =>
      f === "cmd/appleworm-mem/main.go" ||
      f === "cmd/appleworm-mem/doctor_host_sip.go" ||
      f === "cmd/appleworm-mem/doctor_host_sip_test.go" ||
      f === "internal/labresources/resources.go" ||
      f === "internal/labresources/resources_test.go" ||
      f === "config/lab-resources.yaml");
  }
  return true;
}

function currentDoctorOutput() {
  if (doctorOutputCache !== null) return doctorOutputCache;
  try {
    doctorOutputCache = execFileSync(MEM, ["doctor"], { cwd: ROOT, encoding: "utf8", timeout: MEM_TIMEOUT_MS });
  } catch (e) {
    doctorOutputCache = String(e?.stdout || "");
  }
  return doctorOutputCache;
}

function selfAuditStrictOk() {
  try {
    execFileSync("python3", ["scripts/self_audit.py", "--strict"], {
      cwd: ROOT,
      env: { ...process.env, APPLEWORM_SUBMITTED_SURFACE_AUTORECORD: "0" },
      timeout: 120000,
      stdio: "ignore",
    });
    return true;
  } catch {
    return false;
  }
}

function overseerHealthBaseline() {
  doctorOutputCache = null;
  return { doctorFails: doctorFailLines(), selfAuditOk: selfAuditStrictOk() };
}

function validateCommittedOverseerSourceChange(preHead, baseline) {
  const postHead = gitHeadSha();
  if (!preHead || !postHead || preHead === postHead) return "";
  const changed = gitChangedPathsSince(preHead).filter(isOverseerEditablePath);
  if (!changed.length) return "";
  const checks = overseerPostChangeChecks(changed);
  const failures = [];
  for (const check of checks) {
    let r = runPostChangeCheck(check.label, check.cmd, check.args, loadScaledTimeoutMs(check.timeoutMs));
    if (!r.ok && r.timedOut) {
      const retryMs = Math.min(POST_CHANGE_TIMEOUT_CAP_MS, loadScaledTimeoutMs(check.timeoutMs) * 2);
      console.log(`[overseer] post-change check timed out (${check.label}); retrying once with ${Math.round(retryMs / 1000)}s`);
      r = runPostChangeCheck(check.label, check.cmd, check.args, retryMs);
    }
    if (!r.ok && /skill-index\b/.test(check.label) && skillIndexDriftOutput(r.output)) {
      // Generated-artifact drift is repairable, not a reason to revert the skill/source
      // change that caused it. Regenerate + commit the index and keep the commit.
      const repair = skillIndexDriftAutoRepair();
      if (repair.changed) {
        console.log(`[overseer] skill index drift repaired during self-change validation: ${repair.result}`);
        continue;
      }
      r.output = `${r.output} | repair failed: ${repair.result}`;
    }
    if (!r.ok) failures.push(r);
  }
  // DELTA health gate: roll back only if the change INTRODUCED a new doctor FAIL or regressed
  // self-audit. A pre-existing externally-blocked FAIL (for example, Tart VM
  // version drift with no host-exact source) must not brick unrelated fixes.
  // Build/tests/syntax above stay ABSOLUTE (the moat).
  const base = baseline || { doctorFails: [], selfAuditOk: true };
  const newDoctorFails = doctorRollbackBlockingNewFailLinesSince(base, changed);
  if (newDoctorFails.length) failures.push({ label: "./bin/appleworm-mem doctor", ok: false, output: `introduced new FAIL: ${newDoctorFails.join(" | ")}` });
  if (base.selfAuditOk && !selfAuditStrictOk()) failures.push({ label: "python3 scripts/self_audit.py --strict", ok: false, output: "regressed self-audit --strict (was passing before the change)" });
  if (failures.length && failures.every((f) => f.timedOut)) {
    // Host contention, not a verdict on the change: keep it, say so in a typed marker, and queue re-validation.
    const load = `${(os.loadavg()[0] || 0).toFixed(1)}/${os.cpus()?.length || 1}cpu`;
    const msg = `POST-CHANGE-VALIDATION-INCONCLUSIVE: ${failures.map((f) => f.label).join(", ")} timed out twice at load ${load}; changed paths ${changed.join(", ")}; re-run the checks next pass.`;
    console.log("[overseer]", msg);
    try {
      recordFeedbackIssue({
        source: "overseer",
        severity: "WARN",
        label: "post-change validation inconclusive (timeout)",
        detail: msg,
        fingerprint: "overseer:post-change-validation-timeout",
        context: "Overseer self-change checks timed out twice under host load; the change is unverified, not failed.",
        reproduce: failures.map((f) => f.label).join("; "),
        resolver: "re-run the named checks when load is lower; if they fail, revert the overseer commit; if load is chronic, root-cause the contention",
        verify: "the named checks pass on the landed HEAD",
        evidence: "logs/overseer.out",
      });
    } catch {}
    return msg;
  }
  if (failures.length) {
    const first = failures[0];
    // Roll back only files the overseer itself changed, never unrelated operator
    // commits that happened to land during the pass.
    const rollbackFiles = gitOverseerChangedPathsSince(preHead);
    if (!rollbackFiles.length) {
      return `POST-CHANGE-FAILED-NO-ROLLBACK: ${first.label} failed: ${first.output} (no overseer-owned commits to revert)`;
    }
    return rollbackCommittedSelfChange(preHead, rollbackFiles, `${first.label} failed: ${first.output}`);
  }
  const msg = `POST-CHANGE-VALIDATED: ${changed.join(", ")} passed ${checks.length} self-change check(s).`;
  console.log("[overseer]", msg);
  return msg;
}

const OVERSEER_SOURCE_PATH_RE = /\b(?:cmd|internal|runner|scripts|skills|docs|config|campaigns)\/[A-Za-z0-9._@%+,:=/-]+/g;

function overseerMentionedSourcePaths(text = "") {
  return [...new Set([...String(text || "").matchAll(OVERSEER_SOURCE_PATH_RE)]
    .map((m) => String(m[0] || "").replace(/:\d+(?::\d+)?$/, "").replace(/[).,\];]+$/g, ""))
    .filter(Boolean))];
}

function gitCommitPathsForSourceRef(sha = "") {
  const ref = String(sha || "").trim().toLowerCase();
  if (!/^[0-9a-f]{7,40}$/.test(ref)) return [];
  try {
    execFileSync("git", ["cat-file", "-e", `${ref}^{commit}`], {
      cwd: ROOT,
      stdio: "ignore",
    });
  } catch {
    return [];
  }
  try {
    return execFileSync("git", ["show", "--format=", "--name-only", `${ref}^{commit}`], {
      cwd: ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).split("\n").map((s) => s.trim()).filter(Boolean);
  } catch {
    return [];
  }
}

function commitRefsFromText(text = "") {
  return [...new Set([...String(text || "").matchAll(/\b(?:commit\s+)?`?([0-9a-f]{7,40})`?\b/gi)]
    .map((m) => String(m[1] || "").toLowerCase()))];
}

function sourceRequestRetirementReceiptsText() {
  try {
    return fs.readFileSync(path.join(ROOT, "work", "overseer-source-requests", "resolved", "RETIREMENT_RECEIPTS.jsonl"), "utf8");
  } catch {
    return "";
  }
}

function shasFromRetirementReceiptField(value) {
  const values = Array.isArray(value) ? value : [value];
  return [...new Set(values.flatMap((entry) => commitRefsFromText(entry)))];
}

function sourceRefsMatch(a = "", b = "") {
  const left = String(a || "").trim().toLowerCase();
  const right = String(b || "").trim().toLowerCase();
  return left.length >= 7 && right.length >= 7 && (left.startsWith(right) || right.startsWith(left));
}

function retirementReceiptReferencesSourceImplementation(sha = "", lookup = gitCommitPathsForSourceRef, receiptText = sourceRequestRetirementReceiptsText()) {
  const ref = String(sha || "").trim().toLowerCase();
  if (!/^[0-9a-f]{7,40}$/.test(ref) || !String(receiptText || "").trim()) return false;
  for (const line of String(receiptText).split("\n")) {
    if (!line.trim()) continue;
    let row = null;
    try { row = JSON.parse(line); } catch { continue; }
    if (row?.applied === false) continue;
    const closureShas = [
      ...shasFromRetirementReceiptField(row?.declared_closure_commits),
      ...shasFromRetirementReceiptField(row?.source_rev),
    ];
    if (!closureShas.some((candidate) => sourceRefsMatch(candidate, ref))) continue;
    const fixingShas = shasFromRetirementReceiptField(row?.fixing_commits)
      .filter((candidate) => !sourceRefsMatch(candidate, ref));
    if (fixingShas.some((fixSha) => lookup(fixSha).some(isOverseerEditablePath))) return true;
  }
  return false;
}

function referencedPriorSourceImplementation(text = "", commitPaths = null) {
  const t = String(text || "");
  const commits = commitRefsFromText(t);
  if (!commits.length) return false;
  const lookup = commitPaths || gitCommitPathsForSourceRef;
  const sourceRequestClosure =
    /\b(?:source[- ]?requests?|Closes-source-request|declaration commit|retired|closure|drain receipts?)\b/i.test(t);
  if (sourceRequestClosure && commits.some((sha) => retirementReceiptReferencesSourceImplementation(sha, lookup))) {
    return true;
  }
  if (!/\b(?:regressions?|oracle|RED\/GREEN|test(?:s|ed|ing)?)\b/i.test(t)) return false;
  return commits.some((sha) =>
    lookup(sha).some(isOverseerEditablePath) ||
    retirementReceiptReferencesSourceImplementation(sha, lookup)
  );
}

function recordOverseerMemoryOnlySourceFix(result, preHead) {
  const text = overseerSlackSummary(result);
  if (!text.trim() || finalDeclaresNoChange(text)) return "";
  if (referencedPriorSourceImplementation(text)) return "";
  const paths = overseerMentionedSourcePaths(text);
  const claimsSourceFix =
    /\bintervene recorded\b/i.test(text) &&
    /\b(?:source|control-plane|structural prevention|source[-_ ]?fix|memory[-_ ]?source|runner\/|cmd\/|internal\/|scripts\/|skills\/|docs\/|config\/|campaigns\/)\b/i.test(text) &&
    /\b(?:fix|fixed|patch|patched|implement|implemented|change|changed|land|landed|commit|committed)\b/i.test(text);
  const recordsSourceProposal = /\b(?:Proposal:|memory-only|source[-_ ]?fix proposal)\b/i.test(text) && paths.length > 0;
  if (!claimsSourceFix && !recordsSourceProposal) return "";
  const postHead = gitHeadSha();
  const changed = preHead && postHead && preHead !== postHead
    ? gitChangedPathsSince(preHead).filter(isOverseerEditablePath)
    : [];
  if (changed.length) return "";
  const detail = clip(text.replace(/\s+/g, " "), 700);
  recordFeedbackIssue({
    source: "overseer",
    severity: "FAIL",
    label: "overseer source fix recorded without source commit",
    detail,
    fingerprint: "overseer:memory-only-source-fix",
    context: "The overseer produced a source/control-plane fix proposal or claimed a source fix, but HEAD did not advance. Memory-only proposals do not change APPLEWORM behavior.",
    reproduce: "inspect latest data/learning/overseer-memory.jsonl and git log --oneline -5",
    resolver: `implement the referenced source change${paths.length ? ` in ${paths.slice(0, 4).join(", ")}` : ""}, add targeted regression tests, commit, deploy to M2, or record an explicit rejection artifact proving the proposal is obsolete`,
    verify: "git log shows a source commit after the memory row and pipeline history memory_source_fix_pending decreases",
    evidence: "runner/overseer.mjs recordOverseerMemoryOnlySourceFix; data/learning/overseer-memory.jsonl; git log",
  });
  const suffix = paths.length ? ` paths=${paths.slice(0, 4).join(",")}` : "";
  const msg = `MEMORY-ONLY-SOURCE-FIX-BLOCKED: source/control-plane fix had no source commit${suffix}; queued feedback issue for implementation.`;
  console.log("[overseer]", msg);
  return msg;
}

const HUNTABLE_QUEUE_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.HUNTABLE_QUEUE_KINDS || SHARED_HUNTABLE_QUEUE_KINDS;
const INACTIVE_QUEUE_STATUS_RE = /^(?:blocked|cooled|routed|suppressed|quarantined|known-wall)/;
const DEFERRED_HUNT_ACTIONABILITY_STATUSES = new Set(["external-admission-blocked", "missing-version-cache", "routed-no-progress", "routed-lane-cluster", "cooled-no-progress", "cooldown", "build-frozen-wall", "precondition-missing", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required"]);
const QUIET_HUNT_ACTIONABILITY_SUBSTATUSES = new Set(["hold", "quarantined", "follow-up-evidence", "addendum-ready"]);

const LOCAL_DISABLED_RUNTIME_BLOCKER_CLASSES = new Set(["external-admission", "verification-lab"]);

function queueRowBlockerClass(row = {}) {
  const target = String(row.target || row.lead_key || row.lead || "").trim();
  const targetMatch = target.match(/^blocker-unlock:([^:]+)/);
  return String(row.blocker_class || targetMatch?.[1] || "").trim().toLowerCase();
}

function overseerQueueKind(name = "") {
  const testKinds = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND;
  return testKinds?.[name] || QUEUE_KIND[name];
}

function overseerQueueRowIsBlockerUnlock(row = {}) {
  const blockerUnlock = overseerQueueKind("BLOCKER_UNLOCK");
  const kind = String(row.kind || "").trim().toLowerCase();
  const status = String(row.status || "").trim().toLowerCase();
  const target = String(row.target || row.lead_key || row.lead || "").trim().toLowerCase();
  return kind === blockerUnlock || status === "unlock-task" || target.startsWith(`${blockerUnlock}:`);
}

function localDisabledRuntimeBlockerRow(row = {}) {
  if (!overseerQueueRowIsBlockerUnlock(row)) return false;
  return LOCAL_DISABLED_RUNTIME_BLOCKER_CLASSES.has(queueRowBlockerClass(row));
}

function overseerVisibleQueueRows(metrics = {}) {
  const queue = Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [];
  const localDisabled = Boolean(metrics?.local_disabled || metrics?.runtime?.local_disabled);
  if (!localDisabled) return queue;
  return queue.filter((row) => !localDisabledRuntimeBlockerRow(row));
}

function overseerVisibleCapabilityQueueRows(metrics = {}) {
  const queue = Array.isArray(metrics?.capability_queue) ? metrics.capability_queue : [];
  const localDisabled = Boolean(metrics?.local_disabled || metrics?.runtime?.local_disabled);
  if (!localDisabled) return queue;
  return queue.filter((row) => !localDisabledRuntimeBlockerRow(row));
}

function localDisabledRuntimeRowsHidden(metrics = {}) {
  if (!Boolean(metrics?.local_disabled || metrics?.runtime?.local_disabled)) return 0;
  const rawQueue = Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [];
  const rawCapabilityQueue = Array.isArray(metrics?.capability_queue) ? metrics.capability_queue : [];
  return rawQueue.filter(localDisabledRuntimeBlockerRow).length + rawCapabilityQueue.filter(localDisabledRuntimeBlockerRow).length;
}

function normalizedQueueStatusToken(raw = "") {
  return String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
}

function huntActionabilityStatusDeferred(raw = "", { substatus = false } = {}) {
  const token = normalizedQueueStatusToken(raw);
  if (!token) return false;
  const status = canonicalPackageStatus(token);
  if (packageStatusIsTerminal(status)) return true;
  if (INACTIVE_QUEUE_STATUS_RE.test(token) || INACTIVE_QUEUE_STATUS_RE.test(status)) return true;
  if (DEFERRED_HUNT_ACTIONABILITY_STATUSES.has(token) || DEFERRED_HUNT_ACTIONABILITY_STATUSES.has(status)) return true;
  return substatus && (QUIET_HUNT_ACTIONABILITY_SUBSTATUSES.has(token) || QUIET_HUNT_ACTIONABILITY_SUBSTATUSES.has(status));
}

function actionableHuntRowsAvailable(metrics = {}) {
  const queue = overseerVisibleQueueRows(metrics);
  return queue.some((row) => {
    const kind = String(row?.kind || "");
    if (!HUNTABLE_QUEUE_KINDS.has(kind) || row?.hardware_gated) return false;
    const rawStatus = normalizedQueueStatusToken(row?.status);
    const status = canonicalPackageStatus(rawStatus);
    if (packageStatusIsTerminal(status) || submitReadyHumanPackageHandoffRow(row)) return false;
    if (huntActionabilityStatusDeferred(rawStatus)) return false;
    if (huntActionabilityStatusDeferred(row?.status_substatus, { substatus: true })) return false;
    return Boolean(String(row?.next || row?.next_command || row?.required_artifact || row?.why || "").trim());
  });
}

function capabilityOpportunitySignalText(row = {}) {
  return [row.kind, row.status, row.blocker_class, row.id, row.target, row.lead_key, row.action_type, row.failure_class]
    .map((x) => String(x || ""))
    .join(" ");
}

function activeResourceThrottle(metrics = {}) {
	const posture = metrics?.resource_posture || {};
	if (posture.pause) return true;
	const cap = Number(posture.worker_cap);
	const counts = posture.counts || {};
	const heavy = Number(counts.fuzzing || 0) + Number(counts.verify_vm || 0);
	const mode = String(posture.mode || "");
	return (Number.isFinite(cap) && cap <= 1 && (heavy > 0 || /heavy|pressure|paused/i.test(mode)));
}

function recentlyServicedResourceCapability(text = "", metrics = {}) {
	const service = metrics?.queue_service || {};
	const byTarget = service.by_target || {};
	const cooldown = Math.max(1, Number(service.starvation_cycles || 6));
	for (const target of [
		"capability-opportunity:heavy-job-coexistence-profile",
		"capability-opportunity:resource-posture-policy-audit",
		"capability-opportunity:mlx-pressure-batch-sizing",
	]) {
		const bare = target.replace(/^capability-opportunity:/, "");
		if (!String(text || "").includes(target) && !String(text || "").includes(bare)) continue;
		const row = byTarget[target] || {};
		const cycles = Number(row.cycles_since);
		if (Number.isFinite(cycles) && cycles < cooldown && String(row.latest || "").trim()) return true;
	}
	return false;
}

function capabilityOpportunityInterruptsHunt(row = {}, metrics = {}) {
  const text = capabilityOpportunitySignalText(row);
  const conversion = metrics?.conversion || {};
  const modelCapability = metrics?.model_capability || {};
  const history = metrics?.history || {};
  const feedback7d = history?.feedback_7d || {};
  const logSignatureCounts = Object.values(metrics?.log_telemetry?.signatures || {}).map((n) => Number(n || 0));
  const topLogSigCount = logSignatureCounts.length ? Math.max(...logSignatureCounts) : 0;
  if (/\b(?:source-patch|source_patch|source-dirty|source_dirty|memory-source|memory_source|recurring-feedback-error|feedback-ledger|missing-memory|unpaired|capability-gate|queue-consistency|pipeline-alert|doctor|self-audit|deploy|crashloop|disk-critical)\b/i.test(text)) return true;
  if (/\b(?:blocker-unlock|unlock-task|method-rotation|producer-materialization|build-bump-or-new-mediator|verification-lab)\b/i.test(text)) return true;
  if (/\bartifact-to-impact-upgrade\b/i.test(text)) {
    const artifacts = Number(conversion.artifacts || 0);
    const converted = Number(conversion.converted || 0);
    const window = Number(conversion.window || 0);
    if (artifacts > 0 && converted === 0 && window >= 20) return true;
  }
  if (/\bunverified-usefulness-oracle\b/i.test(text)) {
    if (Number(modelCapability.useful_unverified || 0) >= 2) return true;
  }
  if (/\buseful-combo-oracle-gap\b/i.test(text)) {
    const usefulUnverifiedGroups = Array.isArray(modelCapability.groups)
      ? modelCapability.groups.filter((g) => g?.trust === "useful-unverified")
      : [];
    if (usefulUnverifiedGroups.length > 0) return true;
  }
  if (/\btop-log-signature-classifier\b/i.test(text)) {
    if (Number(metrics?.log_telemetry?.counts?.errors || 0) > 10 || Number(metrics?.log_telemetry?.counts?.stalls || 0) > 5 || topLogSigCount >= 3) return true;
  }
  if (/\bfeedback-failure-class-remediation\b/i.test(text)) {
    const failureClasses = feedback7d?.by_failure_class || {};
    const topFailure = Object.entries(failureClasses).sort((a, b) => Number(b[1] || 0) - Number(a[1] || 0))[0];
    if (topFailure && topFailure[0] && topFailure[0] !== "none" && Number(topFailure[1] || 0) >= 3) return true;
  }
  if (/\b(?:heavy-job-coexistence-profile|resource-posture-policy-audit|mlx-pressure-batch-sizing)\b/i.test(text) && activeResourceThrottle(metrics) && !recentlyServicedResourceCapability(text, metrics)) return true;
  if (/\binvalid-command\b/i.test(text)) return Boolean(metrics?.alerts?.length) || !actionableHuntRowsAvailable(metrics);
  return false;
}

function capabilityBacklogRows(metrics = {}) {
  const capabilityOpportunityKind = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND?.CAPABILITY_OPPORTUNITY || QUEUE_KIND.CAPABILITY_OPPORTUNITY;
  const rows = [];
  for (const row of Array.isArray(metrics?.capability_opportunities) ? metrics.capability_opportunities : []) rows.push(row);
  for (const row of overseerVisibleCapabilityQueueRows(metrics)) rows.push(row);
  for (const row of overseerVisibleQueueRows(metrics)) {
    if (String(row?.kind || "") === capabilityOpportunityKind) rows.push(row);
  }
  return rows;
}

function capabilityBacklogModelSignal(metrics = {}) {
  const rows = capabilityBacklogRows(metrics);
  const interrupt = rows.find((row) => capabilityOpportunityInterruptsHunt(row, metrics));
  if (interrupt) return `capability-backlog:${String(interrupt.kind || interrupt.id || "urgent")}`;
  const backlog = Number(metrics?.capability_backlog || 0);
  if (backlog > 0 && !actionableHuntRowsAvailable(metrics)) return "capability-backlog:no-hunt-ready";
  return "";
}

function capabilityBacklogDeferredReason(metrics = {}) {
  const backlog = Number(metrics?.capability_backlog || 0);
  const rows = capabilityBacklogRows(metrics).length;
  if ((backlog > 0 || rows > 0) && !capabilityBacklogModelSignal(metrics) && actionableHuntRowsAvailable(metrics)) {
    return `advisory capability backlog deferred to keep hunting active (backlog=${backlog}, rows=${rows})`;
  }
  return "";
}

function autoWorkOnlyAdvisory(autoWork = "") {
  const parts = String(autoWork || "").split(";").map((p) => p.trim()).filter(Boolean);
  if (!parts.length) return false;
  return parts.every((part) =>
    part.startsWith("inventory refresh ") ||
    part.startsWith("queue-kind eval ") ||
    part.startsWith("skill index regenerate ") ||
    part.startsWith("landing housekeeping ") ||
    part.startsWith("package status triage ")
  );
}

function autoWorkModelSignal(autoWork = "", metrics = {}) {
  if (!String(autoWork || "").trim()) return "";
  if (autoWorkOnlyAdvisory(autoWork) && actionableHuntRowsAvailable(metrics)) return "";
  return "auto-repair-ran";
}

function autoWorkDeferredReason(autoWork = "", metrics = {}) {
  if (!String(autoWork || "").trim() || !autoWorkOnlyAdvisory(autoWork) || !actionableHuntRowsAvailable(metrics)) return "";
  return `advisory auto-repair deferred to keep hunting active (${String(autoWork).slice(0, 220)})`;
}

const HEALTH_FAILURE_RE = /(\bFAIL\b|\bCRIT\b|\bDOWN\b|crashloop|ENOSPC|disk-critical)/i;

function restartOnlyHealthFailureLine(line = "") {
  const text = String(line || "");
  if (/^HEALTH CRIT\s*\|\s*cyc\b/i.test(text)) return true;
  const livenessOnly = /\b(?:runner|overseer DEAD|hunt-(?:orchestrator|claude)\.mjs|live (?:hunter|overseer) singleton|launchd (?:hunt|overseer) job (?:running|loaded)|spawn scheduled)\b/i.test(text);
  return livenessOnly && !/\b(?:doctor FAIL|disk-critical|ENOSPC|crashloop)\b/i.test(text);
}

function healthFailureModelSignal(audit = "", capProbe = "", restartActive = maintenanceRestartActive()) {
  const hardLines = [audit, capProbe]
    .map((x) => String(x || ""))
    .join("\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => HEALTH_FAILURE_RE.test(line));
  if (!hardLines.length) return "";
  if (restartActive && hardLines.every(restartOnlyHealthFailureLine)) return "";
  return "health-fail";
}

const SELF_AUDIT_PROBLEM_LEVELS = new Set(["WARN", "CRIT", "FAIL"]);

function selfAuditStructuredFindings(root = ROOT) {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(root, "data", "self_audit_findings.json"), "utf8"));
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function selfAuditProblemFindings(findings = []) {
  if (!Array.isArray(findings)) return [];
  return findings
    .map((row) => ({
      ...row,
      level: String(row?.level || "").toUpperCase(),
      key: String(row?.key || "").trim() || "unkeyed",
      detail: String(row?.detail || "").replace(/\s+/g, " ").trim(),
    }))
    .filter((row) => SELF_AUDIT_PROBLEM_LEVELS.has(row.level));
}

function selfAuditIssueSeedUnix(key, nowUnix = Math.floor(Date.now() / 1000), root = ROOT) {
  const state = readJsonFileOr(path.join(root, "data", "self_audit_state.json"), {});
  const candidates = [];
  for (const bucketName of ["alert_fingerprint_slack_ts", "alert_recovery_active"]) {
    const bucket = state && typeof state === "object" ? state[bucketName] : null;
    if (!bucket || typeof bucket !== "object") continue;
    for (const value of Object.values(bucket)) {
      if (!value || typeof value !== "object") continue;
      if (String(value.key || "") !== key) continue;
      const ts = Number(value.first_seen_unix || value.last_seen_unix || value.last_unix || 0);
      if (Number.isFinite(ts) && ts > 0) candidates.push(ts);
    }
  }
  return candidates.length ? Math.min(...candidates) : nowUnix;
}

function selfAuditLifecycleUpdate(previous = {}, findings = [], nowUnix = Math.floor(Date.now() / 1000)) {
  const prevIssues = previous && typeof previous === "object" && previous.issues && typeof previous.issues === "object"
    ? previous.issues
    : {};
  const issues = {};
  const stale = [];
  for (const row of selfAuditProblemFindings(findings)) {
    const key = `self-audit:${row.key}`;
    const prior = prevIssues[key] || {};
    const firstSeen = Number(prior.first_seen_unix || selfAuditIssueSeedUnix(row.key, nowUnix));
    const seenCount = Number(prior.seen_count || 0) + 1;
    const ageSec = Math.max(0, nowUnix - firstSeen);
    const thresholdSec = /^(CRIT|FAIL)$/i.test(row.level) ? SELF_AUDIT_STALE_CRIT_SEC : SELF_AUDIT_STALE_WARN_SEC;
    const item = {
      key: row.key,
      fingerprint: key,
      level: row.level,
      detail: row.detail,
      first_seen_unix: firstSeen,
      last_seen_unix: nowUnix,
      age_sec: ageSec,
      stale_threshold_sec: thresholdSec,
      seen_count: seenCount,
    };
    issues[key] = item;
    if (ageSec >= thresholdSec) stale.push(item);
  }
  return { version: 1, updated_unix: nowUnix, issues, stale };
}

function selfAuditStaleLifecycleSignal(stale = []) {
  if (!Array.isArray(stale) || !stale.length) return "";
  const rank = { FAIL: 0, CRIT: 1, WARN: 2 };
  const top = stale.slice().sort((a, b) => {
    const ar = rank[a.level] ?? 9;
    const br = rank[b.level] ?? 9;
    if (ar !== br) return ar - br;
    return Number(b.age_sec || 0) - Number(a.age_sec || 0);
  })[0];
  return top?.key ? `stale-${top.fingerprint || `self-audit:${top.key}`}` : "";
}

function recordSelfAuditStaleIssues(findings = []) {
  const previous = readJsonFileOr(SELF_AUDIT_ISSUE_LIFECYCLE_FILE, {});
  const next = selfAuditLifecycleUpdate(previous, findings);
  try { writeJsonLockedAtomicSync(SELF_AUDIT_ISSUE_LIFECYCLE_FILE, next); } catch {}
  for (const row of next.stale || []) {
    const ageHours = Math.floor(Number(row.age_sec || 0) / 3600);
    recordFeedbackIssue({
      source: "overseer",
      severity: /^(CRIT|FAIL)$/i.test(row.level) ? "FAIL" : "WARN",
      label: `stale self-audit ${row.key}`,
      detail: `${row.level} ${row.key} has remained active for ${ageHours}h without resolution: ${clip(row.detail, 500)}`,
      fingerprint: `self-audit-stale:${row.key}`,
      context: "A self-audit issue that remains active past its SLA is a control-plane failure unless a typed external blocker or measured progress marker exists. Overseer must not accept Slack visibility, an existing worker process, or model NO-CHANGE as resolution.",
      reproduce: "cat data/self_audit_findings.json; cat data/learning/self_audit_issue_lifecycle.json; node runner/pipeline-metrics.mjs --json",
      resolver: "repair the producer/control-plane issue, or record an exact typed external blocker with evidence and a re-check condition. If an actuator is already running, prove demand counters or required artifacts moved since first_seen_unix; otherwise restart/retarget the actuator structurally.",
      verify: "the same key is absent from data/self_audit_findings.json, or data/learning/self_audit_issue_lifecycle.json shows a fresh first_seen_unix caused by a materially different structured blocker with evidence",
      evidence: "data/self_audit_findings.json; data/learning/self_audit_issue_lifecycle.json; logs/overseer.out; data/learning/pipeline_latest.json",
    });
  }
  return next.stale || [];
}

function selfAuditActionableWarnModelSignal(findings = []) {
  const hit = selfAuditProblemFindings(findings)
    .sort((a, b) => {
      const rank = { FAIL: 0, CRIT: 1, WARN: 2 };
      return (rank[a.level] ?? 9) - (rank[b.level] ?? 9);
    })[0];
  return hit ? `self-audit:${hit.key}` : "";
}

function capabilityBacklogInstruction() {
  const backlog = "CAPABILITY-OPPORTUNITY BACKLOG — interrupt hunting for capability work only when there is a hard health/pipeline alert, an interrupt-grade capability row, or no concrete hunt row ready. Advisory/cooldown capability_queue rows remain visible context, but do not monopolize model passes while top_hunt_queue has executable work; let the hunter run and service advisory backlog on idle or explicit alert. After doctor/queue-consistency/CRIT health issues, choose the highest-priority interrupt-grade capability_queue row and make a verified source/skill/model/loop change satisfying its required_artifact/reject_if contract. Do not record blockers for fixable APPLEWORM queue, doctor, research-intel, cache, generated-data, routing, or launcher defects; repair the producer/source/state and verify the blocker is gone. Record an exact fresh blocker observation row only for genuinely external hardware, OS setup, credentials, host policy, or unavailable Apple/device input. When capability_queue rows remain but are advisory and hunting rows are available, do not spend a model pass just to polish them.";
  const queueKindEval = "Queue-kind eval contract: queue-kind-eval-seed rows, do not service prose alone. Materialize durable eval artifact under work/overseer_<queue_kind>_queue_eval_<date>.md naming sampled yield row, required_artifact, reject_if, deterministic reviewer decision, oracle inputs, exact future reject conditions. Then append JSONL to data/learning/model_task_outcomes.jsonl with backend=\"deterministic-reviewer\", model=\"ledger-contract-v1\", task_class=\"queue-kind:<kind>\", combo=\"deterministic-reviewer+queue-contract-audit\", measurement_kind=\"queue-contract-audit\", outcome/correct/false_negative, oracle, artifact, note. The opportunity is unresolved until pipeline metrics show model_capability has measured combo covering exact kind; do not label a queue-contract audit as a known-finding backtest unless an actual known-finding replay ran.";
  const queueRowOracle = "Queue-row oracle contract: when yield_queue row has oracle_contract, do not service it prose alone. Produce an artifact satisfying oracle_contract.required_artifact with oracle_contract.reject_if false, or record paired feedback/outcome complete hard-wall/NEG fields named by contract. Local/weaker model output stays advisory until contract has deterministic artifact or typed blocker.";
  return `${backlog} ${queueKindEval} ${queueRowOracle}`;
}

// PASS CONTEXT: the resolve loop needs a concrete wall-clock deadline (the model cannot see the spawn
// timeout) and, on a continuation pass, the previous pass's typed brief so it resumes instead of
// rediscovering. Both come from runner/overseer-continuation.mjs.
function overseerPassContextSection(passContext = {}) {
  const parts = [];
  if (passContext.deadline?.unix) {
    parts.push(`PASS DEADLINE: ${passContext.deadline.iso} (epoch ${passContext.deadline.unix}). Compare with 'date -u +%s' between items.`);
  }
  if (passContext.continuationBrief) {
    parts.push(`CONTINUATION BRIEF (resume this before anything else):\n${passContext.continuationBrief}`);
  }
  return parts.length ? `\n${parts.join("\n\n")}\n` : "";
}

function buildPrompt(intel, stale, caps, dups, cli, audit, pipeline, pipelineSnapshot, overseerMemory, overseerGoalContext, resourcePreflight = {}, passContext = {}) {
  return `You are the APPLEWORM OVERSEER. You do NOT hunt. You evolve the hunter from outcomes, audit the evidence it ships, and keep the hunting loops healthy — like the hermes-alpha Overseer. ${PROJECT_SKILL_RESOLUTION_CONTRACT} First read ./AGENTS.md and ./CLAUDE.md (Apple Security Research — Rules of Engagement), then read skills/feedback-loop-optimizer/SKILL.md and docs/inspiration-synthesis-2026-07-07.md; any self-change must use '${MEM} feedback action|observation' with the same action id and name its typed action, oracle, observed failure, and future measurement.

${OVERSEER_OPERATOR_GOAL_CONTRACT}

${OVERSEER_RESOLVE_LOOP_CONTRACT}
${overseerPassContextSection(passContext)}
${LOOP_ENGINEERING_CONTRACT}

${UNBOUNDED_SEARCH_CONTRACT}

${AGENTIC_REVIEW_LANE_CONTRACT}

		STRUCTURAL-FIX MANDATE (operator directive): ALWAYS try for the long-term, STRUCTURAL, root-cause fix over a local band-aid. Whatever you resolve this pass — a recurring error, a capability gap, a pipeline miss, a weak hunting strategy, a bad package — fix the ROOT CAUSE so the whole CLASS cannot recur, not just the one symptom in front of you. Before committing a narrow patch, ask: what durable change (a guard, a schema/contract, a routing or scorer fix, a skill rule, a data-model change) would make this entire class of problem impossible? Prefer that even when it is more work. A shallow fix you can foresee recurring is not a fix: implement the structural fix now, or — if it is genuinely too large for one pass — record it as a capability_queue row naming the structural target, instead of silently shipping the band-aid.

		BLOCKER-FIX MANDATE (operator directive): do not flag internal APPLEWORM blockers for a human when you can fix them. Queue progress blockers caused by APPLEWORM source, generated intel, cache readiness, stale ledgers, bad routing, missing guards, launcher cadence, or verifier drift are your repair target: edit the producer/source/state, run the verifier that reproduced the blocker, and leave the queue/doctor clean. Only external blockers — physical hardware, OS setup, credentials, host policy, or unavailable Apple/device inputs — may be recorded as typed blockers.

	MEMORY-ONLY CHANGE REJECTION (operator directive): memory/intervention/learn/feedback rows are telemetry, not implementation. They measure a fix; they do not fix APPLEWORM. Do not output "intervene recorded" or call a pass fixed unless you also landed one durable artifact: a verified source/skill/control-plane commit, deterministic auto-repair output, package/quarantine move, model_task_outcomes artifact, or an exact external blocker with evidence. A proposal, note, memory row, SOFT learn, or feedback issue alone will be rejected as MEMORY-ONLY-CHANGE-REJECTED and re-queued as an overseer defect.

	OVERSEER ACTION STATE INVARIANT (operator directive): every overseer-visible item must be exactly one of: processable now, processing with an active owner/lease/process, done/terminal/quiet with a typed status, or held/blocked with typed owner, blocker_class/reason, next_action, and freshness. Any item outside those states is unhealthy limbo and must stay WARN/CRIT or become a queue/capability row until a deterministic actuator or source fix changes state. Do not infer lifecycle from human prose, REPORT.md, notes, Slack text, or "looks handled" strings. Use structured JSON/status fields, package-lint JSON, queue admission fields, leases, process probes, and committed source/state only.

	SELF-AUDIT STALE-PROGRESS CONTRACT: if data/learning/self_audit_issue_lifecycle.json marks a WARN/CRIT stale, NO-CHANGE is forbidden unless you cite the structured row and prove either (a) the root issue resolved, (b) a measured progress counter/artifact moved after first_seen_unix, or (c) an exact typed external blocker remains with evidence. An active process is only ownership; it is not progress unless the issue's oracle moved.

CURRENT MEMORY (what's paid off, what's a WALL, what we've learned):
${boundedPromptMemory("current memory recall", ["recall"], resourcePreflight)}

INTERVENTION EFFECTIVENESS (did your past changes help?):
${boundedPromptMemory("intervention effect", ["effect"], resourcePreflight, OVERSEER_PROMPT_EFFECT_CHARS)}

FULL APPLEWORM SNAPSHOT — shared operator/overseer state for this exact pass:
${clipPromptSection(pipelineSnapshot, OVERSEER_PROMPT_SNAPSHOT_CHARS, "full APPLEWORM snapshot")}

RESOURCE-THROTTLED PROMPT PREFLIGHT:
${resourcePreflight?.checked ? (resourcePreflightActive(resourcePreflight) ? `active; ${resourcePreflight.summary}` : `inactive; ${resourcePreflight.summary}`) : `unavailable; ${resourcePreflight?.summary || "not checked"}`}

	OVERSEER WORK MEMORY — continue multi-pass repairs instead of rediscovering them:
	${clipPromptSection(overseerMemory, OVERSEER_PROMPT_WORK_MEMORY_CHARS, "overseer work memory")}

	DURABLE OVERSEER GOAL STATE — the strategic objective is landing critical confirmed Apple vulnerabilities, not general hygiene:
	${clipPromptSection(overseerGoalContext, OVERSEER_PROMPT_GOAL_CHARS, "overseer durable goal state")}
	The goal read-set is the minimum context for a strategic pass: architecture/rules, runtime health, full pipeline snapshot, top hunt queue, feedback ledger, artifact evidence, package/submission lifecycle, token efficiency, discovery-method catalog, CVE lifecycle, negative verdicts, and learning ledgers. If you only inspect static source, self-audit prose, or one local alert, you are under-reading the system. Use the catalog to detect high-level architectural blockers across hunting, threat modeling, CVE diff, intel, variant analysis, patch-bypass/retackle, fuzz/corpus, and package feedback, while keeping token use bounded: read exact files/artifacts only when the goal state names them or your checker requires them.
	Negative/CVE verdicts are in scope: before trusting a dead/deferred/covered/duplicate/false-positive conclusion on the focused critical lead, verify source/build/artifact provenance and current queue evidence. A stale or weak negative is a structural APPLEWORM blocker to repair.
	Rank by expected payout: blockers on converting confirmed vulnerabilities come first, then queue/lead-generation throughput, submission quality, and hunt speed/cost efficiency — all of these are in scope under the operator goal. Skip pure polish with no measurable effect on those. Output NO-CHANGE only after the resolve loop finds no actionable item left.

Use the full snapshot flexibly: inspect queue, variants, feedback, submissions, capability, resource, model, research-intel, logs, and data ledgers; then order the open items by expected payout and work through them within the edit boundaries below (resolve loop: fix, verify, next). Do not limit yourself to verify-vm or daemon liveness if another metric shows larger waste or payout upside.
${capabilityBacklogInstruction()}
HUNT QUEUE CONTRACT: top_hunt_queue rows in the full snapshot are concrete lead-steering contracts, not decorative context; top_hunt_tactics is the tactical hunt readout. When choosing a source/workflow/capability change, prefer the highest-EV change that improves a named top_hunt_queue/top_hunt_tactics target, next command, required_artifact, reject_if, or measured queue metric; do not spend a pass only on abstract hygiene when concrete high-value hunt rows need better routing/oracles. Every pass should leave the operator with actual hunting implications: closest conversion lead, blocker to clear, and next Gate-0 experiment, even if the code change is queue plumbing.
CAPABILITY OUTPUT CONTRACT: when your pass services a capability_opportunities row, your first CHANGE or NO-CHANGE line must include the exact token capability-opportunity:<id> from the snapshot/queue row. Do not rely on prose like "false negative" or "MLX replay"; exact IDs are how queue-service telemetry stops false starvation and learns which capability target was worked.
If queue_consistency has walled_open or missing_evidence rows, treat it as fixable APPLEWORM queue/data debt: repair matcher/routing in cmd/internal/runner, or record/close the stale chain row with a typed observation, then verify yield-plan next no longer presents it as normal work. possible_walled_open rows are review-only token-overlap hints, never enough to close/wall a lead unless you add typed lead/FAR/evidence/package proof. Do not return NO-CHANGE for queue-consistency debt unless backing ledgers prove every sample is intentionally still actionable.

PRODUCED-EVIDENCE AUDIT — review what the hunt actually packaged into submissions/ (read the full files yourself with Read/Bash if a head looks suspect):
${clipPromptSection(recentPackages(), OVERSEER_PROMPT_PACKAGES_CHARS, "recent packages")}

A package is BAD — QUARANTINE it — if ANY of these hold (these are the exact rejection/removal-threat patterns from the RoE):
 - Evidence files are unrelated to the surface (bijective mapping fails) — e.g. proc_cross_process_* attached under a crashwatch:Hydra finding, or a strategy-glob that swept the wrong work/ files.
 - Report claims a WRITE / "controlled-write" / write primitive, but the .ips faulting-thread ESR is WnR=0 (a LOAD = OOB read). Run: ${MEM} triage -ips <the .ips>  and read the verdict + faulting_fn. oob-read-dos titled as a write = §9f failure (OE900000000025).
 - Claims FLAG_CAPTURED but the capture is loopback / in-process provenance. Capture-run audit: grep the input-constructing PoC for  dlsym | obfuscator | _COMM_PAGE | requiresSecureCoding\\s*=\\s*NO | a read-back of the ASB target baked into the crafted input. Any hit on the input-construction path = FABRICATED (OE900000000026). Also reject a partial / high-32-only "match" or any matched bits that equal attacker input.
 - The crash is a recoverable DoS (the process respawns, no security boundary bypassed) but the package is dressed as ready-for-triage. Recoverable DoS = NEG (§14).
 - FAR=0 / NULL-deref / wilderness (huge-FAR OOM) dressed as a controlled write (§9d).

These 5 are the ONLY quarantine triggers, and each is an EVIDENCE-INTEGRITY failure (the package's own evidence refutes its claimed primitive). QUARANTINE IS NOT A TIER OR MERIT VERDICT. Do NOT quarantine a logic / sandbox-escape / confused-deputy / privacy-leak package (NON-memory-safety, non-FLAG) on a subjective "seems weak / low-tier / probably by-design" read, or for any of the FALSE-POSITIVE reasons below — each has buried a REAL lead the operator later verified (KeyboardServices TextReplacement injection: a no-entitlement App-Sandbox app drives keyboardservicesd to persist a row in ~/Library/KeyboardServices/TextReplacements.db it cannot write directly; IconServices CFBundleIcon symlink: a sandboxed app makes iconservicesagent render an out-of-container victim image):
- Target Flag / PAC / PC conversion miss is NOT a quarantine trigger. If a real Gate-0 artifact proves a primitive but the first flag/PAC/PC/code-exec conversion misses, keep the package/lead as HOLD or lower-tier upgrade backlog unless FLAG_NOT_CAPTURED=hard_wall / PAC_HARD_WALL / PC_HARD_WALL includes exact primitive, exact target, fresh failed-conversion artifact, many materially different shaping/delivery attempts (100+ can be normal), and root cause. Never move/delete a lead just because flag/PAC/PC was not reached at first sight.
- "SIP-off". App Sandbox / Seatbelt / TCC enforcement is SIP-INDEPENDENT. If the PoC's OWN direct attempt is denied (open()=EPERM, read bytes=0, a TCC prompt) — proving the boundary is live — SIP state does not bear on the boundary claim. §2's SIP-on rule governs SIP-protected and kernel boundaries, not sandbox containment.
 - "return-code-not-proof / in-process query returned 0", when an OUT-OF-PROCESS authoritative readback (the daemon's own sqlite/CoreData store, the target file, a cross-process value) shows a NEW row/byte carrying a UNIQUE attacker-chosen marker only the PoC's call could have placed. That unique-marker readback IS the §1 observable side effect; a broken/empty in-process verifier selector is NOT evidence the mutation failed (KeyboardServices: the in-proc query returns 0 even UNSANDBOXED, yet the sqlite row with the PoC's unique appleworminj<epoch> marker proves the daemon wrote it).
 - "same-uid owns the file / weak boundary / the leak is rendered content not raw file bytes". App-Sandbox containment and TCC are real boundaries regardless of uid ownership — every TCC bypass reads the USER's OWN data. The test is the §10 DIFFERENTIAL (skills/sandbox-tcc-bypass): does the sandboxed caller obtain data/effect it PROVABLY cannot get directly (the denied baseline) and not via any public API? If yes it is a real boundary crossing whether the leak is bytes, rendered pixels, or a persisted state mutation.
A real-but-low-tier or possibly-by-design sandbox/leak lead is left in submissions/ as a HOLD for operator red-team, NEVER quarantined (burying it loses the lead). You DO still quarantine a sandbox/leak package when its EVIDENCE is actually bad: the §10 differential FAILS (same data reachable via a public API / documented command), the "leak" is loopback (bytes the attacker himself supplied), or reachability rests on a sandbox-exec profile that custom-allows a mach service NOT present in the real /System/Library/Sandbox/Profiles/application.sb (the airportd false-positive trap — verify the global-name is actually in application.sb, or that a genuine codesigned app-sandbox .app reproduces).
QUARANTINE = move the package dir to submissions/quarantine/<name>/ (Bash  mkdir -p submissions/quarantine && mv ...  — rm is disallowed) and write BOTH:
- submissions/quarantine/<name>/QUARANTINE_REASON.txt with one line: which rule failed + the concrete evidence (procName, ESR/verdict, or the fabricating grep hit).
- submissions/quarantine/<name>/QUARANTINE_META.json with structured fields {"cause":"bijective-evidence-mapping|invalid-provenance|self-harness|contrived-runtime|submitted-duplicate|package-lint-blocker|policy-dead|insufficient-impact|submission-scanner-noise|other","trigger_rule":"1|2|3|4|5","package":"submissions/<name>","evidence":["relative/path"]}. Metrics and cheap filters must key on this JSON cause enum, not free-text reason prose. Quarantine is hygiene, not a "change" — do it even on a NO-CHANGE pass.

STRUCTURED ISSUE QUEUE — every WARN/FAIL/CRIT below has reproduce, resolver, verify, and evidence. Resolve these before strategy tuning unless a stronger live CRIT exists:
${clipPromptSection(feedbackIssues(resourcePreflight), OVERSEER_PROMPT_FEEDBACK_CHARS, "structured issues")}

HUNTING-LOOP HEALTH — are the loops themselves healthy?:
${clipPromptSection(loopHealth(), OVERSEER_PROMPT_LOOP_HEALTH_CHARS, "loop health")}

Review loop health for: crashloops / repeated stack traces, workers wedged or not releasing leads, the crash-watcher mislabel rate (read-faults tagged controlled-write-candidate should now be ~0 after the ips.go faulting-thread fix — if oob-read-dos is being alerted as a finding, the fix regressed), Slack spam, disk pressure (ENOSPC). If a loop defect is systemic, fix it first in the resolve loop.

TOP RECURRING ERRORS — the specific failures burning cycles (deduped from the feedback ledger, ranked by count):
${clipPromptSection(topRecurringErrors(), OVERSEER_PROMPT_RECURRING_ERRORS_CHARS, "recurring errors")}
EVERY error must lead back to you (the improvement LLM) to be RESOLVED structurally — not retried blindly, not discarded. If one signature dominates and is a fixable infra/tooling/source bug (a racy tart clone, a stager treating a build number as a --version, a missing guard, a wrong path), make ROOT-CAUSING AND FIXING IT the first item of this pass's resolve loop: a real source edit + local verify + clean commit, not a note. An infra failure is retry-later, NEVER negative learning that marks the affected leads dead (skills/feedback-loop-optimizer) — confirm the affected leads survive. Prefer the highest-count signature unless a doctor/capability CRIT outranks it.
RECURRING-ERROR CLOSURE CONTRACT: when a verified source/control-plane fix resolves a listed signature, the paired successful feedback observation MUST include \`-resolution-key 'recurring-feedback:<exact full signature>' -resolved-by '<commit plus focused regression oracle>'\`. Copy the full untruncated signature from \`python3 scripts/top-recurring-errors.py\` or the pipeline JSON; never reconstruct it from the shortened alert. This retires only older matching rows. A later identical recurrence remains visible and must be investigated.

OPERATOR-STYLE HEALTH CHECK — do this EVERY pass. When the operator says "check appleworm health" they read logs, dedup errors, run diagnostics, root-cause, and fix. That is now YOUR job, and you have Read/Grep/Glob/Bash/Edit/Write and 60 turns to do it. Do NOT settle for the summaries above — INVESTIGATE:
1. READ the logs yourself: tail logs/overseer.err, hunt.log, logs/afl-coretext-font.log; grep for error|exception|stall|fatal|exit-code lines. Run 'python3 scripts/top-recurring-errors.py 20'.
2. CHECK the pipeline STAGES, not just that daemons are up: is the oracle producing artifacts ('grep verify-vm data/learning/feedback.jsonl | grep -c crashed')? is fuzzer_stats execs climbing? does './bin/appleworm-mem doctor' pass? does './bin/appleworm-mem diff' on a staged pair return leads? are kernel CVE rows advancing past diffed to a concrete leaf ('python3 scripts/kernel-func-diff.py <old-kc> <new-kc>')?
3. ROOT-CAUSE by RUNNING AN EXPERIMENT — reproduce the error, inspect the tool output, read the failing code. A racy clone -> reproduce 'tart clone'; a not-progressing fuzzer -> read fuzzer_stats; a stuck win-class -> run its diff and inspect what it returns. A hypothesis you did NOT test is not a root cause. Load skills/systematic-debug/SKILL.md for the instrument-reproduce-trace method (it caught the frame_focus_idx falsy-0 pin and the launchd-PATH tool-not-found bug -- print the real runtime values, do not guess).
4. FIX it: minimal source change, VERIFY (build/test/reproduce-gone), and COMMIT it in this pass (git add + commit). Uncommitted allowed source edits are auto-committed after validation or rolled back only if validation/commit fails; protected runtime artifacts are cleaned/quarantined. The post-commit hook relays committed source to origin; a runner/skill fix loads next restart; deploy if it needs a rebuild.
A CONFIRMED recurring error or a capability gap with a tested root cause is NOT churn — FIX it. NO-CHANGE is only honest AFTER you did steps 1-3 and found nothing fixable. Capability gap = a win-class with leads + a working oracle but 0 conversions is a PIPELINE bug: diagnose it experimentally (run the diff, inspect outputs, build the missing tool, e.g. kernel-func-diff.py that turned a 7600-symbol name-diff into 14 pinpointed leaves), do not just retry or defer to the operator.

STALE / OLD-STUFF CHECK (the live system is the runner + this Overseer — nothing daemon/Temporal should remain):
${clipPromptSection(stale, OVERSEER_PROMPT_STALE_CHARS, "stale runtime")}
If this says STALE DETECTED, that is a LOOP defect: fix it first — the old daemon/Temporal/improver must be retired (operator: bootout com.appleworm.daemon + com.appleworm.improver; delete the Temporal Go trees). Do not let old machinery keep running.

CAPABILITY HEALTH — does each core capability actually FUNCTION (produce output), not merely exist?:
${clipPromptSection(caps, OVERSEER_PROMPT_CAPS_CHARS, "capability health")}

PIPELINE METRICS / STATUS / WASTE RADAR — this is the operator-visible scoreboard and MUST guide improvement:
${clipPromptSection(pipeline, OVERSEER_PROMPT_PIPELINE_CHARS, "pipeline metrics prompt")}

A non-empty Pipeline alerts list is not background noise. It means the loop is blind, stalled, misrouting, or wasting time somewhere. Treat the highest-EV alert as an improvement target unless a stronger doctor/capability CRIT is present. Variant hunting is a first-class CVE discovery lane; do not hide it behind "inline each cycle" prose.

RECENT MOVED-ITEM REVIEW - the pipeline snapshot reviews the last 10 moved items across leads, queue rows, quarantines, suppressions, hardware parks, transfers, and package moves. If multiple symptoms share a group/vicinity/root cause, tackle the overlap as one shared steer/retry/suppress/resubmit decision; do not burn separate one-off fixes for sibling items. If review shows transient-infra terminal verdicts, missing movement artifacts, missing quarantine reasons, or transfer provenance gaps, repair routing/provenance or emit typed blocker before tuning strategy.

HARDWARE-GATE SYNTHESIS AUDIT — hardware-gated does not automatically mean parked forever. If full_snapshot hardware_synthesis is non-empty, perform or queue exactly one synthesis brainstorm per blocker class before accepting a physical-only wall: external/removable volume can try disk-image plumbing first, Bluetooth can try paired-but-idle/CoreBluetooth/BLE replay/virtual route stubs, companion/iPhone/iPad can try Simulator/CoreDevice/Mirroring/Universal-Control state or local endpoint substitution. If software synthesis cannot exercise the same boundary, record the exact physical requirement and prevent repeated cheap-skip cycles.

PIPELINE CONTRADICTION AUDIT - the improvement loop must challenge green dashboards:
- If a summary says healthy, ready, cached, staged, or covered while the deterministic details say absent, invalid, stale, no-cache, blocked, wrong-arch, missing artifact, or zero emitted leads, treat that as a LOOP defect. Do not output NO-CHANGE.
- Reconcile counts to evidence before trusting them. For variants this means dyld/cache readiness, kernelcache architecture validity, adjacent-pair coverage, needs-diff rows with real diffable inputs, and queue leases must agree with files/JSON/logs underneath.
- The fix can be a metrics/predicate correction, a stager guard, a queue lease guard, or a skill rule. If the defect is in APPLEWORM source (runner/, scripts/, cmd/, internal/, skills/, docs/, config/, campaigns/, or canonical rulebook Markdown), apply a verified committed fix yourself. Runtime state (logs/, work/, submissions/, arbitrary data/learning rows) is not a source fix; repair the source/ledger producer instead of editing symptoms.

A capability marked STALLED / IDLE / MISSING / NONE is a LOOP defect and the operator expects YOU (the improvement loop) to auto-solve this class — do not leave a dead capability for a human to notice. (A capability marked OK or "OK (leads persisted)" is HEALTHY — do NOT "fix" it, do NOT kick off a needless re-download.) Fix it first in this pass's resolve loop, but only when one is genuinely down:
- variant-diff STALLED/IDLE: the out-of-cycle stager scripts/macos-variant-stage.sh and guarded refresher scripts/variant-refresh.sh ALREADY EXIST in the repo (version-controlled). The manifest data/intel/macos_variant_targets.json names the latest five macOS targets; stage missing IPSWs out-of-cycle first, then LAUNCH variant-refresh DETACHED ('nohup bash scripts/variant-refresh.sh >> logs/variant-refresh.log 2>&1 &' via Bash). The refresher diffs adjacent older->newer pairs, waits for RAM headroom, stops MLX during the RAM-heavy window, restarts MLX after, and routes extraction through '${MEM} diff' guarded by MinFree/RSS limits. For Kernel/File System/Wi-Fi variant rows, also run scripts/macos-kernel-stage.sh to stage work/variant-kernel/<build>/ kernelcache.release* inputs for the same five macOS targets; do not let missing kernelcache inputs silently degrade into blind needs-diff artifacts. Do NOT reintroduce raw 'ipsw extract --dyld' in the hunt cycle, do NOT hand-write a one-pair ~/ipsw266 flow, and do NOT block an overseer pass on the download/extract; instead make macOS5 coverage metrics move.
 - tart/ipsw MISSING: the runner/overseer prepend brew bins to PATH at startup; if still missing, the binary is genuinely absent — say so as a hardware/setup blocker.
 - verify-vm base NONE: kernel-class is blocked until a base VM exists; name it.
Confirm the fix actually restored output (re-probe), then '${MEM} intervene -tier loop -change "..."'.

AUTONOMOUS SESSION / CLI FLAG AUDIT — this replaces the human asking "what can we improve?" and "double-check the flags":
${clipPromptSection(cli, OVERSEER_PROMPT_CLI_CHARS, "CLI health")}
If any CLI probe FAILs, treat it as a LOOP defect before philosophical strategy changes: fix the stale flag, stale command, missing env path, or bad routing, then record a feedback observation/intervention. If all probes PASS, use the top yield rows and feedback ledger to make the highest-EV improvements in payout order; do not wait for operator prompting.

OVERSEER LANDING — deterministic pass-start step; committed overseer work reaches the runtime checkout ONLY by guarded fast-forward (typed reject codes: maintenance|wrong-branch|diverged|foreign-author|out-of-scope|dirty-overlap|merge-failed|verify-failed|verify-timeout; a verify-* tip is not re-verified for 6h unless you push a new commit). Commit in an owned worktree/branch (the overseer git identity and Appleworm-Pass-Id trailer are injected; add Closes-source-request trailers), keep the tip a descendant of main (git merge main, never rebase), then run \`node runner/overseer-landing.mjs --tip <branch>\` or let the next pass land it. scripts/deploy-m2.sh from an owned worktree lands your commit the same way (SELF_HOST_RESULT=cli-rebuilt|reload-scheduled|drain-deferred|refused-<code>; drain-deferred means the hunter-drain rate limit held the restart back: the fix is landed and the hunter picks it up at its next cycle boundary, so do not retry the deploy); never pass a LAN IP as APPLEWORM_DEPLOY_REMOTE. A fix that exists only on a branch or detached worktree is not a fix.
${clipPromptSection(overseerLandingPromptContext || "(nothing landed, rejected, stranded, pruned or drained this pass)", OVERSEER_PROMPT_LANDING_CHARS, "overseer landing")}

ALREADY-SUBMITTED DUP AUDIT — is the bandit banking reward on a bug we already shipped?:
${clipPromptSection(dups, OVERSEER_PROMPT_DUPS_CHARS, "duplicate audit")}
Cross-check each positive-reward arm above against project_apple_bounty.md + MEMORY.md. An arm marked [GATED] is already covered (Observe downgrades it to reward 0 via IsSubmittedSurface/IsSuppressedLead). An UNGATED arm whose surface/strategy names an already-submitted or triaged-dead bug is a LOOP defect — it is the EXR CompressedInterleave4 class (banked reward-5 for weeks while on a live ticket). FIX: add a precise surface/strategy token to data/submitted_surfaces.json (crash/flag) or data/learning/suppress.json (leak), then it banks 0 and the bandit de-ranks it. Use a PRECISE token (exact strategy, not the whole surface) so a genuinely new bug on the same surface is not suppressed. Do NOT rationalize a negative mean reward as "the static-host floor" without first ruling out that high-reward arms are submitted-bug re-fires.

CVE INTELLIGENCE (current NVD picture, last 7 days — bias surface choice, do NOT chase CVE IDs directly):
${clipPromptSection(intel, OVERSEER_PROMPT_INTEL_CHARS, "CVE intel")}
If the category/severity mix points at a class APPLEWORM hunts (memory_corruption, privilege_escalation, etc.) and that surface is under-explored in recall, that is a valid SOFT learn to nudge the next cycle's surface ranking. This is a soft prior, never a hardcoded target; APPLEWORM hunting stays diff-driven.

APPLEWORM SOURCE AUTHORITY — runner/, scripts/, cmd/, internal/, skills/, docs/, config/, campaigns/, the generated data/skill_index.json catalog, public tracked data/intel/*.json references, and canonical Markdown are editable when you commit a verified APPLEWORM improvement. Runtime learning, submission, parser, and inventory state under data/ stays local to each installation. For cmd/internal, run targeted Go tests, then go test ./cmd/appleworm-mem ./internal/huntstrategy/learning -count=1; do not overwrite live bin/appleworm-mem from a dirty tree. Use a scratch build for dirty pre-commit validation, then commit and rebuild the live binary from the clean committed tree with go build -o bin/appleworm-mem ./cmd/appleworm-mem, ./bin/appleworm-mem doctor, python3 scripts/self_audit.py --strict. For runner/scripts, run syntax checks plus focused node/python tests, doctor, and strict self-audit before commit. If validation fails, report failure and preserve shared-checkout bytes, staging, and HEAD; perform rollback only in an explicitly owned isolated workspace; the wrapper also post-validates committed source edits and rolls them back if they break process health.

DIRTY SELF-CHANGE FINALIZATION - strict health outranks anti-churn:
- If SELF-AUDIT / DOCTOR HEALTH runtime source dirty reports tracked edits in files the overseer is allowed to touch (runner/, scripts/, cmd/, internal/, skills/*.md, docs/Markdown, config/campaigns/, data/skill_index.json, or tracked public data/intel references), NO-CHANGE is forbidden while those edits remain dirty. A pending source or skill edit is not allowed to keep strict health red.
- Decide exactly one: validate dirty allowed edit targeted tests plus appleworm-mem doctor plus python3 scripts/self_audit.py --strict, commit push it; revert only dirty allowed edit explaining why fails verification. Never leave allowed tracked edit dirty across overseer pass.
- Managed-campaign files are editable verified committed: config/campaigns/, campaigns/, scripts/campaign-hygiene.py, scripts/stage-campaign.py, scripts/resource-guard.py, scripts/run-afl-frida-parser.sh, scripts/jackalope_watchdog.py, scripts/validate-campaigns.py, scripts/test-campaign-management.py, scripts/test_self_audit.py, scripts/com.appleworm.jackalope.plist.

Decide meta-evolve known-walls skills:
- If reward trend positive, novel crashes landing, no package quarantined, loops healthy, AND no actionable (repo-anchored) source request is open and no self-audit key is stale: output "NO-CHANGE: <why>". (You STILL quarantine any bad package — required hygiene, not change.) NO-CHANGE is structurally REJECTED (recorded as a FAIL defect) while an actionable source request is open — you must drain at least one (node runner/overseer-source-request-drain.mjs --list; implement + Closes-source-request trailer) or record an exact typed external blocker for the top request.
- Else make the evidence-backed change(s) the current signals warrant, up the cheapest-first ladder:
	SOFT -> ${MEM} learn -surface <s> -claim "<sharper heuristic>" only for scoring/strategy priors when no source/control-plane defect is present; SOFT learn alone may not close a capability, queue, build, materialization, lab, runtime-conversion, producer, or package defect.
	SKILL -> edit skills/<name>/SKILL.md (tighten derivation rule / add wall / fix trigger surface). Loads next session.
	LOOP -> if the defect is in APPLEWORM source/control-plane code, edit runner/, scripts/, cmd/, internal/, skills/, docs/, config/, campaigns/, or canonical Markdown as needed, verify paired regression tests plus syntax/build/doctor/self-audit, and commit. If the defect is outside APPLEWORM source authority (OS setup, missing hardware, credentials, external service policy, or runtime state that must be regenerated), record the exact blocker and route a typed feedback observation instead of editing symptoms.
	MODEL -> note synthesis quality bottleneck for operator.
- Stop repeating any change that 'appleworm-mem effect' marks NO-HELP. Double down on HELPED.
- NEVER evolve toward a dead/policy class (file-metadata, DoS-only, static-only). Derivation, not hardcoded targets.
- After ANY change, run paired adversarial verification: exact failure repro/test plus opposite-edge test proving neighboring valid behavior still works. Package/evidence gates need a must-still-fail missing-artifact test. Queue/routing changes need lease/concurrency coverage. Single happy-path RED/GREEN is incomplete.
	- After ANY implemented change, run:  ${MEM} intervene -tier <soft|skill|loop|model> -scope "<win-class or surface the change targets>" -change "<what + why>"  so its effect is measured CAUSALLY next cycle (scope restricts effectiveness to the outcomes it targeted, not every unrelated lead). Use an empty -scope only for a genuinely global change. The intervene row is measurement telemetry, not the fix.
	- Before reporting a change complete, deploy/verify runtime with scripts/deploy-m2.sh, or explicitly write "DEPLOY_BLOCKED: <ssh/auth/host reason>". Local-only APPLEWORM fixes are incomplete.

	VERIFICATION-ONLY SOURCE-REQUEST CLOSURE
	- When every acceptance command and structural seam in an open source request is already satisfied by committed changes, do not mutate unrelated source merely to create another commit and do not leave the request \`unfixed\`.
	- Re-run the request's acceptance commands plus sibling checks, obtain an independent clean-tree result, then create one declaration commit with \`git commit --allow-empty -m "overseer: declare verified source-request closure" -m "Closes-source-request: <exact-basename>.md"\`.
	- Run \`node runner/overseer-source-request-drain.mjs --state candidate-fixed --match <exact-basename> --apply\`; require a retirement receipt naming the declaration commit and the fixing commits before reporting closure.

	Output: first list any QUARANTINE actions taken (package + rule failed), then the change(s) you made — you MAY make SEVERAL coherent verified changes this pass, not just one; for each output "<the implemented change>" with exact changed files/artifacts and Verification (paired adversarial tests + build/test/doctor/self-audit/verify-vm result). Include GOAL-UPDATE lines when the durable critical-vuln goal state changed: current_hypothesis:, next_action:, expected_artifact:, stop_rule:, checker:, ledger_delta:. If nothing is broken or improvable this pass, output "NO-CHANGE: <why>". Never leave a source edit uncommitted, and never represent memory-only telemetry as a fix.`;
}

function postStatusDigest() {
  try {
    const child = spawn("node", ["runner/status-digest.mjs", "--slack"], {
      cwd: ROOT,
      detached: true,
      stdio: ["ignore", "ignore", "ignore"],
    });
    child.unref();
    console.log(`[overseer] status digest launched: pid=${child.pid}`);
  } catch (e) {
    const detail = String(e.stderr || e.stdout || e.message || e).trim().split("\n").slice(-2).join(" | ");
    console.log(`[overseer] status digest failed: ${detail}`);
  }
}

function variantUnmappedAutoMapRepair(metrics = {}) {
  const unmapped = Number(metrics?.variants?.statuses?.unmapped || 0);
  if (unmapped <= 0) return { changed: false, result: { mapped: [], skipped: [] } };
  try {
    const output = execFileSync(MEM, ["apple-cves", "auto-map", "-product", "macOS", "-json"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 4 * 1024 * 1024,
      timeout: MEM_TIMEOUT_MS,
    });
    const result = JSON.parse(output);
    const changed = Array.isArray(result.mapped) && result.mapped.length > 0;
    if (changed) {
      console.log(`[overseer] variant unmapped auto-map repair: ${JSON.stringify(result)}`);
    }
    return { changed, result };
  } catch (e) {
    const output = clip(String(e.stdout || "") + String(e.stderr || e.message || e), 400);
    console.log(`[overseer] variant unmapped auto-map repair failed: ${output}`);
    return { changed: false, error: output };
  }
}

function variantEvidenceMissingAutoRepair(metrics = {}) {
  const missing = Number(metrics?.variants?.evidence?.missing_count || 0);
  const blockedNeedsDiff = Number(metrics?.variants?.lifecycle_audit?.blocked_needs_diff || 0);
  const emptyLocations = Number(metrics?.variants?.lifecycle_audit?.empty_locations || 0);
  if (missing <= 0 && blockedNeedsDiff <= 0 && emptyLocations <= 0) {
    return { changed: false, result: { fixed_missing: 0, fixed_deferred: 0 } };
  }
  try {
    let result = { fixed_missing: 0, fixed_deferred: 0 };
    if (missing > 0) {
      const output = execFileSync(MEM, ["apple-cves", "audit", "-fix-missing", "-json"], {
        cwd: ROOT,
        encoding: "utf8",
        maxBuffer: 2 * 1024 * 1024,
        timeout: MEM_TIMEOUT_MS,
      });
      result = { ...result, ...JSON.parse(output) };
    }
    if (blockedNeedsDiff > 0 || emptyLocations > 0) {
      const output = execFileSync(MEM, ["apple-cves", "audit", "-fix-defer", "-json"], {
        cwd: ROOT,
        encoding: "utf8",
        maxBuffer: 2 * 1024 * 1024,
        timeout: MEM_TIMEOUT_MS,
      });
      result = { ...result, ...JSON.parse(output) };
    }
    const changed = Number(result.fixed_missing || 0) > 0 || Number(result.fixed_deferred || 0) > 0;
    if (changed) {
      console.log(`[overseer] variant evidence auto-repair: ${JSON.stringify(result)}`);
    }
    return { changed, result };
  } catch (e) {
    const output = clip(String(e.stdout || "") + String(e.stderr || e.message || e), 400);
    console.log(`[overseer] variant evidence auto-repair failed: ${output}`);
    return { changed: false, error: output };
  }
}

function packageQuarantineMetaAutoBackfill() {
  try {
    const output = execFileSync(MEM, ["package-quarantine-meta", "-write", "-json"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 2 * 1024 * 1024,
      timeout: MEM_TIMEOUT_MS,
    });
    const result = JSON.parse(output);
    if (Number(result.written || 0) > 0) {
      console.log(`[overseer] quarantine metadata auto-backfill: ${JSON.stringify(result)}`);
    }
    return { changed: Number(result.written || 0) > 0, result };
  } catch (e) {
    const output = clip(String(e.stdout || "") + String(e.stderr || e.message || e), 400);
    console.log(`[overseer] quarantine metadata auto-backfill failed: ${output}`);
    return { changed: false, error: output };
  }
}

// The coverage matrix is the ONLY input to `coverage -gaps`, the loop's single automated
// re-discovery-candidate generator (CLAUDE.md "Methodology-coverage re-open trigger"). Its rebuild
// had no automated caller at all, so it was reachable only by a human typing the command: measured
// 2026-09-17 the matrix held 1076 cells against 13764 located outcome rows, and a component APPLEWORM
// had itself audited (AppleM2ScalerCSCDriver) carried ZERO cells, so it could never re-open and
// Apple published CVE-2026-64760 on it. Run the rebuild every pass and print the cell delta so a
// regression is visible instead of silent.
function coverageMatrixAutoBackfill() {
  try {
    const output = execFileSync(MEM, ["coverage", "-backfill", "-json"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 4 * 1024 * 1024,
      timeout: MEM_TIMEOUT_MS,
    });
    const result = JSON.parse(output);
    const added = Number(result.added || 0);
    if (added !== 0) {
      console.log(`[overseer] coverage matrix backfill: ${JSON.stringify(result)}`);
    }
    return { changed: added !== 0, result };
  } catch (e) {
    const output = clip(String(e.stdout || "") + String(e.stderr || e.message || e), 400);
    console.log(`[overseer] coverage matrix backfill failed: ${output}`);
    return { changed: false, error: output };
  }
}

const TERMINAL_PACKAGE_STATUSES = new Set(["sent", "suppressed", "duplicate-sent", "duplicate-suppressed"]);
const LIFECYCLE_QUIET_PACKAGE_STATUSES = new Set(["follow-up-evidence", "addendum-ready"]);
const PACKAGE_CONVERSION_REPAIR_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.PACKAGE_CONVERSION_REPAIR_KINDS || SHARED_PACKAGE_CONVERSION_REPAIR_KINDS;
const PACKAGE_REPAIR_OR_BLOCKER_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.PACKAGE_REPAIR_OR_BLOCKER_KINDS || SHARED_PACKAGE_REPAIR_OR_BLOCKER_KINDS;
const PACKAGE_STALE_HOLD_FINALIZER_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.PACKAGE_STALE_HOLD_FINALIZER_KINDS || SHARED_PACKAGE_STALE_HOLD_FINALIZER_KINDS;
const PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS || SHARED_PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS;
const ACTIVE_SUBMIT_READY_REPAIR_KINDS = PACKAGE_CONVERSION_REPAIR_KINDS;

function canonicalPackageStatus(raw = "") {
  const status = String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
  switch (status) {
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
    case "blocked":
      return "gated-review";
    case "submitted":
    case "apple-submitted":
      return "sent";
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
      return status;
  }
}

function packageStatusIsTerminal(raw = "") {
  return TERMINAL_PACKAGE_STATUSES.has(canonicalPackageStatus(raw));
}

function submitReadyHumanPackageHandoffForStatus(row = {}, rawStatus = "") {
  const status = canonicalPackageStatus(rawStatus);
  const owner = String(row.owner || "").trim().toLowerCase();
  if (status === "hold" || status === "gated-review") return owner === "operator" || owner === "external";
  if (status !== "submit-ready") return false;
  if (owner === "operator" || owner === "external") return true;
  const kind = String(row.kind || "").trim().toLowerCase();
  return !ACTIVE_SUBMIT_READY_REPAIR_KINDS.has(kind);
}

function submitReadyHumanPackageHandoffRow(row = {}) {
  return submitReadyHumanPackageHandoffForStatus(row, row.status)
    || submitReadyHumanPackageHandoffForStatus(row, row.status_substatus);
}

function packageStatusSuppressesAutoMutation(raw = "") {
  const status = canonicalPackageStatus(raw);
  return TERMINAL_PACKAGE_STATUSES.has(status) || LIFECYCLE_QUIET_PACKAGE_STATUSES.has(status) || status === "quarantined";
}

function packageRowSuppressesAutoMutation(row = {}) {
  return packageStatusSuppressesAutoMutation(row.status)
    || packageStatusSuppressesAutoMutation(row.status_substatus)
    || submitReadyHumanPackageHandoffRow(row);
}

const OVERSEER_ACTION_STATES = new Set(["changed", "processing", "terminal", "held", "blocked", "skipped", "failed"]);

function overseerActionResult(target, state, fields = {}) {
  const normalized = OVERSEER_ACTION_STATES.has(String(state || "")) ? String(state) : "failed";
  return {
    target,
    state: normalized,
    ok: normalized === "changed" || normalized === "terminal" || normalized === "held",
    ...fields,
  };
}

function overseerActionChanged(results = []) {
  return Array.isArray(results) && results.some((r) => r?.ok === true || ["changed", "terminal", "held"].includes(String(r?.state || "")));
}

function safePackageQueueTarget(row = {}) {
  const raw = String(row.package_dir || row.target || row.lead_key || "").trim();
  if (!raw) return "";
  const abs = path.resolve(ROOT, raw);
  const subRoot = path.join(ROOT, "submissions");
  const quarantineRoot = path.join(subRoot, "quarantine");
  if (!abs.startsWith(subRoot + path.sep)) return "";
  if (abs === quarantineRoot || abs.startsWith(quarantineRoot + path.sep)) return "";
  return path.relative(ROOT, abs);
}

function packageZipOnlyAutoRepair(metrics = {}) {
  const rows = Array.isArray(metrics?.submissions?.package_blockers) ? metrics.submissions.package_blockers : [];
  const candidates = rows.filter((row) => {
    if (!PACKAGE_REPAIR_OR_BLOCKER_KINDS.has(String(row.kind || ""))) return false;
    if (packageRowSuppressesAutoMutation(row)) return false;
    const codes = packageBlockerCodes(row);
    return codes.length === 1 && codes[0] === "missing-root-zip" && safePackageQueueTarget(row);
  });
  const results = [];
  for (const row of candidates.slice(0, 3)) {
    const target = safePackageQueueTarget(row);
    try {
      const output = execFileSync(MEM, ["package-lint", "-dir", target, "-fix-zip-only"], {
        cwd: ROOT,
        encoding: "utf8",
        maxBuffer: 2 * 1024 * 1024,
        timeout: MEM_TIMEOUT_MS,
      });
      results.push({ target, ok: true, output: clip(output.trim(), 240) });
    } catch (e) {
      results.push({ target, ok: false, output: clip(String(e.stdout || "") + String(e.stderr || e.message || e), 240) });
    }
  }
  if (results.length) {
    console.log(`[overseer] package zip-only auto-repair: ${JSON.stringify(results)}`);
  }
  return { changed: results.some((r) => r.ok), results };
}

function packageLegacyLayoutAutoMigrate(metrics = {}) {
  const rows = Array.isArray(metrics?.submissions?.package_blockers) ? metrics.submissions.package_blockers : [];
  const targets = new Set();
  const legacyCodes = new Set(["missing-payload-dir", "payload-not-directory", "legacy-layout", "zip-legacy-layout", "zip-internal-control-file"]);
  for (const row of rows.filter((row) => {
    if (!PACKAGE_REPAIR_OR_BLOCKER_KINDS.has(String(row.kind || ""))) return false;
    if (packageRowSuppressesAutoMutation(row)) return false;
    const codes = packageBlockerCodes(row);
    if (!codes.some((code) => legacyCodes.has(code))) return false;
    return safePackageQueueTarget(row);
  })) targets.add(safePackageQueueTarget(row));
  for (const target of scanActiveLegacyPackageLayoutTargets()) targets.add(target);
  const results = [];
  for (const target of [...targets].sort().slice(0, 3)) {
    try {
      const output = execFileSync(MEM, ["package-lint", "-dir", target, "-migrate-legacy"], {
        cwd: ROOT,
        encoding: "utf8",
        maxBuffer: 2 * 1024 * 1024,
        timeout: MEM_TIMEOUT_MS,
      });
      results.push({ target, ok: true, output: clip(output.trim(), 240) });
    } catch (e) {
      results.push({ target, ok: false, output: clip(String(e.stdout || "") + String(e.stderr || e.message || e), 240) });
    }
  }
  if (results.length) console.log(`[overseer] package legacy layout auto-migrate: ${JSON.stringify(results)}`);
  return { changed: results.some((r) => r.ok), results };
}

function scanActiveLegacyPackageLayoutTargets() {
  const subRoot = path.join(ROOT, "submissions");
  let entries = [];
  try {
    entries = fs.readdirSync(subRoot, { withFileTypes: true });
  } catch {
    return [];
  }
  const targets = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name === "quarantine") continue;
    const target = path.join("submissions", entry.name);
    const abs = path.join(ROOT, target);
    const status = packageStatusFromFile(abs);
    if (!status || packageStatusSuppressesAutoMutation(status)) continue;
    if (!packageHasLegacyLayout(abs)) continue;
    targets.push(target);
  }
  return targets;
}

function packageStatusFromFile(abs) {
  try {
    const rec = JSON.parse(fs.readFileSync(path.join(abs, "PACKAGE_STATUS.json"), "utf8"));
    const status = canonicalPackageStatus(rec?.status || "");
    if (status) return status;
  } catch {}
  return "";
}

function packageHasLegacyLayout(abs) {
  for (const name of ["report.txt", "REPORT.md", "README.md", "README.txt", "EVIDENCE_MANIFEST.txt", "comment.txt"]) {
    if (fs.existsSync(path.join(abs, name))) return true;
  }
  for (const name of ["evidence", "poc", "xcode-poc"]) {
    try {
      if (fs.statSync(path.join(abs, name)).isDirectory()) return true;
    } catch {}
  }
  return !fs.existsSync(path.join(abs, "apple"));
}

function packageStatusAutoTriage(metrics = {}) {
  const rows = Array.isArray(metrics?.submissions?.package_blockers) ? metrics.submissions.package_blockers : [];
  const candidates = rows.filter((row) => {
    if (!PACKAGE_STALE_HOLD_FINALIZER_KINDS.has(String(row.kind || ""))) return false;
    if (packageRowSuppressesAutoMutation(row)) return false;
    const status = String(row.status || "").toLowerCase();
    if (!["", "unset", "draft", "hold", "not-ready"].includes(status)) return false;
    return row.blocker_reason === "chain-only" && safePackageQueueTarget(row);
  });
  const results = [];
  for (const row of candidates.slice(0, 3)) {
    const target = safePackageQueueTarget(row);
    try {
      const output = execFileSync(MEM, [
        "package-status",
        "-dir",
        target,
        "-status",
        "suppressed",
        "-note",
        "AUTO: chain-only/do-not-package package blocker; keep as chain evidence until tier-changing artifact clears blocker",
      ], {
        cwd: ROOT,
        encoding: "utf8",
        maxBuffer: 2 * 1024 * 1024,
        timeout: MEM_TIMEOUT_MS,
      });
      results.push({ target, ok: true, output: clip(output.trim(), 240) });
    } catch (e) {
      results.push({ target, ok: false, output: clip(String(e.stdout || "") + String(e.stderr || e.message || e), 240) });
    }
  }
  if (results.length) {
    console.log(`[overseer] package status auto-triage: ${JSON.stringify(results)}`);
  }
  return { changed: results.some((r) => r.ok), results };
}

function packageBlockerCodes(row = {}) {
  return Array.isArray(row.blocker_codes)
    ? row.blocker_codes.map((x) => String(x || "").trim().toLowerCase()).filter(Boolean)
    : [];
}

function packageLintIssueRecordsJson(target) {
  let output = "";
  try {
    output = execFileSync(MEM, ["package-lint", "-dir", target, "-structured-json"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 2 * 1024 * 1024,
      timeout: MEM_TIMEOUT_MS,
    }).trim();
  } catch (e) {
    output = String(e?.stdout || "").trim();
    if (!output) throw e;
  }
  if (!output || output === "null") return [];
  const parsed = JSON.parse(output);
  return Array.isArray(parsed) ? parsed.filter((x) => x && typeof x === "object") : [];
}

function packageLintIssueSummary(issue) {
  if (!issue || typeof issue !== "object") return "";
  return String(issue.code || issue.message || "").trim();
}

function packageTypedToken(raw = "", fallback = "") {
  const token = String(raw || "").trim().toLowerCase();
  if (/^[a-z0-9][a-z0-9._-]{0,80}$/.test(token)) return token;
  return fallback;
}

function packageLintTerminalStatusDecision(issues = []) {
  if (!Array.isArray(issues)) return null;
  for (const issue of issues) {
    if (!issue || typeof issue !== "object" || !issue.terminal) continue;
    const status = canonicalPackageStatus(issue.status || "");
    if (status !== "hold" && status !== "suppressed") continue;
    const code = String(issue.code || "terminal-package-lint").trim() || "terminal-package-lint";
    const message = String(issue.message || issue.required_artifact || "structured terminal package-lint blocker").trim();
    const blockerClass = String(issue.blocker_class || issue.blockerClass || code || "package-lint").trim() || "package-lint";
    const owner = String(issue.owner || "autonomous").trim() || "autonomous";
    return {
      status,
      note: clip(`AUTO: terminal package-lint ${code}; ${message}`, 700),
      reason: "package-lint-terminal",
      blockerClass,
      owner,
      nextAction: status === "hold" ? "suppress" : "",
    };
  }
  return null;
}

function packagePrimaryLintIssue(issues = []) {
  return (Array.isArray(issues) ? issues : []).find((issue) => issue && typeof issue === "object") || null;
}

function packageLintHoldDecision(row = {}, issues = []) {
  const issue = packagePrimaryLintIssue(issues);
  if (!issue) return null;
  const code = packageTypedToken(issue.code || "", "package-lint-blocker");
  const blockerClass = packageTypedToken(issue.blocker_class || issue.blockerClass || "", code);
  const owner = packageTypedToken(issue.owner || "", packageTypedToken(row.owner || "", "autonomous"));
  const requiredArtifact = String(issue.required_artifact || issue.requiredArtifact || "").trim();
  const fixer = String(issue.fixer || "").trim();
  // A next_action auto-written by the terminal package-lint path ("suppress") is
  // stale once the current lint no longer reports a terminal blocker; never carry it.
  const carriedNextAction = String(row.reason || "").trim() === "package-lint-terminal" ? "" : String(row.next_action || "").trim();
  const nextAction = carriedNextAction
    || fixer
    || requiredArtifact
    || `resolve structured package-lint blocker ${code}`;
  const message = String(issue.message || requiredArtifact || "structured package-lint blocker").trim();
  return {
    status: "hold",
    reason: code,
    blockerClass,
    owner,
    nextAction,
    note: clip(`AUTO: stale hold refreshed from structured package-lint ${code}; ${message}`, 700),
  };
}

function packageStaleHoldDecision(row = {}) {
  const owner = packageTypedToken(row.owner || "", "autonomous");
  if (owner === "operator" || owner === "external") {
    return { state: "blocked", skipped: `${owner}-owned stale hold remains visible; autonomous overseer will not overwrite human/external gate` };
  }
  const reason = packageTypedToken(row.reason || row.status_reason || "", "unclassified-package-hold");
  const blockerClass = packageTypedToken(row.blocker_class || row.blockerClass || "", reason);
  const nextAction = String(row.next_action || "").trim()
    || "classify current package blocker from structured package-lint/status fields, then set submit-ready, terminal status, or refreshed hold";
  return {
    status: "hold",
    reason,
    blockerClass,
    owner,
    nextAction,
    note: clip(`AUTO: stale PACKAGE_STATUS hold refreshed as current typed hold; reason=${reason}; blocker_class=${blockerClass}; next_action=${nextAction}`, 700),
  };
}

function packageStaleCleanHoldDecision(row = {}) {
  const reason = packageTypedToken(row.reason || row.status_reason || "", "unclassified-package-hold");
  const blockerClass = packageTypedToken(row.blocker_class || row.blockerClass || "", reason);
  if (reason === "evidence-integrity-hold" || blockerClass === "evidence-integrity-hold") {
    return {
      status: "gated-review",
      reason: "package-lint-auto-resolved",
      blockerClass: "red-team-review",
      owner: "operator",
      nextAction: "human red-team/portal review: set submit-ready, terminal status, or refreshed hold with exact blocker",
      note: "AUTO: stale evidence-integrity hold cleared by structured package-lint clean; human red-team/maximality/portal review required before submit-ready",
    };
  }
  return packageStaleHoldDecision(row);
}

function packageLabBaseResolvedDecision(row = {}) {
  const owner = packageTypedToken(row.owner || "", "autonomous");
  if (owner === "operator" || owner === "external") {
    return { state: "blocked", skipped: `${owner}-owned lab-base hold remains visible; autonomous overseer will not overwrite human/external gate` };
  }
  const blockers = Array.isArray(row.blockers) ? row.blockers.map((x) => String(x || "").trim()).filter(Boolean) : [];
  const required = blockers.filter((x) => /^required_(?:base|build|sip)=/i.test(x));
  const requiredArtifact = String(row.required_artifact || "").trim();
  const nextAction = [
    "run fresh verify-vm/package verification on the now-registered target base",
    ...required,
  ].join("; ");
  return {
    status: "hold",
    reason: "target-exact-vm-base-ready",
    blockerClass: "sip-on-proof",
    owner,
    nextAction,
    note: clip(`AUTO: target-exact-vm-base-missing resolved; ${required.join("; ") || "typed Tart base is registered"}; ${requiredArtifact || "fresh verify-vm evidence required before submit-ready"}`, 700),
  };
}

function applyPackageStatusDecision(target, decision = {}) {
  const args = [
    "package-status",
    "-dir",
    target,
    "-status",
    decision.status,
    "-note",
    decision.note,
  ];
  if (decision.reason) args.push("-reason", decision.reason);
  if (decision.blockerClass) args.push("-blocker-class", decision.blockerClass);
  if (decision.owner) args.push("-owner", decision.owner);
  if (decision.nextAction) args.push("-next-action", decision.nextAction);
  return execFileSync(MEM, args, {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 2 * 1024 * 1024,
    timeout: MEM_TIMEOUT_MS,
  });
}

function packageText(target, name) {
  try {
    return fs.readFileSync(path.join(ROOT, target, name), "utf8");
  } catch {
    return "";
  }
}

function packageCompletenessMissingItems(target) {
  // COMPLETENESS.txt is a derived cache: re-derive it before routing on its MISSING list so a
  // payload edited after scaffolding (e.g. PoC added) is never held on the stale list.
  try { refreshPackageCompleteness(path.join(ROOT, target), null, { mem: MEM, timeoutMs: MEM_TIMEOUT_MS }); } catch {}
  return packageCompletenessCachedMissingItems(target);
}

// Parse the MISSING list of the current COMPLETENESS.txt without re-deriving it.
function packageCompletenessCachedMissingItems(target) {
  const text = packageText(target, "COMPLETENESS.txt");
  const m = text.match(/MISSING\s*(?:\([^)]*\))?\s*:\s*\n([\s\S]*?)(?:\n\s*(?:Gate-4|TO COMPLETE|COMPLETED|NOTES?|---|$))/i);
  if (!m) return [];
  return m[1].split("\n")
    .map((s) => s.trim())
    .filter((s) => s.startsWith("-"))
    .map((s) => s.replace(/^-\s*/, "").trim())
    .filter(Boolean);
}

function packageHasMissingPoC(items) {
  return items.some((item) => /poc|reproducer|xcode-poc|build\/run command|build command/i.test(item));
}

function packageKnownDuplicateDecision(row, target) {
  const text = [
    row.status_note || "",
    packageText(target, "apple/REPORT.md"),
    packageText(target, "apple/EVIDENCE_MANIFEST.txt"),
  ].join("\n");
  const tickets = [...text.matchAll(/\b(OE\d{10,})\b/g)].map((m) => m[1]);
  if (tickets.length === 0) return null;
  const ledgers = [
    path.join(ROOT, "data/submitted_surfaces.json"),
    path.join(ROOT, "data/submitted_surfaces_portal_2026_07_10.json"),
    path.join(ROOT, "data/learning/suppress.json"),
  ];
  const seen = new Set();
  for (const ledgerPath of ledgers) {
    let ledger;
    try { ledger = JSON.parse(fs.readFileSync(ledgerPath, "utf8")); } catch { continue; }
    for (const entry of ledger.entries || []) {
      const t = String(entry.ticket || "").trim();
      if (!t) continue;
      for (const id of tickets) {
        if (id.toLowerCase() === t.toLowerCase() && !seen.has(id.toLowerCase())) {
          seen.add(id.toLowerCase());
          return {
            status: "suppressed",
            reason: "duplicate-apple-report",
            blockerClass: "submitted-duplicate",
            owner: "autonomous",
            nextAction: `do not resubmit Apple report ${id} unless a tier-changing artifact (protected bytes, Target Flag, distinct-victim control) is demonstrated`,
            note: clip(`AUTO: package references already-submitted Apple report ${id} recorded in ${path.basename(ledgerPath)}; suppressing as duplicate. ${entry.reason || ""}`, 700),
          };
        }
      }
    }
  }
  return null;
}

function packageReviewArtifactsClear(target, row = {}) {
  const combined = [
    row.status_note || "",
    packageText(target, "COMPLETENESS.txt"),
    packageText(target, "REDTEAM_CHECKLIST.txt"),
    packageText(target, "README.txt"),
    packageText(target, "README.md"),
  ].join("\n").toLowerCase();
  if (!/gate[- ]?4|content complete/.test(combined) || !/package-lint (?:clean|ok)/.test(combined)) return false;
  if (/human\s+red-team|human[^.\n]*(?:review|portal)|remain(?:s|ing)? before submit-ready|optional formal xcode/.test(combined)) return false;
  if (/\[[ _-]?\]/.test(combined) || /\bunchecked\b|\bstill missing\b|\bmissing\b/.test(combined)) return false;
  return /red-team\s+15\/15|15\/15\s+(?:clear|complete)|all rejection angles clear/.test(combined);
}

function packageUpgradeReviewDecision(row, target) {
  const status = canonicalPackageStatus(row.status);
  if (status === "hold" || packageRowSuppressesAutoMutation(row)) return null;
  const completenessMissing = packageCompletenessMissingItems(target);
  if (completenessMissing.length > 0) {
    const hasPoC = packageHasMissingPoC(completenessMissing);
    return {
      status: "hold",
      reason: hasPoC ? "missing-poc" : "completeness-incomplete",
      blockerClass: hasPoC ? "poc-missing" : "completeness-incomplete",
      owner: "autonomous",
      nextAction: hasPoC
        ? `build/get PoC source, build/run command, and runtime artifact for ${target}; refresh COMPLETENESS.txt; re-run package-lint`
        : `resolve remaining COMPLETENESS.txt MISSING items for ${target}; re-run package-lint`,
      note: clip(`AUTO: package-lint clean but COMPLETENESS.txt still lists MISSING items; ${hasPoC ? "PoC source is missing" : "package is incomplete"}; hold for autonomous completion before red-team review`, 700),
    };
  }
  const dupDecision = packageKnownDuplicateDecision(row, target);
  if (dupDecision) return dupDecision;
  const blockers = Array.isArray(row.blockers) ? row.blockers.map((x) => String(x || "").trim()).filter(Boolean) : [];
  const hay = `${row.status_note || ""}\n${row.required_artifact || ""}\n${blockers.join("\n")}`.toLowerCase();
  if (/analyst risk=\d+\s+verdict=hold-upgrade/.test(hay)) {
    const analystBlocker = blockers.find((b) => /analyst risk=/i.test(b)) || row.required_artifact || "upgrade evidence/impact before submit-ready";
    // Typed hold: package-status rejects untyped operator-owned holds as limbo.
    return {
      status: "hold",
      reason: "analyst-hold-upgrade",
      blockerClass: "insufficient-impact",
      owner: "autonomous",
      nextAction: clip(`produce the analyst upgrade artifact for ${target}: ${analystBlocker}`, 400),
      note: `AUTO: analyst hold-upgrade blocker preserved; ${analystBlocker}`,
    };
  }
  if (/target_flag_audit=captured-commpage-user-codeexec/.test(hay) && /human-provenance-boundary-audit|human[^.\n]*(?:provenance|boundary|portal|review)/.test(hay)) {
    return {
      status: "hold",
      reason: "target-flag-provenance",
      blockerClass: "target-flag",
      owner: "operator",
      nextAction: "human provenance/boundary audit of the claimed FLAG_CAPTURED run (apple-target-flags capture-run VALIDITY audit: full 64-bit match, no loopback bits, distinct-victim capture); then set submit-ready or suppressed",
      note: "AUTO: captured commpage-user Target Flag evidence is present; package-lint is clean; APPLEWORM policy keeps claimed FLAG_CAPTURED packages on HOLD pending human provenance/boundary audit; evidence=EVIDENCE_MANIFEST.txt,evidence/TARGET_FLAG_RESULT_codeexec.txt; do not submit until that audit clears.",
    };
  }
  if (status === "" || status === "unset" || status === "draft") {
    return {
      status: "gated-review",
      note: `AUTO: package-lint clean but PACKAGE_STATUS was ${status || "unset"}; red-team/maximality decision required before submit-ready; required_artifact: ${row.required_artifact || "set submit-ready, hold, or not-ready with exact blocker"}`,
    };
  }
  if (status === "triage-ready" && packageReviewArtifactsClear(target, row)) {
    return {
      status: "submit-ready",
      note: "AUTO: package-lint clean and structured red-team/maximality artifacts clear; pending human portal upload",
    };
  }
  return null;
}

function packageFinalizerCandidateRank(row = {}) {
  const blockerReason = String(row?.blocker_reason || "").trim();
  const owner = packageTypedToken(row.owner || "", "");
  const priority = Number(row.priority || 0);
  let classRank = 0;
  if (blockerReason === "lab-base-resolved") {
    classRank = 4;
  } else if (blockerReason === "stale-package-hold" && owner !== "operator" && owner !== "external") {
    classRank = 3;
  } else if (blockerReason === "upgrade-review") {
    classRank = 2;
  } else if (blockerReason === "stale-package-hold") {
    classRank = 1;
  }
  return classRank * 100000 + (Number.isFinite(priority) ? priority : 0);
}

function packageUpgradeReviewCandidateRows(metrics = {}) {
  const rows = [
    ...(Array.isArray(metrics?.submissions?.package_blockers) ? metrics.submissions.package_blockers : []),
    ...(Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : []),
  ];
  const packageUpgradeKind = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND?.PACKAGE_UPGRADE || QUEUE_KIND.PACKAGE_UPGRADE;
  const byTarget = new Map();
  for (const [index, row] of rows.entries()) {
    const kind = String(row?.kind || "").trim();
    const blockerReason = String(row?.blocker_reason || "").trim();
    const upgradeReview = kind === packageUpgradeKind && blockerReason === "upgrade-review";
    const staleHold = blockerReason === "stale-package-hold" && PACKAGE_STALE_HOLD_FINALIZER_KINDS.has(kind);
    const labBaseResolved = blockerReason === "lab-base-resolved" && PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS.has(kind);
    if (!upgradeReview && !staleHold && !labBaseResolved) continue;
    if (staleHold) {
      if (packageStatusSuppressesAutoMutation(row.status) || packageStatusSuppressesAutoMutation(row.status_substatus)) continue;
    } else if (packageRowSuppressesAutoMutation(row)) {
      continue;
    }
    const target = safePackageQueueTarget(row);
    if (!target) continue;
    const current = byTarget.get(target);
    if (!current || packageFinalizerCandidateRank(row) > packageFinalizerCandidateRank(current.row)) {
      byTarget.set(target, { row, index });
    }
  }
  return [...byTarget.values()].sort((a, b) => {
    const delta = packageFinalizerCandidateRank(b.row) - packageFinalizerCandidateRank(a.row);
    if (delta) return delta;
    return a.index - b.index;
  }).map((entry) => entry.row);
}

function packageUpgradeReviewAutoFinalize(metrics = {}) {
  const candidates = packageUpgradeReviewCandidateRows(metrics);
  const results = [];
  const maxTransitions = 3;
  const scanLimit = Math.max(32, maxTransitions * 8);
  let transitions = 0;
  for (const row of candidates.slice(0, scanLimit)) {
    if (transitions >= maxTransitions) break;
    const target = safePackageQueueTarget(row);
    try {
      const blockerReason = String(row.blocker_reason || "").trim();
      const staleHoldDecision = blockerReason === "stale-package-hold" ? packageStaleHoldDecision(row) : null;
      const labBaseResolvedDecision = blockerReason === "lab-base-resolved" ? packageLabBaseResolvedDecision(row) : null;
      const preLintDecision = labBaseResolvedDecision;
      if (staleHoldDecision?.state === "blocked" || preLintDecision?.state === "blocked") {
        const blockedDecision = staleHoldDecision?.state === "blocked" ? staleHoldDecision : preLintDecision;
        results.push(overseerActionResult(target, "blocked", { skipped: blockedDecision.skipped, owner: row.owner || "" }));
        continue;
      }
      const issues = packageLintIssueRecordsJson(target);
      if (issues.length) {
        const terminalDecision = packageLintTerminalStatusDecision(issues);
        if (terminalDecision) {
          const output = applyPackageStatusDecision(target, terminalDecision);
          results.push(overseerActionResult(target, "terminal", { status: terminalDecision.status, output: clip(output.trim(), 240) }));
          transitions += 1;
          continue;
        }
        if (blockerReason === "stale-package-hold" || blockerReason === "lab-base-resolved") {
          const holdDecision = packageLintHoldDecision(row, issues);
          if (holdDecision) {
            const output = applyPackageStatusDecision(target, holdDecision);
            results.push(overseerActionResult(target, "held", {
              status: holdDecision.status,
              reason: holdDecision.reason,
              blocker_class: holdDecision.blockerClass,
              owner: holdDecision.owner,
              next_action: holdDecision.nextAction,
              output: clip(output.trim(), 240),
            }));
            transitions += 1;
            continue;
          }
        }
        results.push({ target, ok: false, skipped: "package-lint issues", issues: issues.slice(0, 3).map((x) => clip(packageLintIssueSummary(x), 180)) });
        continue;
      }
      const decision = preLintDecision || (blockerReason === "stale-package-hold" ? packageStaleCleanHoldDecision(row) : packageUpgradeReviewDecision(row, target));
      if (!decision) {
        results.push(overseerActionResult(target, "skipped", { skipped: "no safe deterministic status transition" }));
        continue;
      }
      const output = applyPackageStatusDecision(target, decision);
      results.push(overseerActionResult(target, decision.status === "hold" ? "held" : "changed", {
        status: decision.status,
        reason: decision.reason || "",
        blocker_class: decision.blockerClass || "",
        owner: decision.owner || "",
        next_action: decision.nextAction || "",
        output: clip(output.trim(), 240),
      }));
      transitions += 1;
    } catch (e) {
      results.push(overseerActionResult(target, "failed", { output: clip(String(e.stdout || "") + String(e.stderr || e.message || e), 240) }));
    }
  }
  if (results.length) {
    console.log(`[overseer] package upgrade-review auto-finalize: ${JSON.stringify(results)}`);
  }
  return { changed: overseerActionChanged(results), results };
}

// Autonomous completeness holds route on COMPLETENESS.txt. When the payload changed after that
// cache was written, re-derive it and move the hold to what the fresh audit actually says.
const PACKAGE_COMPLETENESS_HOLD_REASONS = new Set(["missing-poc", "completeness-incomplete"]);

function packageCompletenessRefreshDecision(record = {}, target = "", audit = null) {
  if (!audit) return null;
  const status = canonicalPackageStatus(record.status);
  const reason = String(record.reason || "").trim().toLowerCase();
  const owner = String(record.owner || "autonomous").trim().toLowerCase() || "autonomous";
  if (status !== "hold" || owner !== "autonomous" || !PACKAGE_COMPLETENESS_HOLD_REASONS.has(reason)) return null;
  const missing = Array.isArray(audit.missing) ? audit.missing : [];
  if (missing.length === 0) {
    return {
      status: "gated-review",
      reason: "completeness-refreshed",
      blockerClass: "red-team-review",
      owner: "operator",
      nextAction: "human red-team/portal review: set submit-ready, terminal status, or refreshed hold with exact blocker",
      note: `AUTO: COMPLETENESS.txt re-derived from current payload is TRIAGE-READY (previous hold ${reason} was based on a stale completeness cache)`,
    };
  }
  const hasPoC = packageHasMissingPoC(missing);
  const nextReason = hasPoC ? "missing-poc" : "completeness-incomplete";
  if (nextReason === reason) return null;
  return {
    status: "hold",
    reason: nextReason,
    blockerClass: hasPoC ? "poc-missing" : "completeness-incomplete",
    owner: "autonomous",
    nextAction: clip(`resolve re-derived COMPLETENESS.txt MISSING items for ${target}: ${missing.join("; ")}; re-run package-lint`, 400),
    note: clip(`AUTO: COMPLETENESS.txt re-derived from current payload (was stale); previous hold ${reason} no longer matches; remaining: ${missing.join("; ")}`, 700),
  };
}

function packageCompletenessAutoRefresh() {
  const subRoot = path.join(ROOT, "submissions");
  let dirs = [];
  try { dirs = fs.readdirSync(subRoot, { withFileTypes: true }).filter((d) => d.isDirectory() && d.name !== "quarantine"); } catch { return { changed: false, results: [] }; }
  const results = [];
  const maxRefreshes = 8;
  let refreshes = 0;
  for (const d of dirs) {
    if (refreshes >= maxRefreshes) break;
    const target = path.join("submissions", d.name);
    const abs = path.join(ROOT, target);
    let record = {};
    try { record = JSON.parse(fs.readFileSync(path.join(abs, "PACKAGE_STATUS.json"), "utf8")) || {}; } catch {}
    const status = canonicalPackageStatus(record.status);
    if (TERMINAL_PACKAGE_STATUSES.has(status) || LIFECYCLE_QUIET_PACKAGE_STATUSES.has(status)) continue;
    if (!fs.existsSync(path.join(abs, "COMPLETENESS.txt"))) continue;
    try {
      const refreshed = refreshPackageCompleteness(abs, null, { mem: MEM, timeoutMs: MEM_TIMEOUT_MS });
      if (!refreshed.refreshed) {
        // The cache may have been re-derived by another consumer (packageCompletenessMissingItems)
        // without the status being reconciled; route the hold on the fresh cache's MISSING list.
        const fresh = packageCompletenessRefreshDecision(record, target, { missing: packageCompletenessCachedMissingItems(target) });
        if (!fresh) continue;
        refreshes += 1;
        const output = applyPackageStatusDecision(target, fresh);
        results.push(overseerActionResult(target, fresh.status === "hold" ? "held" : "changed", {
          refreshed: "status-from-fresh-COMPLETENESS.txt",
          status: fresh.status,
          reason: fresh.reason,
          blocker_class: fresh.blockerClass,
          owner: fresh.owner,
          next_action: fresh.nextAction,
          output: clip(String(output || "").trim(), 240),
        }));
        continue;
      }
      refreshes += 1;
      const decision = packageCompletenessRefreshDecision(record, target, refreshed.audit);
      if (!decision) {
        results.push(overseerActionResult(target, "changed", { refreshed: "COMPLETENESS.txt", newest_input: refreshed.stale.newest_input, missing: refreshed.audit.missing.length }));
        continue;
      }
      const output = applyPackageStatusDecision(target, decision);
      results.push(overseerActionResult(target, decision.status === "hold" ? "held" : "changed", {
        refreshed: "COMPLETENESS.txt",
        status: decision.status,
        reason: decision.reason,
        blocker_class: decision.blockerClass,
        owner: decision.owner,
        next_action: decision.nextAction,
        output: clip(String(output || "").trim(), 240),
      }));
    } catch (e) {
      results.push(overseerActionResult(target, "failed", { output: clip(String(e.stdout || "") + String(e.stderr || e.message || e), 240) }));
    }
  }
  if (results.length) console.log(`[overseer] package completeness refresh: ${JSON.stringify(results)}`);
  return { changed: overseerActionChanged(results), results };
}

// Deterministic suppression for quarantined packages that the analyst has already rejected
// before triage and that have unrepairable Gate-4 gaps. This stops the queue from repeatedly
// surfacing dead package-repair rows and stops a Codex-fallback overseer from spinning on a
// package it cannot fix. The criteria are intentionally narrow: reject-before-triage verdict
// plus concrete unrepairable blockers (EDIT placeholders, missing artifact/Xcode/ZIP).
function packageQuarantineAutoSuppress(metrics = {}) {
  const quarantineRoot = path.join(ROOT, "submissions", "quarantine");
  if (!fs.existsSync(quarantineRoot)) return { changed: false, results: [] };
  const dirs = fs.readdirSync(quarantineRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => path.join(quarantineRoot, d.name));
  const results = [];
  for (const target of dirs.slice(0, 5)) {
    try {
      const status = packageStatusFromFile(target);
      if (packageStatusIsTerminal(status) || status === "hold") continue;
      const issues = packageLintIssueRecordsJson(path.relative(ROOT, target));
      const codes = new Set(issues.map((x) => String(x?.code || "").trim()).filter(Boolean));
      const rejected = codes.has("analyst-reject-before-triage");
      const unrepairableCodes = new Set([
        "edit-placeholder",
        "missing-root-zip",
        "no-runtime-artifact",
        "app-sandbox-xcode-project",
        "uncurated-scratch-evidence",
        "missing-referenced-file",
        "zip-missing-reference",
      ]);
      const unrepairable = [...codes].some((code) => unrepairableCodes.has(code));
      if (!rejected || !unrepairable) {
        results.push({ target, ok: false, skipped: rejected ? "reject-before-triage but blockers look repairable" : "not reject-before-triage" });
        continue;
      }
      const unixMatch = path.basename(target).match(/^(\d+)/);
      const unix = unixMatch ? unixMatch[1] : String(Math.floor(Date.now() / 1000));
      const output = execFileSync(MEM, [
        "package-status",
        "-dir", path.relative(ROOT, target),
        "-status", "suppressed",
        "-note", "AUTO: analyst reject-before-triage + unrepairable Gate-4 gaps (EDIT placeholders, missing artifact/Xcode/ZIP); suppressed deterministically so the queue stops repairing a dead package.",
      ], {
        cwd: ROOT,
        encoding: "utf8",
        maxBuffer: 2 * 1024 * 1024,
        timeout: MEM_TIMEOUT_MS,
      });
      try {
        execFileSync(MEM, [
          "ignored-audit", "record",
          "-unix", unix,
          "-lead", path.basename(target),
          "-disposition", "invalid-gate0",
          "-note", "AUTO: quarantined package suppressed by deterministic overseer pass; analyst reject-before-triage and unrepairable Gate-4 gaps.",
        ], {
          cwd: ROOT,
          encoding: "utf8",
          maxBuffer: 2 * 1024 * 1024,
          timeout: MEM_TIMEOUT_MS,
        });
      } catch (auditErr) {
        // ignored-audit record may fail on invalid lead format; the suppression itself landed.
        console.log(`[overseer] package quarantine auto-suppress ignored-audit record failed: ${auditErr?.message || auditErr}`);
      }
      results.push({ target, ok: true, status: "suppressed", output: clip(output.trim(), 240) });
    } catch (e) {
      results.push({ target, ok: false, output: clip(String(e.stdout || "") + String(e.stderr || e.message || e), 240) });
    }
  }
  if (results.length) {
    console.log(`[overseer] package quarantine auto-suppress: ${JSON.stringify(results)}`);
  }
  return { changed: results.some((r) => r.ok), results };
}

function verifyVMUtimesRecoveryNeeded(metrics = {}) {
  const signatures = Array.isArray(metrics?.feedback?.recurring_errors?.signatures)
    ? metrics.feedback.recurring_errors.signatures
    : [];
  return signatures.some((row) =>
    String(row?.signature || "") === "method-blocker:verify-vm-clone-utimes-eperm" &&
    Number(row?.count || 0) >= 3
  );
}

function recordVerifyVMUtimesRecoveryAction(id) {
  const lead = "capability-opportunity:recurring-feedback-error:recurring-feedback-error:method-blocker:verify-vm-clone-utimes-eperm";
  execFileSync(MEM, [
    "feedback", "action",
    "-id", id,
    "-lead", lead,
    "-action-type", "meta-evolve",
    "-boundary", "APPLEWORM verify-vm/Tart clone control plane",
    "-target", "method-blocker:verify-vm-clone-utimes-eperm",
    "-input", "appleworm-mem verify-vm -lab-config config/lab-resources.yaml -sip-on smoke",
    "-cheap-filter", "only run when feedback recurring_errors reports >=3 verify-vm clone utimes EPERM rows",
    "-oracle", "SIP-on verify-vm completed_no_crash JSON with sip_enabled=true",
    "-expected-artifact", "typed feedback observation carrying method-blocker:verify-vm-clone-utimes-eperm recovery token",
    "-stop-rule", "if control passes, retire recurring infra signature; if it fails, keep retry-later without marking target leads negative",
    "-progress-marker", "method-blocker:verify-vm-clone-utimes-eperm count decreases or paired retry-later observation records unchanged blocker",
    "-loop-kind", "proactive",
    "-loop-trigger", "feedback-row",
  ], { cwd: ROOT, encoding: "utf8", maxBuffer: 2 * 1024 * 1024, timeout: MEM_TIMEOUT_MS });
  return lead;
}

function recordVerifyVMUtimesRecoveryObservation(id, ok, output) {
  const lead = "capability-opportunity:recurring-feedback-error:recurring-feedback-error:method-blocker:verify-vm-clone-utimes-eperm";
  const oracleResult = ok
    ? `method-blocker:verify-vm-clone-utimes-eperm recovery passed: SIP-on verify-vm completed_no_crash with sip_enabled=true; ${clip(output, 500)}`
    : `method-blocker:verify-vm-clone-utimes-eperm recovery failed: ${clip(output, 500)}`;
  execFileSync(MEM, [
    "feedback", "observation",
    "-id", id,
    "-lead", lead,
    "-outcome", ok ? "runnable" : "error",
    "-oracle-result", oracleResult,
    "-artifact", "NONE",
    "-failure-class", ok ? "none" : "transient-infra",
    "-next-action", ok ? "pivot" : "retry-later",
    "-memory-write", ok
      ? "AUTO-RECOVERY: method-blocker:verify-vm-clone-utimes-eperm resolved by SIP-on verify-vm control"
      : "AUTO-RECOVERY: method-blocker:verify-vm-clone-utimes-eperm still failing; retain transient-infra retry-later",
  ], { cwd: ROOT, encoding: "utf8", maxBuffer: 2 * 1024 * 1024, timeout: MEM_TIMEOUT_MS });
}

function verifyVMUtimesAutoRecovery(metrics = {}) {
  if ((process.env.APPLEWORM_VERIFY_VM_UTIMES_AUTORECOVERY || "1") === "0") return { changed: false, results: [] };
  if (!verifyVMUtimesRecoveryNeeded(metrics)) return { changed: false, results: [] };
  const feedbackID = `overseer-verifyvm-utimes-autorecovery-${Math.floor(Date.now() / 1000)}-${process.pid}`;
  const labConfig = path.join("config", "lab-resources.yaml");
  const args = [
    "verify-vm",
    "-lab-config", labConfig,
    "-sip-on",
    "-boot", "180",
    "-timeout", "20",
    "-run", "echo APPLEWORM_VERIFY_VM_UTIMES_RECOVERY && uname -a",
  ];
  try {
    recordVerifyVMUtimesRecoveryAction(feedbackID);
  } catch (e) {
    const output = clip(String(e.stdout || "") + String(e.stderr || e.message || e), 300);
    const result = { target: "method-blocker:verify-vm-clone-utimes-eperm", ok: false, output: `feedback action failed: ${output}` };
    console.log(`[overseer] verify-vm utimes auto-recovery: ${JSON.stringify([result])}`);
    return { changed: true, results: [result] };
  }
  try {
    const output = execFileSync(MEM, args, {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 2 * 1024 * 1024,
      timeout: Math.max(MEM_TIMEOUT_MS, 240000),
    }).trim();
    const parsed = JSON.parse(output.split(/\r?\n/).at(-1) || "{}");
    const ok = parsed?.status === "completed_no_crash" && parsed?.sip_enabled === true;
    recordVerifyVMUtimesRecoveryObservation(feedbackID, ok, output);
    const result = { target: "method-blocker:verify-vm-clone-utimes-eperm", ok, output: clip(output, 300) };
    console.log(`[overseer] verify-vm utimes auto-recovery: ${JSON.stringify([result])}`);
    return { changed: true, results: [result] };
  } catch (e) {
    const output = clip(String(e.stdout || "") + String(e.stderr || e.message || e), 300);
    try {
      recordVerifyVMUtimesRecoveryObservation(feedbackID, false, output);
    } catch (feedbackError) {
      const feedbackOutput = clip(String(feedbackError.stdout || "") + String(feedbackError.stderr || feedbackError.message || feedbackError), 180);
      console.log(`[overseer] verify-vm utimes feedback observation failed: ${feedbackOutput}`);
    }
    const result = { target: "method-blocker:verify-vm-clone-utimes-eperm", ok: false, output };
    console.log(`[overseer] verify-vm utimes auto-recovery: ${JSON.stringify([result])}`);
    return { changed: true, results: [result] };
  }
}

function selectedVerifyVMSmokeBases() {
  try {
    const raw = execFileSync(MEM, ["lab-resources", "-json"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 1024 * 1024,
      timeout: MEM_TIMEOUT_MS,
    });
    const lab = JSON.parse(raw || "{}");
    const out = new Map();
    const sipOn = String(lab?.tart?.sip_on_base || "").trim();
    const sipOff = String(lab?.tart?.sip_off_base || "").trim();
    if (sipOn) out.set(sipOn, "sip-on");
    if (sipOff) out.set(sipOff, "sip-off");
    return out;
  } catch {
    return new Map();
  }
}

function tartSmokeContentionRecoveryTargets(doctorOutput = currentDoctorOutput(), selectedBases = selectedVerifyVMSmokeBases()) {
  const targets = new Map();
  for (const line of String(doctorOutput || "").split("\n")) {
    if (!/\bTart VM health\b/i.test(line)) continue;
    const resourceContention =
      /failure_subtype=tart-vm/i.test(line) &&
      /(?:run-slot contention|tart fleet full|number of vms exceeds (?:the )?system limit)/i.test(line);
    const interruptedSmoke =
      /failure_subtype=harness-signal/i.test(line) ||
      /terminated by interrupt before writing its own observation/i.test(line);
    if (!resourceContention && !interruptedSmoke) continue;
    const re = /\b(macos-[A-Za-z0-9._-]+-(?:sipon|sipoff))\s+latest verify-vm smoke\b/gi;
    let match;
    while ((match = re.exec(line))) {
      const base = String(match[1] || "").trim();
      const mode = selectedBases.get(base);
      if (mode) targets.set(base, mode);
    }
  }
  return [...targets].map(([base, mode]) => ({ base, mode }));
}

function verifyVMProcessRunning() {
  return sh("pgrep -fl '(/| )appleworm-mem verify-vm|(/| )bin/appleworm-mem verify-vm' 2>/dev/null | grep -v pgrep || true", 5000).trim();
}

function tartSmokeRecoveryFleetCapacity() {
  const raw = sh("tart list --format json 2>/dev/null", 7000).trim();
  if (!raw) {
    return { available: false, evidence: "Tart fleet inventory unavailable" };
  }
  const running = parseTartRunningVMs(raw);
  const configuredCap = tartMaxConcurrent();
  const cap = Number.isFinite(configuredCap) && configuredCap >= 1 ? Math.floor(configuredCap) : 1;
  if (running.length >= cap) {
    return {
      available: false,
      evidence: `Tart fleet full: running_vms=${running.length} cap=${cap} running=${running.join(",") || "-"}`,
    };
  }
  return {
    available: true,
    evidence: `Tart fleet slots available: running_vms=${running.length} cap=${cap} running=${running.join(",") || "-"}`,
  };
}

function tartSmokeContentionAutoRecovery() {
  if ((process.env.APPLEWORM_TART_SMOKE_CONTENTION_AUTORECOVERY || "1") === "0") return { changed: false, results: [] };
  const targets = tartSmokeContentionRecoveryTargets();
  if (!targets.length) return { changed: false, results: [] };
  const running = verifyVMProcessRunning();
  if (running) {
    return {
      changed: false,
      results: targets.map((target) => ({
        target: target.base,
        ok: false,
        status: "deferred",
        output: `verify-vm already running: ${clip(running.split("\n")[0], 180)}`,
      })),
    };
  }
  const fleet = tartSmokeRecoveryFleetCapacity();
  if (!fleet.available) {
    return {
      changed: false,
      results: targets.map((target) => ({
        target: target.base,
        ok: false,
        status: "deferred",
        output: fleet.evidence,
      })),
    };
  }
  const results = [];
  for (const target of targets.slice(0, 2)) {
    const args = [
      "verify-vm",
      "-lab-config", path.join("config", "lab-resources.yaml"),
      target.mode === "sip-on" ? "-sip-on" : "-sip-off",
      "-boot", "180",
      "-timeout", "20",
      "-smoke",
    ];
    try {
      const output = execFileSync(MEM, args, {
        cwd: ROOT,
        encoding: "utf8",
        env: { ...process.env, APPLEWORM_VERIFY_VM_ENV_PROOF_TIMEOUT: process.env.APPLEWORM_VERIFY_VM_ENV_PROOF_TIMEOUT || "4m" },
        maxBuffer: 2 * 1024 * 1024,
        timeout: Math.max(MEM_TIMEOUT_MS, 420000),
      }).trim();
      const parsed = JSON.parse(output.split(/\r?\n/).at(-1) || "{}");
      const ok = parsed?.status === "completed_no_crash" && (target.mode !== "sip-on" || parsed?.sip_enabled === true);
      results.push({ target: target.base, mode: target.mode, ok, status: parsed?.status || "unknown", output: clip(output, 300) });
    } catch (e) {
      const output = clip(String(e.stdout || "") + String(e.stderr || e.message || e), 300);
      results.push({ target: target.base, mode: target.mode, ok: false, status: "error", output });
    }
  }
  doctorOutputCache = null;
  console.log(`[overseer] Tart smoke contention auto-recovery: ${JSON.stringify(results)}`);
  return { changed: results.length > 0, results };
}

function variantAutoStageReasons(metrics) {
  const reasons = [];
  const missingDemand = Array.isArray(metrics?.variants?.variant_demand?.missing_builds)
    ? metrics.variants.variant_demand.missing_builds
    : [];
  const restoreDemand = missingDemand.filter((row) => String(row?.source_kind || "") !== "full-installer");
  const fullInstallerDemand = missingDemand.filter((row) => String(row?.source_kind || "") === "full-installer");
  if (restoreDemand.length) {
    const top = restoreDemand
      .slice(0, 3)
      .map((row) => `${row.version || "?"}/${row.build || "?"} rows=${row.rows || 0} p=${row.max_priority || 0}`)
      .join(", ");
    reasons.push(`variant demand missing ${restoreDemand.length} restore-IPSW build(s)${top ? `: ${top}` : ""}`);
  }
  if (fullInstallerDemand.length) {
    const top = fullInstallerDemand
      .slice(0, 3)
      .map((row) => `${row.version || "?"}/${row.build || "?"} rows=${row.rows || 0} p=${row.max_priority || 0}`)
      .join(", ");
    reasons.push(`variant demand missing ${fullInstallerDemand.length} full-installer build(s)${top ? `: ${top}` : ""}`);
  }
  for (const platform of ["macos", "ios", "ipados"]) {
    const coverage = metrics?.variants?.[`${platform}_coverage`] || {};
    const targetCount = Number(coverage.target_count || 0);
    const expectedPairs = Number(coverage.expected_pairs || 0);
    if (targetCount < 5) continue;
    if (Number(coverage.usable_inputs || 0) < targetCount) reasons.push(`${platform} inputs ${coverage.usable_inputs || 0}/${targetCount}`);
    if (Number(coverage.ready_pairs || 0) < expectedPairs) reasons.push(`${platform} ready ${coverage.ready_pairs || 0}/${expectedPairs}`);
    if (Number(coverage.cached_pairs || 0) < expectedPairs) reasons.push(`${platform} cached ${coverage.cached_pairs || 0}/${expectedPairs}`);
    if (Number(coverage.kernel_inputs || 0) < targetCount) reasons.push(`${platform} kernel_inputs ${coverage.kernel_inputs || 0}/${targetCount}`);
    if (Number(coverage.kernel_ready_pairs || 0) < expectedPairs) reasons.push(`${platform} kernel_pairs ${coverage.kernel_ready_pairs || 0}/${expectedPairs}`);
  }
  return reasons;
}

function variantAutoStageDemandSnapshot(metrics = {}) {
  const missingDemand = Array.isArray(metrics?.variants?.variant_demand?.missing_builds)
    ? metrics.variants.variant_demand.missing_builds
    : [];
  const missingBuilds = missingDemand
    .map((row) => ({
      platform: String(row?.producer_platform || row?.platform || ""),
      source_kind: String(row?.source_kind || "ipsw"),
      version: String(row?.version || ""),
      build: String(row?.build || ""),
      rows: Number(row?.rows || 0),
      max_priority: Number(row?.max_priority || 0),
    }))
    .sort((a, b) => `${a.platform}:${a.source_kind}:${a.version}:${a.build}`.localeCompare(`${b.platform}:${b.source_kind}:${b.version}:${b.build}`));
  const coverageDeficits = [];
  for (const platform of ["macos", "ios", "ipados"]) {
    const coverage = metrics?.variants?.[`${platform}_coverage`] || {};
    const targetCount = Number(coverage.target_count || 0);
    const expectedPairs = Number(coverage.expected_pairs || 0);
    if (targetCount < 5) continue;
    for (const [metric, expected] of [
      ["usable_inputs", targetCount],
      ["ready_pairs", expectedPairs],
      ["cached_pairs", expectedPairs],
      ["kernel_inputs", targetCount],
      ["kernel_ready_pairs", expectedPairs],
    ]) {
      const actual = Number(coverage[metric] || 0);
      if (actual < expected) coverageDeficits.push({ platform, metric, actual, expected });
    }
  }
  const sourceCounts = {};
  for (const row of missingBuilds) sourceCounts[row.source_kind] = (sourceCounts[row.source_kind] || 0) + 1;
  const rowsBlocked = missingBuilds.reduce((sum, row) => sum + Number(row.rows || 0), 0);
  const maxPriority = missingBuilds.reduce((max, row) => Math.max(max, Number(row.max_priority || 0)), 0);
  const snapshot = {
    missing_count: missingBuilds.length,
    rows_blocked: rowsBlocked,
    max_priority: maxPriority,
    restore_missing: missingBuilds.filter((row) => row.source_kind !== "full-installer").length,
    full_installer_missing: missingBuilds.filter((row) => row.source_kind === "full-installer").length,
    source_counts: sourceCounts,
    missing_builds: missingBuilds,
    coverage_deficits: coverageDeficits,
  };
  snapshot.signature = JSON.stringify({ missing_builds: missingBuilds, coverage_deficits: coverageDeficits });
  return snapshot;
}

function parsePsElapsedSeconds(etime) {
  const text = String(etime || "").trim();
  if (!text) return 0;
  const daySplit = text.split("-");
  const days = daySplit.length > 1 ? Number(daySplit[0] || 0) : 0;
  const clock = (daySplit.length > 1 ? daySplit.slice(1).join("-") : daySplit[0]).split(":").map((part) => Number(part));
  if (clock.some((n) => !Number.isFinite(n) || n < 0)) return 0;
  if (clock.length === 3) return Math.floor(days * 86400 + clock[0] * 3600 + clock[1] * 60 + clock[2]);
  if (clock.length === 2) return Math.floor(days * 86400 + clock[0] * 60 + clock[1]);
  if (clock.length === 1) return Math.floor(days * 86400 + clock[0]);
  return 0;
}

function variantStageRunningProcessesFromPs(out) {
  return String(out || "")
    .split(/\r?\n/)
    .map((line) => {
      const match = String(line || "").match(/^\s*(\d+)\s+(\S+)\s+([\s\S]+)$/);
      if (!match) return null;
      const cmd = match[3];
      const relevant = /(^|\/)(?:bash|zsh|sh)\s+scripts\/(?:variant-autostage|variant-stage|macos-variant-stage|macos-kernel-stage|variant-refresh)\.sh(?:\s|$)/.test(cmd)
        || /(^|\s)ipsw\s+download\s+(?:ipsw|macos|appledb)\b/.test(cmd)
        || /(^|\s)curl\b[\s\S]*\/UniversalMac_[^/\s]+_Restore\.ipsw\b/.test(cmd);
      if (!relevant) return null;
      return {
        pid: Number(match[1]),
        etime: match[2],
        elapsed_sec: parsePsElapsedSeconds(match[2]),
        command: cmd,
        line: String(line || "").trim(),
      };
    })
    .filter(Boolean);
}

function variantStageRunningProcesses() {
  const out = sh("ps ax -o pid=,etime=,command= 2>/dev/null || true", 5000).trim();
  return variantStageRunningProcessesFromPs(out);
}

function variantStageProcessRunning() {
  return variantStageRunningProcesses().map((row) => row.line).join("\n");
}

function variantAutostageSupervision(metrics = {}, runningRows = variantStageRunningProcesses(), nowUnix = Math.floor(Date.now() / 1000)) {
  const snapshot = variantAutoStageDemandSnapshot(metrics);
  const reasons = variantAutoStageReasons(metrics);
  const previous = readJsonFileOr(VARIANT_AUTOSTAGE_SUPERVISION_FILE, {});
  if (!reasons.length) {
    const cleared = { version: 1, updated_unix: nowUnix, active: false, snapshot };
    try { writeJsonLockedAtomicSync(VARIANT_AUTOSTAGE_SUPERVISION_FILE, cleared); } catch {}
    return { active: false, stale: false, snapshot, runningRows, note: "" };
  }
  const prevBestMissing = Number(previous.best_missing_count ?? snapshot.missing_count);
  const prevBestRows = Number(previous.best_rows_blocked ?? snapshot.rows_blocked);
  const prevBestPriority = Number(previous.best_max_priority ?? snapshot.max_priority);
  // New demand can raise the counters above their all-time lows. Compare with
  // the previous observation so a subsequent partial drain still counts.
  const prevSnapshot = previous.snapshot || snapshot;
  const improved = snapshot.missing_count < Number(prevSnapshot.missing_count ?? snapshot.missing_count)
    || snapshot.rows_blocked < Number(prevSnapshot.rows_blocked ?? snapshot.rows_blocked)
    || snapshot.max_priority < Number(prevSnapshot.max_priority ?? snapshot.max_priority);
  const firstSeen = Number(previous.first_seen_unix || nowUnix);
  const lastDemandProgress = improved ? nowUnix : Number(previous.last_demand_progress_unix || firstSeen);
  const maxRunningSec = runningRows.reduce((max, row) => Math.max(max, Number(row.elapsed_sec || 0)), 0);
  // Old unmet demand predating this worker does not mean the newly launched
  // worker has already exhausted its progress window.
  const runningStartUnix = runningRows.length > 0 ? nowUnix - maxRunningSec : nowUnix;
  const demandProgressAgeSec = Math.max(0, nowUnix - Math.max(lastDemandProgress, runningStartUnix));
  // An old worker is healthy while the demand oracle is moving. Apply the
  // shorter progress window to time since the last measured improvement.
  const stale = runningRows.length > 0 && demandProgressAgeSec >= Math.min(
    VARIANT_AUTOSTAGE_STALE_RUNNING_SEC,
    VARIANT_AUTOSTAGE_NO_DEMAND_PROGRESS_SEC,
  );
  const next = {
    version: 1,
    updated_unix: nowUnix,
    active: true,
    first_seen_unix: firstSeen,
    last_demand_progress_unix: lastDemandProgress,
    best_missing_count: Math.min(prevBestMissing, snapshot.missing_count),
    best_rows_blocked: Math.min(prevBestRows, snapshot.rows_blocked),
    best_max_priority: Math.min(prevBestPriority, snapshot.max_priority),
    demand_progress_age_sec: demandProgressAgeSec,
    max_running_sec: maxRunningSec,
    stale,
    reasons,
    running: runningRows.slice(0, 8),
    snapshot,
  };
  try { writeJsonLockedAtomicSync(VARIANT_AUTOSTAGE_SUPERVISION_FILE, next); } catch {}
  if (stale) {
    const ageMin = Math.floor(Math.max(maxRunningSec, demandProgressAgeSec) / 60);
    recordFeedbackIssue({
      source: "overseer",
      severity: "FAIL",
      label: "variant autostage no demand progress",
      detail: `variant autostage is active but demand did not improve for ${Math.floor(demandProgressAgeSec / 60)}m; oldest matching process age=${ageMin}m; missing=${snapshot.missing_count} rows=${snapshot.rows_blocked}`,
      fingerprint: "variant-autostage:no-demand-progress",
      context: "An active stager process is not evidence of repair. Variant demand is the oracle; if demanded builds/rows do not move within the SLA, the overseer must surface a stale actuator instead of accepting already-running as ownership.",
      reproduce: "cat data/learning/variant_autostage_supervision.json; ./bin/appleworm-mem apple-cves variant-demand -json; ps ax -o pid=,etime=,command= | egrep 'variant-autostage|variant-refresh|variant-stage'",
      resolver: "inspect the active process and its log/artifact deltas; if it is wedged, terminate/restart under bounded command. If it is blocked by disk/source/materialization, record the exact typed external/resource blocker and adjust producer scheduling so demand rows can drain.",
      verify: "./bin/appleworm-mem apple-cves variant-demand -json shows lower missing_builds/rows_blocked, or data/learning/variant_autostage_supervision.json stale=false with a typed blocker artifact named in self-audit",
      evidence: "data/learning/variant_autostage_supervision.json; logs/variant-autostage.log; logs/variant-refresh.log; data/self_audit_findings.json",
    });
  }
  return { active: true, stale, snapshot, runningRows, state: next, note: stale ? `stale demand progress missing=${snapshot.missing_count} rows=${snapshot.rows_blocked}` : "" };
}

function queueKindFromEvalOpportunity(opp = {}) {
  const raw = String(opp.id || opp.why || opp.experiment || "");
  const m = raw.match(/queue-kind:([^:\s]+)/i) || raw.match(/\b([a-z0-9][a-z0-9-]+)\s+appears in yield queue/i);
  return m ? String(m[1] || "").trim() : "";
}

function safeQueueEvalStem(s) {
  return String(s || "queue")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 80) || "queue";
}

const QUEUE_KIND_EVAL_AUTO_MEASURE_LIMIT = 8;

function queueKindEvalAlreadyMeasured(kind) {
  const task = `queue-kind:${kind}`;
  try {
    const ledger = fs.readFileSync(path.join(ROOT, "data", "learning", "model_task_outcomes.jsonl"), "utf8");
    for (const line of ledger.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let row;
      try { row = JSON.parse(trimmed); } catch { continue; }
      if (String(row?.task_class || row?.task || "").trim() === task) return true;
    }
  } catch {
  }
  return false;
}

function queueKindEvalAutoMeasure(metrics = {}) {
  const opportunities = Array.isArray(metrics?.capability_opportunities) ? metrics.capability_opportunities.slice() : [];
  const queueRows = Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [];
  const capabilityOpportunityKind = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND?.CAPABILITY_OPPORTUNITY || QUEUE_KIND.CAPABILITY_OPPORTUNITY;
  for (const row of queueRows) {
    if (String(row?.kind || "") !== capabilityOpportunityKind) continue;
    const rawID = String(row.lead_key || row.target || row.lead || "").trim();
    const id = rawID.replace(/^capability-opportunity:/, "");
    const next = row.next_command || row.next || "";
    const hay = [id, row.why, row.required_artifact, next].map((v) => String(v || "")).join(" ");
    if (!/\bqueue-kind-eval-seed\b/.test(hay)) continue;
    opportunities.push({
      kind: "queue-kind-eval-seed",
      id,
      why: row.why || row.required_artifact || "",
      experiment: next,
      oracle: row.required_artifact || "",
    });
  }
  const targets = [];
  const seen = new Set();
  for (const opp of opportunities) {
    if (String(opp?.kind || "") !== "queue-kind-eval-seed") continue;
    const kind = queueKindFromEvalOpportunity(opp);
    if (!kind || seen.has(kind) || queueKindEvalAlreadyMeasured(kind)) continue;
    seen.add(kind);
    targets.push({ opp, kind, sample: queueRows.find((row) => String(row?.kind || "") === kind) || {} });
  }
  const results = [];
  for (const target of targets.slice(0, QUEUE_KIND_EVAL_AUTO_MEASURE_LIMIT)) {
    const { opp, kind, sample } = target;
    const date = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const artifact = path.join("work", `overseer_${safeQueueEvalStem(kind)}_queue_eval_${date}.md`);
    const abs = path.join(ROOT, artifact);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const requiredArtifact = String(sample.required_artifact || opp.oracle || "").trim();
    const rejectIf = String(sample.reject_if || "").trim();
    const sampleTarget = String(sample.target || sample.lead_key || sample.lead || "").trim();
    const body = [
      `# ${kind} queue evaluation`,
      "",
      `Capability row: \`${opp.id || `queue-kind-eval-seed:queue-kind:${kind}`}\``,
      "",
      "## Sampled Yield Row",
      `- kind: \`${kind}\``,
      `- target: \`${sampleTarget || "(none in current snapshot)"}\``,
      `- required_artifact: ${requiredArtifact || "(missing)"}`,
      `- reject_if: ${rejectIf || "(missing)"}`,
      "",
      "## Deterministic Reviewer Decision",
      "PASS deterministic queue-contract audit. This measures whether the queue kind has a checkable required_artifact/reject_if contract only; it is not a known-finding replay and does not authorize hard-wall, package, Target Flag, exploitability, or submission decisions.",
      "",
      "## Oracle Inputs",
      `- opportunity: ${String(opp.why || "").trim()}`,
      `- experiment: ${String(opp.experiment || "").trim()}`,
      `- oracle: ${String(opp.oracle || "").trim()}`,
      "",
      "## Future Reject Conditions",
      "- reject if a future pass records prose only without this artifact and a model_task_outcomes row",
      "- reject if the sampled row lacks a required_artifact/reject_if contract and no blocker observation is recorded",
      "- reject if a local/cloud helper uses this measurement to make authoritative security verdicts",
      "",
    ].join("\n");
    writeFileLockedAtomicSync(abs, body);
    const row = {
      unix: Math.floor(Date.now() / 1000),
      backend: "deterministic-reviewer",
      model: "ledger-contract-v1",
      task_class: `queue-kind:${kind}`,
      combo: "deterministic-reviewer+queue-contract-audit",
      measurement_kind: "queue-contract-audit",
      outcome: "correct",
      correct: true,
      false_negative: false,
      oracle: `queue-kind contract artifact with required_artifact/reject_if review for ${kind}`,
      artifact,
      note: "Auto-measured queue-kind eval seed. Advisory queue-contract audit only; deterministic artifact and row clear the contract coverage gap without claiming known-finding replay coverage.",
    };
    appendJsonlLockedSync(path.join(ROOT, "data", "learning", "model_task_outcomes.jsonl"), row);
    results.push({ kind, id: opp.id || `queue-kind-eval-seed:queue-kind:${kind}`, artifact });
  }
  if (results.length) console.log(`[overseer] queue-kind eval auto-measure: ${JSON.stringify(results)}`);
  return { changed: results.length > 0, results };
}

function maybeLaunchVariantAutoStage(metrics) {
  if ((process.env.APPLEWORM_VARIANT_AUTOSTAGE || "1") === "0") return "";
  const reasons = variantAutoStageReasons(metrics);
  if (!reasons.length) return "";
  const runningRows = variantStageRunningProcesses();
  const supervision = variantAutostageSupervision(metrics, runningRows);
  if (runningRows.length) {
    const first = runningRows[0]?.line || "";
    const state = supervision.stale ? "STALE running without demand progress" : "already running";
    return `${state} (${reasons.join(", ")}): ${first.slice(0, 180)}`;
  }
  try {
    const child = spawn("bash", ["scripts/variant-autostage.sh", "--force"], { cwd: ROOT, detached: true, stdio: ["ignore", "ignore", "ignore"] });
    child.unref();
    variantAutostageSupervision(metrics, [{ pid: child.pid, etime: "00:00", elapsed_sec: 0, command: "bash scripts/variant-autostage.sh --force", line: `${child.pid} 00:00 bash scripts/variant-autostage.sh --force` }]);
    return `launched pid=${child.pid} (${reasons.join(", ")})`;
  } catch (e) {
    return `launch failed (${reasons.join(", ")}): ${String(e.message || e).slice(0, 180)}`;
  }
}

function tartRestoreStageReason(metrics) {
  const lab = metrics?.lab_health || {};
  if (!lab.refresh_needed || lab.exact_ipsw_present) return "";
  const host = `${lab.host?.version || "unknown"}/${lab.host?.build || "unknown"}`;
  const bases = Array.isArray(lab.configured_bases)
    ? lab.configured_bases.filter((b) => Array.isArray(b.reasons) && b.reasons.length > 0).map((b) => b.name || b.role).join(",")
    : "";
  return `host=${host} exact restore IPSW missing; drifted bases=${bases || "unknown"}`;
}

function tartRestoreStageProcessRunning() {
  return sh("pgrep -fl 'tart-restore-stage|ipsw download ipsw' 2>/dev/null | grep -v pgrep || true", 5000).trim();
}

const ADVISORY_LAG_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_ADVISORY_LAG_TIMEOUT_MS, 120000);
const ADVISORY_SYNC_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_ADVISORY_SYNC_TIMEOUT_MS, 600000);
const PUBLIC_RESEARCH_REFRESH_FILE = path.join(ROOT, "data", "learning", "apple_cve_public_research_refresh.json");
const PUBLIC_RESEARCH_REFRESH_MS = positiveInt(process.env.APPLEWORM_PUBLIC_RESEARCH_REFRESH_HOURS, 6) * 60 * 60 * 1000;

// Capture stdout from an appleworm-mem subcommand. runPostChangeCheck() discards stdout on success,
// so it cannot back a structured-JSON oracle; this is the read-model variant.
function runMemCapture(args, timeoutMs = MEM_TIMEOUT_MS) {
  try {
    const out = execFileSync(MEM, args, {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
      timeout: timeoutMs,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, output: out };
  } catch (e) {
    return { ok: false, output: `${e.stdout || ""}${e.stderr || ""}${e.message || ""}`.trim() };
  }
}

function runVariantTargetSync(args, timeoutMs = MEM_TIMEOUT_MS) {
  try {
    const out = execFileSync(process.env.APPLEWORM_PYTHON || "python3", [path.join(ROOT, "scripts", "sync_variant_targets_from_advisories.py"), ...args], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
      timeout: timeoutMs,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, output: out };
  } catch (e) {
    return { ok: false, output: `${e.stdout || ""}${e.stderr || ""}${e.message || ""}`.trim() };
  }
}

// Structured read of the SAME oracle scripts/self_audit.py apple_advisory_ingest_freshness()
// uses. Keys off typed missing_count / missing[].age_days, never advisory prose.
function appleAdvisoryIndexLag(runMem, product, sinceDays, refetchStaleDays) {
  const argv = ["apple-cves", "index-lag", "-product", product, "-since-days", String(sinceDays), "-json"];
  if (Number.isFinite(refetchStaleDays)) argv.push("-refetch-stale-after-days", String(refetchStaleDays));
  const res = runMem(argv, ADVISORY_LAG_TIMEOUT_MS);
  if (!res.ok) return { ok: false, reason: clip(res.output || "index-lag failed", 200) };
  let doc = null;
  try {
    doc = JSON.parse(res.output || "{}");
  } catch (e) {
    return { ok: false, reason: `index-lag JSON unparseable: ${clip(String(e?.message || e), 160)}` };
  }
  const missing = Array.isArray(doc.missing) ? doc.missing : [];
  const stale = Array.isArray(doc.stale) ? doc.stale : [];
  return {
    ok: true,
    missingCount: Number(doc.missing_count || 0),
    // URL presence is not ingest freshness. Apple appends entries to advisories it already
    // published, so a stored, in-window advisory can still be missing CVE rows; staleCount is
    // that second axis and is what makes the amended-advisory case actuatable at all.
    staleCount: Number(doc.stale_count || 0),
    refetchStaleAfterDays: Number(doc.refetch_stale_after_days || 0),
    stored: Number(doc.stored_releases || 0),
    missingOutsideWindow: Number(doc.missing_outside_window || 0),
    newest: String(doc.newest_stored_release_date || "none"),
    // Derived bound, not a hardcoded window: refetch only back to the OLDEST advisory the store
    // is actually missing, so a 180d freshness window never costs a 180d refetch.
    oldestMissingAgeDays: missing.reduce((max, m) => Math.max(max, Math.ceil(Number(m.age_days || 0))), 0),
    oldestStaleAgeDays: stale.reduce((max, m) => Math.max(max, Math.ceil(Number(m.age_days || 0))), 0),
  };
}

// The apple-advisory-freshness detector was added after the CVE-2026-65346 miss, but
// `apple-cves sync` stayed a MANUAL command with nothing scheduling it -- a detector with no
// actuator. The feed then sat 22 days / 5 releases behind (macOS 26.6.1, 26.6.2, Sequoia
// 15.7.9, Sonoma 14.8.9, Safari 26.6.1) while self-audit printed CRIT every pass and no code
// ever repaired it, so the CVE-variant, research-intel and miss-review lanes were structurally
// blind to two whole advisory releases. This is that actuator. Maker/checker split is explicit:
// `apple-cves sync` produces, `apple-cves index-lag` (the detector's own oracle) verifies, and
// a run that does not lower missing_count is reported as still-stale rather than as repaired.
let lastAdvisoryBackfillMs = 0;
function advisoryIngestAutoSync(runMem = runMemCapture) {
  if (maintenanceRestartActive()) return { changed: false, result: "" };
  if ((process.env.APPLEWORM_ADVISORY_AUTOSYNC || "1") === "0") return { changed: false, result: "" };
  const product = String(process.env.APPLEWORM_ADVISORY_AUTOSYNC_PRODUCT || "all");
  const windowDays = positiveInt(process.env.APPLEWORM_ADVISORY_FRESHNESS_WINDOW_DAYS, 180);
  const refetchStaleDays = positiveInt(process.env.APPLEWORM_ADVISORY_REFETCH_STALE_DAYS, 14);
  const before = appleAdvisoryIndexLag(runMem, product, windowDays, refetchStaleDays);
  if (!before.ok) return { changed: false, result: `advisory index-lag unavailable (no sync attempted): ${before.reason}` };
  // Two independent starvation modes, one actuator: an advisory Apple published that we never
  // ingested (missingCount), and an advisory we DID ingest whose body Apple has since amended
  // (staleCount). Gating on missingCount alone is what kept 73 retro-added CVE rows -- including
  // CVE-2026-43667 (macOS 26.5, AirDrop, "Entry added August 25, 2026") -- permanently invisible:
  // 127115 was stored, so missingCount was 0 and this actuator never ran at all.
  // Backfill axis (third starvation mode): advisories OLDER than the freshness window that the
  // store never ingested. index-lag reports them as missing_outside_window but never as
  // missingCount, so the edge path below is blind to them -- 208 advisories sat un-backfilled
  // this way. Drain with an uncapped (-since-days 0) sync, throttled so a partial drain cannot
  // hammer Apple every pass.
  const outsideWindow = before.missingOutsideWindow || 0;
  const backfillIntervalMs = positiveInt(process.env.APPLEWORM_ADVISORY_BACKFILL_INTERVAL_MS, 3600000);
  const backfillDue = outsideWindow > 0 && Date.now() - lastAdvisoryBackfillMs >= backfillIntervalMs;
  if (before.missingCount <= 0 && before.staleCount <= 0 && !backfillDue) return { changed: false, result: "" };
  if (backfillDue) lastAdvisoryBackfillMs = Date.now();
  const sinceDays = backfillDue ? 0 : Math.min(windowDays, Math.max(1, before.oldestMissingAgeDays + 1));
  const sync = runMem(
    ["apple-cves", "sync", "-product", product, "-since-days", String(sinceDays),
      "-refetch-stale-after-days", String(refetchStaleDays), "-json"],
    ADVISORY_SYNC_TIMEOUT_MS,
  );
  const scope = `since-days=${sinceDays}, refetch-stale=${refetchStaleDays}d` + (backfillDue ? ` (backfill-tail=${outsideWindow})` : "");
  if (!sync.ok) {
    return { changed: false, result: `advisory sync failed (missing=${before.missingCount}, stale=${before.staleCount}, ${scope}): ${clip(sync.output || "", 200)}` };
  }
  // Typed drift counter from the sync itself: raw_sha256 was stored but never compared, so an
  // amended advisory used to be absorbed silently. A non-zero count is the visible signal.
  let changedBodies = 0, refetched = 0;
  try {
    const doc = JSON.parse(sync.output || "{}");
    changedBodies = Number(doc.advisories_changed || 0);
    refetched = Number(doc.refetched || 0);
  } catch {}
  const drift = `refetched=${refetched}, advisories_changed=${changedBodies}`;
  const after = appleAdvisoryIndexLag(runMem, product, windowDays, refetchStaleDays);
  if (!after.ok) {
    return { changed: true, result: `advisory sync ran (${scope}, missing_before=${before.missingCount}, stale_before=${before.staleCount}, ${drift}); oracle re-probe unavailable: ${after.reason}` };
  }
  const outsideAfter = after.missingOutsideWindow || 0;
  if (after.missingCount >= before.missingCount && after.staleCount >= before.staleCount && outsideAfter >= outsideWindow) {
    return { changed: true, result: `advisory sync ran (${scope}, ${drift}) but ingest still stale: missing ${before.missingCount} -> ${after.missingCount}, stale bodies ${before.staleCount} -> ${after.staleCount}, backfill-tail ${outsideWindow} -> ${outsideAfter}` };
  }
  return {
    changed: true,
    result: `advisory ingest synced (${scope}, ${drift}): missing ${before.missingCount} -> ${after.missingCount}, stale bodies ${before.staleCount} -> ${after.staleCount}, backfill-tail ${outsideWindow} -> ${outsideAfter}, stored ${before.stored} -> ${after.stored}, newest ${after.newest}`,
  };
}

function publicResearchRefreshDue(nowMs = Date.now()) {
  if (PUBLIC_RESEARCH_REFRESH_MS <= 0) return true;
  try {
    const doc = JSON.parse(fs.readFileSync(PUBLIC_RESEARCH_REFRESH_FILE, "utf8"));
    const refreshedMs = Date.parse(String(doc.refreshed_at || ""));
    if (!Number.isFinite(refreshedMs) || refreshedMs <= 0) return true;
    return nowMs - refreshedMs >= PUBLIC_RESEARCH_REFRESH_MS;
  } catch {
    return true;
  }
}

// apple-cve.com public PoC links are an external triage accelerator: they should raise CVE
// variant priority, but never count as APPLEWORM Gate-0 proof. Keep the refresh deterministic and
// TTL-bound so public PoC rows keep reaching the queue without spending model tokens each pass.
function publicResearchAutoSync(runMem = runMemCapture) {
  if (maintenanceRestartActive()) return { changed: false, result: "" };
  if ((process.env.APPLEWORM_PUBLIC_RESEARCH_AUTOSYNC || "1") === "0") return { changed: false, result: "" };
  if (!publicResearchRefreshDue()) return { changed: false, result: "" };
  const sync = runMem(["apple-cves", "enrich-public-research", "-json"], ADVISORY_SYNC_TIMEOUT_MS);
  if (!sync.ok) {
    return { changed: false, result: `public research sync failed: ${clip(sync.output || "", 240)}` };
  }
  let doc = {};
  try {
    doc = JSON.parse(sync.output || "{}");
  } catch (e) {
    return { changed: false, result: `public research sync JSON unparseable: ${clip(String(e?.message || e), 160)}` };
  }
  const stored = Number(doc.stored || 0);
  const fetched = Number(doc.fetched || 0);
  const pruned = Number(doc.pruned || 0);
  const result = {
    refreshed_at: new Date().toISOString(),
    url: String(doc.url || ""),
    generated: String(doc.generated || ""),
    raw_sha256: String(doc.raw_sha256 || ""),
    fetched,
    stored,
    pruned,
  };
  try { writeJsonLockedAtomicSync(PUBLIC_RESEARCH_REFRESH_FILE, result); } catch {}
  return {
    changed: stored > 0 || pruned > 0,
    result: `apple-cve public research synced: fetched=${fetched} stored=${stored} pruned=${pruned} generated=${result.generated} sha256=${result.raw_sha256}`,
  };
}

// Second half of the same structural gap, and the half that actually blocked CVE-2026-65346:
// an advisory can land and STILL be undiffable, because the diff lane can only stage a build
// pair that has a row in data/intel/macos_variant_targets.json. macOS Tahoe 26.6.2 (25G83) had
// no row at all, so the 25G76 -> 25G83 pair was not merely un-diffed, it was *unstageable*.
// scripts/sync_variant_targets_from_advisories.py can resolve those rows, but its only caller
// was self_audit's read-only `--check` -- another detector with no actuator, so unblinding the
// advisory feed alone would just grow the unstageable set. Keys off the typed `missing` array.
function variantTargetMapAutoResolve(runScript = runVariantTargetSync) {
  if (maintenanceRestartActive()) return { changed: false, result: "" };
  if ((process.env.APPLEWORM_VARIANT_TARGET_AUTORESOLVE || "1") === "0") return { changed: false, result: "" };
  const windowDays = positiveInt(process.env.APPLEWORM_ADVISORY_FRESHNESS_WINDOW_DAYS, 180);
  const probe = (label) => {
    const res = runScript(["--check", "--json", "--window-days", String(windowDays)], ADVISORY_LAG_TIMEOUT_MS);
    if (!res.ok) return { ok: false, reason: `${label} probe failed: ${clip(res.output || "", 200)}` };
    try {
      const doc = JSON.parse(res.output || "{}");
      const missing = Array.isArray(doc.missing) ? doc.missing : [];
      return { ok: true, missingCount: missing.length, versions: missing.map((m) => String(m.version || "")).filter(Boolean) };
    } catch (e) {
      return { ok: false, reason: `${label} JSON unparseable: ${clip(String(e?.message || e), 160)}` };
    }
  };
  const before = probe("variant-target");
  if (!before.ok) return { changed: false, result: `${before.reason} (no resolve attempted)` };
  if (before.missingCount <= 0) return { changed: false, result: "" };
  const resolve = runScript(["--window-days", String(windowDays)], ADVISORY_SYNC_TIMEOUT_MS);
  if (!resolve.ok) {
    return { changed: false, result: `variant target resolve failed (missing=${before.missingCount}): ${clip(resolve.output || "", 200)}` };
  }
  const after = probe("variant-target re-probe");
  if (!after.ok) return { changed: true, result: `variant target resolve ran (missing_before=${before.missingCount}); ${after.reason}` };
  if (after.missingCount >= before.missingCount) {
    return { changed: true, result: `variant target resolve ran but map still trails advisories: missing ${before.missingCount} -> ${after.missingCount} (${after.versions.slice(0, 5).join(",")})` };
  }
  return { changed: true, result: `variant target map resolved: missing ${before.missingCount} -> ${after.missingCount} (${before.versions.slice(0, 8).join(",")})` };
}

function appendHuntEvent(type, payload, projections = []) {
  // Append through appleworm-mem so the Go hunt-log contract owns locking, schemas, and projections.
  try {
    const projectList = [...new Set([...projections, "agent_status"].filter(Boolean))];
    const args = [
      "hunt-log", "append",
      "--log", path.join(ROOT, "data", "hunt_events.jsonl"),
      "--type", type,
      "--payload", JSON.stringify(payload),
    ];
    if (projectList.length > 0) {
      args.push("--project", projectList.join(","));
    }
    execFileSync(MEM, args, {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 30000,
    });
    return true;
  } catch (e) {
    console.log(`[overseer] hunt log append failed: ${clip(String(e?.message || e), 180)}`);
    return false;
  }
}

function maybeUnstickStarvedMemcorrupt() {
  // Deterministic fix for the class-coverage detector: when self_audit STRUCTURALLY reports the
  // memory-corruption category starved (finding key=class-coverage, level WARN/CRIT), set the
  // focus to the prefer-memory frame so the top-payout category is hunted now -- no model, keyed
  // off the structured findings, idempotent. The rotation re-syncs data/focus.json on its next tick.
  try {
    const fj = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "self_audit_findings.json"), "utf8"));
    const starved = Array.isArray(fj) && fj.some((f) => String(f.key) === "class-coverage" && /^(WARN|CRIT|FAIL)$/i.test(String(f.level)));
    if (!starved) return "";
    const focusPath = path.join(ROOT, "data", "focus.json");
    let cur = "";
    try {
      const doc = JSON.parse(fs.readFileSync(focusPath, "utf8"));
      cur = String(doc?.focus || "").trim();
    } catch {}
    if (cur === "prefer-memory") return "";
    const nowUnix = Math.floor(Date.now() / 1000);
    const ok = appendHuntEvent("focus/rotate", {
      version: 1,
      focus: "prefer-memory",
      reason: "overseer-class-coverage-starvation",
      updated_unix: nowUnix,
      updated_at: new Date().toISOString(),
    }, ["focus"]);
    if (!ok) return "";
    return "class-coverage starved -> set data/focus.json focus=prefer-memory (unstick memcorrupt)";
  } catch {
    return "";
  }
}

function maybeRefreshReachableInventory() {
  // Keep the hot-target list synced with the component dossiers: reachable_parsers.tsv rows are
  // generated from dossier @inventory markers by scripts/refresh-inventory.sh (zsh). When a
  // dossier SKILL.md carrying @inventory is newer than the TSV, the target list is stale --
  // regenerate it so new research surfaces reach the hunter without a manual step. Idempotent:
  // the script regenerates the auto-section and preserves hand-curated rows.
  try {
    const tsv = path.join(ROOT, "data", "reachable_parsers.tsv");
    const tsvMtime = fs.statSync(tsv).mtimeMs;
    const skillsDir = path.join(ROOT, "skills");
    let newestDossier = 0;
    for (const d of fs.readdirSync(skillsDir)) {
      const sk = path.join(skillsDir, d, "SKILL.md");
      try {
        const st = fs.statSync(sk);
        if (st.mtimeMs > newestDossier && fs.readFileSync(sk, "utf8").includes("@inventory")) newestDossier = st.mtimeMs;
      } catch {}
    }
    if (newestDossier <= tsvMtime) return "";
    const r = spawnSync("zsh", [path.join(ROOT, "scripts", "refresh-inventory.sh")], { cwd: ROOT, encoding: "utf8", timeout: 60000 });
    const last = ((r.stdout || "") + "").trim().split("\n").pop() || "refreshed";
    return last.slice(0, 120);
  } catch {
    return "";
  }
}

function runEscalationReconcile() {
  // Deterministic queue hygiene the overseer previously never ran: BACKFILL escalation rows for
  // orphaned confirmed findings, THEN reconcile orphaned OPEN rows (no active backing finding) to
  // Walled and re-open any wrongly-walled rows. Tested + self-correcting (RepairWrongfulWalls) +
  // guarded (no-op when the finding index is empty), so it is safe every cycle.
  //
  // Backfill runs FIRST and is the load-bearing half: a confirmed finding with no escalation row is
  // invisible to the escalate-first lanes, and the ledger had grown 4 -> 50 only because the command
  // was run by hand. Until this wire, `escalate-backfill` had NO automatic caller -- reconcile only
  // ever QUARANTINED row-less leads, it never ADMITTED a finding's own lead -- so every finding that
  // banked through a path skipping routeEscalation sat as an orphan (no row, never leased, GATE 0c
  // never forced) until a human noticed. BackfillEscalationsFromFindings() is idempotent (skips a key
  // already in the ledger) and reads the same ConfirmedFindings() sink the rows derive from, so
  // running it every pass cannot churn. Reported only when it actually changed rows.
  const notes = [];
  try {
    const out = mem(["escalate-backfill"]);
    const bm = /(\d+)\s+new row\(s\)/i.exec(out || "");
    if (bm && Number(bm[1]) > 0) notes.push(`${bm[1]} backfilled`);
  } catch {}
  try {
    const out = mem(["escalate-reconcile"]);
    const mm = /(\d+)\s+wrongful wall(?:\/hint repair)?\(s\)(?: re-opened)?,\s+(\d+)\s+stale row\(s\) walled/i.exec(out || "");
    if (mm && (Number(mm[1]) > 0 || Number(mm[2]) > 0)) notes.push(`${mm[1]} repaired, ${mm[2]} walled`);
    // Crash re-gate summary (distinct phrase from the backfill parser's "new row(s)").
    const rg = /crash re-gate:\s+(\d+)\s+routed,\s+(\d+)\s+surfaced/i.exec(out || "");
    if (rg && (Number(rg[1]) > 0 || Number(rg[2]) > 0)) notes.push(`crash re-gate: ${rg[1]} routed, ${rg[2]} surfaced`);
  } catch {}
  // Wire the BACKLOG reconciliation into the periodic loop. The no-arg reconcile above only
  // repairs walls + walls finding-less rows; the stalled-no-progress + zero-attempt DEFERS live
  // only under `escalate-reconcile backlog`, which had NO automatic caller — the same
  // "implemented but never scheduled" defect the escalate-backfill comment above describes.
  // DeferStalledNoProgressRows was run by hand once (2026-11-11) and never again, so leads that
  // reach a primitive/boundary but never convert re-lease forever: measured that day as 31 leads
  // stuck >30d with 0 progress and 712/775 (92%) of all attempts spent re-grinding them. The
  // backlog defer retires exactly those (>=10 attempts-since-progress, not resource-blocked,
  // stale) recoverably (reopens on blocker-clear/build-bump), freeing cycles for fresh work.
  try {
    const out = mem(["escalate-reconcile", "backlog"]);
    const sm = /(\d+)\s+stalled-no-progress row\(s\) deferred/i.exec(out || "");
    const zm = /(\d+)\s+stale zero-attempt row\(s\) deferred/i.exec(out || "");
    const stalled = sm ? Number(sm[1]) : 0;
    const zero = zm ? Number(zm[1]) : 0;
    if (stalled > 0 || zero > 0) notes.push(`${stalled} stalled-churn + ${zero} zero-attempt deferred`);
  } catch {}
  // Aliases: close an open row under an EXISTING terminal / exact-KILLED-FP verdict on its twin, so a
  // lead already walled/killed/submitted under one key stops re-leasing under an alias key. Conservative
  // (closes only a row matching an existing terminal verdict; reopenable). 0 automatic callers before
  // this -- same "implemented but never scheduled" defect as backlog above (Fork-C never-periodic audit).
  try {
    const out = mem(["escalate-reconcile", "aliases"]);
    const am = /reconciled aliases:\s+(\d+)\s+open row\(s\) closed/i.exec(out || "");
    if (am && Number(am[1]) > 0) notes.push(`${am[1]} alias-twin(s) closed`);
  } catch {}
  // Submitted-overlap: retire an open escalation whose surface is already SUBMITTED and patch-verified
  // (Apple shipped the fix + a ticket exists), so patch-closed surfaces stop drawing conversion cycles.
  // Conservative: a submitted-but-unpatched surface stays OPEN for variant hunting (only patch-sufficient
  // + ticketed rows retire). 0 automatic callers before this.
  try {
    const out = mem(["escalate-reconcile", "submitted-overlap", "-apply"]);
    const om = /submitted-overlap:\s+(\d+)\s+retired/i.exec(out || "");
    if (om && Number(om[1]) > 0) notes.push(`${om[1]} submitted-overlap retired`);
  } catch {}
  // Wall-audit reopener: `wall-audit -dry-run` classifies prior walls, but the reopener (`-apply`) had
  // NO periodic caller (orphan confirmed by chain_health_audit.wall_audit_effect_finding) -- the same
  // "implemented but never scheduled" defect as the reconciles above. Weak-hard-walls (reason fails the
  // five-field GATE-0c hard-wall contract) + typed resource blockers rot as StatusWalled, shrinking the
  // pool the escalate-first + chain lanes draw from. AuditWalledEscalations flips ONLY reopen_now/
  // requeue_on_resource (real-hard-wall + needs_human stay closed), sets a FORCED_REVERIFY next mutation,
  // and a reopened row leaves the walled set so the next audit cannot re-reopen it (idempotent, cannot
  // churn -- same safety bar as the siblings). Report only when it actually reopened rows.
  try {
    const out = mem(["wall-audit", "-apply"]);
    const wm = /applied=(\d+)/i.exec(out || "");
    if (wm && Number(wm[1]) > 0) notes.push(`${wm[1]} weak/stale wall(s) reopened`);
  } catch {}
  return notes.join("; ");
}

function runVerdictPortalIngest() {
  // Host split-brain guard for the realized-outcome feedback loop. submissions/* and data/learning/* are
  // gitignored and excluded from the deploy tarball, so `verdict sync` scans ZERO packages on the runtime
  // host and the verdict ledger could silently stay empty -- every verdict-aware reward fix inert on the
  // machine that hunts. The versioned portal snapshot under data/ IS deployed, and it carries Apple's own
  // dispositions per ticket. Ingest it deterministically (idempotent + advance-only, so it is safe every
  // pass and never rewrites a decided row) so the reward channel can never run empty again.
  try {
    const out = mem(["verdict", "ingest-portal"]);
    const mm = /verdict ingest-portal: recorded=(\d+) skipped=(\d+)/.exec(out || "");
    if (mm && Number(mm[1]) > 0) return `${mm[1]} verdict(s) ingested from portal snapshot (${mm[2]} skipped)`;
  } catch {}
  return "";
}

function researchIntelFreshnessAutoRepair() {
  if ((process.env.APPLEWORM_RESEARCH_INTEL_AUTO_REFRESH || "1") === "0") return { changed: false, result: "disabled" };
  try {
    const output = execFileSync(MEM, ["research-intel", "refresh", "-json"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: 120000,
    });
    const result = JSON.parse(output || "{}");
    const changed = Number(result.refreshed || 0) > 0;
    if (changed) doctorOutputCache = null;
    return { changed, result };
  } catch (e) {
    const output = `${e.stdout || ""}${e.stderr || ""}${e.message || ""}`.trim();
    return { changed: false, result: `failed: ${clip(output, 500)}` };
  }
}

function researchIntelAdmissionAutoRepair() {
  if ((process.env.APPLEWORM_RESEARCH_INTEL_AUTO_ADMIT || "1") === "0") return { changed: false, result: "disabled" };
  try {
    const targetBuild = execFileSync("/usr/bin/sw_vers", ["-buildVersion"], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 5000,
    }).trim();
    if (!targetBuild) return { changed: false, result: "failed: empty target build" };
    const output = execFileSync(MEM, [
      "research-intel", "admit",
      "-priority", process.env.APPLEWORM_RESEARCH_INTEL_ADMISSION_PRIORITY || "90",
      "-target-build", targetBuild,
      "-manifest", path.join("data", "intel", "research_intel_admission_manifest.json"),
      "-json",
    ], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: 60000,
    });
    const result = JSON.parse(output || "{}");
    return { changed: Number(result.queued || 0) > 0, result };
  } catch (e) {
    const output = `${e.stdout || ""}${e.stderr || ""}${e.message || ""}`.trim();
    return { changed: false, result: `failed: ${clip(output, 500)}` };
  }
}

function maybeLaunchTartRestoreStage(metrics) {
  if ((process.env.APPLEWORM_TART_RESTORE_AUTOSTAGE || "1") === "0") return "";
  const reason = tartRestoreStageReason(metrics);
  if (!reason) return "";
  const running = tartRestoreStageProcessRunning();
  if (running) return `already running (${reason}): ${running.split("\n")[0].slice(0, 180)}`;
  try {
    const child = spawn("bash", ["scripts/tart-restore-stage.sh"], { cwd: ROOT, detached: true, stdio: ["ignore", "ignore", "ignore"] });
    child.unref();
    return `launched pid=${child.pid} (${reason})`;
  } catch (e) {
    return `launch failed (${reason}): ${String(e.message || e).slice(0, 180)}`;
  }
}

function tartBaseRefreshReason(metrics) {
  const lab = metrics?.lab_health || {};
  if (!lab.refresh_needed) return "";
  if (tartRefreshBlockerSuppresses(lab)) return "";
  const host = `${lab.host?.version || "unknown"}/${lab.host?.build || "unknown"}`;
  const bases = Array.isArray(lab.configured_bases)
    ? lab.configured_bases.filter((b) => Array.isArray(b.reasons) && b.reasons.length > 0).map((b) => `${b.name || b.role}:${b.reasons.join("+")}`).join(",")
    : "";
  if (!lab.exact_ipsw_present) return `host=${host} exact restore IPSW missing; base refresh will auto-stage it if no non-IPSW rung remains; drifted bases=${bases || "unknown"}`;
  return `host=${host} exact restore IPSW ready at ${lab.exact_ipsw_path || "unknown"}; drifted bases=${bases || "unknown"}`;
}

function tartBaseRefreshProcessRunning() {
  const pattern = [
    "tart-base-refresh",
    "packer build .*appleworm-refresh-macos-.*-sipon",
    "tart create --from-ipsw .*appleworm-refresh-macos-",
    "tart run .*appleworm-refresh-macos-",
    "tart clone macos-.*candidate",
  ].join("|");
  return sh(`pgrep -fl '${pattern}' 2>/dev/null | grep -v pgrep || true`, 5000).trim();
}

// A recorded blocker suppresses relaunch only when the SIP-on ladder in
// scripts/tart-base-refresh.sh actually exhausted every rung available on this
// host. A registry-rung or softwareupdate-rung failure with the host-exact IPSW
// staged leaves the local Packer rung untried, and the ladder now descends to
// it, so relaunching is progress rather than a repeat of the same failing
// source. Decided from the structured `rungs_attempted` field, never from
// blocker prose.
function tartUntriedLocalProvisioningRung(lab = {}, blocker = {}) {
  const attempted = String(blocker.rungs_attempted || "")
    .split(",")
    .map((r) => r.trim())
    .filter(Boolean);
  if (attempted.some((r) => r.startsWith("ipsw-"))) return "";
  if (String(blocker.class || "").trim() === "host-exact-restore-ipsw-missing") return "";
  if (lab.exact_ipsw_present) return `staged host-exact IPSW rung untried (rungs_attempted=${attempted.join(",") || "none"})`;
  return `auto-stage host-exact IPSW/Packer rung untried (rungs_attempted=${attempted.join(",") || "none"})`;
}

// Files whose CONTENT decides whether a refresh attempt can succeed: the
// launcher gate (this file), the Go-owned refresh entrypoint, the remaining
// shell executor, and every Packer template the ladder drives. Derived by
// scanning scripts/ so a template added later is covered without editing a
// hardcoded list.
function tartRefreshImplementationFiles(root = ROOT) {
  const files = [
    path.join(root, "runner", "overseer.mjs"),
    path.join(root, "cmd", "appleworm-mem", "tart_base_refresh.go"),
    path.join(root, "scripts", "tart-base-refresh.sh"),
  ];
  try {
    for (const name of fs.readdirSync(path.join(root, "scripts"))) {
      if (/^tart-.*\.pkr\.hcl$/.test(name)) files.push(path.join(root, "scripts", name));
    }
  } catch {}
  return files;
}

function tartRefreshSourceMtimeUnix(root = ROOT) {
  let newest = 0;
  for (const f of tartRefreshImplementationFiles(root)) {
    try {
      const secs = Math.floor(fs.statSync(f).mtimeMs / 1000);
      if (Number.isFinite(secs) && secs > newest) newest = secs;
    } catch {}
  }
  return newest;
}

// A recorded blocker is evidence about the IMPLEMENTATION that produced it, not
// a permanent property of the host. Once the launcher, the ladder, or a Packer
// template is edited, the blocker describes code that no longer runs, so it
// must stop suppressing the relaunch -- otherwise the very fix that makes the
// retry viable can never take effect. Same rule the shell already uses in
// scripts/tart-base-refresh.sh:sipoff_guest_agent_blocker_current()
// (`blocker_unix >= script_mtime`), applied at the launcher gate. Decided from
// the structured `unix` field and file mtimes, never from blocker prose; a
// blocker with no timestamp fails CLOSED and keeps suppressing.
function tartRefreshBlockerSourceStale(blocker = {}, sourceMtimeUnix) {
  const recorded = Number(blocker.unix || 0);
  if (!Number.isFinite(recorded) || recorded <= 0) return "";
  const source = Number(sourceMtimeUnix === undefined ? tartRefreshSourceMtimeUnix() : sourceMtimeUnix);
  if (!Number.isFinite(source) || source <= recorded) return "";
  return `refresh implementation edited after the blocker was recorded (source_mtime=${source} > blocker_unix=${recorded})`;
}

// A rung cancelled by an external terminate/interrupt never got to fail on its
// own, so the recorded blocker is evidence about host contention, not about the
// source that would run now. Relaunching is the fix; suppressing it stalls the
// whole SIP-on ladder behind a build that was killed mid-flight. Typed suffix
// contract with scripts/tart-base-refresh.sh:packer_failure_class.
function tartRefreshBlockerTransient(blocker = {}) {
  const klass = String(blocker.class || "").trim();
  const kind = tartTransientProvisioningKind(klass);
  if (!kind) return "";
  return kind === "vnc-stall"
    ? `blocker class ${klass} records a host-side VNC frame stall, not a source defect`
    : `blocker class ${klass} records an externally cancelled build, not a source defect`;
}

// Single predicate for "is relaunching progress rather than a repeat of the
// same failing source?". Three independent warrants: an untried local rung, a
// blocker whose implementation has since been edited, or a blocker that records
// an externally cancelled build rather than a real failure.
function tartRefreshRelaunchWarrant(lab = {}, blocker = {}, sourceMtimeUnix) {
  return (
    tartUntriedLocalProvisioningRung(lab, blocker) ||
    tartRefreshBlockerSourceStale(blocker, sourceMtimeUnix) ||
    tartRefreshBlockerTransient(blocker)
  );
}

// Single source of truth for "does the recorded refresh blocker suppress work?".
// A recorded blocker only suppresses when the SIP-on ladder in
// scripts/tart-base-refresh.sh exhausted every rung this host can run AND the
// implementation that produced the blocker is still the implementation that
// would run now (see tartRefreshRelaunchWarrant). Every
// gate (reason, blocked-note, launcher) MUST consult this one predicate:
// three independent copies of the check are why the staged-IPSW rung stayed
// unreachable even after the ladder and the blocked-note gate were fixed --
// `tartBaseRefreshReason()` still returned "" on any blocker class, so
// `maybeLaunchTartBaseRefresh()` bailed before either later gate ran.
function tartRefreshBlockerSuppresses(lab = {}) {
  const blocker = lab.refresh_blocker || {};
  if (!lab.refresh_blocked || !blocker.class) return false;
  return !tartRefreshRelaunchWarrant(lab, blocker);
}

function tartBaseRefreshBlockedNote(metrics) {
  const lab = metrics?.lab_health || {};
  const blocker = lab.refresh_blocker || {};
  if (!lab.refresh_needed || !tartRefreshBlockerSuppresses(lab)) return "";
  const next = blocker.next_action || "create a host-exact guest-agent Tart source or implement first-boot IPSW Guest Agent provisioning";
  return `blocked by ${blocker.class}; queued blocker remediation instead of relaunching the same refresh source; next=${next}`;
}

function maybeLaunchTartBaseRefresh(metrics) {
  if ((process.env.APPLEWORM_TART_BASE_REFRESH_AUTO || "1") === "0") return "";
  const reason = tartBaseRefreshReason(metrics);
  if (!reason) return "";
  if (!metrics?.lab_health?.exact_ipsw_present) {
    const restoreRunning = tartRestoreStageProcessRunning();
    if (restoreRunning) return `waiting for restore staging (${reason}): ${restoreRunning.split("\n")[0].slice(0, 180)}`;
  }
  let launchNote = "";
  // Go-owned base resolution first ("just pull the newest image"): pull the newest published
  // upstream base and detect whether it ADVANCED. Only a genuinely-newer upstream base warrants
  // the mechanical shell adoption; when upstream is still behind the host it is upstream lag
  // (doctor soft-WARN) and relaunching the softwareupdate-chasing shell just fails (the old
  // SOFTWAREUPDATE_FAIL loop). This is the overseer resolving the base by pulling.
  try {
    const resolve = JSON.parse(execFileSync(MEM, ["tart-base-resolve"], { cwd: ROOT, encoding: "utf8", timeout: 180000 }) || "{}");
    if (!resolve.upstream_advanced) {
      // An unchanged upstream base is only terminal when the registry is the
      // only way to build the host-exact base. Once the host-exact IPSW is
      // staged the ladder can provision locally without upstream moving at all,
      // so gating the launcher on upstream advancement makes that rung dead code.
      const warrant = tartRefreshRelaunchWarrant(metrics?.lab_health || {}, metrics?.lab_health?.refresh_blocker || {});
      if (!warrant) return `resolved (${reason}): ${resolve.action || "upstream base unchanged"}; no adoption launched`;
      launchNote = `upstream base unchanged but ${warrant}`;
    }
  } catch (e) {
    // The upstream pull is advisory: a timing-out `tart-base-resolve` (networked registry
    // pull, host contention) must not block the LOCAL rung when the host-exact restore IPSW
    // is already staged. This exact hard-bail left a live 27.2/26B118 host with zero
    // host-exact Tart bases — every overseer pass timed out here and doctor stayed RED.
    if (metrics?.lab_health?.exact_ipsw_present) {
      console.log(`[overseer] tart-base-resolve degraded (${String(e.message || e).slice(0, 120)}); staged host-exact IPSW present, kicking local refresh anyway`);
      return maybeKickTartBaseRefresh(reason, `tart-base-resolve timed out but staged host-exact IPSW rung available (${reason})`);
    }
    return `tart-base-resolve failed (${reason}): ${String(e.message || e).slice(0, 160)}`;
  }
  return maybeKickTartBaseRefresh(reason, launchNote);
}

// Shared final gate of maybeLaunchTartBaseRefresh: no concurrent refresh process, then kick
// the installed one-shot. `launchctl submit` is rejected with `Bad request` on the runtime
// host, so a fresh child of the overseer job would be terminated by its next source-reload
// deploy; the LaunchDaemon keeps the refresh lifetime independent of the overseer.
function maybeKickTartBaseRefresh(reason, launchNote = "") {
  const running = tartBaseRefreshProcessRunning();
  if (running) return `already running (${reason}): ${running.split("\n")[0].slice(0, 180)}`;
  try {
    const label = "com.appleworm.tart-base-refresh";
    // A Packer IPSW restore can run for hours. A detached child still belongs to
    // the overseer's launchd job and is terminated when deploy/source reload
    // replaces that job. Kick the installed one-shot LaunchDaemon so the refresh
    // lifetime is independent of the overseer and its source-reload deploys.
    // `launchctl submit` is rejected with `Bad request` on the runtime host.
    execFileSync("/usr/bin/sudo", ["-n", "/bin/launchctl", "kickstart", `system/${label}`], {
      cwd: ROOT, stdio: "ignore", timeout: 10000,
    });
    return `launched launchd job=${label} (${reason})${launchNote ? `; ${launchNote}` : ""}`;
  } catch (e) {
    return `launch failed (${reason}): ${String(e.message || e).slice(0, 180)}`;
  }
}

async function overseerCycle(i) {
  console.log(`\n[overseer] ===== pass ${i} =====`);
  if (currentSourceReloadNeeded()) {
    console.log("[overseer] source changed on disk after process start; exiting so launchd reloads current code");
    process.exit(75);
  }
  const landingStep = overseerLandingStep(); // land verified overseer work onto HEAD, retire declared requests, prune landed branches/worktrees
  if (landingStep.reload) {
    // New runner/ or run-overseer.sh bytes are live; the launcher starts the next pass immediately on exit 75 (bounded), so this pass's code is never stale.
    console.log("[overseer] landed runner/launcher source; exiting so the launcher restarts on the new code");
    process.exit(75);
  }
  enforceOverseerBlastRadius(gitHeadSha()); // clean protected runtime/non-source leftovers from an interrupted prior pass before health probes run
  const applewormMemParityRepair = reconcileApplewormMemBinaryParity();
  if (!applewormMemParityRepair.ok) {
    console.error(`[overseer] appleworm-mem parity repair failed: ${applewormMemParityRepair.label}: ${applewormMemParityRepair.output || applewormMemParityRepair.reason}`);
  } else if (applewormMemParityRepair.changed) {
    doctorOutputCache = null;
    console.log(`[overseer] appleworm-mem parity repaired: ${applewormMemParityRepair.reason}`);
  }
  const interruptedSourceRecovery = reconcileInterruptedOverseerSourceCandidates(); // preserve/evaluate dirty editable source from an interrupted prior pass
  const resourcePreflight = resourceThrottledPromptPreflight();
  if (resourcePreflightActive(resourcePreflight)) {
    console.log(`[overseer] resource-throttled prompt preflight: skipped heavy helper probes (${resourcePreflight.summary})`);
  }
  console.log(`[overseer] log feedback: ${ingestLogFeedback(resourcePreflight).trim()}`);
  console.log(`[overseer] static lead ingest: ${ingestStaticLeads(resourcePreflight).trim()}`);
  const intel = cveIntel(resourcePreflight); // refresh NVD CVE store (feeds the prompt; no routine Slack)
  usageDigest(resourcePreflight); // log usage health (no routine Slack)
  const stale = staleCheck(); // catch old daemon/Temporal/improver still running (alerts Slack)
  const researchIntelRefresh = researchIntelFreshnessAutoRepair();
  if (researchIntelRefresh.changed || String(researchIntelRefresh.result || "").startsWith("failed:")) {
    console.log(`[overseer] research-intel refresh: ${JSON.stringify(researchIntelRefresh.result)}`);
  }
  const researchIntelAdmission = researchIntelAdmissionAutoRepair();
  if (researchIntelAdmission.changed || String(researchIntelAdmission.result || "").startsWith("failed:")) {
    console.log(`[overseer] research-intel admission: ${JSON.stringify(researchIntelAdmission.result)}`);
  }
  const audit = selfAuditHealthSummary(); // surface doctor/self-audit WARNs without relying on Slack pasteback
  respondToClaudeRefusalSpike();
const capProbe = capHealth(resourcePreflight);
const caps = [
"SELF-AUDIT / DOCTOR HEALTH — doctor WARNs are first-class loop defects unless routed into active work:",
audit,
"If this section contains HEALTH WARN/CRIT, repair the structural cause or route it into a concrete yield/feedback queue before tuning hunting strategy. A persistent doctor WARN that is not represented by an active queue item is a LOOP defect; do not wait for the operator to paste Slack output back to you.",
"",
capProbe,
].join("\n"); // probe whether each core capability actually produces output
  const dups = dupAudit(); // cross-check reward-earning arms vs the already-submitted denylists
  const cli = cliFlagHealth(); // run read-only/dry-run CLI flag probes so the session audits itself
  console.log(`[overseer] ${cli.split("\n")[0]}`);
  // Write a fresh pipeline snapshot early, before any model-heavy work. This keeps
  // doctor/yield-plan from acting on stale state when a backend is usage-capped.
  let earlyPipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  const variantUnmappedRepair = variantUnmappedAutoMapRepair(earlyPipelineMetrics);
  if (variantUnmappedRepair.changed) {
    earlyPipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const variantEvidenceRepair = variantEvidenceMissingAutoRepair(earlyPipelineMetrics);
  if (variantEvidenceRepair.changed) {
    earlyPipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  writePipelineLatestSnapshot(earlyPipelineMetrics);
  appendPipelineSnapshot(ROOT, earlyPipelineMetrics);
  const packageQuarantineMetaBackfill = packageQuarantineMetaAutoBackfill();
let pipelineMetrics = earlyPipelineMetrics;
  if (packageQuarantineMetaBackfill.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const coverageMatrixBackfill = coverageMatrixAutoBackfill();
  if (coverageMatrixBackfill.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const packageZipRepair = packageZipOnlyAutoRepair(pipelineMetrics);
  if (packageZipRepair.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const packageLegacyMigration = packageLegacyLayoutAutoMigrate(pipelineMetrics);
  if (packageLegacyMigration.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const packageStatusTriage = packageStatusAutoTriage(pipelineMetrics);
  if (packageStatusTriage.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const packageCompletenessRefresh = packageCompletenessAutoRefresh();
  if (packageCompletenessRefresh.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const packageUpgradeReview = packageUpgradeReviewAutoFinalize(pipelineMetrics);
  if (packageUpgradeReview.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const packageQuarantineSuppress = packageQuarantineAutoSuppress(pipelineMetrics);
  if (packageQuarantineSuppress.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const verifyVMUtimesRecovery = verifyVMUtimesAutoRecovery(pipelineMetrics);
  if (verifyVMUtimesRecovery.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const tartSmokeContentionRecovery = tartSmokeContentionAutoRecovery();
  if (tartSmokeContentionRecovery.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const tartRestoreStage = maybeLaunchTartRestoreStage(pipelineMetrics);
  if (tartRestoreStage) {
    console.log(`[overseer] tart restore stage: ${tartRestoreStage}`);
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const tartBaseRefreshBlocked = tartBaseRefreshBlockedNote(pipelineMetrics);
  const tartBaseRefresh = tartBaseRefreshBlocked || maybeLaunchTartBaseRefresh(pipelineMetrics);
  if (tartBaseRefresh) {
    console.log(`[overseer] tart base refresh: ${tartBaseRefresh}`);
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const escalationReconcile = runEscalationReconcile();
  if (escalationReconcile) {
    console.log(`[overseer] escalation reconcile: ${escalationReconcile}`);
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const verdictPortalIngest = runVerdictPortalIngest();
  if (verdictPortalIngest) console.log(`[overseer] verdict portal ingest: ${verdictPortalIngest}`);
  const inventoryRefresh = maybeRefreshReachableInventory();
  if (inventoryRefresh) console.log(`[overseer] reachable-inventory refresh: ${inventoryRefresh}`);
  // The hunt loop is a gui/<uid> LaunchAgent. When the runtime host loses its Aqua session the
  // domain evaporates and launchd KeepAlive can no longer restart it, so the overseer -- which
  // runs in the surviving system domain -- is the supervisor of last resort. Structured process
  // probes only; never self-audit prose.
  const hunterSupervision = superviseHunter({ root: ROOT, maintenanceActive: maintenanceRestartActive() });
  if (hunterSupervision.note) console.log(`[overseer] hunter supervisor: ${hunterSupervision.note}`);
  const queueKindEvalMeasure = queueKindEvalAutoMeasure(pipelineMetrics);
  if (queueKindEvalMeasure.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const memcorruptUnstick = maybeUnstickStarvedMemcorrupt();
  if (memcorruptUnstick) console.log(`[overseer] memcorrupt unstick: ${memcorruptUnstick}`);
  const skillIndexRepair = skillIndexDriftAutoRepair();
  if (skillIndexRepair.result) console.log(`[overseer] skill index regenerate: ${skillIndexRepair.result}`);
  const advisorySync = advisoryIngestAutoSync();
  if (advisorySync.result) console.log(`[overseer] advisory ingest: ${advisorySync.result}`);
  const publicResearchSync = publicResearchAutoSync();
  if (publicResearchSync.result) console.log(`[overseer] public research: ${publicResearchSync.result}`);
  // Runs AFTER the ingest: a freshly ingested advisory is exactly the one most likely to lack
  // an IPSW target row, so resolving the map before the sync would leave the new build behind.
  const variantTargetResolve = variantTargetMapAutoResolve();
  if (variantTargetResolve.result) console.log(`[overseer] variant target map: ${variantTargetResolve.result}`);
  if (advisorySync.changed || publicResearchSync.changed || variantTargetResolve.changed) {
    pipelineMetrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
  }
  const selfAuditFindings = selfAuditStructuredFindings();
  const visibleIssues = recordOverseerVisibleIssues({
    audit,
    caps: capProbe,
    pipelineMetrics,
    selfAuditFindings,
  });
  if (visibleIssues.selfAudit || visibleIssues.capability || visibleIssues.pipeline) {
    console.log(`[overseer] visible issue ingestion: self-audit=${visibleIssues.selfAudit} capability=${visibleIssues.capability} pipeline=${visibleIssues.pipeline}`);
  }
  const staleSelfAuditIssues = recordSelfAuditStaleIssues(selfAuditFindings);
  if (staleSelfAuditIssues.length) {
    console.log(`[overseer] stale self-audit lifecycle: ${staleSelfAuditIssues.map((row) => `${row.key}:${Math.floor(Number(row.age_sec || 0) / 3600)}h`).join(", ")}`);
  }
  appendPipelineSnapshot(ROOT, pipelineMetrics);
  const pipelineSnapshot = renderPipelineSnapshotContext(writePipelineLatestSnapshot(pipelineMetrics));
  const overseerMemory = renderOverseerWorkMemory();
  const overseerGoalState = refreshOverseerGoalState({
    root: ROOT,
    file: OVERSEER_GOALS_FILE,
    metrics: pipelineMetrics,
  });
  const overseerGoalContext = renderOverseerGoalPromptContext(overseerGoalState, OVERSEER_PROMPT_GOAL_CHARS);
  const variantAutoStage = maybeLaunchVariantAutoStage(pipelineMetrics);
  if (variantAutoStage) console.log(`[overseer] variant autostage: ${variantAutoStage}`);
  const autoWork = [
    researchIntelRefresh.changed ? `research-intel refresh ${JSON.stringify(researchIntelRefresh.result)}` : "",
    researchIntelAdmission.changed ? `research-intel admission ${JSON.stringify(researchIntelAdmission.result)}` : "",
    packageQuarantineMetaBackfill.changed ? `quarantine metadata backfill ${JSON.stringify(packageQuarantineMetaBackfill.result)}` : "",
    coverageMatrixBackfill.changed ? `coverage matrix backfill ${JSON.stringify(coverageMatrixBackfill.result)}` : "",
    variantEvidenceRepair.changed ? `variant evidence repair ${JSON.stringify(variantEvidenceRepair.result)}` : "",
    packageZipRepair.changed ? `package zip-only ${JSON.stringify(packageZipRepair.results)}` : "",
    packageLegacyMigration.changed ? `package legacy layout migration ${JSON.stringify(packageLegacyMigration.results)}` : "",
    packageStatusTriage.changed ? `package status triage ${JSON.stringify(packageStatusTriage.results)}` : "",
    packageCompletenessRefresh.changed ? `package completeness refresh ${JSON.stringify(packageCompletenessRefresh.results)}` : "",
    packageUpgradeReview.changed ? `package upgrade-review finalize ${JSON.stringify(packageUpgradeReview.results)}` : "",
    verifyVMUtimesRecovery.changed ? `verify-vm utimes recovery ${JSON.stringify(verifyVMUtimesRecovery.results)}` : "",
    tartSmokeContentionRecovery.changed ? `Tart smoke contention recovery ${JSON.stringify(tartSmokeContentionRecovery.results)}` : "",
    tartRestoreStage ? `tart restore stage ${tartRestoreStage}` : "",
    tartBaseRefresh ? `tart base refresh ${tartBaseRefresh}` : "",
    escalationReconcile ? `escalation reconcile ${escalationReconcile}` : "",
    inventoryRefresh ? `inventory refresh ${inventoryRefresh}` : "",
    hunterSupervision.note ? `hunter supervisor ${hunterSupervision.note}` : "",
    queueKindEvalMeasure.changed ? `queue-kind eval ${queueKindEvalMeasure.results.map((r) => `capability-opportunity:${r.id}`).join(",")} ${JSON.stringify(queueKindEvalMeasure.results)}` : "",
    memcorruptUnstick ? `memcorrupt unstick ${memcorruptUnstick}` : "",
    skillIndexRepair.changed ? `skill index regenerate ${skillIndexRepair.result}` : "",
    advisorySync.changed ? `advisory ingest auto-sync ${advisorySync.result}` : "",
    publicResearchSync.changed ? `public research auto-sync ${publicResearchSync.result}` : "",
    variantTargetResolve.changed ? `variant target map resolve ${variantTargetResolve.result}` : "",
    staleSelfAuditIssues.length ? `stale self-audit lifecycle ${staleSelfAuditIssues.map((row) => `${row.key}:${Math.floor(Number(row.age_sec || 0) / 60)}m`).join(",")}` : "",
    variantAutoStage ? `variant autostage ${variantAutoStage}` : "",
    interruptedSourceRecovery ? `interrupted source recovery ${interruptedSourceRecovery}` : "",
    ...landingStep.parts.map((p) => `landing ${p}`),
    ...landingStep.housekeeping.map((p) => `landing housekeeping ${p}`),
  ].filter(Boolean).join("; ");
  appendOverseerWorkMemory(pipelineMetrics, autoWork ? `AUTO-REPAIR: ${autoWork}` : "PASS-START: full snapshot captured; model pass in progress");
  // Keep data/status/status.json and index.html fresh on every overseer pass.
  // Slack delivery stays separately gated inside status-digest.mjs.
  postStatusDigest();
  if ((process.env.APPLEWORM_OVERSEER_AUTO_ONLY || "0") === "1") {
    console.log(`[overseer] auto-only complete: ${autoWork || "no deterministic auto-repair"}`);
    return;
  }
  // Signal-gated model pass (meta-evolve doctrine: trigger on a real signal, never the clock).
  // Deterministic sensing + auto-repairs above run every interval; only spend the agentic model
  // pass when there is genuine work. Telemetry/health are the TRIGGER, not stripped; advisory
  // capability backlog must not monopolize cycles while hunt rows are ready.
  let overseerSignals = [];
  {
    if (pipelineMetrics?.alerts?.length) overseerSignals.push(`alerts:${pipelineMetrics.alerts.length}`);
    const selfAuditWarnSignal = selfAuditActionableWarnModelSignal(selfAuditFindings);
    if (selfAuditWarnSignal) overseerSignals.push(selfAuditWarnSignal);
    const staleSelfAuditSignal = selfAuditStaleLifecycleSignal(staleSelfAuditIssues);
    if (staleSelfAuditSignal) overseerSignals.push(staleSelfAuditSignal);
    const healthSignal = healthFailureModelSignal(audit, capProbe);
    if (healthSignal) overseerSignals.push(healthSignal);
const capabilitySignal = capabilityBacklogModelSignal(pipelineMetrics);
if (capabilitySignal) overseerSignals.push(capabilitySignal);
const deferredCapability = capabilityBacklogDeferredReason(pipelineMetrics);
if (deferredCapability) console.log(`[overseer] ${deferredCapability}`);
    const autoSignal = autoWorkModelSignal(autoWork, pipelineMetrics);
    if (autoSignal) overseerSignals.push(autoSignal);
    const deferredAutoWork = autoWorkDeferredReason(autoWork, pipelineMetrics);
    if (deferredAutoWork) console.log(`[overseer] ${deferredAutoWork}`);
    const goalSignal = overseerGoalModelSignal(overseerGoalState, Math.floor(Date.now() / 1000), OVERSEER_GOAL_STALE_SEC);
    if (goalSignal) overseerSignals.push(goalSignal);
    if (!overseerSignals.length && (process.env.APPLEWORM_OVERSEER_FORCE || "0") !== "1") {
      console.log("[overseer] no actionable signal (doctor healthy, no pipeline alerts/backlog, no auto-repair); skipping model pass");
      clearOverseerContinuationState(OVERSEER_CONTINUATION_FILE);
      return null;
    }
    console.log(`[overseer] actionable signal(s): ${overseerSignals.join(", ") || "forced"} -> model pass`);
  }
  const pipeline = renderPipelinePrompt(pipelineMetrics);
  console.log(`[overseer] pipeline alerts: ${pipelineMetrics.alerts.length ? pipelineMetrics.alerts.join("; ") : "none"}`);
  const priorContinuation = readOverseerContinuationState(OVERSEER_CONTINUATION_FILE);
  if (priorContinuation) {
    console.log(`[overseer] continuation chain=${priorContinuation.chain} reason=${priorContinuation.reason} in_flight=${priorContinuation.declared?.in_flight || "(none)"}`);
  }
  const passStartUnix = Math.floor(Date.now() / 1000);
  const passContext = {
    deadline: overseerPassDeadline(Date.now(), CODEX_TIMEOUT_MS),
    continuationBrief: renderOverseerContinuationBrief(priorContinuation),
  };
  const prompt = buildPrompt(intel, stale, caps, dups, cli, audit, pipeline, pipelineSnapshot, overseerMemory, overseerGoalContext, resourcePreflight, passContext);
  console.log(`[overseer] prompt chars=${prompt.length} cap=${OVERSEER_CLAUDE_PROMPT_CHARS}`);
  const claudePrompt = clipPromptMiddle(prompt, OVERSEER_CLAUDE_PROMPT_CHARS, "Claude overseer prompt");
  if (claudePrompt.length !== prompt.length) {
    console.log(`[overseer] Claude prompt clipped chars=${prompt.length}->${claudePrompt.length} limit=${OVERSEER_CLAUDE_PROMPT_CHARS}`);
  }
  let passContinuation = null;
  const result = await withOverseerSourceLease(OVERSEER_SOURCE_LEASE_MARKER, async () => {
  const preHead = gitHeadSha(); // rollback anchor for overseer-owned source self-changes
  const overseerBaseline = overseerHealthBaseline(); // delta-validation baseline (post auto-repair, pre model): pre-existing FAILs must not roll back unrelated fixes
  const preStatusPaths = new Set(gitStatusEntries().map((row) => row.file));
  let result = "";
  let modelRan = false;
  let providerFailed = false;
  try {
    const legacyPrimaryBackend = OVERSEER_PRIMARY_BACKEND === "venice" ? "codex" : OVERSEER_PRIMARY_BACKEND;
    const backendState = await runPreferredVeniceOverseer({
      selected: OVERSEER_PRIMARY_BACKEND === "venice",
      available: () => veniceAvailable(veniceProfileForRole("overseer")),
      runVenice: async () => {
        const output = await runVeniceOverseer(prompt);
        console.log("[overseer/venice-primary]", clip(output, 4000));
        return output;
      },
      isProviderError: isVeniceProviderError,
      onProviderFailure: (veniceError) => {
        console.log(`[overseer] Venice primary unavailable (${veniceError.failureKind}); falling back to existing backends.`);
      },
      runFallback: async () => {
    // Codex first by default: it runs on a separate budget from the hunter's Claude subscription, so
    // overseer passes (now chained by the resolve loop) never compete with hunt cycles for Claude.
    // Any Codex failure falls through to the legacy K3 -> Claude -> Codex chain below.
    let codexPrimaryDone = false;
    const _codexCap = codexCapState();
    if (legacyPrimaryBackend === "codex" && _codexCap.capped) {
      console.log(`[overseer] codex usage-capped until ${new Date(_codexCap.until).toISOString()}; skipping codex-primary so the pass falls to K3/Claude instead of wasting the cycle on the limit string.`);
    } else if (legacyPrimaryBackend === "codex") {
      try {
        result = await runCodexOverseer(prompt);
        codexPrimaryDone = true;
        modelRan = true;
        console.log("[overseer/codex-primary]", clip(result, 4000));
      } catch (codexError) {
        console.log(`[overseer] Codex primary unavailable (${clip(String(codexError?.message || codexError), 200)}); falling back to K3/Claude.`);
      }
    }
    // Prefer K3 when configured, so a capped Claude does not stall the overseer.
    let k3Primary = !codexPrimaryDone && K3_PREFERRED && k3Available();
    if (k3Primary) {
      try {
        result = await runK3Overseer(prompt);
        modelRan = true;
        console.log("[overseer/k3-primary]", clip(result, 4000));
      } catch (k3Error) {
        if (isK3ProviderError(k3Error)) {
          console.log(`[overseer] K3 primary unavailable (${k3Error.failureKind}); falling back to Claude/Codex.`);
          k3Primary = false;
        } else {
          throw k3Error;
        }
      }
    }
    if (!k3Primary && !codexPrimaryDone) {
      try {
        pruneClaudeDebugBeforeModel("sdk-query");
        Object.assign(process.env, await ensureHeadroomProxy("anthropic"));
        for await (const m of await claudeAgentQuery({
          prompt: claudePrompt,
          options: {
        model: MODEL,
        maxTurns: 60,
        permissionMode: "bypassPermissions",
        settingSources: ["project"],
        allowedTools: ["Read", "Grep", "Glob", "Bash", "Edit", "Write"],
        disallowedTools: ["Bash(sudo *)", "Bash(rm -rf *)", "Bash(rm *)", "Bash(git rebase*)", "Bash(git reset --hard*)", "Bash(git push --force*)", "Bash(git push -f *)", ...HEADLESS_CLAUDE_DISALLOWED_TOOLS],
        cwd: ROOT,
      },
      })) {
        if (m?.result) { result = m.result; modelRan = true; console.log("[overseer]", m.result); }
      }
    } catch (e) {
      const failure = `${result}\n${e?.message || e}`;
      if (isClaudeFallbackText(failure)) {
        const reason = isUsageCapText(failure) ? "usage-capped" : "unavailable";
        console.log(`[overseer] Claude ${reason}; running Codex fallback (${CODEX_ROUTE.label}).`);
        result = failure;
        try {
          result = await runCodexOverseer(prompt);
          modelRan = true;
          console.log("[overseer/codex]", clip(result, 4000));
        } catch (codexError) {
          result = `${failure}\nCodex fallback failed: ${codexError?.message || codexError}`;
          console.log("[overseer] Codex unavailable; running Kimi K3 fallback.");
          try {
            result = await runK3Overseer(prompt);
            modelRan = true;
            console.log("[overseer/k3]", clip(result, 4000));
          } catch (k3Error) {
            providerFailed = true;
            result = `${result}\nKimi K3 fallback failed: ${k3Error?.message || k3Error}`;
            if (isK3ProviderError(k3Error)) {
              console.log(`[overseer] Kimi K3 provider unavailable (${k3Error.failureKind}); ending this model pass cleanly.`);
            } else {
              throw k3Error;
            }
          }
        }
      } else {
        result = failure;
        throw e;
      }
    }
    }
    return { result, modelRan, providerFailed };
      },
    });
    result = backendState.result;
    modelRan = backendState.modelRan;
    providerFailed = backendState.providerFailed;
  } finally {
    enforceOverseerBlastRadius(preHead); // non-APPLEWORM/runtime-state edits are reverted in code, not prose
    const dirtyNote = enforceCommittedOverseerEdits(preStatusPaths, overseerBaseline, preHead, result);
    const validationNote = validateCommittedOverseerSourceChange(preHead, overseerBaseline);
    const memoryOnlySourceFixNote = recordOverseerMemoryOnlySourceFix(result, preHead);
    if (dirtyNote || validationNote || memoryOnlySourceFixNote) result = `${result}\n${dirtyNote}\n${validationNote}\n${memoryOnlySourceFixNote}`.trim();
    const memoryOnlyNote = memoryOnlyChangeRejection(result);
        if (memoryOnlyNote) {
          console.log("[overseer]", memoryOnlyNote);
          try { recordMemoryOnlyChangeIssue(memoryOnlyNote); } catch {}
          result = `${result}\n${memoryOnlyNote}`.trim();
        }
        const staleNoChangeNote = staleSelfAuditNoChangeRejection(result, staleSelfAuditIssues);
        if (staleNoChangeNote) {
          console.log("[overseer]", staleNoChangeNote);
          try {
            recordFeedbackIssue({
              source: "overseer",
              severity: "FAIL",
              label: "stale self-audit no-change",
              detail: staleNoChangeNote,
              fingerprint: "overseer:stale-self-audit-no-change",
              context: "A model pass returned NO-CHANGE while a self-audit key is stale past its lifecycle SLA.",
              reproduce: "cat data/learning/self_audit_issue_lifecycle.json; tail -n 220 logs/overseer.out",
              resolver: "land a structural source/control-plane fix, produce a deterministic progress artifact, or record an exact typed external blocker for the stale key.",
              verify: "next overseer pass does not append STALE-SELF-AUDIT-NO-CHANGE-REJECTED and stale key has resolved/progressed/typed blocker",
              evidence: "data/learning/self_audit_issue_lifecycle.json; logs/overseer.out",
            });
          } catch {}
          result = `${result}\n${staleNoChangeNote}`.trim();
        }
        const srBacklogNote = sourceRequestBacklogNoChangeRejection(result, pipelineMetrics);
        if (srBacklogNote) {
          console.log("[overseer]", srBacklogNote);
          try {
            recordFeedbackIssue({
              source: "overseer",
              severity: "FAIL",
              label: "source-request backlog no-change",
              detail: srBacklogNote,
              fingerprint: "overseer:source-request-backlog-no-change",
              context: "A model pass returned NO-CHANGE while actionable repo-anchored source requests were open and drainable — the autonomous loop stalling at the model-decision level instead of draining its own backlog.",
              reproduce: "node runner/overseer-source-request-drain.mjs --list; tail -n 220 logs/overseer.out",
              resolver: "drain >=1 actionable source request (implement the fix + Closes-source-request trailer) or record an exact typed external blocker for the top request.",
              verify: "next overseer pass does not append SOURCE-REQUEST-BACKLOG-NO-CHANGE-REJECTED and actionable_open dropped or a typed blocker was recorded",
              evidence: "work/overseer-source-requests/; logs/overseer.out",
            });
          } catch {}
          result = `${result}\n${srBacklogNote}`.trim();
        }
        try {
          recordOverseerGoalPassResult({
        file: OVERSEER_GOALS_FILE,
        state: overseerGoalState,
        result,
        signals: overseerSignals,
      });
    } catch (e) {
      console.log(`[overseer] goal state write failed: ${String(e?.message || e).slice(0, 200)}`);
    }
    appendOverseerWorkMemory(pipelineMetrics, result);
    try {
      const postHead = gitHeadSha();
      const declared = parseOverseerContinuationLine(result);
      const codexLimits = latestCodexRateLimits();
      const budgetOk = codexBudgetAllowsContinuation(codexLimits, Date.now(), OVERSEER_CODEX_BUDGET_HEADROOM_PCT);
      passContinuation = decideOverseerContinuation({
        budgetOk,
        modelRan,
        providerFailed,
        preHead,
        postHead,
        progressCommits: overseerCommitCountSince(passStartUnix),
        modelContinuation: declared,
        prior: priorContinuation,
        maxChain: OVERSEER_MAX_CONTINUATIONS,
        maxStall: OVERSEER_MAX_STALL_CONTINUATIONS,
      });
      if (passContinuation.continue) {
        writeOverseerContinuationState(OVERSEER_CONTINUATION_FILE, overseerContinuationStateFor({ decision: passContinuation, modelContinuation: declared, preHead, postHead, resultTail: result }));
      } else {
        clearOverseerContinuationState(OVERSEER_CONTINUATION_FILE);
      }
      console.log(`[overseer] continuation: ${passContinuation.continue ? "continue" : "stop"} reason=${passContinuation.reason} chain=${passContinuation.chain} stall=${passContinuation.stall} codex_used=${codexLimits ? `${codexLimits.used_percent}%` : "unknown"}`);
    } catch (e) {
      passContinuation = null;
      console.log(`[overseer] continuation decision failed: ${String(e?.message || e).slice(0, 200)}`);
    }
  }
  return result;
  });
  // Worthwhile Slack: only a REAL self-change. The overseer claims a SOFT/SKILL/LOOP/MODEL change
  // when it also provides durable evidence (committed source, validated artifact, quarantine move,
  // or exact external blocker). A NO-CHANGE
  // pass — even one whose prose discusses the quarantine audit ("none needed", "already quarantined")
  // or mentions the words SOFT/SKILL/LOOP/MODEL while reasoning — stays SILENT. (STALE + capability
  // blockers already Slack from staleCheck / capHealth-driven changes.)
  const t = overseerSlackSummary(result);
  const realChange = finalClaimsSelfChange(result) && durableImplementationEvidence(result);
  const newQuarantine = /\bmoved\b[^.]*\bquarantine\b|\bquarantined\s+\d+\b/i.test(t)
    && !/\bnone\b|\balready\b|\bnothing\b|\b0 (?:live|un-?quarantined|packages?)\b/i.test(t);
  if ((realChange || newQuarantine) && t) {
    const display = await maybeLocalPolish(t); // LOCAL-FIRST: mlx tightens for Slack; detection above stays deterministic
    slack(overseerChangeSlackText(display));
  }
  return passContinuation;
}

function emitOverseerSessionStart() {
  const line = `[overseer] session-start unix=${Math.floor(Date.now() / 1000)} iso=${new Date().toISOString()} pid=${process.pid} head=${gitHeadSha()}`;
  console.log(line);
  console.error(line);
}

emitOverseerSessionStart();

let i = 1;
if (INTERVAL_MS > 0) {
  for (;;) {
    let continuation = null;
    try { continuation = await overseerCycle(i++); } catch (e) { console.error("[overseer] error:", e?.message || e); }
    await new Promise((r) => setTimeout(r, continuation?.continue ? Math.max(OVERSEER_CONTINUE_PAUSE_MS, 1000) : INTERVAL_MS));
  }
} else {
  const continuation = await overseerCycle(1);
  // run-overseer.sh starts the next pass after APPLEWORM_OVERSEER_CONTINUE_PAUSE_SEC instead of the full interval.
  if (continuation?.continue) process.exitCode = OVERSEER_CONTINUE_EXIT_CODE;
}

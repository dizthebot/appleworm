#!/usr/bin/env node
// APPLEWORM codex runner — runs the hunt on a codex-authed host (e.g. the M2, which has no
// ANTHROPIC_API_KEY) WITHOUT the Claude Agent SDK. Codex reads the skills as instructions
// (./skills/<name>/SKILL.md) and calls the appleworm-mem CLI + tools via its shell. Codex has
// no native skill-discovery or PreToolUse hooks, so skill use and Gate-0 are enforced via
// the prompt + the verify-on-target skill, not by the runtime.
//
// Run:  node runner/hunt-codex.mjs            (cycles until interrupted)
//       APPLEWORM_CYCLES=1 node runner/hunt-codex.mjs
// Flags mirror the daemon's proven codex invocation (agent.go): exec --skip-git-repo-check
// --sandbox <s> --ask-for-approval <a> --cd <dir> [--model <m>].

import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import os from "node:os";
import fs from "node:fs";
import { codexArgsForRoute, resolveCodexBin, resolveCodexRoute } from "./codex-model.mjs";
import { ensureHeadroomProxy } from "./headroom.mjs";
import { appendJsonlLockedSync } from "./locked-file.mjs";
import { hunterSandboxCommand } from "./hunter-source-sandbox.mjs";
import {
  STATEFUL_INSTRUMENTATION_CONTRACT,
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
} from "./hunter-contracts.mjs";

Object.assign(process.env, await ensureHeadroomProxy("openai"));

process.env.APPLEWORM_MODEL_BACKEND = process.env.APPLEWORM_MODEL_BACKEND || "codex";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const PROMPT_TRUNCATION_FILE = path.join(ROOT, "data", "learning", "prompt_truncations.jsonl");
const HUNTER_BASE_PROMPT_FILE = path.join(ROOT, "prompts", "hunter-base.md");
function appendPromptTruncation(source, droppedBytes, maxBytes) {
  try {
    appendJsonlLockedSync(PROMPT_TRUNCATION_FILE, {
      unix: Math.floor(Date.now() / 1000),
      source,
      dropped_bytes: droppedBytes,
      max_bytes: maxBytes,
    });
  } catch {}
}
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
const CODEX_ROUTE = resolveCodexRoute("hunt"); // Sol-low by default; probed with safe fallback
const MODEL = CODEX_ROUTE.model;
// Use full access for hunt workers by default. The Codex workspace-write sandbox is
// not the Apple boundary under test and can break stock target tools before victim launch
// (for example qlmanage sandbox profile path-filter failures). Operators can still
// override APPLEWORM_CODEX_SANDBOX for an intentionally constrained smoke run.
const SANDBOX = process.env.APPLEWORM_CODEX_SANDBOX || "danger-full-access";
const TARGET_FLAG_SANDBOX = process.env.APPLEWORM_CODEX_TARGET_FLAG_SANDBOX || "danger-full-access";
const APPROVAL = process.env.APPLEWORM_CODEX_APPROVAL || "never";       // unattended
const CODEX_BIN = resolveCodexBin();
const CYCLES = nonNegativeInt(process.env.APPLEWORM_CYCLES, 0);
const SYNC_CMD_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_SYNC_CMD_TIMEOUT_MS, 45000);
const MEM_CMD_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MEM_CMD_TIMEOUT_MS, SYNC_CMD_TIMEOUT_MS);
const CODEX_CYCLE_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_CODEX_CYCLE_TIMEOUT_MS || process.env.APPLEWORM_CYCLE_TIMEOUT_MS, 7200000);
if (!process.env.APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC) {
  process.env.APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC = String(Math.ceil((CODEX_CYCLE_TIMEOUT_MS + 10 * 60 * 1000) / 1000));
}

const PROMPT_MEM_MAX = positiveInt(process.env.APPLEWORM_PROMPT_MEM_MAX, 18000);

function clipText(s, max) {
  s = String(s || "");
  if (!Number.isFinite(max) || max <= 0 || s.length <= max) return s;
  console.warn(`[prompt] hunt-codex truncated ${s.length - max} bytes at max=${max}`);
  appendPromptTruncation("codex", s.length - max, max);
  return s.slice(0, max) + `
[truncated ${s.length - max} bytes; run ${MEM} directly full state]
`;
}
function mem(args, max = PROMPT_MEM_MAX) {
try {
return clipText(execFileSync(MEM, args, {
encoding: "utf8",
maxBuffer: 8 * 1024 * 1024,
timeout: MEM_CMD_TIMEOUT_MS,
}), max);
} catch { return "(memory unavailable)"; }
}

function focusSpec() {
try {
return fs.readFileSync(path.join(ROOT, "data", "focus"), "utf8").trim();
} catch {
return (process.env.APPLEWORM_FOCUS || "").trim();
}
}

function codexSandboxForFocus() {
if (process.env.APPLEWORM_CODEX_SANDBOX) return SANDBOX;
return focusSpec() === "target-flag-conversion" ? TARGET_FLAG_SANDBOX : SANDBOX;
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

function buildPrompt() {
  let base = "(hunter-base prompt missing)";
  try {
    base = fs.readFileSync(HUNTER_BASE_PROMPT_FILE, "utf8");
  } catch {
    console.warn(`[codex] ${HUNTER_BASE_PROMPT_FILE} missing; using inline fallback`);
  }
  const recall = mem(["recall"]);
  const body = base
    .replace(/\$\{MEM\}/g, MEM)
    .replace(/\$\{RUNTIME_ROOT\}/g, ROOT)
    .replace(/\$\{RUNTIME_HOSTNAME\}/g, os.hostname())
    .replace(/\$\{STATEFUL_INSTRUMENTATION_CONTRACT\}/g, STATEFUL_INSTRUMENTATION_CONTRACT)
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
    .replace(/\$\{DYNAMIC_CONTEXT\}/g, "")
    .replace(/\$\{COVERAGE_GAPS\}/g, "")
    .replace(/\$\{RECALL\}/g, recall);
  return `${loadProjectMemory()}\n\nYou are APPLEWORM Codex fallback. You MUST follow the project memory above (AGENTS.md + CLAUDE.md) exactly, read the relevant skills/<name>/SKILL.md files named in the base prompt, and ALWAYS use '${MEM} feedback action|observation' plus '${MEM} observe -lead <slug> ...' to close the loop. Do not edit or commit APPLEWORM source/control-plane files from a hunt cycle; route those to the overseer via the maintenance contract below.\n\n${body}`;
}

function cycle(i) {
  console.log(`\n[codex] ===== hunt cycle ${i} =====`);
  // --ask-for-approval is a GLOBAL flag (before `exec`); the prompt goes via stdin (`-`).
const sandbox = codexSandboxForFocus();
  console.log(`[codex] sandbox=${sandbox} route=${CODEX_ROUTE.label}`);
  const args = ["--ask-for-approval", APPROVAL, "exec", "--cd", ROOT, "--sandbox", sandbox, "--skip-git-repo-check", "--color", "never"];
  args.push(...codexArgsForRoute(CODEX_ROUTE));
  args.push("-");
  const wrapped = hunterSandboxCommand(ROOT, CODEX_BIN, args, process.env, {
    role: "mutator",
    category: "runtime-exec",
    agent: `hunt-codex-${i}`,
    depth: 0,
    active: 0,
    maxDepth: 1,
    maxConcurrent: 1,
  });
  const r = spawnSync(wrapped.command, wrapped.args, { input: buildPrompt(), stdio: ["pipe", "inherit", "inherit"], timeout: CODEX_CYCLE_TIMEOUT_MS, killSignal: "SIGKILL" });
  if (r.error) console.error("[codex] spawn error:", r.error.message);
}

const n = CYCLES > 0 ? CYCLES : Infinity;
for (let i = 1; i <= n; i++) cycle(i);

#!/usr/bin/env node
// APPLEWORM OpenAI-compatible fallback runner. Runs ONE unattended hunt cycle via
// Kimi K3 or Venice. Mirrors the contract of hunt-codex.mjs:
// prompt on stdin, transcript on stdout.
//
// Run:  MOONSHOT_API_KEY=... node runner/hunt-k3.mjs
//       APPLEWORM_CYCLES=1 node runner/hunt-k3.mjs

import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { runK3Agent, k3Available } from "./k3-agent.mjs";
import { runVeniceAgent, veniceAvailable, veniceProfileForRole } from "./venice-agent.mjs";
import { ensureHeadroomProxy } from "./headroom.mjs";
import { hunterSourceWriteGate } from "./hunter-source-sandbox.mjs";
import { appendJsonlLockedSync } from "./locked-file.mjs";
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

const providerIndex = process.argv.indexOf("--provider");
const PROVIDER = String(providerIndex >= 0 ? process.argv[providerIndex + 1] : (process.env.APPLEWORM_OPENAI_PROVIDER || "k3")).trim().toLowerCase();
if (!new Set(["k3", "venice"]).has(PROVIDER)) throw new Error(`unsupported OpenAI-compatible provider: ${PROVIDER}`);
const ON_VENICE = PROVIDER === "venice";
const PROVIDER_LABEL = ON_VENICE ? "Venice" : "Kimi K3";

async function refreshProviderEnv() {
  if (!ON_VENICE) Object.assign(process.env, await ensureHeadroomProxy("k3"));
}

await refreshProviderEnv();

process.env.APPLEWORM_MODEL_BACKEND = process.env.APPLEWORM_MODEL_BACKEND || PROVIDER;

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

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}
function nonNegativeInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

const PROMPT_MEM_MAX = positiveInt(process.env.APPLEWORM_PROMPT_MEM_MAX, 18000);
const MEM_CMD_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MEM_CMD_TIMEOUT_MS, 45000);
const CYCLES = nonNegativeInt(process.env.APPLEWORM_CYCLES, 0);
const PROVIDER_TIMEOUT_MS = positiveInt(
  (ON_VENICE ? process.env.APPLEWORM_VENICE_TIMEOUT_MS : process.env.APPLEWORM_K3_TIMEOUT_MS)
    || process.env.APPLEWORM_CODEX_CYCLE_TIMEOUT_MS
    || process.env.APPLEWORM_CYCLE_TIMEOUT_MS,
  7200000,
);
if (!process.env.APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC) {
  process.env.APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC = String(Math.ceil((PROVIDER_TIMEOUT_MS + 10 * 60 * 1000) / 1000));
}
// Cloud API providers are pay-as-you-go fallbacks; cap turns so a cycle finishes in minutes, not hours,
// and so the hunter's feedback loop gets observations before the watchdog invalidates the action.
const MAX_TURNS = Math.min(positiveInt(process.env.APPLEWORM_MAX_TURNS, 60), 120);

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

function clipText(s, max) {
  s = String(s || "");
  if (!Number.isFinite(max) || max <= 0 || s.length <= max) return s;
  console.warn(`[prompt] hunt-${PROVIDER} truncated ${s.length - max} bytes at max=${max}`);
  appendPromptTruncation(PROVIDER, s.length - max, max);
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

function buildPrompt() {
  let base = "(hunter-base prompt missing)";
  try {
    base = fs.readFileSync(HUNTER_BASE_PROMPT_FILE, "utf8");
  } catch {
    console.warn(`[${PROVIDER}] ${HUNTER_BASE_PROMPT_FILE} missing; using inline fallback`);
  }
  const recall = mem(["recall"]);
  return base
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
}

// Gate-0: refuse to persist a "finding" unless it carries a runtime artifact.
const ARTIFACT_RE = /(\.ips\b|EXC_BAD_ACCESS|KERN_INVALID|SIGSEGV|SIGBUS|SIGABRT|EXC_ARM_MTE|\bpanic\b|dtrace|FAR=0x[0-9a-f]|faulting (thread|function)|FLAG_CAPTURED|Target Flag|_COMM_PAGE_ASB_TARGET|tccutil flag check|User: modified|System: modified)/i;
function gate0(input) {
  const tool = input?.tool_name;
  const fp = input?.tool_input?.file_path || "";
  if ((tool === "Write" || tool === "Edit") && /findings?\//i.test(fp)) {
    const content = input?.tool_input?.content || input?.tool_input?.new_string || "";
    if (!ARTIFACT_RE.test(content)) {
      return {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: "GATE-0: a finding needs a runtime artifact (Target Flag / crash IPS / FAR / dtrace / observed side-effect). Static-only is a HOLD, not a finding.",
        },
      };
    }
  }
  return {};
}

async function cycle(i, userPrompt) {
  console.log(`\n[${PROVIDER}] ===== hunt cycle ${i} =====`);
  await refreshProviderEnv();
  if (ON_VENICE ? !veniceAvailable() : !k3Available()) {
    console.error(`[${PROVIDER}] ${PROVIDER_LABEL} API key not configured; cannot run.`);
    process.exitCode = 1;
    return;
  }
  const prompt = userPrompt || buildPrompt();
  const system = `${loadProjectMemory()}

You are the APPLEWORM ${PROVIDER_LABEL} agent. You MUST follow the project memory above (AGENTS.md + CLAUDE.md) exactly. You MUST read the relevant skills/<name>/SKILL.md files named in the base prompt before each phase. You MUST start every non-trivial attempt with '${MEM} feedback action' and end it with '${MEM} feedback observation' using the SAME action id. You MUST run '${MEM} observe -lead <slug> ...' to record outcomes. You MUST run '${MEM} apple-cves mark -lead <slug> -status diffed -evidence <path>' when a variant-diff row reaches a concrete diff/mapping. Do not edit or commit APPLEWORM source/control-plane files from a hunt cycle; route those to the overseer via the maintenance contract in the prompt. Work only inside ${ROOT}. Do not target third-party systems, collect unrelated user data, persist access, evade detection, steal credentials, or operate outside local test assets. Report only what you prove at runtime.`;
  const runProviderAgent = ON_VENICE ? runVeniceAgent : runK3Agent;
  const { transcript } = await runProviderAgent({
    prompt,
    system,
    maxTurns: MAX_TURNS,
    ...(ON_VENICE ? { profile: veniceProfileForRole("hunter") } : {}),
    allowedTools: ["Read", "Grep", "Glob", "Bash", "Write", "Edit"],
    disallowedTools: ["Bash(sudo *)", "Bash(rm -rf *)", "Bash(rm *)", "Bash(git rebase*)", "Bash(git reset --hard*)", "Bash(git push --force*)", "Bash(git push -f *)"],
    hooks: [hunterSourceWriteGate(ROOT), gate0],
    cwd: ROOT,
    onOutput: (chunk) => process.stdout.write(chunk + "\n"),
  });
  console.log(transcript);
}

async function readStdin() {
  return new Promise((resolve) => {
    let data = "";
    if (process.stdin.isTTY) return resolve("");
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (d) => { data += d; });
    process.stdin.on("end", () => resolve(data.trim()));
  });
}

async function main() {
  const userPrompt = await readStdin();
  const n = CYCLES > 0 ? CYCLES : Infinity;
  for (let i = 1; i <= n; i++) {
    try { await cycle(i, userPrompt); }
    catch (e) {
      process.exitCode = 1;
      console.error(`[${PROVIDER}] cycle ${i} error:`, e?.message || e);
    }
  }
}

main();

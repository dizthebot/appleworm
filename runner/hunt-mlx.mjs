#!/usr/bin/env node
// APPLEWORM MLX fallback hunter. Runs ONE unattended hunt cycle via the local MLX model
// (mlx_lm.server) when Claude, Codex, and Kimi K3 are all unavailable. Mirrors the
// contract of hunt-k3.mjs and hunt-codex.mjs: prompt on stdin, transcript on stdout.
//
// Run:  APPLEWORM_LOCAL_LLM=1 APPLEWORM_MLX_HUNT_PROFILE=fast node runner/hunt-mlx.mjs
//       APPLEWORM_CYCLES=1 APPLEWORM_LOCAL_LLM=1 node runner/hunt-mlx.mjs

import { execFileSync, spawnSync } from "node:child_process";
import { bashTimeoutCapMs, runBoundedCommand } from "./bounded-command.mjs";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { localLLMChatRaw, localLLMModel, localLLMEnabled, localLLMHealthy } from "./local-llm.mjs";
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
  HUNTER_SOURCE_MAINTENANCE_CONTRACT,
} from "./hunter-contracts.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const HUNTER_BASE_PROMPT_FILE = path.join(ROOT, "prompts", "hunter-base.md");
const MLX_HUNTER_BASE_PROMPT_FILE = path.join(ROOT, "prompts", "hunter-base-mlx.md");
const MLX_HUNT_LOG_DIR = path.join(ROOT, "data", "learning", "mlx-hunt");
const MLX_SERVER_SCRIPT = path.join(ROOT, "scripts", "mlx-server.sh");
const HUNT_LOCK_FILE = path.join(ROOT, "data", "APPLEWORM_MLX_HUNT_LOCK");

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}
function nonNegativeInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

const CYCLES = nonNegativeInt(process.env.APPLEWORM_CYCLES, 0);
// MLX turns are expensive (30B quality ~5-15 tok/s). Keep the default budget
// tight so the model is forced to act rather than endlessly context-gather.
const MAX_TURNS = Math.min(positiveInt(process.env.APPLEWORM_MAX_TURNS, 16), 120);
const MEM_CMD_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MEM_CMD_TIMEOUT_MS, 45000);
const PROMPT_MEM_MAX = positiveInt(process.env.APPLEWORM_PROMPT_MEM_MAX, 4000);
// MLX fallback hunt cycles need a model that actually emits tool_calls through
// mlx_lm.server. Qwen2.5-14B-Instruct-4bit claims finish_reason=tool_calls but
// returns an empty message; Qwen3-Coder-30B-A3B-Instruct-3bit works. Default to
// the quality profile for hunt cycles; advisory/ondemand work can stay on fast.
const MLX_HUNT_PROFILE = process.env.APPLEWORM_MLX_HUNT_PROFILE || "quality";
// Keep tool results short; the 30B model is slow and long histories bloat prompts.
const TOOL_OUT_CAP = positiveInt(process.env.APPLEWORM_MLX_TOOL_CAP, 1500);
const BASH_TIMEOUT_MS = positiveInt(process.env.APPLEWORM_MLX_BASH_TIMEOUT_MS, 120000);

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

function clipText(s, max = TOOL_OUT_CAP) {
  s = String(s || "");
  if (!Number.isFinite(max) || max <= 0 || s.length <= max) return s;
  return s.slice(0, max) + `\n…[${s.length - max} more chars truncated]`;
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
  const compact = fs.existsSync(MLX_HUNTER_BASE_PROMPT_FILE);
  let base = compact
    ? fs.readFileSync(MLX_HUNTER_BASE_PROMPT_FILE, "utf8")
    : "(MLX compact hunter prompt missing)";
  if (!compact) {
    console.warn(`[mlx] ${MLX_HUNTER_BASE_PROMPT_FILE} missing; falling back to full prompt`);
    try { base = fs.readFileSync(HUNTER_BASE_PROMPT_FILE, "utf8"); } catch {}
  }
  const recall = mem(["recall"]);
  if (!compact) {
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
      .replace(/\$\{HUNTER_SOURCE_MAINTENANCE_CONTRACT\}/g, HUNTER_SOURCE_MAINTENANCE_CONTRACT)
      .replace(/\$\{DYNAMIC_CONTEXT\}/g, "")
      .replace(/\$\{COVERAGE_GAPS\}/g, "")
      .replace(/\$\{RECALL\}/g, recall);
  }
  return base
    .replace(/\$\{MEM\}/g, MEM)
    .replace(/\$\{RUNTIME_ROOT\}/g, ROOT)
    .replace(/\$\{RUNTIME_HOSTNAME\}/g, os.hostname())
    .replace(/\$\{COVERAGE_GAPS\}/g, "")
    .replace(/\$\{RECALL\}/g, recall);
}

function acquireHuntLock() {
  try {
    fs.mkdirSync(path.dirname(HUNT_LOCK_FILE), { recursive: true });
    fs.writeFileSync(HUNT_LOCK_FILE, `${process.pid}\n`);
  } catch (e) {
    console.warn("[mlx] could not write hunt lock:", e?.message || e);
  }
}

function releaseHuntLock() {
  try { fs.rmSync(HUNT_LOCK_FILE, { force: true }); } catch {}
}

function compactProjectMemory() {
  return `APPLEWORM MLX fallback policy (full rulebook in ./AGENTS.md + ./CLAUDE.md):
- Gate-0 only: findings need a runtime artifact (crash/panic .ips, FAR, dtrace, FLAG_CAPTURED, captured protected side-effect). Static-only is a HOLD.
- Do not edit APPLEWORM source/control-plane files (runner/, scripts/, cmd/, internal/, skills/, AGENTS.md, CLAUDE.md). Record source defects in work/overseer-source-requests/.
- Verify every claim at runtime. The local model is non-authoritative; any package-ready claim needs a frontier (Claude/Codex/K3) confirm.
- Work only inside ${ROOT}. Use the provided tools for bounded fact gathering and runtime verification.`;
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

function ensureMLXServer() {
  if (!localLLMEnabled()) {
    console.error("[mlx] APPLEWORM_LOCAL_LLM is not set to 1");
    return false;
  }
  try {
    const r = spawnSync(MLX_SERVER_SCRIPT, ["ensure"], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 120000,
      env: { ...process.env, APPLEWORM_MLX_PROFILE: MLX_HUNT_PROFILE },
    });
    if (r.error) {
      console.error("[mlx] mlx-server.sh ensure spawn error:", r.error.message);
      return false;
    }
    if (r.status !== 0) {
      console.error("[mlx] mlx-server.sh ensure failed:", r.stderr || r.stdout || "unknown");
      return false;
    }
    console.log("[mlx]", (r.stdout || "").trim());
  } catch (e) {
    console.error("[mlx] mlx-server.sh ensure exception:", e?.message || e);
    return false;
  }
  return true;
}

function resolveUnderRoot(candidate) {
  const target = path.isAbsolute(candidate) ? path.resolve(candidate) : path.resolve(ROOT, candidate);
  if (target !== ROOT && !target.startsWith(`${ROOT}${path.sep}`)) {
    throw new Error(`path '${candidate}' is outside the project root`);
  }
  return target;
}

const READ_DENY = [/\.ssh\//, /Keychains\//, /\/claude\.txt$/, /\.aws\//, /\.gnupg\//, /id_(rsa|ed25519)/, /\.env$/];
function denied(p) { return READ_DENY.some((re) => re.test(p)); }

// Track failed reads per cycle so the model is not allowed to burn turns
// repeating the same missing/binary/denied read.
const FAILED_READS = new Set();
function readCacheKey(path, off, lim) { return `${path}:${off}:${lim}`; }

// Track appleworm-mem calls the model is prone to repeat despite prompt instructions.
let LAST_LEASE_ARGS = null;
let LAST_LEASE_RESULT = null;

// Track exact tool-call repeats and high-level call budgets per cycle.
let RECENT_CALLS = new Set();
let OBSERVE_COUNT = 0;
const MAX_OBSERVE_PER_CYCLE = 1;

function toolCallKey(name, args) {
  try { return name + "::" + JSON.stringify(args); } catch { return name + "::" + String(args); }
}

const INSPECT_TOOLS = {
  file: ["file", "%F"],
  nm: ["nm", "-arch", "arm64", "%F"],
  "otool-l": ["otool", "-l", "%F"],
  "otool-tv": ["otool", "-tV", "%F"],
  strings: ["strings", "-n", "6", "%F"],
  lipo: ["lipo", "-info", "%F"],
};
const INSPECT_ROOTS = ["/System/", "/usr/lib/", "/usr/bin/", "/usr/sbin/", "/Applications/", "/Library/", `${ROOT}/`];
function inspectable(p) {
  const r = path.resolve(p);
  return INSPECT_ROOTS.some((root) => r.startsWith(root));
}

function bashDeny(command) {
  const trimmed = String(command || "").trim();
  const deny = [
    /^\s*sudo\b/i,
    /^\s*rm\s+-rf\s+/i,
    /^\s*rm\s+\*\s*$/,
    /^\s*rm\s+['"]?\*['"]?\s*$/,
    /^\s*git\s+rebase\b/i,
    /^\s*git\s+reset\s+--hard\b/i,
    /^\s*git\s+push\s+--force\b/i,
    /^\s*git\s+push\s+-f\b/i,
  ];
  return deny.some((re) => re.test(trimmed));
}

function shellQuote(args) {
  return args.map((a) => `"${String(a).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`).join(" ");
}

function parseApplewormMemArgs(argString) {
  // Split by whitespace respecting double quotes; safe for the appleworm-mem CLI.
  const args = [];
  let current = "";
  let inQuote = false;
  for (const ch of String(argString || "")) {
    if (ch === '"') {
      inQuote = !inQuote;
    } else if (/\s/.test(ch) && !inQuote) {
      if (current) { args.push(current); current = ""; }
    } else {
      current += ch;
    }
  }
  if (current) args.push(current);
  return args;
}

const TOOLS_SCHEMA = [
  { type: "function", function: { name: "Read", description: "Read a UTF-8 file under the project root. Args: path (relative or absolute under root), offset (1-based line, optional), limit (lines, optional, default 200).", parameters: { type: "object", properties: { path: { type: "string" }, offset: { type: "integer" }, limit: { type: "integer" } }, required: ["path"] } } },
  { type: "function", function: { name: "Grep", description: "Search under the project root with ripgrep/grep. Args: pattern, path (optional, default root), max (optional).", parameters: { type: "object", properties: { pattern: { type: "string" }, path: { type: "string" }, max: { type: "integer" } }, required: ["pattern"] } } },
  { type: "function", function: { name: "Glob", description: "List files matching a glob under the project root. Args: pattern.", parameters: { type: "object", properties: { pattern: { type: "string" } }, required: ["pattern"] } } },
  { type: "function", function: { name: "Bash", description: "Run a shell command with cwd=ROOT and a timeout. Args: command. Denied: sudo, rm -rf, rm *, git rebase, git reset --hard, git push --force.", parameters: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } } },
  { type: "function", function: { name: "Write", description: "Write a file under the project root. Args: path, content.", parameters: { type: "object", properties: { path: { type: "string" }, content: { type: "string" } }, required: ["path", "content"] } } },
  { type: "function", function: { name: "Edit", description: "Exact replacement in a file under the project root. Args: path, old_string, new_string.", parameters: { type: "object", properties: { path: { type: "string" }, old_string: { type: "string" }, new_string: { type: "string" } }, required: ["path", "old_string", "new_string"] } } },
  { type: "function", function: { name: "ApplewormMem", description: "Run the appleworm-mem binary. Args: args (a single string passed to appleworm-mem, e.g. 'recall' or 'observe -lead x -outcome hold').", parameters: { type: "object", properties: { args: { type: "string" } }, required: ["args"] } } },
  { type: "function", function: { name: "Inspect", description: "Read-only binary inspection using allowlisted tools: file, nm, otool-l, otool-tv, strings, lipo. Args: path, tool.", parameters: { type: "object", properties: { path: { type: "string" }, tool: { type: "string" } }, required: ["path", "tool"] } } },
  { type: "function", function: { name: "done", description: "End the cycle and print a summary. Args: summary.", parameters: { type: "object", properties: { summary: { type: "string" } }, required: ["summary"] } } },
  { type: "function", function: { name: "escalate", description: "End the cycle and request frontier review. Args: reason, findings.", parameters: { type: "object", properties: { reason: { type: "string" }, findings: { type: "string" } }, required: ["reason", "findings"] } } },
];

function isBinaryContent(s) {
  if (s.length === 0) return false;
  let nonPrintable = 0;
  for (let i = 0; i < Math.min(s.length, 4096); i++) {
    const c = s.charCodeAt(i);
    if (c === 0) return true; // null byte is definitive
    if (c < 0x09 || (c > 0x0d && c < 0x20)) nonPrintable++;
  }
  return nonPrintable / Math.min(s.length, 4096) > 0.1;
}

function runRead(args) {
  const target = resolveUnderRoot(args.path);
  const rel = path.relative(ROOT, target);
  if (denied(target)) return "error: denied (secret path)";
  const off = Math.max(1, positiveInt(args.offset, 1));
  const lim = Math.max(1, positiveInt(args.limit, 200));
  const key = readCacheKey(rel, off, lim);
  if (FAILED_READS.has(key)) return `error: already failed to read ${rel}; do not retry the same path/offset/limit`;
  let text;
  try { text = fs.readFileSync(target, "utf8"); }
  catch (e) {
    FAILED_READS.add(key);
    return `error: ${clipText(e?.message || String(e), 200)}`;
  }
  if (isBinaryContent(text)) {
    FAILED_READS.add(key);
    return `error: ${rel} appears to be a binary file; Read text files only`;
  }
  const lines = text.split("\n").slice(off - 1, off - 1 + lim);
  return clipText(lines.map((l, i) => `${off + i}\t${l}`).join("\n"));
}

function runGrep(args) {
  const pattern = String(args.pattern || "");
  if (!pattern) return "error: empty pattern";
  const rel = String(args.path || ".");
  const target = path.resolve(ROOT, rel);
  if (target !== ROOT && !target.startsWith(`${ROOT}${path.sep}`)) return "error: grep confined to the project root";
  const max = Math.max(1, positiveInt(args.max, 60));
  const rg = ["rg", "-n", "--no-heading", "-m", String(max), "-e", pattern, target];
  const gp = ["grep", "-rnE", "-m", String(max), pattern, target];
  for (const argv of [rg, gp]) {
    try { return clipText(execFileSync(argv[0], argv.slice(1), { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 30000 })); }
    catch (e) { if (e?.status === 1 && !e?.stderr) return "(no matches)"; }
  }
  return "(no matches or search unavailable)";
}

function runGlob(args) {
  const pattern = String(args.pattern || "");
  if (!pattern) return "error: empty pattern";
  try {
    const target = path.resolve(ROOT, pattern);
    if (target !== ROOT && !target.startsWith(`${ROOT}${path.sep}`)) return "error: glob confined to the project root";
    const entries = [];
    const walk = (dir) => {
      const ents = fs.readdirSync(dir, { withFileTypes: true });
      for (const e of ents) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) walk(p);
        else entries.push(p);
      }
    };
    walk(path.dirname(target));
    const base = path.basename(pattern);
    const re = new RegExp("^" + base.replace(/\./g, "\\.").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
    return clipText(entries.filter((p) => re.test(path.basename(p))).map((p) => path.relative(ROOT, p)).join("\n"));
  } catch (e) { return `error: ${clipText(e?.message || String(e), 200)}`; }
}

function runBash(args) {
  const command = String(args.command || "");
  if (bashDeny(command)) return `error: command '${command}' is denied by the safety policy`;
  try {
    // Bounded + process-group kill: a timeout must reap grandchildren too, or they reparent to
    // pid 1 and burn CPU for hours (2026-10-27 orphaned-grep incident).
    const r = runBoundedCommand("bash", ["-c", command], {
      cwd: ROOT,
      timeoutMs: BASH_TIMEOUT_MS,
      capMs: bashTimeoutCapMs(),
      maxBuffer: 16 * 1024 * 1024,
    });
    const out = [];
    if (r.stdout) out.push(r.stdout);
    if (r.stderr) out.push("[stderr] " + r.stderr);
    if (r.timedOut) out.push(`[error] timed out after ${r.effectiveTimeoutMs}ms${r.orphansReaped ? "; descendant tree reaped" : "; descendant tree still alive"}`);
    else if (r.error) out.push("[error] " + r.error.message);
    if (r.status !== 0 && !r.error && !r.timedOut) out.push(`[exit=${r.status}]`);
    return clipText(out.join("\n"));
  } catch (e) { return `error: ${clipText(e?.message || String(e), 400)}`; }
}

function runWrite(args) {
  const target = resolveUnderRoot(args.path);
  try {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, String(args.content || ""));
    return `wrote ${path.relative(ROOT, target)} (${Buffer.byteLength(String(args.content || ""))} bytes)`;
  } catch (e) { return `error: ${clipText(e?.message || String(e), 200)}`; }
}

function runEdit(args) {
  const target = resolveUnderRoot(args.path);
  try {
    const text = fs.readFileSync(target, "utf8");
    const oldStr = String(args.old_string || "");
    const newStr = String(args.new_string || "");
    if (!text.includes(oldStr)) return "error: old_string not found";
    fs.writeFileSync(target, text.replace(oldStr, newStr));
    return `edited ${path.relative(ROOT, target)}`;
  } catch (e) { return `error: ${clipText(e?.message || String(e), 200)}`; }
}

function runApplewormMem(args) {
  const argString = String(args.args || "");
  const parsed = parseApplewormMemArgs(argString);

  // Hard guardrails: the local model often repeats commands despite prompt rules.
  if (parsed[0] === "recall") {
    return "RECALL_SUPPRESSED: the current memory is already embedded in the system prompt. Do not run recall again. Proceed to lease a lead.";
  }
  if (parsed[0] === "lease") {
    const leaseKey = argString.trim();
    if (LAST_LEASE_ARGS === leaseKey) {
      return `LEASE_SUPPRESSED: you already attempted this exact lease. Result was: ${clipText(LAST_LEASE_RESULT, 300)}\nDo not lease again with the same arguments. Proceed to the next step (read a skill, run verify-gate, or call done/escalate).`;
    }
    LAST_LEASE_ARGS = leaseKey;
    try {
      LAST_LEASE_RESULT = clipText(execFileSync(MEM, parsed, {
        encoding: "utf8",
        maxBuffer: 8 * 1024 * 1024,
        timeout: MEM_CMD_TIMEOUT_MS,
      }));
      return LAST_LEASE_RESULT;
    } catch (e) {
      LAST_LEASE_RESULT = clipText([e.stdout, e.stderr && "[stderr] " + e.stderr, e.message && "[error] " + e.message].filter(Boolean).join("\n") || "error: appleworm-mem failed", 2000);
      return LAST_LEASE_RESULT;
    }
  }

  try {
    return clipText(execFileSync(MEM, parsed, {
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      timeout: MEM_CMD_TIMEOUT_MS,
    }));
  } catch (e) {
    const parts = [];
    if (e.stdout) parts.push(e.stdout);
    if (e.stderr) parts.push("[stderr] " + e.stderr);
    if (e.message) parts.push("[error] " + e.message);
    return clipText(parts.join("\n") || "error: appleworm-mem failed", 2000);
  }
}

function runInspect(args) {
  const tool = String(args.tool || "");
  const tpl = INSPECT_TOOLS[tool];
  if (!tpl) return `error: unknown inspect tool '${tool}' (allowed: ${Object.keys(INSPECT_TOOLS).join(", ")})`;
  const target = path.resolve(String(args.path || ""));
  if (!inspectable(target)) return `error: '${target}' not in an inspectable root`;
  if (denied(target)) return "error: target is denied (secret path)";
  const argv = tpl.map((a) => (a === "%F" ? target : a));
  try { return clipText(execFileSync(argv[0], argv.slice(1), { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 30000 })); }
  catch (e) { return `error: ${clipText(e?.stderr || e?.message || String(e), 400)}`; }
}

function safeJSON(s) { try { return JSON.parse(s || "{}"); } catch { return {}; } }

function parseParams(block) {
  const args = {};
  for (const p of String(block).matchAll(/<parameter=([\w.-]+)>\s*([\s\S]*?)\s*<\/parameter>/g)) args[p[1]] = p[2].trim();
  return args;
}

function parseToolCallsFromContent(content) {
  const s = String(content || "");
  const out = [];
  for (const m of s.matchAll(/<tool_call>\s*([\s\S]*?)\s*<\/tool_call>/g)) {
    try { const j = JSON.parse(m[1]); if (j && j.name) { out.push({ name: j.name, args: j.arguments || j.parameters || {} }); continue; } } catch {}
    const fm = m[1].match(/<function=([\w.-]+)>/); if (fm) out.push({ name: fm[1], args: parseParams(m[1]) });
  }
  for (const m of s.matchAll(/<function=([\w.-]+)>([\s\S]*?)<\/function>/g)) out.push({ name: m[1], args: parseParams(m[2]) });
  const seen = new Set(), uniq = [];
  for (const c of out) { const k = c.name + JSON.stringify(c.args); if (!seen.has(k)) { seen.add(k); uniq.push(c); } }
  return uniq;
}

function toolCallsFromMessage(msg) {
  const structured = Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0;
  if (structured) {
    return msg.tool_calls.map((c) => ({
      id: c.id,
      name: c.function?.name,
      args: safeJSON(c.function?.arguments),
      structured: true,
    }));
  }
  return parseToolCallsFromContent(msg.content).map((c, idx) => ({
    id: `content-${idx}`,
    name: c.name,
    args: c.args,
    structured: false,
  }));
}

function runTool(call) {
  const name = call.name;
  const args = call.args || {};
  switch (name) {
    case "Read": return runRead(args);
    case "Grep": return runGrep(args);
    case "Glob": return runGlob(args);
    case "Bash": return runBash(args);
    case "Write": return runWrite(args);
    case "Edit": return runEdit(args);
    case "ApplewormMem": return runApplewormMem(args);
    case "Inspect": return runInspect(args);
    case "done": return { __control: "done", summary: String(args.summary || "") };
    case "escalate": return { __control: "escalate", reason: String(args.reason || ""), findings: String(args.findings || "") };
    default: return `error: unknown tool '${name}'`;
  }
}

function hooksAllow(input) {
  for (const hook of [hunterSourceWriteGate(ROOT), gate0]) {
    const result = hook(input);
    if (result?.hookSpecificOutput?.permissionDecision === "deny") {
      return { ok: false, reason: result.hookSpecificOutput.permissionDecisionReason };
    }
  }
  return { ok: true };
}

async function runMLXChat(messages) {
  const model = localLLMModel(MLX_HUNT_PROFILE);
  const bodySize = JSON.stringify({ messages, tools: TOOLS_SCHEMA }).length;
  console.log(`[mlx] chat request body ${bodySize} chars (~${Math.floor(bodySize / 4)} tokens) model=${model}`);
  // Quality (30B) on the M2 can need more than the default 60s for prompt processing
  // plus generation; give it a long leash while still bounding the turn.
  const data = await localLLMChatRaw({
    messages,
    tools: TOOLS_SCHEMA,
    maxTokens: 1024,
    temperature: 0,
    profile: MLX_HUNT_PROFILE,
    model,
    timeoutMs: 180000,
  });
  if (!data) throw new Error("MLX server returned empty / null");
  const msg = data?.choices?.[0]?.message;
  if (!msg) throw new Error("MLX server returned empty message");
  const out = { role: "assistant", content: msg.content || "" };
  if (Array.isArray(msg.tool_calls) && msg.tool_calls.length) out.tool_calls = msg.tool_calls;
  return out;
}

async function cycle(i, userPrompt) {
  console.log(`\n[mlx] ===== hunt cycle ${i} =====`);
  acquireHuntLock();
  try {
  if (!ensureMLXServer()) {
    process.exitCode = 1;
    return { status: "error", summary: "MLX server could not start" };
  }
  if (!await localLLMHealthy()) {
    console.error("[mlx] local LLM health check failed");
    process.exitCode = 1;
    return { status: "error", summary: "local LLM health check failed" };
  }
  // Ignore a huge stdin prompt (e.g., an old frontier runner accidentally piping
  // the full escalation prompt). Use the compact built-in prompt and append a
  // small lead hint if one was provided.
  const safeUserPrompt = (userPrompt?.length || 0) > 8000 ? "" : userPrompt;
  if (userPrompt?.length > 8000) {
    console.warn(`[mlx] ignoring oversized stdin prompt (${userPrompt.length} chars); using compact built-in prompt`);
  }
  const builtPrompt = buildPrompt();
  const prompt = safeUserPrompt
    ? `${builtPrompt}\n\nLead focus for this cycle:\n${safeUserPrompt}`
    : builtPrompt;
  const model = localLLMModel(MLX_HUNT_PROFILE);
  const actionPlan = `ACTION PLAN — you have ${MAX_TURNS} turns. Advance one step per turn:
1. Lease a lead: ApplewormMem lease -key <slug> -surface <S> -strategy <strat> -class <cls> -method <method> -location <binary:function>
2. Read ONE skill file that matches the lead's surface.
3. Run a bounded PoC or verification (Bash or ApplewormMem verify-gate / verify-vm).
4. Record the outcome with ApplewormMem observe, or call done() / escalate(). Exception: for variant-miss-review, follow META_EVOLUTION_OBSERVE_CONTRACT and do not run a plain observe after variant-miss-fix.
If a step fails, move to the next reasonable step; do not repeat the same failed action.`;

  const system = `${compactProjectMemory()}

You are the APPLEWORM MLX fallback hunter — a lower-capability model filling in while frontier providers are capped. Be literal, concise, and action-oriented. Do not overthink.

${actionPlan}

${META_EVOLUTION_OBSERVE_CONTRACT}

TOOL RULES (follow exactly; violation will be blocked):
- Emit exactly ONE tool call per turn.
- Accepted formats: OpenAI tool_calls, or XML: <tool_call>{"name":"TOOL_NAME","arguments":{"arg":"value"}}</tool_call>
- NEVER repeat a tool call with the exact same arguments in one cycle. If you already called a tool, the next turn must advance.
- NEVER run ApplewormMem recall. The system prompt already contains current memory. If you attempt it, the tool will be suppressed.
- NEVER lease the same lead twice in one cycle. Once you see ok/busy/error, proceed; a second identical lease will be suppressed.
- NEVER read the same file/offset twice. If Read fails, move on.
- NEVER record more than ONE ApplewormMem observe per cycle. After that observation, your next turn MUST be done() or escalate().
- STOP conditions: call done(summary) when you have a runtime artifact or a verified hold; call escalate(reason, findings) when stuck or needing frontier review.

GATE-0: a finding needs a runtime artifact (crash .ips, FAR, dtrace, FLAG_CAPTURED, captured side-effect). Static-only is HOLD. Do not edit runner/, scripts/, internal/, cmd/, skills/, AGENTS.md, or CLAUDE.md. Work only inside ${ROOT}.`;

  console.log(`[mlx] cycle ${i} on ${model} (all frontier providers capped)`);

  FAILED_READS.clear();
  LAST_LEASE_ARGS = null;
  LAST_LEASE_RESULT = null;
  RECENT_CALLS = new Set();
  OBSERVE_COUNT = 0;

  const messages = [
    { role: "system", content: system },
    { role: "user", content: prompt },
  ];
  let transcript = `[mlx] cycle ${i} on ${model}\n`;
  let status = "no-result";
  let summary = "";
  let turns = 0;

  for (let turn = 0; turn < MAX_TURNS; turn++) {
    turns = turn + 1;
    if (turn > 0) {
      const remaining = MAX_TURNS - turn;
      messages.push({
        role: "user",
        content: `[turn ${turns}/${MAX_TURNS}, ${remaining} left] Pick ONE tool that advances the lead. No repeats. If you have a result, call done() or escalate().`,
      });
    }
    let reply;
    try { reply = await runMLXChat(messages); }
    catch (e) {
      transcript += `[mlx] chat error: ${e?.message || e}\n`;
      status = "error";
      break;
    }
    transcript += `assistant: ${reply.content}\n`;
    messages.push(reply);
    const calls = toolCallsFromMessage(reply);
    if (!calls.length) {
      // No tool call: treat as a prose summary (done).
      status = "done";
      summary = reply.content;
      break;
    }
    for (const call of calls) {
      transcript += `tool ${call.name}(${JSON.stringify(call.args)})\n`;

      // Exact-repeat guardrail: weak models often loop on the same tool.
      const callKey = toolCallKey(call.name, call.args);
      if (RECENT_CALLS.has(callKey)) {
        const repeatDenial = `REPEAT_SUPPRESSED: you already called ${call.name} with these exact arguments this cycle. Do not repeat; proceed or call done()/escalate().`;
        transcript += `${repeatDenial}\n`;
        messages.push(call.structured
          ? { role: "tool", tool_call_id: call.id, name: call.name, content: repeatDenial }
          : { role: "user", content: repeatDenial });
        continue;
      }
      RECENT_CALLS.add(callKey);

      // Observe budget: one observation per cycle, then force a conclusion.
      if (call.name === "ApplewormMem") {
        const parsed = parseApplewormMemArgs(String(call.args?.args || ""));
        if (parsed[0] === "observe") {
          OBSERVE_COUNT += 1;
          if (OBSERVE_COUNT > MAX_OBSERVE_PER_CYCLE) {
            const observeDenial = `OBSERVE_LIMIT: you already recorded one observation this cycle. Stop gathering and call done(summary) or escalate(reason, findings).`;
            transcript += `${observeDenial}\n`;
            messages.push(call.structured
              ? { role: "tool", tool_call_id: call.id, name: call.name, content: observeDenial }
              : { role: "user", content: observeDenial });
            continue;
          }
        }
      }

      const allow = hooksAllow({ tool_name: call.name, tool_input: call.args });
      if (!allow.ok) {
        const denial = `DENIED: ${allow.reason}`;
        transcript += `${denial}\n`;
        messages.push(call.structured
          ? { role: "tool", tool_call_id: call.id, name: call.name, content: denial }
          : { role: "user", content: denial });
        continue;
      }
      const result = runTool(call);
      if (result && typeof result === "object" && result.__control) {
        if (result.__control === "done") {
          status = "done";
          summary = result.summary;
          transcript += `done: ${summary}\n`;
        } else if (result.__control === "escalate") {
          status = "escalate";
          summary = `ESCALATE: ${result.reason}\nFINDINGS: ${result.findings}`;
          transcript += `${summary}\n`;
        }
        break;
      }
      const resultText = String(result ?? "");
      transcript += `${resultText}\n`;
      messages.push(call.structured
        ? { role: "tool", tool_call_id: call.id, name: call.name, content: resultText }
        : { role: "user", content: `Tool ${call.name} result:\n${resultText}` });
    }
    if (status === "done" || status === "escalate") break;
  }

  if (status === "no-result" && turns >= MAX_TURNS) {
    status = "maxturns";
    summary = `hit ${MAX_TURNS}-turn cap without done/escalate`;
    transcript += `[mlx] ${summary}\n`;
  }

  process.stdout.write(transcript + "\n");

  const record = {
    unix: Math.floor(Date.now() / 1000),
    status,
    turns,
    model,
    summary: clipText(summary, 4000),
    transcript_sha256: (() => { try { return crypto.createHash("sha256").update(transcript).digest("hex"); } catch { return ""; } })(),
  };
  try {
    fs.mkdirSync(MLX_HUNT_LOG_DIR, { recursive: true });
    appendJsonlLockedSync(path.join(MLX_HUNT_LOG_DIR, `${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`), record);
  } catch (e) {
    console.error("[mlx] failed to append structured log:", e?.message || e);
  }

    return { status, summary, turns, transcript };
  } finally {
    releaseHuntLock();
  }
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
  if (!localLLMEnabled()) {
    console.error("[mlx] APPLEWORM_LOCAL_LLM is not set to 1; refusing to run.");
    process.exitCode = 1;
    return;
  }
  const userPrompt = await readStdin();
  const n = CYCLES > 0 ? CYCLES : Infinity;
  let anyOk = false;
  for (let i = 1; i <= n; i++) {
    try {
      const r = await cycle(i, userPrompt);
      if (r.status === "done" || r.status === "escalate") anyOk = true;
      else process.exitCode = 1;
    } catch (e) {
      process.exitCode = 1;
      console.error(`[mlx] cycle ${i} error:`, e?.message || e);
    }
  }
  if (!anyOk && n !== Infinity) process.exitCode = 1;
}

main();

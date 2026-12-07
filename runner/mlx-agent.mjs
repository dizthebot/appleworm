// APPLEWORM Phase-2 local agentic harness — an OpenAI tool-calling loop around the local MLX model
// (mlx_lm.server) with a SMALL, READ-ONLY recon toolset. It does the mechanical legwork of a hunt
// sub-task locally (read/search the tree, inspect binaries, gather facts) and ESCALATES to frontier
// the moment the task needs cognition or a judgment.
//
// POLICY (CLAUDE.md TL;DR #5/#11) — LOCAL-FIRST but NON-AUTHORITATIVE:
//   * The local agent may only gather + summarize facts it verified via tools.
//   * It MUST NOT decide exploitability, emit a verdict, judge a Target Flag, or build/run a PoC.
//   * When the task needs bypass reasoning, PoC building, memory-safety judgment, or any verdict, it
//     calls escalate() with a precise fact summary — the caller hands that to frontier (Claude/Codex).
//   * Tools are READ-ONLY (read/grep/list + allowlisted read-only binary inspection). No writes, no
//     network, no arbitrary exec. Repo reads are confined to ROOT; binary inspection may target system
//     paths (public Apple binaries) via an allowlisted tool set only.
//
// Off by default (needs APPLEWORM_LOCAL_LLM=1 and a reachable mlx_lm.server). Bounded by maxTurns + timeout.
// Standalone smoke test:  APPLEWORM_LOCAL_LLM=1 node runner/mlx-agent.mjs "list the reachable parsers"

import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BASE = (process.env.APPLEWORM_LOCAL_LLM_URL || "http://127.0.0.1:8899/v1").replace(/\/+$/, "");
const MODEL = process.env.APPLEWORM_LOCAL_LLM_AGENT_MODEL
  || process.env.APPLEWORM_LOCAL_LLM_MODEL
  || process.env.APPLEWORM_LOCAL_LLM_FAST_MODEL
  || "mlx-community/Qwen2.5-14B-Instruct-4bit";
const ENABLED = process.env.APPLEWORM_LOCAL_LLM === "1";
function intEnv(v, d) { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.floor(n) : d; }
const MAX_TURNS = intEnv(process.env.APPLEWORM_LOCAL_AGENT_MAX_TURNS, 24);
const REQ_TIMEOUT_MS = intEnv(process.env.APPLEWORM_LOCAL_AGENT_REQ_TIMEOUT_MS, 120000);
const TOOL_OUT_CAP = intEnv(process.env.APPLEWORM_LOCAL_AGENT_TOOL_CAP, 8000); // chars per tool result

// Read-only binary-inspection allowlist. Values are the argv template; %F = target file. These are
// safe RE tools that never mutate and never touch the network.
const INSPECT = {
  file: ["file", "%F"],
  nm: ["nm", "-arch", "arm64", "%F"],
  "otool-l": ["otool", "-l", "%F"],
  "otool-tv": ["otool", "-tV", "%F"],
  strings: ["strings", "-n", "6", "%F"],
  lipo: ["lipo", "-info", "%F"],
};

// System roots a recon agent may inspect (public Apple code), plus the repo ROOT for reads/grep.
const INSPECT_ROOTS = ["/System/", "/usr/lib/", "/usr/bin/", "/usr/sbin/", "/Applications/", "/Library/", ROOT + "/"];
// Never read these even inside ROOT/home — obvious secrets.
const READ_DENY = [/\.ssh\//, /Keychains\//, /\/claude\.txt$/, /\.aws\//, /\.gnupg\//, /id_(rsa|ed25519)/, /\.env$/];

function clip(s, n = TOOL_OUT_CAP) { s = String(s ?? ""); return s.length > n ? s.slice(0, n) + `\n…[${s.length - n} more chars truncated]` : s; }
function denied(p) { return READ_DENY.some((re) => re.test(p)); }
function underRoot(p) { const r = path.resolve(p); return r === ROOT || r.startsWith(ROOT + path.sep); }
function inspectable(p) { const r = path.resolve(p); return INSPECT_ROOTS.some((root) => r.startsWith(root)); }

const TOOLS = [
  { type: "function", function: { name: "read_file", description: "Read a UTF-8 text file within the repo. Args: path (repo-relative or absolute under the repo), offset (1-based line, optional), limit (lines, optional, default 200).", parameters: { type: "object", properties: { path: { type: "string" }, offset: { type: "integer" }, limit: { type: "integer" } }, required: ["path"] } } },
  { type: "function", function: { name: "grep", description: "Search files for a regex (ripgrep if available, else grep -rn). Args: pattern, path (repo-relative dir/glob, optional; default repo root), max (results, optional).", parameters: { type: "object", properties: { pattern: { type: "string" }, path: { type: "string" }, max: { type: "integer" } }, required: ["pattern"] } } },
  { type: "function", function: { name: "list_dir", description: "List a directory within the repo. Args: path (repo-relative, optional; default repo root).", parameters: { type: "object", properties: { path: { type: "string" } }, required: [] } } },
  { type: "function", function: { name: "inspect", description: "Read-only binary inspection. Args: path (binary, may be a system path), tool (one of: file, nm, otool-l, otool-tv, strings, lipo).", parameters: { type: "object", properties: { path: { type: "string" }, tool: { type: "string" } }, required: ["path", "tool"] } } },
  { type: "function", function: { name: "escalate", description: "Stop and hand off to frontier (Claude/Codex). Use when the task needs bypass reasoning, PoC building, memory-safety judgment, or any verdict. Args: reason (what frontier cognition is needed), findings (the facts you verified so far).", parameters: { type: "object", properties: { reason: { type: "string" }, findings: { type: "string" } }, required: ["reason", "findings"] } } },
  { type: "function", function: { name: "done", description: "Finish. Args: summary (the facts you gathered; NO verdict/exploitability claim).", parameters: { type: "object", properties: { summary: { type: "string" } }, required: ["summary"] } } },
];

function runInspect(args) {
  const tool = String(args.tool || "");
  const tpl = INSPECT[tool];
  if (!tpl) return `error: unknown inspect tool '${tool}' (allowed: ${Object.keys(INSPECT).join(", ")})`;
  const target = path.resolve(String(args.path || ""));
  if (!inspectable(target)) return `error: '${target}' not in an inspectable root`;
  if (denied(target)) return "error: target is denied (secret path)";
  const argv = tpl.map((a) => (a === "%F" ? target : a));
  try { return clip(execFileSync(argv[0], argv.slice(1), { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 30000 })); }
  catch (e) { return `error: ${clip(e?.stderr || e?.message || String(e), 400)}`; }
}

function runRead(args) {
  const target = path.resolve(ROOT, String(args.path || ""));
  if (!underRoot(target)) return "error: read confined to the repo (use inspect for system binaries, or escalate)";
  if (denied(target)) return "error: denied (secret path)";
  let text;
  try { text = fs.readFileSync(target, "utf8"); } catch (e) { return `error: ${clip(e?.message || String(e), 200)}`; }
  const off = Math.max(1, intEnv(args.offset, 1));
  const lim = Math.max(1, intEnv(args.limit, 200));
  const lines = text.split("\n").slice(off - 1, off - 1 + lim);
  return clip(lines.map((l, i) => `${off + i}\t${l}`).join("\n"));
}

function runGrep(args) {
  const pattern = String(args.pattern || "");
  if (!pattern) return "error: empty pattern";
  const rel = String(args.path || ".");
  const target = path.resolve(ROOT, rel);
  if (!underRoot(target)) return "error: grep confined to the repo";
  const max = Math.max(1, intEnv(args.max, 60));
  const rg = ["rg", "-n", "--no-heading", "-m", String(max), "-e", pattern, target];
  const gp = ["grep", "-rnE", "-m", String(max), pattern, target];
  for (const argv of [rg, gp]) {
    try { return clip(execFileSync(argv[0], argv.slice(1), { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 30000 })); }
    catch (e) { if (e?.status === 1 && !e?.stderr) return "(no matches)"; /* try next */ }
  }
  return "(no matches or search unavailable)";
}

function execTool(name, args) {
  switch (name) {
    case "read_file": return runRead(args);
    case "grep": return runGrep(args);
    case "list_dir": { const t = path.resolve(ROOT, String(args.path || ".")); if (!underRoot(t)) return "error: confined to repo"; try { return clip(fs.readdirSync(t).join("\n")); } catch (e) { return `error: ${clip(e?.message, 200)}`; } }
    case "inspect": return runInspect(args);
    default: return `error: unknown tool ${name}`;
  }
}

async function chat(messages) {
  const res = await fetch(`${BASE}/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: MODEL, messages, tools: TOOLS, tool_choice: "auto", temperature: 0, max_tokens: 1024 }),
    signal: AbortSignal.timeout(REQ_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`local server ${res.status}`);
  return res.json();
}

const SYSTEM = `You are APPLEWORM's LOCAL recon agent. Gather facts for a hunt lead using the read-only tools (read_file, grep, list_dir, inspect). Report only what you verified with a tool.
HARD RULES: you do NOT decide exploitability, you do NOT emit verdicts, you do NOT build or run PoCs. The moment the task needs bypass reasoning, PoC building, memory-safety judgment, or any verdict, call escalate() with the facts. When you have gathered the requested facts, call done() with a factual summary (no exploitability claim). Prefer few, targeted tool calls.
Canonical project rules live in ./AGENTS.md and ./CLAUDE.md; read them if the task involves bounty boundaries, Gate-0 evidence, Target Flags, or interpreting a skill.`;

function safeJSON(s) { try { return JSON.parse(s || "{}"); } catch { return {}; } }
function parseParams(block) {
  const args = {};
  for (const p of String(block).matchAll(/<parameter=([\w.-]+)>\s*([\s\S]*?)\s*<\/parameter>/g)) args[p[1]] = p[2].trim();
  return args;
}
// Qwen3-Coder emits tool calls in its own <function=NAME><parameter=k>v</parameter></function> markup
// (and sometimes Hermes <tool_call>{json}</tool_call>). mlx_lm.server does not reliably convert those
// into OpenAI tool_calls, so we parse both out of the message content as a fallback.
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

// runLocalAgent: drive the bounded tool loop. Returns {status:"done"|"escalate"|"error"|"maxturns",
// summary, escalation, turns}. Best-effort: any transport error resolves to status:"error" so the
// caller falls back to a frontier path. Handles both OpenAI tool_calls and content-embedded tool markup.
export async function runLocalAgent({ task, maxTurns = MAX_TURNS } = {}) {
  if (!ENABLED) return { status: "error", summary: "local LLM disabled (APPLEWORM_LOCAL_LLM!=1)" };
  if (!task) return { status: "error", summary: "no task" };
  const messages = [{ role: "system", content: SYSTEM }, { role: "user", content: String(task) }];
  for (let turn = 0; turn < maxTurns; turn++) {
    let data;
    try { data = await chat(messages); } catch (e) { return { status: "error", summary: `local agent transport: ${e?.message || e}`, turns: turn }; }
    const msg = data?.choices?.[0]?.message;
    if (!msg) return { status: "error", summary: "empty response", turns: turn };
    const structured = Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0;
    const calls = structured
      ? msg.tool_calls.map((c) => ({ id: c.id, name: c.function?.name, args: safeJSON(c.function?.arguments) }))
      : parseToolCallsFromContent(msg.content).map((c, idx) => ({ id: `content-${turn}-${idx}`, name: c.name, args: c.args }));
    if (!calls.length) return { status: "done", summary: clip(msg.content || "", 4000), turns: turn }; // prose, no tool → treat as done
    messages.push(structured ? { role: "assistant", content: msg.content || "", tool_calls: msg.tool_calls } : { role: "assistant", content: msg.content || "" });
    for (const c of calls) {
      if (c.name === "done") return { status: "done", summary: clip(String(c.args.summary || msg.content || ""), 4000), turns: turn };
      if (c.name === "escalate") return { status: "escalate", escalation: { reason: clip(String(c.args.reason || ""), 1000), findings: clip(String(c.args.findings || ""), 4000) }, turns: turn };
      const result = execTool(c.name, c.args);
      messages.push(structured ? { role: "tool", tool_call_id: c.id, name: c.name, content: result } : { role: "user", content: `Tool ${c.name} result:\n${result}` });
    }
  }
  return { status: "maxturns", summary: `local agent hit ${maxTurns}-turn cap without done/escalate`, turns: maxTurns };
}

// CLI smoke test. Robust main check: /tmp is a symlink on macOS, so import.meta.url (realpath) won't
// equal `file://` + argv[1] (literal invocation path). Compare realpaths instead.
const cliMain = (() => { try { return !!process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url); } catch { return false; } })();
if (cliMain) {
  const task = process.argv.slice(2).join(" ") || "List the top-level directories of the repo and name the runner entrypoints.";
  if (!ENABLED) { console.error("set APPLEWORM_LOCAL_LLM=1 and start scripts/mlx-server.sh first"); process.exit(2); }
  runLocalAgent({ task }).then((r) => { process.stdout.write(JSON.stringify(r, null, 2) + "\n", () => process.exit(r.status === "error" ? 1 : 0)); });
}

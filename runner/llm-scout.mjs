#!/usr/bin/env node
// One-shot APPLEWORM prompt runner for scout lanes. Reads a bounded prompt from stdin,
// tries the available frontier backends in order, then falls back to local MLX
// advisory text when enabled. The caller owns feedback action/observation records.

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import { codexArgsForRoute, resolveCodexBin, resolveCodexRoute } from "./codex-model.mjs";
import { ensureHeadroomProxy } from "./headroom.mjs";
import { hunterSandboxCommand, hunterSourceWriteGate } from "./hunter-source-sandbox.mjs";
import { runK3Agent, k3Available } from "./k3-agent.mjs";
import { runVeniceAgent, veniceAvailable, veniceConfig, veniceProfileForRole } from "./venice-agent.mjs";
import { appendJsonlLockedSync } from "./locked-file.mjs";
import { localLLMChat, localLLMEnabled, localLLMHealthy, localLLMModel } from "./local-llm.mjs";

const SELF = fileURLToPath(import.meta.url);
const ROOT = path.resolve(path.dirname(SELF), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const DEFAULT_BACKENDS = "venice,claude,codex,k3,mlx";
export function resolveScoutBackends(value = process.env.APPLEWORM_LLM_SCOUT_BACKENDS) {
  return String(value || DEFAULT_BACKENDS)
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}
const BACKENDS = resolveScoutBackends();
const MAX_TURNS = positiveInt(process.env.APPLEWORM_MAX_TURNS, 18);
const TIMEOUT_MS = positiveInt(process.env.APPLEWORM_LLM_SCOUT_TIMEOUT_MS || process.env.APPLEWORM_CODEX_CYCLE_TIMEOUT_MS, 45 * 60 * 1000);
const CLAUDE_MODEL = process.env.APPLEWORM_LLM_SCOUT_CLAUDE_MODEL || process.env.APPLEWORM_MODEL || "claude-opus-5-5";
const CODEX_BIN = resolveCodexBin();
const CODEX_ROUTE = resolveCodexRoute("hunt");
const CODEX_SANDBOX = process.env.APPLEWORM_LLM_SCOUT_CODEX_SANDBOX || process.env.APPLEWORM_CODEX_SANDBOX || "danger-full-access";
const K3_REASONING = process.env.APPLEWORM_LLM_SCOUT_K3_REASONING_EFFORT || process.env.APPLEWORM_K3_REASONING_EFFORT || "medium";
const VENICE_PROFILE = veniceProfileForRole("scout");
const VENICE_MODEL = veniceConfig(VENICE_PROFILE).model;
const OUTPUT_PATH = resolveScoutOutputPath(process.env.APPLEWORM_LLM_SCOUT_OUTPUT);
const MODEL_TASK_OUTCOMES = process.env.APPLEWORM_MODEL_TASK_OUTCOMES || path.join(ROOT, "data", "learning", "model_task_outcomes.jsonl");
const REQUIRED_SCOUT_FIELDS = [
  "candidate",
  "source_intel",
  "apple_victim",
  "delivery",
  "attacker_field",
  "primitive_hypothesis",
  "first_cheap_proof",
  "expected_gate0",
  "not_duplicate",
  "next_skill",
];
// Typed zero-candidate outcome: a truthful "this packet has no concrete
// candidate" result must validate (and park the scout row) instead of being
// forced into 2-4 padded repeat/interaction-only candidates. Only valid when
// the artifact carries no candidate block at all.
const NO_CANDIDATE_FIELDS = ["no_candidate", "source_intel", "exclusion", "next_evidence_needed"];
export const NO_CANDIDATE_REASONS = new Set([
  "no-delivery-bridge",
  "cue-covered-by-existing-leads",
  "victim-absent-on-build",
  "packet-out-of-scope",
]);

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function resolveScoutOutputPath(value) {
  if (!value) return "";
  const resolved = path.resolve(ROOT, value);
  const allowedRoot = path.join(ROOT, "work", "leads") + path.sep;
  if (!resolved.startsWith(allowedRoot)) {
    throw new Error(`APPLEWORM_LLM_SCOUT_OUTPUT must be under work/leads: ${value}`);
  }
  return resolved;
}

function writeScoutOutput(text) {
  if (!OUTPUT_PATH) return false;
  fs.mkdirSync(path.dirname(OUTPUT_PATH), { recursive: true });
  fs.writeFileSync(OUTPUT_PATH, `${normalizeScoutArtifactText(text)}\n`, "utf8");
  console.error(`[llm-scout] wrote output=${path.relative(ROOT, OUTPUT_PATH)}`);
  return true;
}

function clip(value, max = 500) {
  const text = String(value || "").replace(/\s+/g, " ").trim();
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 3))}...`;
}

export function validateBackendScoutOutput(text, context = {}) {
  const normalized = normalizeScoutArtifactText(text);
  const result = validateScoutArtifactText(normalized, context);
  if (!result.ok) {
    const err = new Error(`invalid scout artifact: ${result.errors.slice(0, 8).join("; ")}`);
    err.validation = result;
    throw err;
  }
  return { text: normalized, result };
}

export function modelTaskOutcomeForScoutAttempt({ backend, model, outcome, correct, falseNegative = false, oracle, artifact = "", note = "" } = {}) {
  const task = "leadgen:zero-click-scout";
  const backendName = String(backend || "unknown").trim() || "unknown";
  const modelName = String(model || backendName).trim() || backendName;
  const outcomeName = String(outcome || (correct ? "contract-pass" : "contract-fail")).trim();
  return {
    unix: Math.floor(Date.now() / 1000),
    backend: backendName,
    model: modelName,
    task_class: task,
    combo: `${backendName}:${modelName}+llm-scout-output-contract`,
    outcome: outcomeName,
    correct: Boolean(correct),
    false_negative: Boolean(falseNegative),
    oracle: String(oracle || "llm-scout deterministic output contract").trim(),
    artifact: String(artifact || "").trim(),
    note: clip(note),
  };
}

export function appendScoutModelTaskOutcome(row, opts = {}) {
  if (!row || process.env.APPLEWORM_LLM_SCOUT_MODEL_TASK_LEDGER === "0") return false;
  const file = opts.file || MODEL_TASK_OUTCOMES;
  const maxRows = positiveInt(opts.maxRows || process.env.APPLEWORM_LLM_SCOUT_MODEL_TASK_MAX_ROWS, 0);
  try {
    appendJsonlLockedSync(file, row, maxRows > 0 ? { maxRows } : {});
    return true;
  } catch (e) {
    console.error(`[llm-scout] model_task_outcomes append failed: ${e?.message || e}`);
    return false;
  }
}

export function scoutBackendModel(backend) {
  switch (backend) {
    case "claude":
      return CLAUDE_MODEL;
    case "codex":
      return CODEX_ROUTE?.label || CODEX_ROUTE?.model || "codex";
    case "k3":
      return `kimi-k3/${K3_REASONING}`;
    case "venice":
      return VENICE_MODEL;
    case "mlx":
      return localLLMModel(process.env.APPLEWORM_LLM_SCOUT_MLX_PROFILE || "quality");
    default:
      return backend || "unknown";
  }
}

export function normalizeClaudeTranscriptMessages(messages) {
  let streamed = "";
  let finalResult = "";
  for (const msg of messages || []) {
    const result = typeof msg?.result === "string" ? msg.result : "";
    if (result.trim()) {
      finalResult = result;
      continue;
    }
    if (msg?.type === "assistant" && Array.isArray(msg?.message?.content)) {
      for (const c of msg.message.content) if (c?.type === "text") streamed += c.text;
    }
  }
  return String(finalResult || streamed).trim();
}

export function normalizeSuccessfulSpawnOutput(stdout, stderr) {
  const out = String(stdout || "").trim();
  if (out) return out;
  return String(stderr || "").trim();
}

export function normalizeScoutArtifactText(text) {
  const trimmed = String(text || "").trim();
  const fenced = trimmed.match(/^```(?:[A-Za-z0-9_-]+)?[ \t]*\r?\n([\s\S]*?)\r?\n```[ \t]*$/);
  if (!fenced) return trimmed;
  return fenced[1].trim();
}

export function validateScoutArtifactText(text, context = {}) {
  const normalizedText = normalizeScoutArtifactText(text);
  if (/^\s*no_candidate\s*=/m.test(normalizedText)) {
    return validateNoCandidateArtifact(normalizedText, normalizeScoutValidationContext(context));
  }
  const errors = [];
  const blocks = [];
  let current = null;
  const allowed = new Set(REQUIRED_SCOUT_FIELDS);
  const scoutContext = normalizeScoutValidationContext(context);
  const lines = normalizeScoutArtifactText(text).split(/\r?\n/);

  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) {
      errors.push(`malformed line outside key=value contract: ${line}`);
      continue;
    }
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (!allowed.has(key)) {
      errors.push(`unknown field ${key}`);
      continue;
    }
    if (key === "candidate") {
      current = { seen: new Map(), values: new Map() };
      blocks.push(current);
    }
    if (!current) {
      errors.push(`field before candidate: ${key}`);
      continue;
    }
    if (!value) errors.push(`candidate ${blocks.length} empty ${key}`);
    current.seen.set(key, (current.seen.get(key) || 0) + 1);
    current.values.set(key, value);
  }

  if (blocks.length < 2 || blocks.length > 4) {
    errors.push(`candidate count ${blocks.length} outside required range 2-4`);
  }
  blocks.forEach((block, idx) => {
    for (const field of REQUIRED_SCOUT_FIELDS) {
      const count = block.seen.get(field) || 0;
      if (count === 0) errors.push(`candidate ${idx + 1} missing ${field}`);
      if (count > 1) errors.push(`candidate ${idx + 1} duplicate ${field}`);
    }
    validateScoutCandidateSemantics(block, idx + 1, errors, scoutContext);
  });

  return { ok: errors.length === 0, candidateCount: blocks.length, errors };
}

function validateNoCandidateArtifact(text, scoutContext) {
  const errors = [];
  const allowed = new Set(NO_CANDIDATE_FIELDS);
  const seen = new Map();
  const values = new Map();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) {
      errors.push(`malformed line outside key=value contract: ${line}`);
      continue;
    }
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (key === "candidate") {
      errors.push("no_candidate artifact must not contain candidate blocks");
      continue;
    }
    if (!allowed.has(key)) {
      errors.push(`unknown field ${key} in no_candidate artifact`);
      continue;
    }
    seen.set(key, (seen.get(key) || 0) + 1);
    values.set(key, value);
    if (!value) errors.push(`no_candidate empty ${key}`);
  }
  for (const field of NO_CANDIDATE_FIELDS) {
    const count = seen.get(field) || 0;
    if (count === 0) errors.push(`no_candidate missing ${field}`);
    if (count > 1) errors.push(`no_candidate duplicate ${field}`);
  }
  const reason = String(values.get("no_candidate") || "").toLowerCase();
  if (reason && !NO_CANDIDATE_REASONS.has(reason)) {
    errors.push(`no_candidate reason ${reason} not in typed enum (${[...NO_CANDIDATE_REASONS].join("|")})`);
  }
  for (const field of ["source_intel", "exclusion"]) {
    if (values.get(field) && !textMatchesScoutContext(values.get(field), scoutContext)) {
      errors.push(`no_candidate ${field} does not reference scout packet cue/lead (${scoutContext.identities.join(", ")})`);
    }
  }
  return { ok: errors.length === 0, candidateCount: 0, noCandidate: errors.length === 0 ? reason : "", errors };
}

function normalizeScoutValidationContext(context = {}) {
  const promptText = typeof context === "string" ? context : context.promptText;
  const required = [];
  if (Array.isArray(context?.requiredIdentities)) required.push(...context.requiredIdentities);
  required.push(...extractScoutPacketIdentities(promptText || ""));
  const identities = [...new Set(required.map((v) => String(v || "").trim()).filter(Boolean))];
  const needles = [...new Set(identities.flatMap(identityNeedles).filter((v) => v.length >= 8))];
  return { identities, needles };
}

function extractScoutPacketIdentities(promptText) {
  const identities = [];
  const found = new Set();
  let inPacket = false;
  let packetKeyStarted = false;
  for (const raw of String(promptText || "").split(/\r?\n/)) {
    if (/^##\s+Scout Packet\b/i.test(raw.trim())) {
      inPacket = true;
      continue;
    }
    if (!inPacket) continue;
    const m = raw.match(/^(cue|lead)=\s*(.+?)\s*$/);
    if (!m) {
      if (packetKeyStarted) break;
      continue;
    }
    packetKeyStarted = true;
    if (found.has(m[1])) continue;
    const value = m[2].trim();
    if (!value || /^(?:none|unknown|n\/a)$/i.test(value)) continue;
    found.add(m[1]);
    identities.push(value);
    if (found.has("cue") && found.has("lead")) break;
  }
  return identities;
}

function identityNeedles(value) {
  const raw = String(value || "").toLowerCase().trim();
  const stripped = raw
    .replace(/^(?:yield:|zero-click-scout:)/, "")
    .replace(/^research-intel-/, "");
  return [
    raw,
    stripped,
    compactIdentity(raw),
    compactIdentity(stripped),
  ];
}

function compactIdentity(value) {
  return String(value || "").toLowerCase().replace(/[^a-z0-9]+/g, "");
}

function textMatchesScoutContext(value, context) {
  if (!context?.needles?.length) return true;
  const raw = String(value || "").toLowerCase();
  const compact = compactIdentity(value);
  return context.needles.some((needle) => raw.includes(needle) || compact.includes(compactIdentity(needle)));
}

function validateScoutCandidateSemantics(block, candidateNumber, errors, scoutContext = {}) {
  const fieldValue = (field) => String(block.values?.get(field) || "");
  const firstCheapProof = fieldValue("first_cheap_proof");
  const expectedGate0 = fieldValue("expected_gate0");
  const appleVictim = fieldValue("apple_victim");
  const sourceIntel = fieldValue("source_intel");
  const notDuplicate = fieldValue("not_duplicate");

  if (referencesCacheUnawareSystemMachO(firstCheapProof)) {
    errors.push(`candidate ${candidateNumber} first_cheap_proof references /System/Library Mach-O without test -f or dyld cache admission`);
  }
  if (usesDyldInfoOnSharedCache(firstCheapProof)) {
    errors.push(`candidate ${candidateNumber} first_cheap_proof uses dyld_info on a shared cache; use bounded ipsw dyld image/str/xref/disass`);
  }
  for (const [field, value] of [["first_cheap_proof", firstCheapProof], ["expected_gate0", expectedGate0]]) {
    if (usesBareLogCommand(value)) {
      errors.push(`candidate ${candidateNumber} ${field} uses bare log command; use absolute /usr/bin/log`);
    }
  }
  if (!namesConcreteAppleVictim(appleVictim)) {
    errors.push(`candidate ${candidateNumber} apple_victim must name one concrete Apple victim process or service`);
  }
  if (!textMatchesScoutContext(sourceIntel, scoutContext)) {
    errors.push(`candidate ${candidateNumber} source_intel does not reference scout packet cue/lead (${scoutContext.identities.join(", ")})`);
  }
  if (!textMatchesScoutContext(notDuplicate, scoutContext)) {
    errors.push(`candidate ${candidateNumber} not_duplicate does not reference scout packet cue/lead (${scoutContext.identities.join(", ")})`);
  }
}

function referencesCacheUnawareSystemMachO(value) {
  const text = String(value || "");
  if (!/\/System\/Library\//.test(text)) return false;
  if (!/(^|[`\s;&|()])(?:nm|otool|objdump|jtool2|strings)\b/.test(text)) return false;
  return !/\btest\s+-f\b/.test(text) && !/\bdyld(?:[-_\s]+shared)?[-_\s]+cache\b/i.test(text);
}

function usesBareLogCommand(value) {
  const text = String(value || "");
  if (!/(^|[`\s;&|()])log\s+(?:show|stream)\b/.test(text)) return false;
  return !/(^|[`\s;&|()])\/usr\/bin\/log\s+(?:show|stream)\b/.test(text);
}

function usesDyldInfoOnSharedCache(value) {
  const text = String(value || "");
  return /(^|[`\s;&|()])dyld_info\b[^\n]*(?:dyld_shared_cache|shared[-_ ]cache)/i.test(text);
}

function namesConcreteAppleVictim(value) {
  const text = String(value || "").trim();
  if (!text) return false;
  if (/\b(?:to be pinned|tbd|unknown|unresolved|possible|candidates?:|one of|which of those)\b/i.test(text)) return false;
  if (/\bor\b/i.test(text)) return false;
  if (/\(\s*and\b/i.test(text) || /\band the\b/i.test(text)) return false;
  return /^[A-Za-z0-9_.-]+(?:\s+(?:spawned|launched|hosted)\s+by\b.*)?(?:,.*)?$/.test(text);
}

function validateScoutArtifactFile(filePath, promptFilePath = "") {
  const resolved = path.resolve(ROOT, filePath || "");
  const allowedRoot = path.join(ROOT, "work", "leads") + path.sep;
  if (!resolved.startsWith(allowedRoot)) {
    return { ok: false, candidateCount: 0, errors: [`scout artifact path must be under work/leads: ${filePath}`] };
  }
  let text = "";
  try {
    text = fs.readFileSync(resolved, "utf8");
  } catch (e) {
    return { ok: false, candidateCount: 0, errors: [`failed to read scout artifact: ${e?.message || e}`] };
  }
  const context = {};
  if (promptFilePath) {
    const promptResolved = path.resolve(ROOT, promptFilePath);
    if (!promptResolved.startsWith(allowedRoot)) {
      return { ok: false, candidateCount: 0, errors: [`scout prompt path must be under work/leads: ${promptFilePath}`] };
    }
    try {
      context.promptText = fs.readFileSync(promptResolved, "utf8");
    } catch (e) {
      return { ok: false, candidateCount: 0, errors: [`failed to read scout prompt: ${e?.message || e}`] };
    }
  }
  return validateScoutArtifactText(text, context);
}

export function scoutSystemPrompt() {
  const outputContract = OUTPUT_PATH
    ? `Print only the 2-4 required candidate blocks to stdout; the wrapper will write ${path.relative(ROOT, OUTPUT_PATH)} and validate it. Do not write zero_click_scout.md yourself.`
    : "If you cannot write files, print the 2-4 required candidates to stdout.";
  const noCandidateContract = `If and only if the packet yields no concrete candidate, print exactly one zero-candidate block instead and no candidate lines: no_candidate=<${[...NO_CANDIDATE_REASONS].join("|")}>, source_intel=<packet cue/lead>, exclusion=<packet-linked evidence why no candidate exists>, next_evidence_needed=<evidence that would reopen this cue>. Never pad with repeat or user-interaction-only candidates.`;
  return `Authorized local APPLEWORM zero-click scout. Work only inside ${ROOT}. Do not target third-party systems, collect unrelated user data, persist access, evade detection, or operate outside local test assets. This is candidate ideation only: do not mark anything verified, package-ready, duplicate, dead, or hard-wall. Do not run target triggers. Do not edit APPLEWORM source/control-plane paths. If tool access is available, read only the context named in the prompt and write runtime artifacts only under work/leads/. The wrapper records the feedback action/observation; do not create extra feedback rows. Every apple_victim must name exactly one concrete Apple victim process or service, never alternatives. source_intel and not_duplicate must each cite the Scout Packet cue or lead, so an off-cue candidate cannot pass by name-dropping unrelated bounty context. A first_cheap_proof inspecting a /System/Library Mach-O must first use test -f and, when absent, use dyld shared cache admission via bounded ipsw dyld image/str/xref/disass instead of treating the install-name path as a standalone file; dyld_info is not a shared-cache fallback. Use absolute /usr/bin/log for log show or log stream commands. ${outputContract} ${noCandidateContract}`;
}

function wrappedPrompt(prompt) {
  return `${scoutSystemPrompt()}\n\n${prompt}`;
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

function isProviderFailure(text) {
  if (text && typeof text === "object" && text.provider) return true;
  const message = text?.message || text;
  return /usage limit|extra usage|weekly limit|monthly limit|plan limit|out of (?:usage|credits)|insufficient balance|account is suspended|(?:oauth |refresh )?token has expired|(?:invalid )?api key not configured|invalid api key|please run \/login|not authenticated|authentication failed|failed to authenticate|(?:oauth )?token (?:has been )?revoked|please log in again|\b401\b|requires login|unauthorized|quota (?:cooldown active|exhausted)|local MLX unhealthy|process exited with code|spawn\b.*(?:claude|codex)|enoent|etimedout|socket hang up|econnreset|rate.?limit|temporarily unavailable/i.test(String(message || ""));
}

export function classifyScoutFailure(logText) {
  const lines = String(logText || "").split(/\r?\n/);
  if (!lines.some((line) => line.includes("[llm-scout] all backends failed"))) return "contract";
  // Prefer typed per-backend class markers emitted by the runScout catch block;
  // multi-line error banners (e.g. the Codex CLI usage-limit banner) defeat the
  // per-line prose scan below, so the loop records the class it already computed.
  const markers = lines
    .map((line) => /^\[llm-scout\] class=(provider|contract) backend=\S+\s*$/.exec(line))
    .filter(Boolean)
    .map((m) => m[1]);
  if (markers.length > 0) return markers.every((cls) => cls === "provider") ? "provider" : "contract";
  // Legacy fallback for logs without typed markers: group each backend summary
  // line with its unprefixed continuation lines (multi-line CLI banners) and
  // test the joined block, not just the first physical line.
  const blocks = [];
  let current = null;
  for (const line of lines) {
    const head = /^\[llm-scout\] (?:venice|claude|codex|k3|mlx): (.*)$/.exec(line);
    if (head) {
      if (current) blocks.push(current);
      current = head[1];
    } else if (current && !line.startsWith("[llm-scout]")) {
      current += "\n" + line;
    }
  }
  if (current) blocks.push(current);
  return blocks.length > 0 && blocks.every(isProviderFailure) ? "provider" : "contract";
}

async function runClaude(prompt) {
  const { query } = await import("@anthropic-ai/claude-agent-sdk");
  Object.assign(process.env, await ensureHeadroomProxy("anthropic"));
  const policy = scoutAgentPolicy();
  const messages = [];
  for await (const msg of query({
    prompt: wrappedPrompt(prompt),
    options: {
      model: CLAUDE_MODEL,
      maxTurns: MAX_TURNS,
      permissionMode: "bypassPermissions",
      settingSources: ["project"],
      allowedTools: policy.allowedTools,
      disallowedTools: policy.disallowedTools,
      hooks: { PreToolUse: [{ hooks: policy.hooks }] },
      cwd: policy.cwd,
    },
  })) {
    messages.push(msg);
  }
  const transcript = normalizeClaudeTranscriptMessages(messages);
  if (!transcript.trim()) throw new Error("Claude returned empty transcript");
  return transcript.trim();
}

async function runCodex(prompt) {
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
  const wrapped = hunterSandboxCommand(ROOT, CODEX_BIN, args, process.env);
  const r = spawnSync(wrapped.command, wrapped.args, {
    cwd: ROOT,
    input: wrappedPrompt(prompt),
    encoding: "utf8",
    timeout: TIMEOUT_MS,
    maxBuffer: 64 * 1024 * 1024,
  });
  const failureOut = `${r.stdout || ""}\n${r.stderr || ""}`.trim();
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(failureOut || `Codex exited status=${r.status}`);
  const out = normalizeSuccessfulSpawnOutput(r.stdout, r.stderr);
  if (!out) throw new Error("Codex returned empty transcript");
  return out;
}

async function runK3(prompt) {
  if (!k3Available()) throw new Error("Kimi K3 API key not configured");
  Object.assign(process.env, await ensureHeadroomProxy("k3"));
  const { transcript } = await runK3Agent({
    prompt,
    system: scoutSystemPrompt(),
    maxTurns: MAX_TURNS,
    reasoningEffort: K3_REASONING,
    ...scoutAgentPolicy(),
  });
  if (!transcript.trim()) throw new Error("Kimi K3 returned empty transcript");
  return transcript.trim();
}

async function runVenice(prompt) {
  if (!veniceAvailable(VENICE_PROFILE)) throw new Error("Venice API key not configured");
  const { transcript } = await runVeniceAgent({
    prompt,
    system: scoutSystemPrompt(),
    profile: VENICE_PROFILE,
    maxTurns: MAX_TURNS,
    ...scoutAgentPolicy(),
    timeoutMs: TIMEOUT_MS,
  });
  if (!transcript.trim()) throw new Error("Venice returned empty transcript");
  return transcript.trim();
}

async function runMLX(prompt) {
  if (!localLLMEnabled()) throw new Error("local MLX disabled");
  if (!(await localLLMHealthy())) throw new Error("local MLX unhealthy");
  const text = await localLLMChat({
    system: scoutSystemPrompt(),
    user: prompt,
    maxTokens: positiveInt(process.env.APPLEWORM_LLM_SCOUT_MLX_MAX_TOKENS, 4096),
    temperature: 0.2,
    profile: process.env.APPLEWORM_LLM_SCOUT_MLX_PROFILE || "quality",
  });
  if (!text) throw new Error("local MLX returned empty transcript");
  return text;
}

function gate0(input) {
  const tool = input?.tool_name;
  const fp = input?.tool_input?.file_path || "";
  if ((tool === "Write" || tool === "Edit") && /findings?\//i.test(fp)) {
    return {
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: "GATE-0: scout lanes may not write findings or package-ready claims.",
      },
    };
  }
  return {};
}

export function scoutAgentPolicy() {
  return {
    allowedTools: ["Read", "Grep", "Glob", "Bash", "Write", "Edit"],
    disallowedTools: ["Bash(sudo *)", "Bash(rm -rf *)", "Bash(rm *)", "Bash(git rebase*)", "Bash(git reset --hard*)", "Bash(git push --force*)", "Bash(git push -f *)"],
    hooks: [hunterSourceWriteGate(ROOT), gate0],
    cwd: ROOT,
  };
}

async function main() {
  const prompt = await readStdin();
  if (!prompt) {
    console.error("[llm-scout] empty stdin prompt");
    process.exitCode = 2;
    return;
  }
  const failures = [];
  const runners = {
    venice: runVenice,
    claude: runClaude,
    codex: runCodex,
    k3: runK3,
    mlx: runMLX,
  };
  for (const backend of BACKENDS) {
    const fn = runners[backend];
    if (!fn) {
      failures.push(`${backend}: unknown backend`);
      continue;
    }
    try {
      console.error(`[llm-scout] trying ${backend}`);
      const out = await fn(prompt);
      // Enforce the scout-packet cue/lead guards at backend-selection time too:
      // a cue-missing artifact must reject inline so the loop falls through to
      // the next backend instead of declaring success and stranding the lane.
      const validated = validateBackendScoutOutput(out, { promptText: prompt });
      console.error(`[llm-scout] backend=${backend} validated candidate_count=${validated.result.candidateCount}${validated.result.noCandidate ? ` no_candidate=${validated.result.noCandidate}` : ""}`);
      appendScoutModelTaskOutcome(modelTaskOutcomeForScoutAttempt({
        backend,
        model: scoutBackendModel(backend),
        outcome: "contract-pass",
        correct: true,
        oracle: "llm-scout deterministic output contract",
        artifact: OUTPUT_PATH ? path.relative(ROOT, OUTPUT_PATH) : "",
        note: `candidate_count=${validated.result.candidateCount}${validated.result.noCandidate ? ` no_candidate=${validated.result.noCandidate}` : ""}`,
      }));
      if (!writeScoutOutput(validated.text)) console.log(validated.text);
      return;
    } catch (e) {
      const msg = e?.message || String(e);
      const providerFailure = isProviderFailure(e);
      failures.push(`${backend}: ${msg}`);
      console.error(`[llm-scout] ${backend} failed: ${msg}`);
      // Typed per-backend class marker: classifyScoutFailure consumes these so a
      // multi-line error banner (e.g. the Codex CLI usage-limit banner) cannot
      // defeat the per-line prose scan of the trailing failure summary.
      console.error(`[llm-scout] class=${providerFailure ? "provider" : "contract"} backend=${backend}`);
      if (!providerFailure) {
        appendScoutModelTaskOutcome(modelTaskOutcomeForScoutAttempt({
          backend,
          model: scoutBackendModel(backend),
          outcome: /^invalid scout artifact:/i.test(msg) ? "contract-fail" : "backend-fail",
          correct: false,
          falseNegative: false,
          oracle: "llm-scout deterministic output contract",
          artifact: OUTPUT_PATH ? path.relative(ROOT, OUTPUT_PATH) : "",
          note: msg,
        }));
      }
      if (backend === "claude" && !providerFailure) {
        console.error("[llm-scout] treating Claude failure as retryable by fallback backends");
      }
    }
  }
  console.error("[llm-scout] all backends failed");
  for (const failure of failures) console.error(`[llm-scout] ${failure}`);
  process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === SELF) {
  if (process.argv[2] === "--classify-failure") {
    try {
      console.log(classifyScoutFailure(fs.readFileSync(process.argv[3], "utf8")));
    } catch (e) {
      console.error(`[llm-scout] failed to read log: ${e?.message || e}`);
      process.exitCode = 1;
    }
  } else if (process.argv[2] === "--validate-output") {
    const result = validateScoutArtifactFile(process.argv[3], process.argv[4]);
    if (!result.ok) {
      for (const err of result.errors) console.error(`[llm-scout] invalid output: ${err}`);
      process.exitCode = 1;
    } else {
      console.error(`[llm-scout] validated candidate_count=${result.candidateCount}${result.noCandidate ? ` no_candidate=${result.noCandidate}` : ""}`);
    }
  } else {
    main();
  }
}

// Kimi K3 API agent loop (OpenAI-compatible Chat Completions + function calling).
// Lightweight fallback when Claude/Codex are unavailable. No external SDK required;
// uses Node's built-in fetch.

import { execFileSync } from "node:child_process";
import { bashTimeoutCapMs, runBoundedCommand } from "./bounded-command.mjs";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { writeJsonLockedAtomicSync } from "./locked-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const DEFAULT_BASE_URL = "https://api.moonshot.ai/v1";
const DEFAULT_MODEL = "kimi-k3";
const DEFAULT_REASONING_EFFORT = "max";
const DEFAULT_MAX_TURNS = 60;
const DEFAULT_MAX_TOKENS = 8192;
const DEFAULT_TIMEOUT_MS = 300000;
const DEFAULT_QUOTA_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function k3ProviderStateFile() {
  return process.env.APPLEWORM_K3_PROVIDER_STATE_FILE || path.join(ROOT, "data", "learning", "k3_provider_state.json");
}

function readK3KeyFile() {
  const candidates = [
    process.env.APPLEWORM_K3_KEY_FILE,
    path.join(process.env.HOME && fs.existsSync(process.env.HOME) ? process.env.HOME : os.userInfo().homedir, ".appleworm_k3_key"),
  ].filter(Boolean);
  for (const fp of candidates) {
    try {
      return fs.readFileSync(fp, "utf8").replace(/\s+/g, "");
    } catch {}
  }
  return "";
}

function readK3QuotaCircuit() {
  try {
    const state = JSON.parse(fs.readFileSync(k3ProviderStateFile(), "utf8"));
    if (
      state?.failureKind === "quota-exhausted" &&
      Number.isFinite(state.retryAfterMs) &&
      Date.now() < state.retryAfterMs
    ) {
      return state;
    }
  } catch {}
  return null;
}

function writeK3QuotaCircuit(reason) {
  const stateFile = k3ProviderStateFile();
  const cooldownMs = positiveInt(process.env.APPLEWORM_K3_QUOTA_COOLDOWN_MS, DEFAULT_QUOTA_COOLDOWN_MS);
  const state = {
    failureKind: "quota-exhausted",
    retryAfterMs: Date.now() + cooldownMs,
    reason,
  };
  writeJsonLockedAtomicSync(stateFile, state);
  return state;
}

function clearK3QuotaCircuit() {
  try {
    fs.rmSync(k3ProviderStateFile(), { force: true });
  } catch {}
}

function structuredK3Failure(status, text) {
  let errorType = "";
  try {
    errorType = String(JSON.parse(text)?.error?.type || "");
  } catch {}
  if (status === 429 && errorType === "exceeded_current_quota_error") {
    return { failureKind: "quota-exhausted", errorType };
  }
  return { failureKind: status === 429 || status >= 500 ? "transient" : "rejected", errorType };
}

export class OpenAICompatibleProviderError extends Error {
  constructor(message, { provider = "openai-compatible", status = 0, failureKind = "rejected", retryAfterMs = 0 } = {}) {
    super(message);
    this.name = "OpenAICompatibleProviderError";
    this.provider = provider;
    this.status = status;
    this.failureKind = failureKind;
    this.retryAfterMs = retryAfterMs;
  }
}

export class K3ProviderError extends OpenAICompatibleProviderError {
  constructor(message, { status = 0, failureKind = "rejected", retryAfterMs = 0 } = {}) {
    super(message, { provider: "k3", status, failureKind, retryAfterMs });
    this.name = "K3ProviderError";
  }
}

export function isK3ProviderError(error) {
  return error instanceof K3ProviderError;
}

export function k3Config() {
  // Route through the local Headroom K3 token-saving proxy when available,
  // unless the operator explicitly set a different APPLEWORM_K3_BASE_URL. The
  // proxy forwards the client's Authorization header, so we read the real key
  // from ~/.appleworm_k3_key instead of sending the old "headroom" placeholder.
  const explicitBaseUrl = process.env.APPLEWORM_K3_BASE_URL || "";
  const baseUrl = (explicitBaseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
  const model = process.env.APPLEWORM_K3_MODEL || DEFAULT_MODEL;
  let apiKey = process.env.APPLEWORM_K3_API_KEY || process.env.MOONSHOT_API_KEY || process.env.KIMI_API_KEY || "";
  const reasoningEffort = process.env.APPLEWORM_K3_REASONING_EFFORT || DEFAULT_REASONING_EFFORT;
  const maxTokens = positiveInt(process.env.APPLEWORM_K3_MAX_TOKENS, DEFAULT_MAX_TOKENS);
  // When traffic goes through the local Headroom K3 proxy, the proxy itself
  // supplies the upstream Moonshot API key (from ~/.appleworm_k3_key). The OpenAI
  // client still needs a non-empty Authorization header, so use a placeholder
  // rather than reporting K3 unavailable and falling back to the more expensive
  // Codex path.
  const headroomK3Url = process.env.APPLEWORM_HEADROOM_K3_URL || "http://127.0.0.1:8789";
  const normalizedHeadroomK3Url = headroomK3Url.replace(/\/+$/, "");
  const viaHeadroomK3 = !!explicitBaseUrl && (
    baseUrl === normalizedHeadroomK3Url || baseUrl === `${normalizedHeadroomK3Url}/v1`
  );
  if (!apiKey && viaHeadroomK3 && /127\.0\.0\.1|localhost/.test(normalizedHeadroomK3Url)) {
    apiKey = process.env.APPLEWORM_HEADROOM_K3_TOKEN || readK3KeyFile() || "";
  }
  return { baseUrl, model, apiKey, reasoningEffort, maxTokens, hasAuth: !!apiKey, viaHeadroomK3 };
}

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function nonNegativeInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

export async function probeK3Health({ timeoutMs = 8000 } = {}) {
  const cfg = k3Config();
  if (!cfg.hasAuth) return { ok: false, reason: "missing-auth", status: 0, viaHeadroomK3: cfg.viaHeadroomK3 };
  const cachedQuota = readK3QuotaCircuit();
  if (cachedQuota) {
    return {
      ok: false,
      reason: cachedQuota.reason,
      status: 429,
      failureKind: cachedQuota.failureKind,
      retryAfterMs: cachedQuota.retryAfterMs,
      cached: true,
      viaHeadroomK3: cfg.viaHeadroomK3,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${cfg.baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "authorization": `Bearer ${cfg.apiKey}`,
      },
      body: JSON.stringify({
        model: cfg.model,
        messages: [{ role: "user", content: "Reply exactly: OK" }],
        max_tokens: 4,
        temperature: 1,
      }),
      signal: controller.signal,
    });
    const text = await res.text();
    if (!res.ok) {
      const failure = structuredK3Failure(res.status, text);
      const reason = `http-${res.status}: ${text.replace(/\s+/g, " ").slice(0, 180)}`;
      const quotaState = failure.failureKind === "quota-exhausted" ? writeK3QuotaCircuit(reason) : null;
      return {
        ok: false,
        reason,
        status: res.status,
        ...failure,
        ...(quotaState ? { retryAfterMs: quotaState.retryAfterMs } : {}),
        viaHeadroomK3: cfg.viaHeadroomK3,
      };
    }
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      return { ok: false, reason: `invalid-json: ${text.replace(/\s+/g, " ").slice(0, 180)}`, status: res.status, viaHeadroomK3: cfg.viaHeadroomK3 };
    }
    const message = json?.choices?.[0]?.message;
    if (!message) return { ok: false, reason: "missing-message", status: res.status, viaHeadroomK3: cfg.viaHeadroomK3 };
    clearK3QuotaCircuit();
    return { ok: true, reason: "ok", status: res.status, viaHeadroomK3: cfg.viaHeadroomK3 };
  } catch (e) {
    const name = e?.name || "";
    return {
      ok: false,
      reason: name === "AbortError" ? `timeout-${timeoutMs}ms` : `network: ${String(e?.message || e).slice(0, 180)}`,
      status: 0,
      viaHeadroomK3: cfg.viaHeadroomK3,
    };
  } finally {
    clearTimeout(timer);
  }
}

const TOOL_SCHEMAS = {
  Read: {
    type: "function",
    function: {
      name: "Read",
      description: "Read the full or partial contents of a file.",
      parameters: {
        type: "object",
        properties: {
          file_path: { type: "string", description: "Absolute or relative path to the file" },
          offset: { type: "number", description: "Optional 1-based start line" },
          limit: { type: "number", description: "Optional maximum lines to read" },
        },
        required: ["file_path"],
      },
    },
  },
  Grep: {
    type: "function",
    function: {
      name: "Grep",
      description: "Search file contents for a pattern.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string", description: "File or directory to search" },
          pattern: { type: "string", description: "Pattern to search for" },
          glob: { type: "string", description: "Optional file glob filter" },
        },
        required: ["path", "pattern"],
      },
    },
  },
  Glob: {
    type: "function",
    function: {
      name: "Glob",
      description: "List files matching a glob pattern.",
      parameters: {
        type: "object",
        properties: {
          pattern: { type: "string", description: "Glob pattern like '**/*.go' or '*.mjs'" },
          path: { type: "string", description: "Optional root directory (defaults to cwd)" },
        },
        required: ["pattern"],
      },
    },
  },
  Bash: {
    type: "function",
    function: {
      name: "Bash",
      description: "Run a shell command and return its stdout/stderr.",
      parameters: {
        type: "object",
        properties: {
          command: { type: "string", description: "Shell command to run" },
          timeout: { type: "number", description: "Optional timeout in milliseconds" },
        },
        required: ["command"],
      },
    },
  },
  Write: {
    type: "function",
    function: {
      name: "Write",
      description: "Create or overwrite a file.",
      parameters: {
        type: "object",
        properties: {
          file_path: { type: "string", description: "Path to write" },
          content: { type: "string", description: "File content" },
        },
        required: ["file_path", "content"],
      },
    },
  },
  Edit: {
    type: "function",
    function: {
      name: "Edit",
      description: "Replace a substring in a file.",
      parameters: {
        type: "object",
        properties: {
          file_path: { type: "string", description: "Path to edit" },
          old_string: { type: "string", description: "Exact text to replace" },
          new_string: { type: "string", description: "Replacement text" },
        },
        required: ["file_path", "old_string", "new_string"],
      },
    },
  },
};

function resolvePath(p, cwd) {
  if (!p) return cwd;
  if (path.isAbsolute(p)) return p;
  return path.resolve(cwd || ROOT, p);
}

function isToolDisallowed(toolName, toolInput, pattern) {
  const m = String(pattern || "").match(/^([A-Za-z][A-Za-z0-9_]*)\((.*)\)$/);
  if (!m) return false;
  const [, name, rest] = m;
  if (name !== toolName) return false;
  if (toolName === "Bash") {
    const cmd = String(toolInput?.command || "").trim();
    if (rest === "*") return true;
    if (rest.endsWith("*")) {
      const prefix = rest.slice(0, -1).trim();
      return cmd.startsWith(prefix);
    }
    return cmd === rest.trim();
  }
  return false;
}

async function runHooks(hooks, toolName, toolInput) {
  if (!Array.isArray(hooks)) return null;
  for (const hook of hooks) {
    if (typeof hook !== "function") continue;
    try {
      const input = { tool_name: toolName, tool_input: toolInput };
      const res = await hook(input);
      if (res?.hookSpecificOutput?.permissionDecision === "deny") {
        return String(res.hookSpecificOutput.permissionDecisionReason || "denied by hook");
      }
    } catch (e) {
      return `hook error: ${e?.message || e}`;
    }
  }
  return null;
}

function execTool(toolName, toolInput, { cwd, disallowedTools, hooks }) {
  const denyReason = runHooksSync(hooks, toolName, toolInput);
  if (denyReason) return { ok: false, output: denyReason };

  for (const pat of disallowedTools || []) {
    if (isToolDisallowed(toolName, toolInput, pat)) {
      return { ok: false, output: `Disallowed tool pattern: ${pat}` };
    }
  }

  try {
    switch (toolName) {
      case "Read": {
        const fp = resolvePath(toolInput.file_path, cwd);
        let text = fs.readFileSync(fp, "utf8");
        const offset = Number(toolInput.offset) || 1;
        const limit = Number(toolInput.limit) || 0;
        if (offset > 1 || limit > 0) {
          const lines = text.split("\n");
          const start = Math.max(0, offset - 1);
          const end = limit > 0 ? Math.min(lines.length, start + limit) : lines.length;
          text = lines.slice(start, end).join("\n");
        }
        return { ok: true, output: text };
      }
      case "Grep": {
        const target = resolvePath(toolInput.path, cwd);
        const pattern = String(toolInput.pattern || "");
        const glob = String(toolInput.glob || "");
        const args = ["-rE", "--line-number", "--binary-files=without-match"];
        if (glob) args.push("--include", glob);
        args.push(pattern, target);
        try {
          const out = execFileSync("grep", args, { encoding: "utf8", maxBuffer: 8 * 1024 * 1024, timeout: 30000 });
          return { ok: true, output: out.slice(0, 200000) };
        } catch (e) {
          return { ok: true, output: (e.stdout || "") + (e.stderr ? "\n" + e.stderr : "") };
        }
      }
      case "Glob": {
        const root = resolvePath(toolInput.path || ".", cwd);
        const pattern = String(toolInput.pattern || "");
        const matches = simpleGlob(root, pattern);
        return { ok: true, output: matches.slice(0, 200).join("\n") };
      }
      case "Bash": {
        const command = String(toolInput.command || "");
        const timeout = Number(toolInput.timeout) || 60000;
        // Bounded + process-group kill: a timeout must reap the model's grandchildren too, or
        // `grep -r`-style commands reparent to pid 1 and burn CPU for hours (2026-10-27).
        const run = runBoundedCommand("/bin/bash", ["-c", command], {
          cwd: cwd || ROOT,
          timeoutMs: timeout,
          capMs: bashTimeoutCapMs(),
          maxBuffer: 8 * 1024 * 1024,
          outputCap: 500000,
        });
        const out = [run.stdout, run.stderr].filter(Boolean).join("\n");
        if (run.timedOut) {
          return { ok: false, output: `Error: command timed out after ${run.effectiveTimeoutMs}ms${run.orphansReaped ? " (descendant tree reaped)" : ""}\n${out}` };
        }
        return { ok: true, output: out.slice(0, 500000) };
      }
      case "Write": {
        const fp = resolvePath(toolInput.file_path, cwd);
        fs.mkdirSync(path.dirname(fp), { recursive: true });
        fs.writeFileSync(fp, String(toolInput.content || ""), "utf8");
        return { ok: true, output: `Wrote ${fp}` };
      }
      case "Edit": {
        const fp = resolvePath(toolInput.file_path, cwd);
        const oldStr = String(toolInput.old_string || "");
        const newStr = String(toolInput.new_string || "");
        const original = fs.readFileSync(fp, "utf8");
        if (!original.includes(oldStr)) {
          return { ok: false, output: `old_string not found in ${fp}` };
        }
        fs.writeFileSync(fp, original.replace(oldStr, newStr), "utf8");
        return { ok: true, output: `Edited ${fp}` };
      }
      default:
        return { ok: false, output: `Unknown tool: ${toolName}` };
    }
  } catch (e) {
    return { ok: false, output: `Error: ${e?.message || e}` };
  }
}

function runHooksSync(hooks, toolName, toolInput) {
  if (!Array.isArray(hooks)) return null;
  for (const hook of hooks) {
    if (typeof hook !== "function") continue;
    try {
      const input = { tool_name: toolName, tool_input: toolInput };
      const res = hook(input);
      if (res?.hookSpecificOutput?.permissionDecision === "deny") {
        return String(res.hookSpecificOutput.permissionDecisionReason || "denied by hook");
      }
    } catch (e) {
      return `hook error: ${e?.message || e}`;
    }
  }
  return null;
}

function simpleGlob(root, pattern) {
  // Very small glob: supports * and **, ignores node_modules/.git, returns relative paths.
  const parts = pattern.split(/\//).filter(Boolean);
  const results = [];
  function walk(dir, pi) {
    if (results.length >= 500) return;
    if (pi >= parts.length) {
      results.push(path.relative(root, dir));
      return;
    }
    const part = parts[pi];
    const isLast = pi === parts.length - 1;
    if (part === "**") {
      walk(dir, pi + 1);
      let entries;
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const ent of entries) {
        if (ent.name === "node_modules" || ent.name === ".git" || ent.name.startsWith(".")) continue;
        if (ent.isDirectory()) walk(path.join(dir, ent.name), pi);
      }
    } else {
      let entries;
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      const re = globPartRegex(part);
      for (const ent of entries) {
        if (ent.name === "node_modules" || ent.name === ".git") continue;
        if (!re.test(ent.name)) continue;
        const next = path.join(dir, ent.name);
        if (isLast) {
          if (ent.isFile()) results.push(path.relative(root, next));
        } else if (ent.isDirectory()) {
          walk(next, pi + 1);
        }
      }
    }
  }
  try { walk(root, 0); } catch {}
  return results;
}

function globPartRegex(part) {
  const re = part
    .replace(/\*\*/g, "\0GLOBSTAR\0")
    .replace(/[-[\]{}()+?.,\\^$|#]/g, "\\$&")
    .replace(/\*/g, "[^/]*")
    .replace(/\0GLOBSTAR\0/g, ".*");
  return new RegExp(`^${re}$`);
}

async function openAICompatibleChat(provider, { messages, tools, maxTokens, reasoningEffort, signal } = {}) {
  const cfg = provider.config();
  if (!cfg.hasAuth) throw new Error(`${provider.label} API key not configured`);
  const body = provider.requestBody({ cfg, messages, tools, maxTokens, reasoningEffort });
  const res = await fetch(`${cfg.baseUrl}/chat/completions`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "authorization": `Bearer ${cfg.apiKey}`,
    },
    body: JSON.stringify(body),
    signal,
  });
  const text = await res.text();
  if (!res.ok) {
    const failure = provider.classifyFailure(res.status, text);
    const message = `${provider.label} API error ${res.status}: ${text.slice(0, 500)}`;
    const quotaState = failure.failureKind === "quota-exhausted" ? provider.writeQuotaCircuit(message) : null;
    throw provider.error(message, {
      status: res.status,
      failureKind: failure.failureKind,
      retryAfterMs: quotaState?.retryAfterMs || 0,
    });
  }
  let json;
  try { json = JSON.parse(text); } catch { throw new Error(`${provider.label} invalid JSON: ${text.slice(0, 500)}`); }
  const choice = json.choices?.[0];
  const message = choice?.message;
  const usage = json.usage || {};
  if (!message) throw new Error(`${provider.label} response missing message`);
  provider.clearQuotaCircuit();
  return { message, usage };
}

const K3_PROVIDER = {
  id: "k3",
  label: "Kimi K3",
  config: k3Config,
  timeoutMs: () => nonNegativeInt(process.env.APPLEWORM_K3_TIMEOUT_MS, DEFAULT_TIMEOUT_MS),
  classifyFailure: structuredK3Failure,
  writeQuotaCircuit: writeK3QuotaCircuit,
  clearQuotaCircuit: clearK3QuotaCircuit,
  error: (message, details) => new K3ProviderError(message, details),
  requestBody: ({ cfg, messages, tools, maxTokens, reasoningEffort }) => {
    const body = {
      model: cfg.model,
      messages,
      max_tokens: maxTokens || cfg.maxTokens,
      temperature: 1, // K3 only accepts temperature=1
    };
    if (tools && tools.length) body.tools = tools;
    if (reasoningEffort || cfg.reasoningEffort) body.reasoning_effort = reasoningEffort || cfg.reasoningEffort;
    return body;
  },
};

export async function runOpenAICompatibleAgent({
  provider,
  prompt,
  system,
  maxTurns = DEFAULT_MAX_TURNS,
  allowedTools = Object.keys(TOOL_SCHEMAS),
  disallowedTools = ["Bash(sudo *)", "Bash(rm -rf *)"],
  hooks = [],
  cwd = ROOT,
  maxTokens,
  reasoningEffort,
  onOutput,
  timeoutMs: timeoutOverride,
} = {}) {
  if (!provider?.config || !provider?.requestBody || !provider?.error) {
    throw new TypeError("OpenAI-compatible provider descriptor is incomplete");
  }
  const cfg = provider.config();
  if (!cfg.hasAuth) throw new Error(`${provider.label} API key not configured`);

  const messages = [];
  if (system) messages.push({ role: "system", content: String(system) });
  messages.push({ role: "user", content: String(prompt) });

  const tools = allowedTools
    .map((name) => TOOL_SCHEMAS[name])
    .filter(Boolean);

  const transcript = [];
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  const controller = new AbortController();
  const timeoutMs = nonNegativeInt(timeoutOverride, provider.timeoutMs());
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    for (let turn = 0; turn < maxTurns; turn++) {
      const { message, usage } = await openAICompatibleChat(provider, {
        messages,
        tools: tools.length ? tools : undefined,
        maxTokens,
        reasoningEffort,
        signal: controller.signal,
      });

      totalInputTokens += usage?.prompt_tokens || 0;
      totalOutputTokens += usage?.completion_tokens || 0;

      messages.push({
        role: message.role,
        content: message.content || null,
        tool_calls: message.tool_calls,
      });

      if (message.content) {
        transcript.push(message.content);
        if (typeof onOutput === "function") onOutput(message.content);
      }

      const toolCalls = message.tool_calls || [];
      if (!toolCalls.length) break;

      for (const tc of toolCalls) {
        const toolName = tc.function?.name;
        let toolInput = {};
        try { toolInput = JSON.parse(tc.function?.arguments || "{}"); } catch {}
        const callLine = `[tool] ${toolName}(${JSON.stringify(toolInput)})`;
        transcript.push(callLine);
        if (typeof onOutput === "function") onOutput(callLine);

        const { ok, output } = execTool(toolName, toolInput, { cwd, disallowedTools, hooks });
        const resultText = `[${ok ? "ok" : "error"}] ${output}`;
        messages.push({
          role: "tool",
          tool_call_id: tc.id,
          content: resultText,
        });
        transcript.push(resultText);
        if (typeof onOutput === "function") onOutput(resultText);
      }
    }
  } finally {
    clearTimeout(timer);
  }

  return {
    transcript: transcript.join("\n"),
    messages,
    usage: { input_tokens: totalInputTokens, output_tokens: totalOutputTokens, total_tokens: totalInputTokens + totalOutputTokens },
  };
}

export async function runK3Agent(options = {}) {
  return runOpenAICompatibleAgent({ ...options, provider: K3_PROVIDER });
}

export function k3Available() {
  return k3Config().hasAuth;
}

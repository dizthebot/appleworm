// APPLEWORM local model client (mlx-lm on the M2, OpenAI-compatible endpoint).
//
// POLICY — LOCAL-FIRST for capped-fallback survival. This module supports two modes:
//   1. Advisory helpers (default): do legwork that doesn't need frontier cognition — summarize /
//      compress / extract / dedup / pre-filter / ranking rationale / scaffolding / presentational
//      prose / first-draft analysis.
//   2. Capped-fallback hunt backend (runner/hunt-mlx.mjs): when Claude, Codex, AND Kimi K3 are all
//      unavailable, the local MLX model may run real hunt cycles under the same contract as the
//      frontier runners (prompt on stdin, transcript on stdout, one cycle per invocation).
//
// Frontier (Claude, or Codex when Claude is capped) remains the PRIMARY backend. HARD GUARDRAIL
// (CLAUDE.md TL;DR #5/#11): MLX output is NEVER authoritative by itself — never a final hunt verdict,
// EXPLOITABLE/dead/NEG classification, read-vs-write decision, Target-Flag capture judgment, PoC, or
// submission gate. A capped-fallback cycle may gather facts and produce runtime artifacts, but any
// package-ready claim must receive a frontier confirm before submission.
//
// Off by default. Enable with APPLEWORM_LOCAL_LLM=1. Endpoint from APPLEWORM_LOCAL_LLM_URL (default the local
// mlx_lm.server). Model-agnostic (APPLEWORM_LOCAL_LLM_MODEL). Every call is best-effort: on any failure it
// returns null so the caller falls back to its deterministic/frontier path — a helper, never a dependency.

const ENABLED = process.env.APPLEWORM_LOCAL_LLM === "1";
const BASE = (process.env.APPLEWORM_LOCAL_LLM_URL || "http://127.0.0.1:8899/v1").replace(/\/+$/, "");
export const FAST_MODEL = process.env.APPLEWORM_LOCAL_LLM_FAST_MODEL || "mlx-community/Qwen2.5-14B-Instruct-4bit";
export const QUALITY_MODEL = process.env.APPLEWORM_LOCAL_LLM_QUALITY_MODEL || "mlx-community/Qwen3-Coder-30B-A3B-Instruct-3bit";
const DEFAULT_MODEL = process.env.APPLEWORM_LOCAL_LLM_MODEL || FAST_MODEL;
function modelFor(profile = "default", explicit = "") {
  if (explicit) return explicit;
  if (profile === "quality") return QUALITY_MODEL;
  if (profile === "fast") return FAST_MODEL;
  return DEFAULT_MODEL;
}
function intEnv(v, d) { const n = Number(v); return Number.isFinite(n) && n > 0 ? Math.floor(n) : d; }
const TIMEOUT_MS = intEnv(process.env.APPLEWORM_LOCAL_LLM_TIMEOUT_MS, 60000);
const HEALTH_TIMEOUT_MS = intEnv(process.env.APPLEWORM_LOCAL_LLM_HEALTH_TIMEOUT_MS, 3000);

export function localLLMEnabled() { return ENABLED; }
export function localLLMBase() { return BASE; }
export function localLLMModel(profile = "default") { return modelFor(profile); }

// localLLMChatRaw returns the full OpenAI-compatible response object, including optional
// tool_calls, so callers can drive their own tool loop. Returns null on disabled/error/empty.
export async function localLLMChatRaw({ messages, tools, maxTokens = 512, temperature = 0, profile = "default", model = "", timeoutMs = TIMEOUT_MS } = {}) {
  if (!ENABLED || !messages) return null;
  try {
    const body = { model: modelFor(profile, model), messages, max_tokens: maxTokens, temperature };
    if (tools && tools.length) body.tools = tools;
    const res = await fetch(`${BASE}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : TIMEOUT_MS),
    });
    if (!res.ok) return null;
    return res.json();
  } catch { return null; }
}

// localLLMHealthy resolves true only if the endpoint answers /models quickly. Callers should gate
// real requests on this so a down server costs a 3s probe, not a 60s hang.
export async function localLLMHealthy() {
  if (!ENABLED) return false;
  try {
    const res = await fetch(`${BASE}/models`, { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) });
    return res.ok;
  } catch { return false; }
}

// localLLMChat returns the assistant text, or null on disabled/timeout/error/empty. temperature 0 by
// default — these are deterministic transforms, not creative generation.
export async function localLLMChat({ system, user, maxTokens = 512, temperature = 0, profile = "default", model = "" } = {}) {
  if (!ENABLED || !user) return null;
  const messages = [];
  if (system) messages.push({ role: "system", content: String(system) });
  messages.push({ role: "user", content: String(user) });
  try {
    const res = await fetch(`${BASE}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: modelFor(profile, model), messages, max_tokens: maxTokens, temperature }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) return null;
    const j = await res.json();
    const text = j && j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content;
    return text ? String(text).trim() : null;
  } catch { return null; }
}

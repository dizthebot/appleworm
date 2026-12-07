// Venice API agent adapter. Reuses the same OpenAI-compatible function-calling
// loop and local tool executor as K3 while keeping provider configuration,
// credentials, health, models, and quota state independent.

import { fileURLToPath } from "node:url";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  OpenAICompatibleProviderError,
  runOpenAICompatibleAgent,
} from "./k3-agent.mjs";
import { writeJsonLockedAtomicSync } from "./locked-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OFFICIAL_BASE_URL = "https://api.venice.ai/api/v1";
const DEFAULT_MAX_TOKENS = 8192;
const DEFAULT_TIMEOUT_MS = 300000;
const DEFAULT_QUOTA_COOLDOWN_MS = 60 * 60 * 1000;

function positiveInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function providerCatalogPath() {
  return process.env.APPLEWORM_MODEL_PROVIDER_CATALOG || path.join(ROOT, "config", "model-providers.json");
}

function providerCatalog() {
  const parsed = JSON.parse(fs.readFileSync(providerCatalogPath(), "utf8"));
  const baseUrl = String(parsed?.venice?.base_url || "").replace(/\/+$/, "");
  if (baseUrl !== OFFICIAL_BASE_URL) {
    throw new Error(`Venice provider catalog must use official origin ${OFFICIAL_BASE_URL}`);
  }
  return parsed.venice;
}

function readVeniceKeyFile() {
  const candidates = [
    process.env.APPLEWORM_VENICE_KEY_FILE,
    path.join(process.env.HOME || os.homedir(), ".appleworm_venice_key"),
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      return fs.readFileSync(candidate, "utf8").replace(/\s+/g, "");
    } catch {}
  }
  return "";
}

function profileModelEnv(profile) {
  if (profile === "light") return process.env.APPLEWORM_VENICE_LIGHT_MODEL;
  if (profile === "extra-heavy") return process.env.APPLEWORM_VENICE_EXTRA_HEAVY_MODEL;
  return process.env.APPLEWORM_VENICE_HEAVY_MODEL;
}

export function veniceProfileForRole(role = "hunter") {
  switch (String(role || "").trim().toLowerCase()) {
    case "scout":
    case "triage":
    case "light":
      return "light";
    case "overseer":
    case "operator-review":
    case "review":
    case "escalation":
    case "extra-heavy":
      return "extra-heavy";
    default:
      return "heavy";
  }
}

export function veniceConfig(profile = "heavy") {
  const normalizedProfile = ["light", "heavy", "extra-heavy"].includes(profile) ? profile : "heavy";
  const catalog = providerCatalog();
  const baseUrlOverride = String(process.env.APPLEWORM_VENICE_BASE_URL || "").replace(/\/+$/, "");
  if (baseUrlOverride && baseUrlOverride !== OFFICIAL_BASE_URL) {
    throw new Error(`APPLEWORM_VENICE_BASE_URL must use official origin ${OFFICIAL_BASE_URL}`);
  }
  const model = process.env.APPLEWORM_VENICE_MODEL
    || profileModelEnv(normalizedProfile)
    || catalog.models?.[normalizedProfile]
    || "";
  if (!model) throw new Error(`Venice provider catalog missing ${normalizedProfile} model`);
  const apiKey = process.env.APPLEWORM_VENICE_API_KEY || readVeniceKeyFile();
  return {
    baseUrl: OFFICIAL_BASE_URL,
    model,
    profile: normalizedProfile,
    apiKey,
    hasAuth: !!apiKey,
    maxTokens: positiveInt(process.env.APPLEWORM_VENICE_MAX_TOKENS, DEFAULT_MAX_TOKENS),
    reasoningEffort: String(process.env.APPLEWORM_VENICE_REASONING_EFFORT || "").trim(),
  };
}

function veniceProviderStateFile() {
  return process.env.APPLEWORM_VENICE_PROVIDER_STATE_FILE || path.join(ROOT, "data", "learning", "venice_provider_state.json");
}

function readVeniceQuotaCircuit() {
  try {
    const state = JSON.parse(fs.readFileSync(veniceProviderStateFile(), "utf8"));
    if (state?.failureKind === "quota-exhausted" && Number.isFinite(state.retryAfterMs) && Date.now() < state.retryAfterMs) {
      return state;
    }
  } catch {}
  return null;
}

function writeVeniceQuotaCircuit(reason) {
  const state = {
    failureKind: "quota-exhausted",
    retryAfterMs: Date.now() + positiveInt(process.env.APPLEWORM_VENICE_QUOTA_COOLDOWN_MS, DEFAULT_QUOTA_COOLDOWN_MS),
    reason,
  };
  writeJsonLockedAtomicSync(veniceProviderStateFile(), state);
  return state;
}

function clearVeniceQuotaCircuit() {
  try { fs.rmSync(veniceProviderStateFile(), { force: true }); } catch {}
}

function structuredVeniceFailure(status, text) {
  let code = "";
  let type = "";
  try {
    const error = JSON.parse(text)?.error || {};
    code = String(error.code || "").trim().toLowerCase();
    type = String(error.type || "").trim().toLowerCase();
  } catch {}
  const quotaKinds = new Set([
    "quota_exhausted", "quota_exceeded", "insufficient_quota", "insufficient_balance",
    "billing_error", "spend_limit", "exceeded_current_quota_error",
  ]);
  if (status === 402 || status === 429 || quotaKinds.has(code) || quotaKinds.has(type)) {
    return { failureKind: "quota-exhausted", errorType: type || code };
  }
  return { failureKind: status >= 500 ? "transient" : "rejected", errorType: type || code };
}

export class VeniceProviderError extends OpenAICompatibleProviderError {
  constructor(message, details = {}) {
    super(message, { provider: "venice", ...details });
    this.name = "VeniceProviderError";
  }
}

export function isVeniceProviderError(error) {
  return error instanceof VeniceProviderError;
}

function veniceProvider(profile) {
  return {
    id: "venice",
    label: "Venice",
    config: () => veniceConfig(profile),
    timeoutMs: () => positiveInt(process.env.APPLEWORM_VENICE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS),
    classifyFailure: structuredVeniceFailure,
    writeQuotaCircuit: writeVeniceQuotaCircuit,
    clearQuotaCircuit: clearVeniceQuotaCircuit,
    error: (message, details) => new VeniceProviderError(message, details),
    requestBody: ({ cfg, messages, tools, maxTokens, reasoningEffort }) => {
      const body = {
        model: cfg.model,
        messages,
        max_tokens: maxTokens || cfg.maxTokens,
      };
      if (tools && tools.length) body.tools = tools;
      const effort = reasoningEffort || cfg.reasoningEffort;
      if (effort) body.reasoning_effort = effort;
      return body;
    },
  };
}

export async function runVeniceAgent({ profile = "heavy", ...options } = {}) {
  const cached = readVeniceQuotaCircuit();
  if (cached) {
    throw new VeniceProviderError(`Venice quota cooldown active: ${cached.reason || "quota exhausted"}`, {
      status: 429,
      failureKind: cached.failureKind,
      retryAfterMs: cached.retryAfterMs,
    });
  }
  return runOpenAICompatibleAgent({ ...options, provider: veniceProvider(profile) });
}

export function veniceAvailable(profile = "heavy") {
  if (process.env.APPLEWORM_VENICE_DISABLED === "1") return false; // operator 2026-12-07: venice disabled fleet-wide
  try { return veniceConfig(profile).hasAuth; } catch { return false; }
}

export const veniceAgenticAvailable = veniceAvailable;

export async function probeVeniceHealth({ timeoutMs = 8000, profile = "light" } = {}) {
  const cfg = veniceConfig(profile);
  if (!cfg.hasAuth) return { ok: false, reason: "missing-auth", status: 0 };
  const cached = readVeniceQuotaCircuit();
  if (cached) {
    return {
      ok: false,
      reason: cached.reason,
      status: 429,
      failureKind: cached.failureKind,
      retryAfterMs: cached.retryAfterMs,
      cached: true,
    };
  }
  try {
    const result = await runVeniceAgent({ prompt: "Reply exactly: OK", profile, maxTurns: 1, maxTokens: 4, allowedTools: [], timeoutMs });
    if (!String(result.transcript || "").trim()) return { ok: false, reason: "missing-message", status: 200 };
    return { ok: true, reason: "ok", status: 200 };
  } catch (error) {
    if (isVeniceProviderError(error)) {
      return {
        ok: false,
        reason: error.message,
        status: error.status,
        failureKind: error.failureKind,
        retryAfterMs: error.retryAfterMs,
      };
    }
    return { ok: false, reason: error?.name === "AbortError" ? `timeout-${timeoutMs}ms` : String(error?.message || error), status: 0 };
  }
}

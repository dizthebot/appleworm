// Resolve Codex model + reasoning policy by APPLEWORM task lane.
//
// Policy:
// - model tier and reasoning effort are separate axes.
// - critical/hunt/overseer work prefers the best Sol-class catalog model.
// - cheap/recoverable scan lanes prefer Terra/Luna/Spark-class catalog models.
// - the live Codex catalog is refreshed into ignored runtime data so new model
//   slugs roll forward without changing source.
//
// Useful overrides:
//   APPLEWORM_CODEX_MODEL=<exact>                 force all lanes to one model
//   APPLEWORM_CODEX_<ROLE>_MODEL=<exact>          force one role, e.g. HUNT/OVERSEER
//   APPLEWORM_CODEX_SOL_MODEL=<list>              comma-separated critical candidates
//   APPLEWORM_CODEX_CHEAP_MODEL=<list>            comma-separated cheap candidates
//   APPLEWORM_CODEX_REASONING_EFFORT=<effort>     force lanes' reasoning effort
//   APPLEWORM_CODEX_<ROLE>_REASONING_EFFORT=<e>   per-role effort, e.g. OVERSEER
//   APPLEWORM_CODEX_MODEL_CACHE=<path>            catalog cache path
//   APPLEWORM_CODEX_MODEL_CACHE_TTL_MS=<ms>       catalog refresh TTL, default 1h
//   APPLEWORM_CODEX_MODEL_DISCOVERY=0             disable catalog discovery
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { writeJsonLockedAtomicSync } from "./locked-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function defaultCodexBin() {
  const local = path.join(os.homedir(), ".local", "bin", "codex");
  if (existsSync(local)) return local;
  const app = "/Applications/Codex.app/Contents/Resources/codex";
  if (existsSync(app)) return app;
  return "codex";
}

const CODEX_BIN = process.env.APPLEWORM_CODEX_BIN || defaultCodexBin();
const KNOWN_GOOD = process.env.APPLEWORM_CODEX_KNOWN_GOOD_MODEL || "gpt-5.6-sol";
const CATALOG_CACHE = process.env.APPLEWORM_CODEX_MODEL_CACHE || path.join(ROOT, "data", "codex-models.cache.json");
const CATALOG_TTL_MS = numberEnv("APPLEWORM_CODEX_MODEL_CACHE_TTL_MS", 60 * 60 * 1000);
const CATALOG_TIMEOUT_MS = numberEnv("APPLEWORM_CODEX_MODEL_CATALOG_TIMEOUT_MS", 15000);
const PROBE_TIMEOUT_MS = numberEnv("APPLEWORM_CODEX_MODEL_PROBE_TIMEOUT_MS", 45000);

const ROLE_CLASS = {
  critical: "critical",
  hunt: "critical",
  fallback: "critical",
  overseer: "critical",
  code: "critical",
  debug: "critical",
  cheap: "cheap",
  scan: "cheap",
  summarize: "cheap",
  summary: "cheap",
  classify: "cheap",
  triage: "cheap",
};

const DEFAULT_CRITICAL = ["gpt-6-sol", "gpt-5.6-sol", KNOWN_GOOD];
const DEFAULT_CHEAP = ["gpt-6-luna", "gpt-5.6-terra", "gpt-5.6-luna", "gpt-5.3-codex-spark", KNOWN_GOOD];

const cachedRoutes = new Map();
const supportCache = new Map();
let catalogLoaded = false;
let catalogModels = [];
let catalogBySlug = new Map();
let catalogSource = "none";

function numberEnv(key, fallback) {
  const raw = process.env[key];
  if (raw === undefined || raw === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function splitList(s) {
  return String(s || "")
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}

function uniq(arr) {
  const seen = new Set();
  return arr.filter((item) => {
    if (!item || seen.has(item)) return false;
    seen.add(item);
    return true;
  });
}

function routeClass(role) {
  return ROLE_CLASS[role] || ROLE_CLASS.critical;
}

function envNameForRole(role, suffix) {
  return `APPLEWORM_CODEX_${String(role || "critical").toUpperCase().replace(/[^A-Z0-9]+/g, "_")}_${suffix}`;
}

function cacheFresh() {
  try {
    return Date.now() - statSync(CATALOG_CACHE).mtimeMs <= CATALOG_TTL_MS;
  } catch {
    return false;
  }
}

function normalizeCatalog(raw) {
  const rows = Array.isArray(raw?.models) ? raw.models : [];
  return rows
    .map((m) => {
      const levels = Array.isArray(m.supported_reasoning_levels)
        ? m.supported_reasoning_levels.map((r) => r?.effort).filter(Boolean)
        : [];
      return {
        slug: String(m.slug || "").trim(),
        displayName: String(m.display_name || m.slug || "").trim(),
        visibility: String(m.visibility || "list"),
        priority: Number.isFinite(Number(m.priority)) ? Number(m.priority) : 1000,
        defaultReasoningLevel: String(m.default_reasoning_level || "").trim(),
        reasoningLevels: levels,
      };
    })
    .filter((m) => m.slug);
}

function setCatalog(raw, source) {
  catalogModels = normalizeCatalog(raw);
  catalogBySlug = new Map(catalogModels.map((m) => [m.slug, m]));
  catalogSource = source;
  return catalogModels;
}

function readCache(allowStale = false) {
  if (!allowStale && !cacheFresh()) return null;
  try {
    return JSON.parse(readFileSync(CATALOG_CACHE, "utf8"));
  } catch {
    return null;
  }
}

function writeCache(raw) {
  try {
    mkdirSync(path.dirname(CATALOG_CACHE), { recursive: true });
    writeFileSync(
      CATALOG_CACHE,
      JSON.stringify({ updated_at: new Date().toISOString(), source: CODEX_BIN, models: raw.models || [] }, null, 2) + "\n",
    );
  } catch {
    // Cache writes are best-effort; routing still works from in-memory catalog.
  }
}

function fetchCatalog() {
  const out = execFileSync(CODEX_BIN, ["debug", "models"], {
    // SIGTERM (execFileSync's default killSignal) can be caught or ignored by the child, so a hung
    // `codex debug models` that traps it blocks this synchronous call past `timeout` and freezes the
    // orchestrator event loop. SIGKILL cannot be trapped, so the timeout actually reaps the probe and
    // we fall back to the cached catalog. (2026-12-23: a trapped SIGTERM froze the hunter ~40m.)
    timeout: CATALOG_TIMEOUT_MS,
    killSignal: "SIGKILL",
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    maxBuffer: 32 * 1024 * 1024,
  });
  const raw = JSON.parse(out);
  if (!Array.isArray(raw.models)) throw new Error("Codex model catalog missing models[]");
  writeCache(raw);
  return raw;
}

function loadCatalog() {
  if (catalogLoaded) return catalogModels;
  catalogLoaded = true;
  if (process.env.APPLEWORM_CODEX_MODEL_DISCOVERY === "0") return setCatalog({ models: [] }, "disabled");

  const fresh = readCache(false);
  if (fresh) return setCatalog(fresh, "cache");

  try {
    return setCatalog(fetchCatalog(), "codex-debug-models");
  } catch {
    const stale = readCache(true);
    if (stale) return setCatalog(stale, "stale-cache");
    return setCatalog({ models: [] }, "fallback");
  }
}

export function refreshCodexModelCatalog() {
  catalogLoaded = false;
  supportCache.clear();
  try {
    setCatalog(fetchCatalog(), "codex-debug-models");
    catalogLoaded = true;
  } catch {
    setCatalog(readCache(true) || { models: [] }, "fallback");
    catalogLoaded = true;
  }
  cachedRoutes.clear();
  return catalogModels;
}

export function codexModelCatalog() {
  return [...loadCatalog()];
}

export function resolveCodexBin() {
  return CODEX_BIN;
}

function reasoningEffortFor(role) {
  return process.env[envNameForRole(role, "REASONING_EFFORT")]
    || (role === "overseer" ? process.env.APPLEWORM_OVERSEER_CODEX_REASONING_EFFORT : "")
    || process.env.APPLEWORM_CODEX_REASONING_EFFORT
    || "low";
}

function modelSupportsReasoning(meta, reasoningEffort) {
  if (!meta || !reasoningEffort || !meta.reasoningLevels.length) return true;
  return meta.reasoningLevels.includes(reasoningEffort);
}

function supportedReasoningEffort(model, requested) {
  const meta = catalogBySlug.get(model);
  if (!meta || !requested || modelSupportsReasoning(meta, requested)) return requested;
  return meta.defaultReasoningLevel || meta.reasoningLevels[0] || requested;
}

function catalogRank(model, cls) {
  const slug = model.slug.toLowerCase();
  let bias = 0;
  if (cls === "cheap") {
    if (slug.includes("luna")) bias -= 300;
    else if (slug.includes("terra")) bias -= 250;
    else if (slug.includes("spark")) bias -= 200;
    else if (slug.includes("mini")) bias -= 150;
    else if (slug.includes("sol")) bias += 500;
  } else {
    if (slug.includes("sol")) bias -= 300;
    else if (slug.includes("terra")) bias += 100;
    else if (slug.includes("luna")) bias += 150;
    else if (slug.includes("spark") || slug.includes("mini")) bias += 250;
  }
  return bias + model.priority;
}

function catalogCandidates(cls, reasoningEffort) {
  return loadCatalog()
    .filter((m) => m.visibility !== "hide")
    .filter((m) => modelSupportsReasoning(m, reasoningEffort))
    .sort((a, b) => catalogRank(a, cls) - catalogRank(b, cls) || a.slug.localeCompare(b.slug))
    .map((m) => m.slug);
}

function currentFamilyCandidates(candidates) {
  return candidates.filter((slug) => /^gpt-6(?:[.-]|$)/i.test(slug));
}

function candidatesFor(role, reasoningEffort) {
  const cls = routeClass(role);
  if (process.env.APPLEWORM_CODEX_MODEL) return splitList(process.env.APPLEWORM_CODEX_MODEL);

  const roleExact = splitList(process.env[envNameForRole(role, "MODEL")]);
  if (roleExact.length) return roleExact;

  if (role === "overseer" && process.env.APPLEWORM_OVERSEER_CODEX_MODEL) {
    return splitList(process.env.APPLEWORM_OVERSEER_CODEX_MODEL);
  }

  const catalog = catalogCandidates(cls, reasoningEffort);
  if (cls === "cheap") {
    return uniq([
      ...splitList(process.env.APPLEWORM_CODEX_CHEAP_MODEL),
      ...splitList(process.env.APPLEWORM_CODEX_TERRA_MODEL),
      ...splitList(process.env.APPLEWORM_CODEX_LUNA_MODEL),
      ...currentFamilyCandidates(catalog),
      ...DEFAULT_CHEAP,
      ...catalog,
    ]);
  }

  return uniq([
    ...splitList(process.env.APPLEWORM_CODEX_CRITICAL_MODEL),
    ...splitList(process.env.APPLEWORM_CODEX_SOL_MODEL),
    ...currentFamilyCandidates(catalog),
    ...DEFAULT_CRITICAL,
    ...catalog,
  ]);
}

function probeArgs(model, reasoningEffort) {
  const args = [
    "exec",
    "--ignore-rules",
    "--ephemeral",
    "--skip-git-repo-check",
    "-C", os.tmpdir(),
    "--sandbox", "read-only",
    "--color", "never",
  ];
  if (reasoningEffort) args.push("-c", `model_reasoning_effort="${reasoningEffort}"`);
  args.push("--model", model, "reply exactly: OK");
  return args;
}

// modelSupported returns true only when the catalog or a probe says the account
// can use the slug. Unsupported explicit overrides fail fast; transient errors
// skip the candidate so the next model can run the loop.
function modelSupported(model, reasoningEffort) {
  if (!model) return false;
  const adjustedEffort = supportedReasoningEffort(model, reasoningEffort);
  const key = `${model}\0${adjustedEffort || ""}`;
  if (supportCache.has(key)) return supportCache.get(key);

  loadCatalog();
  const meta = catalogBySlug.get(model);
  if (meta && modelSupportsReasoning(meta, adjustedEffort)) {
    supportCache.set(key, true);
    return true;
  }

  if (model === KNOWN_GOOD && !catalogModels.length) {
    supportCache.set(key, true);
    return true;
  }

  let ok = false;
  try {
    const out = execFileSync(CODEX_BIN, probeArgs(model, adjustedEffort), {
      timeout: PROBE_TIMEOUT_MS,
      killSignal: "SIGKILL",
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 4 * 1024 * 1024,
    });
    ok = !/not supported using Codex|invalid_request_error[^]*model/i.test(out);
  } catch (e) {
    const txt = `${e.stdout || ""}${e.stderr || ""}`;
    ok = false;
    if (!/not supported using Codex|invalid_request_error[^]*model/i.test(txt)) {
      ok = false;
    }
  }
  supportCache.set(key, ok);
  return ok;
}

// Shared codex availability gate: all components read ONE cap-state file
// (data/learning/codex_cap_state.json, also written by run-operator-review.sh on
// codex failure). Returns {capped, until} so callers skip codex when usage-capped
// instead of burning a cycle on a provider that can only return the limit string.
export function codexCapState() {
  try {
    const d = JSON.parse(readFileSync(codexCapStatePath(), "utf8"));
    const until = Number(d.cappedUntil) || 0;
    return { capped: until > Date.now(), until };
  } catch {
    return { capped: false, until: 0 };
  }
}

function codexCapStatePath() {
  return process.env.APPLEWORM_CODEX_CAP_STATE || path.join(ROOT, "data", "learning", "codex_cap_state.json");
}

const CAP_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

// Parse the reset time Codex prints when usage-capped ("... or try again at Dec 19th, 2026 5:01 AM.").
// Interpreted in host local time. Returns epoch ms, or 0 when absent/unparseable/not in the future.
export function codexCapUntilFromText(text, nowMs = Date.now()) {
  const m = /try again at\s+([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(\d{4}))?,?\s+(\d{1,2}):(\d{2})\s*([AP]M)/i.exec(String(text || ""));
  if (!m) return 0;
  const mon = CAP_MONTHS.indexOf(m[1].slice(0, 3).toLowerCase());
  if (mon < 0) return 0;
  let hour = Number(m[4]) % 12;
  if (m[6].toUpperCase() === "PM") hour += 12;
  const build = (y) => new Date(y, mon, Number(m[2]), hour, Number(m[5]), 0, 0).getTime();
  let t;
  if (m[3]) t = build(Number(m[3]));
  else {
    const y = new Date(nowMs).getFullYear();
    t = build(y);
    if (t <= nowMs) t = build(y + 1);
  }
  return Number.isFinite(t) && t > nowMs ? t : 0;
}

// Reset time from a Claude CLI usage-cap notice, e.g. "You've hit your weekly limit · resets Dec 24 at 4am
// (Europe/Brussels)" or "resets at 3pm". Lives beside codexCapUntilFromText so both share CAP_MONTHS and the
// year/day rollover convention (single source), but matches Claude's "resets [Mon D] at H[:MM]am/pm" phrasing
// instead of codex's "try again at ...". Parsed in host-local time; the runtime host TZ equals the notice's TZ
// (Europe/Brussels), so a local Date build is correct.
export function claudeCapResetUntilFromText(text, nowMs = Date.now()) {
  const m = /resets?\b(?:\s+([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?)?\s+at\s+(\d{1,2})(?::(\d{2}))?\s*([ap])\.?m/i.exec(String(text || ""));
  if (!m) return 0;
  let hour = Number(m[3]) % 12;
  if (m[5].toLowerCase() === "p") hour += 12;
  const min = m[4] ? Number(m[4]) : 0;
  const now = new Date(nowMs);
  let t;
  if (m[1]) {
    const mon = CAP_MONTHS.indexOf(m[1].slice(0, 3).toLowerCase());
    if (mon < 0) return 0;
    const build = (y) => new Date(y, mon, Number(m[2]), hour, min, 0, 0).getTime();
    t = build(now.getFullYear());
    if (t <= nowMs) t = build(now.getFullYear() + 1);
  } else {
    t = new Date(now.getFullYear(), now.getMonth(), now.getDate(), hour, min, 0, 0).getTime();
    if (t <= nowMs) t += 24 * 60 * 60 * 1000;
  }
  return Number.isFinite(t) && t > nowMs ? t : 0;
}

// Reset time from a whole Codex transcript. The transcript echoes the prompt, which can quote OLDER cap
// messages, so the newest `ERROR:` line wins; the whole text is only a fallback when no ERROR line has a date.
export function codexCapUntilFromOutput(out, nowMs = Date.now()) {
  const errorLines = String(out || "").split("\n").filter((line) => /^\s*ERROR:/.test(line));
  for (let i = errorLines.length - 1; i >= 0; i--) {
    const t = codexCapUntilFromText(errorLines[i], nowMs);
    if (t) return t;
  }
  return codexCapUntilFromText(out, nowMs);
}

// Write the shared cap file (read by codexCapState) atomically; never shortens an existing later cap.
export function recordCodexCap(untilMs) {
  const until = Math.floor(Number(untilMs) || 0);
  if (!(until > 0)) return 0;
  const file = codexCapStatePath();
  let existing = 0;
  try { existing = Number(JSON.parse(readFileSync(file, "utf8")).cappedUntil) || 0; } catch {}
  if (existing >= until) return existing;
  try { writeJsonLockedAtomicSync(file, { cappedUntil: until, unix: Math.floor(Date.now() / 1000) }); } catch { return existing; }
  return until;
}

// A capped Codex exits non-zero with an `ERROR: ... usage limit` line. Anchored to an ERROR line so a prompt
// echo that merely mentions the phrase is not mistaken for a cap.
export function isCodexCapExitText(text) {
  return /^\s*ERROR:[^\n]*(?:hit your usage limit|usage limit)/im.test(String(text || ""));
}

// Classify a finished `codex exec` spawnSync result. Returns {out, kind} for usable output
// (kind: ok | timeout | nonzero-output) and THROWS for a spawn error, an empty failure, or a usage cap
// (recording the cap first so every component skips Codex until it resets).
export function settleCodexExec(r, { timeoutMs = 0, nowMs = Date.now(), defaultCapMs = 40 * 60 * 1000 } = {}) {
  const out = `${r.stdout || ""}\n${r.stderr || ""}`.trim();
  if (r.error?.code === "ETIMEDOUT" && out) {
    return { kind: "timeout", out: `${out}\n[overseer] codex pass stopped at the ${timeoutMs}ms budget` };
  }
  if (r.error) throw r.error;
  if (r.status !== 0 && isCodexCapExitText(out)) {
    const parsed = codexCapUntilFromOutput(out, nowMs);
    const until = parsed || nowMs + defaultCapMs;
    recordCodexCap(until);
    const err = new Error(`codex usage-capped until ${new Date(until).toISOString()} (${parsed ? "reset time from codex" : "default window"})`);
    err.codexCapUntil = until;
    throw err;
  }
  if (r.status !== 0 && !out) throw new Error(`codex overseer failed status=${r.status}`);
  if (r.status !== 0) return { kind: "nonzero-output", out };
  return { kind: "ok", out };
}

export function resolveCodexRoute(role = "critical") {
  const normalizedRole = String(role || "critical").toLowerCase();
  if (cachedRoutes.has(normalizedRole)) return cachedRoutes.get(normalizedRole);

  loadCatalog();
  const requestedReasoningEffort = reasoningEffortFor(normalizedRole);
  const candidates = candidatesFor(normalizedRole, requestedReasoningEffort);
  let model = "";

  for (const candidate of candidates) {
    if (modelSupported(candidate, requestedReasoningEffort)) {
      model = candidate;
      break;
    }
    console.error(`[codex-model] ${candidate} not accepted for ${normalizedRole}; trying next`);
  }

  model = model || KNOWN_GOOD;
  const reasoningEffort = supportedReasoningEffort(model, requestedReasoningEffort);
  const route = {
    role: normalizedRole,
    class: routeClass(normalizedRole),
    model,
    reasoningEffort,
    label: `${model}/${reasoningEffort || "default"}`,
    isKnownGoodFallback: model === KNOWN_GOOD && !candidates.includes(KNOWN_GOOD),
    catalogSource,
  };

  console.error(`[codex-model] ${normalizedRole} route ${route.label} (${route.class}, catalog=${catalogSource})`);
  cachedRoutes.set(normalizedRole, route);
  return route;
}

export function codexArgsForRoute(routeOrRole = "critical") {
  const route = typeof routeOrRole === "string" ? resolveCodexRoute(routeOrRole) : routeOrRole;
  const args = [];
  if (route.reasoningEffort) args.push("-c", `model_reasoning_effort="${route.reasoningEffort}"`);
  if (route.model) args.push("--model", route.model);
  return args;
}

export function resolveCodexModel(role = "critical") {
  return resolveCodexRoute(role).model;
}

#!/usr/bin/env node
// APPLEWORM MLX on-demand controller. It is isolated from the hunter and never makes
// authoritative hunt decisions.
//
// Lifecycle:
//   fast profile: resident, RAM-safe advisory/summarization model.
//   quality profile: opt-in bounded burst; load under strict RAM gate and unload after use.
//
// Recon:
//   bounded one-shot advisory over deterministic excerpts only. No model-driven repo browsing,
//   no binary inspection loop, no verdicts, no PoCs, no submission gates.

import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";
import { localLLMChat, localLLMHealthy, localLLMModel } from "./local-llm.mjs";
import { appendJsonlLockedSync } from "./locked-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HUNT_LOCK_FILE = path.join(ROOT, "data", "APPLEWORM_MLX_HUNT_LOCK");
const ENABLED = process.env.APPLEWORM_LOCAL_LLM === "1";

function intEnv(v, d) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : d;
}

const POLL_MS = intEnv(process.env.APPLEWORM_MLX_POLL_MS, 120000);
const RECON_EVERY_MS = intEnv(process.env.APPLEWORM_MLX_RECON_EVERY_MS, 600000);
const RECON_CONTEXT_CHARS = intEnv(process.env.APPLEWORM_MLX_RECON_CONTEXT_CHARS, 9000);
const RECON_MAX_TOKENS = intEnv(process.env.APPLEWORM_MLX_RECON_MAX_TOKENS, 384);
const RECON_PROFILE = /^(fast|quality)$/.test(process.env.APPLEWORM_MLX_RECON_PROFILE || "")
  ? process.env.APPLEWORM_MLX_RECON_PROFILE
  : "fast";
const QUALITY_START_FREE_GB = intEnv(process.env.APPLEWORM_MLX_QUALITY_START_FREE_GB, 29);
const QUALITY_KEEP_RESIDENT = process.env.APPLEWORM_MLX_QUALITY_KEEP_RESIDENT === "1";
const START_FREE_GB = intEnv(process.env.APPLEWORM_MLX_START_FREE_GB, 21);
const STOP_SWAP_MB = intEnv(process.env.APPLEWORM_MLX_STOP_SWAP_MB, 3072);
const STOP_FREE_GB = intEnv(process.env.APPLEWORM_MLX_STOP_FREE_GB, 4);
// When the fleet is uncapped but idle (no active hunter backends), MLX legwork is not
// useful and its RAM prevents hunters from starting. Stop if free RAM is below this
// threshold so the next hunter cycles have headroom. The value sits between START_FREE_GB
// (used to start legwork) and STOP_FREE_GB (emergency low-RAM stop).
const STOP_IDLE_FREE_GB = intEnv(process.env.APPLEWORM_MLX_STOP_IDLE_FREE_GB, 16);
const RECON = process.env.APPLEWORM_MLX_RECON !== "0";
const RECON_DIR = path.join(ROOT, "data", "learning", "mlx-recon");
const HUNT_LOG = path.join(ROOT, "hunt.log");
const MLX_SH = path.join(ROOT, "scripts", "mlx-server.sh");
// SINGLE SOURCE: config/win_classes.json (see runner/hunt-orchestrator.mjs). Do NOT re-type.
export const WIN_CLASSES = JSON.parse(fs.readFileSync(path.join(ROOT, "config", "win_classes.json"), "utf8")).focus_classes;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Node's execFileSync defaults to a 1 MiB stdout buffer and throws ENOBUFS past it.
// sh() swallows that throw, so an oversized command silently becomes "" and every
// caller reads it as "the command found nothing". That misread the widest recon class
// for 400 runs (see boundedClassContext). Give sh() an explicit large buffer and make
// the overflow loud, so a truncation defect can never masquerade as an empty result.
const SH_MAX_BUFFER = intEnv(process.env.APPLEWORM_MLX_SH_MAX_BUFFER_BYTES, 64 * 1024 * 1024);

function sh(c) {
  try {
    return execFileSync("bash", ["-c", c], {
      encoding: "utf8",
      timeout: 15000,
      maxBuffer: SH_MAX_BUFFER,
    }).trim();
  } catch (e) {
    if (e?.code === "ENOBUFS" || /maxBuffer/i.test(String(e?.message || ""))) {
      log(`sh output exceeded ${SH_MAX_BUFFER} bytes; result dropped: ${String(c).slice(0, 120)}`);
    }
    return "";
  }
}

function log(m) {
  console.log(`[mlx-ondemand] ${new Date().toISOString()} ${m}`);
}

function mlx(cmd, env = {}) {
  try {
    return execFileSync("bash", [MLX_SH, cmd], {
      encoding: "utf8",
      timeout: 200000,
      env: { ...process.env, ...env },
    }).trim();
  } catch (e) {
    return `err:${e?.message || e}`;
  }
}

function mlxEnv(profile) {
  return { APPLEWORM_MLX_PROFILE: profile };
}

function huntMlxActive() {
  // Prefer the lock file: pgrep can miss short-lived or renamed hunt-mlx processes,
  // and the race window lets mlx-ondemand restart the fast model while hunt-mlx owns it.
  try {
    if (fs.existsSync(HUNT_LOCK_FILE)) return true;
  } catch {}
  return Number(sh("pgrep -f 'runner/hunt-mlx.mjs' 2>/dev/null | wc -l")) > 0;
}

function state() {
  // Count all active hunter backends, not just the Claude CLI. During K3 fallback the
  // runner spawns node runner/hunt-k3.mjs cycles and hunt-orchestrator.mjs stays alive as the
  // pool manager; counting only `bin/claude` makes MLX think workers=0 and start, which
  // then starves the K3 fallback of RAM. Codex cycles run via `codex` and the legacy
  // hunt-codex.mjs runner also exists. Also count hunt-mlx so the controller does not
  // race with the fallback hunter over the single resident model slot.
  const workers = Number(sh(
    "(pgrep -f 'bin/claude' ; pgrep -f 'runner/hunt-orchestrator.mjs' ; pgrep -f 'runner/hunt-k3.mjs' ; pgrep -f 'runner/hunt-codex.mjs' ; pgrep -f 'runner/hunt-mlx.mjs' ; pgrep -f 'codex exec') 2>/dev/null | sort -u | wc -l"
  )) || 0;
  const pg = Number(sh("sysctl -n hw.pagesize")) || 16384;
  const vf = Number(sh("vm_stat | awk '/Pages free/{print $3+0}'")) || 0;
  const vi = Number(sh("vm_stat | awk '/Pages inactive/{print $3+0}'")) || 0;
  const freeGB = ((vf + vi) * pg) / 1e9;
  const swapMB = Number(sh("sysctl -n vm.swapusage | awk '{print $6+0}'")) || 0;
  const capped = /usage cap|routing cycles to codex|circuit breaker/i.test(sh(`tail -n 80 '${HUNT_LOG}' 2>/dev/null`));
  const up = mlx("status") === "up";
  return { workers, freeGB, swapMB, capped, up };
}

let reconIdx = 0;
let lastReconMs = 0;
let ticks = 0;

function classSlug(c) {
  return c.replace(/[^a-z0-9]+/gi, "_");
}

function clip(s, n = RECON_CONTEXT_CHARS) {
  s = String(s || "");
  return s.length > n ? `${s.slice(0, n)}\n...[${s.length - n} chars truncated]` : s;
}

function shellQuote(s) {
  return "'" + String(s).replace(/'/g, "'\\''") + "'";
}

// The excerpt corpus is clipped to RECON_CONTEXT_CHARS before it ever reaches the model,
// so reading an unbounded rg result is pure waste AND a correctness bug: a broad class
// pattern (e.g. tcc|sandbox|data) emits >1 MiB, which used to blow the child-process
// stdout buffer and return "" -- indistinguishable from "no matches". The class then fed
// the model an empty corpus and produced the same degenerate summary on every run.
// Bound the producer at the source, derived from the consumer's own clip budget.
export function boundedClassContextByteCap() {
  return Math.max(4096, RECON_CONTEXT_CHARS * 4);
}

export function boundedClassContext(cls) {
  const terms = String(cls).split(/[^a-z0-9]+/i).filter((t) => t.length >= 3);
  const pattern = terms.length ? terms.join("|") : String(cls);
  const paths = ["data/reachable_parsers.tsv", "skills", "memory-snapshot"].filter((p) =>
    fs.existsSync(path.join(ROOT, p))
  );
  if (!paths.length) return "No bounded context paths present.";
  const perPathCap = Math.max(1024, Math.floor(boundedClassContextByteCap() / paths.length));
  const out = paths
    .map((p) =>
      sh(
        `rg -n -i -m 40 -- ${shellQuote(pattern)} ${shellQuote(p)} 2>/dev/null ` +
          `| head -c ${perPathCap} || true`
      )
    )
    .filter(Boolean)
    .join("\n");
  return out ? clip(out) : `No bounded context matches for ${cls}.`;
}

function appendNote(cls, r) {
  try {
    const summary = String(r.summary || "").trim();
    const escalation = r.escalation || null;
    if (!summary && !escalation) {
      log(`recon note skipped: class=${cls} status=${r.status} empty summary`);
      return;
    }
    const row = {
      unix: Math.floor(Date.now() / 1000),
      class: cls,
      status: r.status,
      turns: r.turns || 0,
      profile: r.profile || "",
      model: r.model || "",
      summary,
      escalation,
    };
    appendJsonlLockedSync(path.join(RECON_DIR, `${classSlug(cls)}.jsonl`), row);
    log(`recon note: class=${cls} status=${r.status} profile=${row.profile || "n/a"} turns=${r.turns || 0}`);
  } catch (e) {
    log(`recon note write failed: ${e?.message || e}`);
  }
}

function canRunQuality(s) {
  // When frontier providers are capped the hunter is paused; do not require workers=0
  // because the paused hunter process still exists. The fast model is stopped before
  // quality loads, so freeGB is the net headroom check.
  return s.capped && s.freeGB >= QUALITY_START_FREE_GB && s.swapMB < STOP_SWAP_MB;
}

async function maybeRecon(s) {
  if (!RECON || Date.now() - lastReconMs < RECON_EVERY_MS) return;
  if (huntMlxActive()) {
    log("recon skipped: hunt-mlx fallback owns the resident server");
    return;
  }
  lastReconMs = Date.now();
  const profile = RECON_PROFILE;
  if (profile === "quality" && !canRunQuality(s)) {
    log(
      `recon quality skipped: freeGB=${s.freeGB.toFixed(0)} workers=${s.workers} swapMB=${Math.round(s.swapMB)} ` +
        `need_freeGB>=${QUALITY_START_FREE_GB}`
    );
    return;
  }
  const ensured = mlx("ensure", mlxEnv(profile));
  if (/err:|timed out|missing/i.test(ensured)) {
    log(`recon ${profile} server unavailable: ${ensured}`);
    return;
  }
  if (!(await localLLMHealthy())) {
    log(`recon ${profile} server unhealthy after ensure`);
    return;
  }
  const cls = WIN_CLASSES[reconIdx++ % WIN_CLASSES.length];
  const context = boundedClassContext(cls);
  try {
    const summary = await localLLMChat({
      system:
        "You are APPLEWORM local advisory summarizer. Use only the provided excerpts. " +
        "Do not browse, classify exploitability, invent bugs, emit verdicts, or suggest submission. " +
        "Return 3-6 concise factual bullets: relevant surfaces, boundary hints, stale/gap notes, and one frontier question if useful.",
      user: `Vulnerability class: ${cls}\n\nBounded deterministic excerpts:\n${context}`,
      maxTokens: RECON_MAX_TOKENS,
      temperature: 0,
      profile,
    });
    if (summary) {
      appendNote(cls, { status: "advisory", turns: 1, profile, model: localLLMModel(profile), summary });
    } else {
      log(`recon class=${cls} -> no-result`);
    }
  } catch (e) {
    log(`recon error: ${e?.message || e}`);
  } finally {
    if (profile === "quality" && !QUALITY_KEEP_RESIDENT) {
      log("stopping quality server after bounded recon");
      mlx("stop", mlxEnv("quality"));
    }
  }
}

async function tick() {
  const s = state();
  ticks++;
  if (ticks % 7 === 1) {
    log(`tick up=${s.up} workers=${s.workers} freeGB=${s.freeGB.toFixed(0)} swapMB=${Math.round(s.swapMB)} capped=${s.capped}`);
  }
  if (s.up) {
    const idleAndRamTight = !s.capped && s.workers === 0 && s.freeGB < STOP_IDLE_FREE_GB;
    if ((!s.capped && s.workers >= 2) || s.freeGB < STOP_FREE_GB || idleAndRamTight) {
      log(`stopping server (capped=${s.capped} workers=${s.workers} freeGB=${s.freeGB.toFixed(0)}) - fleet resuming / RAM needed`);
      mlx("stop");
    } else {
      await maybeRecon(s);
    }
  } else if (s.capped && s.freeGB >= START_FREE_GB && !huntMlxActive()) {
    log(`starting fast server (capped=${s.capped} freeGB=${s.freeGB.toFixed(0)}) - frontier capped, serving locally`);
    mlx("ensure", mlxEnv("fast"));
  } else if (RECON && !s.capped && s.workers <= 1 && s.freeGB >= START_FREE_GB && s.swapMB < STOP_SWAP_MB && !huntMlxActive()) {
    // Balance: MLX is FREE. Use the fast 14B for advisory legwork in fleet GAPS
    // (workers<=1 + ample RAM), not only when the frontier is capped — otherwise the
    // free compute sits idle while cheap tasks burn frontier tokens. The up-branch above
    // stops it the moment the fleet ramps back to >=2 workers, so it always yields to
    // frontier cognition and never contends for RAM with a full fleet (fast/14B only, so
    // no 30B GPU-panic risk).
    log(`starting fast server for legwork (uncapped, workers=${s.workers} freeGB=${s.freeGB.toFixed(0)} swapMB=${Math.round(s.swapMB)}) - using free local compute in the fleet gap`);
    mlx("ensure", mlxEnv("fast"));
  }
}

// Run the controller loop only as a script entrypoint (house convention, see
// runner/exploit-pattern-eval.mjs), so the excerpt builder above is importable and
// its real behaviour can be checked by a test instead of a source-text regex.
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (!ENABLED) {
    log("APPLEWORM_LOCAL_LLM!=1 - controller idle, exiting");
    process.exit(0);
  }

  log(
    `up: poll=${POLL_MS}ms recon=${RECON ? "on" : "off"} profile=${RECON_PROFILE} ` +
      `start_free=${START_FREE_GB}GB quality_start_free=${QUALITY_START_FREE_GB}GB stop_swap=${STOP_SWAP_MB}MB`
  );

  for (;;) {
    try {
      await tick();
    } catch (e) {
      log(`tick error: ${e?.message || e}`);
    }
    await sleep(POLL_MS);
  }
}

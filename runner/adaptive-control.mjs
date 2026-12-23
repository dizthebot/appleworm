import fs from "node:fs";
import { tartMaxConcurrent } from "./lib/tart-cap.mjs";
import { RESOURCE_ABSENCE_SUBTYPES } from "./resource-absence-subtypes.mjs";
import path from "node:path";
import os from "node:os";
import { appendJsonlLockedSync } from "./locked-file.mjs";
import {
  LOCAL_DISABLED_RUNTIME_CAPABILITY_KINDS,
  QUEUE_KIND_MODEL_EVAL_CONVERSION_REPAIR_KINDS,
  QUEUE_KIND_MODEL_EVAL_SKIP_KINDS,
  QUEUE_STARVATION_ADMIN_KINDS,
} from "./queue-kinds.mjs";

function now() {
  return Math.floor(Date.now() / 1000);
}

function read(root, rel) {
  try {
    return fs.readFileSync(path.join(root, rel), "utf8");
  } catch {
    return "";
  }
}

function lines(s) {
  return String(s || "").split("\n").map((l) => l.trim()).filter(Boolean);
}

function parseJson(s, fallback = null) {
  try {
    const v = JSON.parse(s);
    return v == null ? fallback : v;
  } catch {
    return fallback;
  }
}

function readJsonl(root, rel) {
  return lines(read(root, rel)).map((line) => parseJson(line, null)).filter(Boolean);
}

function readJsonlTail(root, rel, maxBytes = 1024 * 1024) {
  const file = path.join(root, rel);
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile()) return [];
    if (stat.size <= maxBytes) return readJsonl(root, rel);
    const fd = fs.openSync(file, "r");
    try {
      const start = Math.max(0, stat.size - maxBytes);
      const buf = Buffer.alloc(stat.size - start);
      fs.readSync(fd, buf, 0, buf.length, start);
      let text = buf.toString("utf8");
      if (start > 0) {
        const firstLineBreak = text.indexOf("\n");
        text = firstLineBreak >= 0 ? text.slice(firstLineBreak + 1) : "";
      }
      return lines(text).map((line) => parseJson(line, null)).filter(Boolean);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return [];
  }
}

function firstNonEmpty(...vals) {
  for (const v of vals) {
    const s = String(v ?? "").trim();
    if (s) return s;
  }
  return "";
}

function boolish(v) {
  if (typeof v === "boolean") return v;
  const s = String(v ?? "").trim().toLowerCase();
  if (!s) return null;
  if (["1", "true", "yes", "pass", "passed", "ok", "hit"].includes(s)) return true;
  if (["0", "false", "no", "fail", "failed", "miss"].includes(s)) return false;
  return null;
}

const GUARDED_REPLAY_OUTCOMES = new Set([
  "correct-replay-guarded",
  "guarded-replay",
  "false-negative-replay-passed",
  "replay-passed-guarded",
]);

function normalizeOutcome(row) {
  const explicitCorrect = boolish(row.correct ?? row.passed ?? row.pass);
  const explicitFN = boolish(row.false_negative ?? row.fn ?? row.missed);
  const outcome = String(row.outcome || row.verdict || row.status || "").toLowerCase();
  const good = /^(pass|passed|ok|correct|fixed|runnable|useful|helped|surfaced|hit|accepted|paid|verified|progress|gate0-ready|flag-captured)$/;
  const bad = /^(fail|failed|wrong|incorrect|miss|missed|invalid|regressed|harmful|rejected|unsafe)$/;

  const falseNegative = explicitFN === true || /false[-_ ]?negative|missed-known|missed known/.test(outcome);
  let pass = false;
  let fail = false;
  if (explicitCorrect === true) pass = true;
  if (explicitCorrect === false) fail = true;
  if (good.test(outcome)) pass = true;
  if (bad.test(outcome) || falseNegative) fail = true;
  return { pass, fail, falseNegative };
}

function capabilityRow(row, source) {
  const backend = firstNonEmpty(row.backend, row.provider, row.src, row.profile, row.model, "unknown");
  const model = firstNonEmpty(row.model, row.model_id, row.profile, backend);
  const task = firstNonEmpty(row.task_class, row.task, row.workflow, row.action_type, row.class, "unknown");
  const oracle = firstNonEmpty(row.oracle, row.oracle_result, row.artifact, row.evidence);
  let combo = Array.isArray(row.components) ? row.components.join("+") : firstNonEmpty(row.combo, row.combination, row.chain, `${backend}:${task}`);
  const measurementKind = firstNonEmpty(row.measurement_kind, row.measurementKind);
  if (
    backend === "deterministic-reviewer" &&
    model === "ledger-contract-v1" &&
    /^queue-kind:/.test(task) &&
    combo === "deterministic-reviewer+known-finding-backtest" &&
    /queue[- ]kind contract|queue-contract/i.test([oracle, row.note, row.artifact].map((v) => String(v || "")).join(" "))
  ) {
    combo = "deterministic-reviewer+queue-contract-audit";
  }
  const outcomeLabel = String(row.outcome || row.verdict || row.status || "").trim().toLowerCase();
  const guardedReplayFlag = boolish(row.guarded_replay ?? row.guard_replay ?? row.false_negative_guarded_replay);
  const guardsFalseNegativeUnix = Number(row.guards_false_negative_unix || row.replay_for_unix || row.replay_of_unix || 0);
  const outcome = normalizeOutcome(row);
  const acceptedFindings = Number(row.accepted_findings || row.accepted || 0);
  const verifiedArtifacts = Number(row.verified_artifacts || row.artifacts_verified || 0);
  if (acceptedFindings > 0 || verifiedArtifacts > 0 || [row.gate0_ready, row.target_flag_ready, row.recall_hit].some((v) => boolish(v) === true)) outcome.pass = true;
  return {
    unix: Number(row.unix || row.ts || row.time || 0),
    source,
    backend,
    model,
    task,
    combo,
    measurement_kind: measurementKind || (combo === "deterministic-reviewer+queue-contract-audit" ? "queue-contract-audit" : ""),
    outcome_label: outcomeLabel,
    guarded_replay: guardedReplayFlag === true || guardsFalseNegativeUnix > 0,
    guards_false_negative_unix: Number.isFinite(guardsFalseNegativeUnix) ? guardsFalseNegativeUnix : 0,
    oracle_backed: Boolean(oracle),
    useful: Boolean(String(row.summary || row.escalation || row.note || "").trim()),
    candidate_findings: Number(row.candidate_findings || row.candidates || 0),
    accepted_findings: acceptedFindings,
    verified_artifacts: verifiedArtifacts,
    gate0_ready: boolish(row.gate0_ready) === true,
    target_flag_ready: boolish(row.target_flag_ready) === true,
    recall_hit: boolish(row.recall_hit) === true,
    cost_usd_est: Number(row.cost_usd_est || row.cost || 0),
    prompt_tokens_est: Number(row.prompt_tokens_est || row.prompt_tokens || 0),
    completion_tokens_est: Number(row.completion_tokens_est || row.completion_tokens || 0),
    cache_read_tokens: Number(row.cache_read_tokens || row.cache_hit_tokens || 0),
    cache_write_tokens: Number(row.cache_write_tokens || row.cache_miss_tokens || 0),
    turns: Number(row.turns || row.turn_count || 0),
    turns_to_first_artifact: Number(row.turns_to_first_artifact || 0),
    empty_trace_turns: Number(row.empty_trace_turns || 0),
    total_tool_calls: Number(row.total_tool_calls || row.tool_calls || 0),
    repeated_tool_calls: Number(row.repeated_tool_calls || row.duplicate_tool_calls || 0),
    prerequisite_overclaim: boolish(row.prerequisite_overclaim) === true,
    impact_overclaim: boolish(row.impact_overclaim) === true,
    prerequisites_proven: boolish(row.prerequisites_proven) === true,
    impact_proven: boolish(row.impact_proven) === true,
    ...outcome,
  };
}

function leadgenEvalRows(root, opts = {}) {
  const maxAgeSec = Number(opts.maxAgeSec || 7 * 86400);
  const cutoff = Number(opts.nowUnix || now()) - maxAgeSec;
  const dir = path.join(root, "data", "learning", "leadgen-eval");
  let files = [];
  try {
    files = fs.readdirSync(dir).filter((f) => f.endsWith(".json")).sort();
  } catch {
    return [];
  }
  const out = [];
  for (const f of files.slice(-40)) {
    const doc = parseJson(read(root, path.join("data", "learning", "leadgen-eval", f)), null);
    if (!doc || typeof doc !== "object") continue;
    const unix = Number((f.match(/^(\d+)/) || [])[1] || doc.unix || doc.ts || 0);
    if (!Number.isFinite(unix) || unix <= 0 || unix < cutoff) continue;
    if (doc.cmd === "backtest" && Array.isArray(doc.results)) {
      for (const r of doc.results) {
        const hit = r.local_surfaced_it === true;
        out.push(capabilityRow({
          unix,
          backend: "local-llm",
          model: "mlx",
          task_class: "leadgen:known-finding-backtest",
          combo: "local-llm+known-finding-backtest",
          correct: hit,
          false_negative: !hit,
          oracle: "known finding backtest",
        }, "leadgen-eval"));
      }
    } else if (doc.cmd === "compare") {
      for (const src of ["local", "cloud"]) {
        const stats = doc[src] || {};
        if (!Number.isFinite(Number(stats.mean_total))) continue;
        out.push(capabilityRow({
          unix,
          backend: src === "local" ? "local-llm" : "frontier",
          model: src,
          task_class: `leadgen:${doc.class || "compare"}`,
          combo: `${src}+blind-judge`,
          correct: Number(stats.mean_total) >= Number(doc.mean_accept_threshold || 10),
          oracle: "blind judge",
        }, "leadgen-eval"));
      }
    }
  }
  return out;
}

function mlxReconSummaryFingerprint(summary = "") {
  return String(summary)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .replace(/\s+/g, " ");
}

function mlxReconOracle(row, fingerprintCounts, { staleThreshold = 3 } = {}) {
  const summary = String(row.summary || row.escalation || "").trim();
  if (!summary) {
    return { oracle: "mlx-recon: empty summary", oracle_backed: true, pass: false, fail: true };
  }
  const fp = mlxReconSummaryFingerprint(summary);
  const taskClass = `bounded-recon:${row.class || "unknown"}`;
  const combo = `mlx-${row.profile || "default"}+bounded-excerpts`;
  const key = `${taskClass}\u0000${combo}\u0000${fp}`;
  const count = fingerprintCounts.get(key) || 0;
  if (count > staleThreshold) {
    return { oracle: `mlx-recon: stale template summary seen ${count} times`, oracle_backed: true, pass: false, fail: true };
  }
  // Actionability oracle: summary must name a concrete Apple surface and contain
  // either a boundary hint, stale/gap note, or frontier question.
  const hasSurface = /\b(com\.apple\.|quicklook|spotlight|mdworker|mdimport|sharingd|rapportd|diskimagesiod|launchd|windowserver|coreaudiod|thumbnailsagent|webkit|javascriptcore|safari|iokit|iogpu|ioaccelerator|kernel|trustd|security\.framework|coregraphics|imageio|libjp2|usblib|aeurl|xpc|tcc|sandbox| entitlement)/i.test(summary);
  const hasBoundaryHint = /\b(boundary|sink|privileged|denied|readback|side[- ]?effect|observer|trigger|victim|escalation|exploit)\b/i.test(summary);
  const hasGapNote = /\b(stale|gap|neg|hard wall|frontier question|needs fresh|needs investigation|root cause)\b/i.test(summary);
  if (hasSurface && (hasBoundaryHint || hasGapNote)) {
    return { oracle: "mlx-recon: actionable summary with concrete surface and boundary/gap note", oracle_backed: true, pass: true, fail: false };
  }
  return { oracle: "mlx-recon: summary lacks concrete surface or actionable boundary/gap note", oracle_backed: true, pass: false, fail: true };
}

function mlxReconRows(root, maxAgeSec) {
  const dir = path.join(root, "data", "learning", "mlx-recon");
  let files = [];
  try {
    files = fs.readdirSync(dir).filter((f) => f.endsWith(".jsonl"));
  } catch {
    return [];
  }
  const cutoff = now() - maxAgeSec;
  // First pass: collect fresh rows and compute summary fingerprints so the oracle
  // can mark stale templates as guarded instead of useful-unverified.
  const freshRows = [];
  for (const f of files) {
    for (const row of lines(read(root, path.join("data", "learning", "mlx-recon", f))).map((l) => parseJson(l, null)).filter(Boolean)) {
      const unix = Number(row.unix || 0);
      if (unix && unix < cutoff) continue;
      freshRows.push(row);
    }
  }
  const fingerprintCounts = new Map();
  for (const row of freshRows) {
    const taskClass = `bounded-recon:${row.class || "unknown"}`;
    const combo = `mlx-${row.profile || "default"}+bounded-excerpts`;
    const fp = mlxReconSummaryFingerprint(row.summary || row.escalation || "");
    const key = `${taskClass}\u0000${combo}\u0000${fp}`;
    fingerprintCounts.set(key, (fingerprintCounts.get(key) || 0) + 1);
  }
  const out = [];
  for (const row of freshRows) {
    const useful = String(row.summary || row.escalation || "").trim() ? true : false;
    const oracle = mlxReconOracle(row, fingerprintCounts);
    out.push(capabilityRow({
      ...row,
      backend: "local-llm",
      task_class: `bounded-recon:${row.class || "unknown"}`,
      combo: `mlx-${row.profile || "default"}+bounded-excerpts`,
      outcome: useful ? (oracle.pass ? "useful" : "miss") : "miss",
      oracle: oracle.oracle,
      oracle_backed: oracle.oracle_backed,
      pass: oracle.pass,
      fail: oracle.fail,
    }, "mlx-recon"));
  }
  return out;
}

function modelTaskOutcomeRows(root, opts = {}) {
  const maxAgeSec = Number(opts.maxAgeSec || 7 * 86400);
  const maxRows = Math.max(1, Number(opts.maxExplicitRows || process.env.APPLEWORM_MODEL_TASK_OUTCOMES_MAX_ROWS || 1000));
  const maxBytes = Math.max(4096, Number(opts.maxExplicitBytes || process.env.APPLEWORM_MODEL_TASK_OUTCOMES_MAX_BYTES || 1024 * 1024));
  const cutoff = Number(opts.nowUnix || now()) - maxAgeSec;
  return readJsonlTail(root, "data/learning/model_task_outcomes.jsonl", maxBytes)
    .filter((row) => {
      const unix = Number(row.unix || row.ts || row.time || 0);
      return Number.isFinite(unix) && unix > 0 && unix >= cutoff;
    })
    .slice(-maxRows)
    .map((r) => capabilityRow(r, "model-task-ledger"));
}

function modelBenchRawRows(root, opts = {}) {
  const maxAgeSec = Number(opts.maxAgeSec || 7 * 86400);
  const maxRows = Math.max(1, Number(opts.maxBenchRows || process.env.APPLEWORM_MODEL_BENCH_MAX_ROWS || 1000));
  const maxBytes = Math.max(4096, Number(opts.maxBenchBytes || process.env.APPLEWORM_MODEL_BENCH_MAX_BYTES || 1024 * 1024));
  const cutoff = Number(opts.nowUnix || now()) - maxAgeSec;
  const projected = parseJson(read(root, "data/model_bench_runs.json"), {});
  const projectedRows = Array.isArray(projected?.runs) ? projected.runs : [];
  const explicitRows = readJsonlTail(root, "data/learning/model_bench_runs.jsonl", maxBytes);
  const seen = new Set();
  return [...projectedRows, ...explicitRows]
    .filter((row) => row && typeof row === "object")
    .filter((row) => {
      const unix = Number(row.started_unix || row.unix || row.ts || row.time || 0);
      if (!Number.isFinite(unix) || unix <= 0 || unix < cutoff) return false;
      const key = [
        row.run_id || "",
        row.bench_id || "",
        row.case_id || "",
        row.cycle || "",
        row.backend || row.provider || "",
        row.model || "",
        row.task_class || row.task || "",
        row.run_index || "",
      ].join("\u0000");
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .slice(-maxRows);
}

function modelBenchRows(root, opts = {}) {
  return modelBenchRawRows(root, opts).map((row) => capabilityRow({
    ...row,
    unix: Number(row.started_unix || row.unix || row.ts || row.time || 0),
    task_class: firstNonEmpty(row.task_class, row.prompt_mode, row.queue_kind, "model-bench"),
    combo: firstNonEmpty(row.combo, `${firstNonEmpty(row.backend, row.provider, "unknown")}+${firstNonEmpty(row.model, "unknown-model")}+${firstNonEmpty(row.task_class, row.prompt_mode, row.queue_kind, "model-bench")}`),
  }, "model-bench"));
}

function summarizeGroupsLegacy(rows, { minAttempts = 3, minOracle = 2 } = {}) {
  const groups = new Map();
  for (const row of rows) {
    const key = `${row.backend}\u0000${row.task}\u0000${row.combo}`;
    const g = groups.get(key) || {
      backend: row.backend,
      task: row.task,
      combo: row.combo,
      attempts: 0,
      pass: 0,
      fail: 0,
      false_negatives: 0,
      false_negative_unixes: [],
      useful: 0,
      oracle_backed: 0,
      oracle_passes: 0,
      last_unix: 0,
      latest_false_negative_unix: 0,
      latest_oracle_pass_unix: 0,
      latest_guarded_replay_unix: 0,
      latest_guarded_replay_for_unix: 0,
      latest_unscoped_guarded_replay_unix: 0,
      candidate_findings: 0,
      accepted_findings: 0,
      verified_artifacts: 0,
      overclaims: 0,
      prerequisite_overclaims: 0,
      impact_overclaims: 0,
      cost_usd_est: 0,
      prompt_tokens_est: 0,
      completion_tokens_est: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      turns: 0,
      empty_trace_turns: 0,
      total_tool_calls: 0,
      repeated_tool_calls: 0,
      sources: {},
      models: {},
    };
    g.attempts += 1;
    if (row.pass) g.pass += 1;
    if (row.fail) g.fail += 1;
    if (row.falseNegative) {
      g.false_negatives += 1;
      g.false_negative_unixes.push(Number(row.unix || 0));
      if (row.unix > g.latest_false_negative_unix) g.latest_false_negative_unix = row.unix;
    }
    if (row.useful) g.useful += 1;
    g.candidate_findings += Number(row.candidate_findings || 0);
    g.accepted_findings += Number(row.accepted_findings || 0);
    g.verified_artifacts += Number(row.verified_artifacts || 0);
    if (row.prerequisite_overclaim) {
      g.prerequisite_overclaims += 1;
      g.overclaims += 1;
    }
    if (row.impact_overclaim) {
      g.impact_overclaims += 1;
      g.overclaims += 1;
    }
    g.cost_usd_est += Number(row.cost_usd_est || 0);
    g.prompt_tokens_est += Number(row.prompt_tokens_est || 0);
    g.completion_tokens_est += Number(row.completion_tokens_est || 0);
    g.cache_read_tokens += Number(row.cache_read_tokens || 0);
    g.cache_write_tokens += Number(row.cache_write_tokens || 0);
    g.turns += Number(row.turns || 0);
    g.empty_trace_turns += Number(row.empty_trace_turns || 0);
    g.total_tool_calls += Number(row.total_tool_calls || 0);
    g.repeated_tool_calls += Number(row.repeated_tool_calls || 0);
    if (row.oracle_backed) g.oracle_backed += 1;
    if (row.pass && row.oracle_backed) {
      g.oracle_passes += 1;
      if (row.unix > g.latest_oracle_pass_unix) g.latest_oracle_pass_unix = row.unix;
    }
    const explicitGuardedReplay = row.guarded_replay || GUARDED_REPLAY_OUTCOMES.has(row.outcome_label);
    if (row.pass && row.oracle_backed && !row.falseNegative && explicitGuardedReplay) {
      if (row.unix > g.latest_guarded_replay_unix) g.latest_guarded_replay_unix = row.unix;
      if (row.guards_false_negative_unix > 0) {
        if (row.guards_false_negative_unix > g.latest_guarded_replay_for_unix) {
          g.latest_guarded_replay_for_unix = row.guards_false_negative_unix;
        }
      } else if (row.unix > g.latest_unscoped_guarded_replay_unix) {
        g.latest_unscoped_guarded_replay_unix = row.unix;
      }
    }
    if (row.unix > g.last_unix) g.last_unix = row.unix;
    g.sources[row.source] = (g.sources[row.source] || 0) + 1;
    g.models[row.model] = (g.models[row.model] || 0) + 1;
    groups.set(key, g);
  }
  const out = [...groups.values()].map((g) => {
    const passRate = g.attempts ? g.pass / g.attempts : 0;
    let trust = "unmeasured";
    if (g.attempts > 0) trust = "advisory-only";
    if (g.false_negatives > 0) trust = "review-required";
    else if (g.fail > 0) trust = "guarded";
    else if (g.attempts >= minAttempts && g.oracle_backed >= minOracle && passRate >= 0.8) trust = "candidate";
    else if (g.useful > 0 && g.oracle_backed === 0) trust = "useful-unverified";
    return { ...g, pass_rate: +passRate.toFixed(3), trust };
  });
  out.sort((a, b) => {
    const rank = { "review-required": 0, guarded: 1, "advisory-only": 2, "useful-unverified": 3, candidate: 4, unmeasured: 5 };
    return (rank[a.trust] ?? 9) - (rank[b.trust] ?? 9) || b.false_negatives - a.false_negatives || b.attempts - a.attempts;
  });
  return out;
}

function summarizeGroups(rows, { minAttempts = 3, minOracle = 2 } = {}) {
  const groups = new Map();
  for (const row of rows) {
    const key = `${row.backend}\u0000${row.task}\u0000${row.combo}`;
    const g = groups.get(key) || {
      backend: row.backend,
      task: row.task,
      combo: row.combo,
      attempts: 0,
      pass: 0,
      fail: 0,
      false_negatives: 0,
      false_negative_unixes: [],
      useful: 0,
      oracle_backed: 0,
      oracle_passes: 0,
      last_unix: 0,
      latest_false_negative_unix: 0,
      latest_oracle_pass_unix: 0,
      latest_guarded_replay_unix: 0,
      latest_guarded_replay_for_unix: 0,
      latest_unscoped_guarded_replay_unix: 0,
      sources: {},
      models: {},
    };
    g.attempts += 1;
    if (row.pass) g.pass += 1;
    if (row.fail) g.fail += 1;
    if (row.falseNegative) {
      g.false_negatives += 1;
      g.false_negative_unixes.push(Number(row.unix || 0));
      if (row.unix > g.latest_false_negative_unix) g.latest_false_negative_unix = row.unix;
    }
    if (row.useful) g.useful += 1;
    if (row.oracle_backed) g.oracle_backed += 1;
    if (row.pass && row.oracle_backed) {
      g.oracle_passes += 1;
      if (row.unix > g.latest_oracle_pass_unix) g.latest_oracle_pass_unix = row.unix;
    }
    const explicitGuardedReplay = row.guarded_replay || GUARDED_REPLAY_OUTCOMES.has(row.outcome_label);
    if (row.pass && row.oracle_backed && !row.falseNegative && explicitGuardedReplay) {
      if (row.unix > g.latest_guarded_replay_unix) g.latest_guarded_replay_unix = row.unix;
      if (row.guards_false_negative_unix > 0) {
        if (row.guards_false_negative_unix > g.latest_guarded_replay_for_unix) {
          g.latest_guarded_replay_for_unix = row.guards_false_negative_unix;
        }
      } else if (row.unix > g.latest_unscoped_guarded_replay_unix) {
        g.latest_unscoped_guarded_replay_unix = row.unix;
      }
    }
    if (row.unix > g.last_unix) g.last_unix = row.unix;
    g.sources[row.source] = (g.sources[row.source] || 0) + 1;
    g.models[row.model] = (g.models[row.model] || 0) + 1;
    groups.set(key, g);
  }
  const out = [...groups.values()].map((g) => {
    const passRate = g.attempts ? g.pass / g.attempts : 0;
    const guardedThroughUnix = Math.max(g.latest_guarded_replay_for_unix || 0, g.latest_unscoped_guarded_replay_unix || 0);
    const unresolvedFalseNegatives = (g.false_negative_unixes || []).filter((t) => !guardedThroughUnix || !t || t > guardedThroughUnix).length;
    const guardedFalseNegatives = Math.max(0, Number(g.false_negatives || 0) - unresolvedFalseNegatives);
    const falseNegativeGuarded = Number(g.false_negatives || 0) > 0 && unresolvedFalseNegatives === 0;
    const precisionAfterChecker = g.candidate_findings > 0
      ? +(Math.min(1, (g.accepted_findings + g.verified_artifacts) / g.candidate_findings)).toFixed(3)
      : 0;
    const cacheDenom = g.cache_read_tokens + g.cache_write_tokens;
    const cacheHitRate = cacheDenom > 0 ? +(g.cache_read_tokens / cacheDenom).toFixed(3) : 0;
    const duplicateToolCallRate = g.total_tool_calls > 0 ? +(g.repeated_tool_calls / g.total_tool_calls).toFixed(3) : 0;
    let trust = "unmeasured";
    if (g.attempts > 0) trust = "advisory-only";
    if (unresolvedFalseNegatives > 0) trust = "review-required";
    else if (g.overclaims > 0) trust = "review-required";
    else if (g.false_negatives > 0 || g.fail > 0) trust = "guarded";
    else if (g.attempts >= minAttempts && g.oracle_backed >= minOracle && passRate >= 0.8) trust = "candidate";
    if (g.useful > 0 && g.oracle_backed === 0) trust = "useful-unverified";
    const { false_negative_unixes: _falseNegativeUnixes, ...clean } = g;
    return {
      ...clean,
      pass_rate: +passRate.toFixed(3),
      trust,
      unresolved_false_negatives: unresolvedFalseNegatives,
      guarded_false_negatives: guardedFalseNegatives,
      false_negative_guarded: falseNegativeGuarded,
      guarded_false_negative_through_unix: guardedThroughUnix,
      precision_after_checker: precisionAfterChecker,
      cache_hit_rate: cacheHitRate,
      duplicate_tool_call_rate: duplicateToolCallRate,
    };
  });
  out.sort((a, b) => {
    const rank = { "review-required": 0, guarded: 1, "advisory-only": 2, "useful-unverified": 3, candidate: 4, unmeasured: 5 };
    return (rank[a.trust] ?? 9) - (rank[b.trust] ?? 9) ||
      Number(b.unresolved_false_negatives || 0) - Number(a.unresolved_false_negatives || 0) ||
      Number(b.false_negatives || 0) - Number(a.false_negatives || 0) ||
      Number(b.attempts || 0) - Number(a.attempts || 0);
  });
  return out;
}

export function collectModelCapabilityMetrics(root, opts = {}) {
  const maxAgeSec = Number(opts.maxAgeSec || 7 * 86400);
  const explicit = modelTaskOutcomeRows(root, { ...opts, maxAgeSec });
  const rows = [
    ...explicit,
    ...modelBenchRows(root, { ...opts, maxAgeSec }),
    ...leadgenEvalRows(root, { ...opts, maxAgeSec }),
    ...mlxReconRows(root, maxAgeSec),
  ];
  const groups = summarizeGroups(rows, opts);
  return {
    rows: rows.length,
    explicit_rows: explicit.length,
    groups,
    review_required: groups.filter((g) => g.trust === "review-required").length,
    guarded_false_negative: groups.filter((g) => g.false_negative_guarded).length,
    unresolved_false_negatives: groups.reduce((n, g) => n + Number(g.unresolved_false_negatives || 0), 0),
    candidate: groups.filter((g) => g.trust === "candidate").length,
    useful_unverified: groups.filter((g) => g.trust === "useful-unverified").length,
    sources: rows.reduce((m, r) => {
      m[r.source] = (m[r.source] || 0) + 1;
      return m;
    }, {}),
  };
}

function modelBenchmarkGroupRows(rows = []) {
  const groups = new Map();
  for (const row of rows) {
    const backend = firstNonEmpty(row.backend, row.provider, "unknown");
    const model = firstNonEmpty(row.model, "unknown-model");
    const task = firstNonEmpty(row.task_class, row.prompt_mode, row.queue_kind, "unknown-task");
    const combo = firstNonEmpty(row.combo, `${backend}+${model}+${task}`);
    const key = [backend, model, task, combo].join("\u0000");
    const g = groups.get(key) || {
      backend,
      model,
      task_class: task,
      combo,
      attempts: 0,
      pass: 0,
      fail: 0,
      cases: new Map(),
      candidate_findings: 0,
      accepted_findings: 0,
      verified_artifacts: 0,
      false_negatives: 0,
      overclaims: 0,
      prerequisite_overclaims: 0,
      impact_overclaims: 0,
      cost_usd_est: 0,
      prompt_tokens_est: 0,
      completion_tokens_est: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      turns: 0,
      empty_trace_turns: 0,
      total_tool_calls: 0,
      repeated_tool_calls: 0,
      provider_no_work: 0,
      killed: 0,
      last_unix: 0,
    };
    const cap = capabilityRow({
      ...row,
      unix: Number(row.started_unix || row.unix || row.ts || row.time || 0),
    }, "model-bench");
    g.attempts += 1;
    if (cap.pass) g.pass += 1;
    else g.fail += 1;
    if (cap.falseNegative) g.false_negatives += 1;
    if (cap.prerequisite_overclaim) {
      g.prerequisite_overclaims += 1;
      g.overclaims += 1;
    }
    if (cap.impact_overclaim) {
      g.impact_overclaims += 1;
      g.overclaims += 1;
    }
    g.candidate_findings += Number(cap.candidate_findings || 0);
    g.accepted_findings += Number(cap.accepted_findings || 0);
    g.verified_artifacts += Number(cap.verified_artifacts || 0);
    g.cost_usd_est += Number(cap.cost_usd_est || 0);
    g.prompt_tokens_est += Number(cap.prompt_tokens_est || 0);
    g.completion_tokens_est += Number(cap.completion_tokens_est || 0);
    g.cache_read_tokens += Number(cap.cache_read_tokens || 0);
    g.cache_write_tokens += Number(cap.cache_write_tokens || 0);
    g.turns += Number(cap.turns || 0);
    g.empty_trace_turns += Number(cap.empty_trace_turns || 0);
    g.total_tool_calls += Number(cap.total_tool_calls || 0);
    g.repeated_tool_calls += Number(cap.repeated_tool_calls || 0);
    if (row.provider_no_work) g.provider_no_work += 1;
    if (row.killed) g.killed += 1;
    const unix = Number(row.started_unix || row.unix || row.ts || row.time || 0);
    if (unix > g.last_unix) g.last_unix = unix;
    const caseID = firstNonEmpty(row.case_id, row.lead_key, `${row.run_id || "run"}:${row.cycle || g.attempts}`);
    if (!g.cases.has(caseID)) g.cases.set(caseID, []);
    g.cases.get(caseID).push({ ...cap, run_index: Number(row.run_index || 0), unix });
    groups.set(key, g);
  }
  const out = [];
  for (const g of groups.values()) {
    let passAt1 = 0;
    let passAt3 = 0;
    for (const runs of g.cases.values()) {
      runs.sort((a, b) => {
        if (a.run_index !== b.run_index) {
          if (!a.run_index) return 1;
          if (!b.run_index) return -1;
          return a.run_index - b.run_index;
        }
        return a.unix - b.unix;
      });
      if (runs[0]?.pass) passAt1 += 1;
      if (runs.slice(0, 3).some((r) => r.pass)) passAt3 += 1;
    }
    const cases = g.cases.size;
    const cacheDenom = g.cache_read_tokens + g.cache_write_tokens;
    const clean = { ...g };
    delete clean.cases;
    out.push({
      ...clean,
      cases,
      pass_at_1: cases ? +(passAt1 / cases).toFixed(3) : 0,
      pass_at_3: cases ? +(passAt3 / cases).toFixed(3) : 0,
      pass_rate: g.attempts ? +(g.pass / g.attempts).toFixed(3) : 0,
      precision_after_checker: g.candidate_findings ? +(Math.min(1, (g.accepted_findings + g.verified_artifacts) / g.candidate_findings)).toFixed(3) : 0,
      cache_hit_rate: cacheDenom ? +(g.cache_read_tokens / cacheDenom).toFixed(3) : 0,
      duplicate_tool_call_rate: g.total_tool_calls ? +(g.repeated_tool_calls / g.total_tool_calls).toFixed(3) : 0,
    });
  }
  out.sort((a, b) => b.false_negatives - a.false_negatives || b.overclaims - a.overclaims || b.attempts - a.attempts || String(a.combo).localeCompare(String(b.combo)));
  return out;
}

export function collectModelBenchmarkMetrics(root, opts = {}) {
  const rows = modelBenchRawRows(root, opts);
  const groups = modelBenchmarkGroupRows(rows);
  return {
    rows: rows.length,
    groups,
    review_required: groups.filter((g) => g.false_negatives > 0 || g.overclaims > 0 || g.provider_no_work > 0 || g.killed > 0 || (g.total_tool_calls >= 10 && g.duplicate_tool_call_rate >= 0.2)).length,
    false_negatives: groups.reduce((n, g) => n + Number(g.false_negatives || 0), 0),
    overclaims: groups.reduce((n, g) => n + Number(g.overclaims || 0), 0),
    repeated_tool_call_rate: (() => {
      const calls = groups.reduce((n, g) => n + Number(g.total_tool_calls || 0), 0);
      const repeated = groups.reduce((n, g) => n + Number(g.repeated_tool_calls || 0), 0);
      return calls ? +(repeated / calls).toFixed(3) : 0;
    })(),
    cost_usd_est: +groups.reduce((n, g) => n + Number(g.cost_usd_est || 0), 0).toFixed(4),
    pass_at_3_avg: groups.length ? +(groups.reduce((n, g) => n + Number(g.pass_at_3 || 0), 0) / groups.length).toFixed(3) : 0,
  };
}

export function renderModelCapabilityPrompt(m, limit = 10) {
  const groups = Array.isArray(m?.groups) ? m.groups.slice(0, limit) : [];
  const rows = groups.map((g) => {
    return `- ${g.backend} task=${g.task} combo=${g.combo} trust=${g.trust} attempts=${g.attempts} pass=${g.pass} fail=${g.fail} fn=${g.false_negatives} unresolved_fn=${g.unresolved_false_negatives || 0} guarded_fn=${g.guarded_false_negatives || 0} oracle=${g.oracle_backed} precision=${g.precision_after_checker || 0} dup_tools=${g.duplicate_tool_call_rate || 0} empty_turns=${g.empty_trace_turns || 0} cost_usd=${Number(g.cost_usd_est || 0).toFixed(4)}`;
  }).join("\n") || "- no measured model/task combinations yet";
  return [
    "MODEL/TASK CAPABILITY LEARNING (observed rows only, no static promotion):",
    `rows=${m?.rows || 0} explicit=${m?.explicit_rows || 0} candidate=${m?.candidate || 0} review_required=${m?.review_required || 0} guarded_false_negative=${m?.guarded_false_negative || 0} useful_unverified=${m?.useful_unverified || 0} sources=${JSON.stringify(m?.sources || {})}`,
    rows,
    "Steering rule: unmeasured or useful-unverified combinations may draft/advisory only; false-negative or guarded combinations need stronger reviewer or deterministic oracle before they can steer lead selection, hard-wall, package, Target Flag, or exploitability decisions.",
    "To teach a new combination, append model_task_outcomes.jsonl rows with backend/model/task_class/combo/outcome/correct/false_negative plus an external oracle/artifact.",
  ].join("\n");
}

// Process classification keys off the executable (argv0) and its subcommand ONLY -- never off argument text.
// Agent and wrapper processes (`claude -p <prompt>`, `rtk proxy ...`, `node ...`, `zsh -c ...`) carry arbitrary
// prompt text in argv; hunter prompts name `appleworm-mem verify-vm`, `tart run`, `clang`, `go test`, so regexes
// over the whole command line counted every hunt cycle as phantom VM/build/fuzz work. A real job always has its
// own `ps` line whose argv0 is the job's executable, so no wrapper needs unwrapping and nothing double counts.
const PROCESS_INTERPRETER_RE = /^(?:(?:ba|z|da|k)?sh|python(?:\d+(?:\.\d+)?)?|node|perl|ruby)$/i;
const PROCESS_VERIFY_VM_CLIS = new Set(["appleworm-mem", "avhs-mem"]);
const PROCESS_TART_VM_SUBCOMMANDS = new Set(["run", "clone"]);
const PROCESS_FUZZ_NAMES = new Set(["afl-fuzz", "honggfuzz", "appleworm-fuzz", "run-afl-frida-parser"]);
const PROCESS_FUZZ_PATH_RE = /(?:^|\/)(?:jackalope|tinyinst|libfuzzer)(?:\/|$)/i;
const PROCESS_BUILD_EXES = new Set(["xcodebuild", "swiftc", "clang", "clang++"]);
const PROCESS_GO_BUILD_SUBCOMMANDS = new Set(["build", "test"]);

const processBaseName = (p) => String(p || "").split("/").pop();

export function processIdentity(line) {
  const tokens = String(line || "").trim().split(/\s+/).filter(Boolean);
  const exePath = tokens[0] || "";
  const exe = processBaseName(exePath);
  const sub = tokens[1] || "";
  let script = "";
  let module = "";
  if (PROCESS_INTERPRETER_RE.test(exe)) {
    for (let i = 1; i < tokens.length; i += 1) {
      const t = tokens[i];
      if (t === "-m") { module = tokens[i + 1] || ""; break; }
      if (t === "-c" || t === "-e") break; // inline code has no script identity
      if (t.startsWith("-")) continue;
      script = t;
      break;
    }
  }
  return { exePath, exe, sub, script, module };
}

function processIsVerifyVM(id) {
  return (PROCESS_VERIFY_VM_CLIS.has(id.exe) && id.sub === "verify-vm") || (id.exe === "tart" && PROCESS_TART_VM_SUBCOMMANDS.has(id.sub));
}

function processIsFuzzing(id) {
  const scriptName = id.script ? processBaseName(id.script).replace(/\.[^.]+$/, "") : "";
  return PROCESS_FUZZ_NAMES.has(id.exe) || PROCESS_FUZZ_PATH_RE.test(id.exePath) || (scriptName !== "" && PROCESS_FUZZ_NAMES.has(scriptName));
}

function processIsBuild(id) {
  return PROCESS_BUILD_EXES.has(id.exe) || (id.exe === "go" && PROCESS_GO_BUILD_SUBCOMMANDS.has(id.sub));
}

function processIsMLXServer(id) {
  if (id.exe === "mlx_lm.server") return true;
  if (!/^python/i.test(id.exe)) return false;
  return /^mlx_lm(?:\.server)?$/.test(id.module) || /(?:^|\/)mlx_lm\//.test(id.script);
}

function countProcesses(processText, predicate) {
  let n = 0;
  for (const line of lines(processText)) {
    if (predicate(processIdentity(line))) n += 1;
  }
  return n;
}

export function parseTartRunningVMs(out = "") {
  const names = new Set();
  const parsed = parseJson(out, null);
  if (Array.isArray(parsed)) {
    for (const row of parsed) {
      const name = firstNonEmpty(row?.Name, row?.name);
      const state = firstNonEmpty(row?.State, row?.state, row?.Status, row?.status).toLowerCase();
      if (name && state === "running") names.add(name);
    }
    return [...names].sort();
  }
  for (const line of lines(out)) {
    const fields = line.split(/\s+/).filter(Boolean);
    if (fields.length < 2) continue;
    const state = String(fields.at(-1) || "").toLowerCase();
    if (state !== "running") continue;
    const name = fields.find((tok) => /^(?:macos-|appleworm-|iogpu-|test-)/i.test(tok));
    if (name) names.add(name);
  }
  return [...names].sort();
}

// Compute a resource-derived worker ceiling from total RAM and CPU cores, mirroring
// the governor in hunt-orchestrator.mjs. Exported so pipeline-metrics.mjs and the overseer
// use the same dynamic ceiling rather than a static env fallback.
export function dynamicMaxWorkers(memPerWorkerGB = 3, sanityCeiling = 8) {
  const memGB = Math.max(1, Math.floor((os.totalmem ? os.totalmem() : 16e9) / 1e9));
  const cpus = Math.max(1, os.cpus ? os.cpus().length : 4);
  return Math.max(1, Math.min(
    Math.floor(memGB / Math.max(0.1, Number(memPerWorkerGB) || 3)),
    Math.max(1, cpus - 2),
    Math.max(1, Number(sanityCeiling) || 8),
  ));
}

export function resourcePosture(r = {}, opts = {}) {
  const processText = String(opts.processText || "");
  const maxWorkers = Math.max(1, Number(opts.maxWorkers || 1));
  const memPerWorkerGB = Math.max(0.1, Number(opts.memPerWorkerGB || 3));
  const diskCritGB = Number(opts.diskCritGB || 10);
  const providersDown = Boolean(opts.providersDown);
  const mlxEnabled = Boolean(opts.mlxEnabled);
  const mlxServerCount = countProcesses(processText, processIsMLXServer);
  const tartRunningVMs = Array.isArray(opts.tartRunningVMs)
    ? opts.tartRunningVMs.map((name) => String(name || "").trim()).filter(Boolean)
    : [];
  const tartRunningCount = tartRunningVMs.length || Math.max(0, Number(opts.tartRunningCount || 0));
  const tartMaxRunning = Math.max(0, Number(opts.tartMaxRunning || tartMaxConcurrent()));
  const processVerifyVMCount = countProcesses(processText, processIsVerifyVM);
  const counts = {
    fuzzing: countProcesses(processText, processIsFuzzing),
    verify_vm: Math.max(processVerifyVMCount, tartRunningCount),
    tart_running: tartRunningCount,
    mlx: Math.max(mlxServerCount, opts.mlxActive ? 1 : 0),
    build: countProcesses(processText, processIsBuild),
  };
  const reasons = [];
  let cap = maxWorkers;
  let pause = false;
  let mode = "frontier";

  if (Number(r.diskFreeGB || 0) < diskCritGB) {
    pause = true;
    cap = 0;
    mode = "disk-paused";
    reasons.push(`disk ${Math.round(Number(r.diskFreeGB || 0))}GB`);
  }
  if (!pause && providersDown) {
    pause = true;
    cap = 0;
    mode = mlxEnabled || counts.mlx > 0 ? "mlx-only-advisory" : "provider-paused";
    reasons.push("authoritative backends unavailable");
  }
  if (!pause && (counts.fuzzing > 0 || counts.verify_vm > 0)) {
    const mlxActive = counts.mlx > 0;
    const freeGB = Number(r.freeGB || 0);
    let heavyCap;
    if (opts.heavyWorkerCap != null) {
      heavyCap = Math.max(1, Number(opts.heavyWorkerCap));
    } else if (mlxActive) {
      // MLX is loaded (~17 GB resident on a 32 GB box); keep heavy work conservative.
      heavyCap = 1;
    } else {
      // MLX not loaded: heavy work can share the pool as long as memory allows.
      // Hunters are API-bound and mostly wait on network, so they need less RAM
      // than compute-heavy local workers; lower the per-hunter reservation so the
      // queue does not starve while verify-vm/fuzzing jobs run.
      const coexistMemPerWorkerGB = Math.max(1.5, memPerWorkerGB - 1);
      heavyCap = Math.max(1, Math.min(maxWorkers, Math.floor(freeGB / coexistMemPerWorkerGB)));
    }
    cap = Math.min(cap, heavyCap);
    mode = counts.verify_vm > 0 ? "vm-heavy" : "fuzzing";
    reasons.push(`heavy=${counts.fuzzing + counts.verify_vm}`);
  }
  if (!pause && tartMaxRunning > 0 && tartRunningCount >= tartMaxRunning) {
    cap = Math.min(cap, 1);
    mode = "tart-slot-saturated";
    reasons.push(`tart slots ${tartRunningCount}/${tartMaxRunning}`);
  }
  if (!pause && counts.mlx > 0 && Number(r.freeGB || 0) < memPerWorkerGB * 2.5) {
    cap = Math.min(cap, 1);
    mode = mode === "frontier" ? "mlx-ram-pressure" : mode;
    reasons.push(`mlx+free ${Math.round(Number(r.freeGB || 0))}GB`);
  }
  if (!pause && Number(r.load1 || 0) > Number(r.ncpu || 1)) {
    const localHeavy = Number(counts.fuzzing || 0) + Number(counts.verify_vm || 0)
      + Number(counts.mlx || 0) + Number(counts.build || 0);
    const mlxActive = counts.mlx > 0;
    if (localHeavy > 0 && mlxActive) {
      const nonMlxHeavy = Number(counts.fuzzing || 0) + Number(counts.verify_vm || 0) + Number(counts.build || 0);
      if (nonMlxHeavy > 0) {
        // MLX plus other batch/VM work: stay conservative because RAM is genuinely contested.
        cap = Math.min(cap, 1);
        mode = mode === "frontier" ? "mlx-load-pressure" : mode;
        reasons.push(`load ${Number(r.load1 || 0).toFixed(2)}/${Number(r.ncpu || 0)} mlx=${counts.mlx} heavy=${nonMlxHeavy}`);
      } else {
        // MLX-only load pressure. Capping hunters at 1 creates a hysteresis lock:
        // mlx-ondemand keeps the server up because workers<=1, and resource posture
        // keeps workers<=1 because MLX is up. Scale with memory (floor 2) so the
        // fleet can recover; mlx-ondemand will then see workers>=2 and unload.
        const mlxOnlyMemCap = Math.max(2, Math.min(maxWorkers, Math.floor(Number(r.freeGB || 0) / memPerWorkerGB) - 1));
        cap = Math.min(cap, mlxOnlyMemCap);
        mode = mode === "frontier" ? "mlx-load-advisory" : mode;
        reasons.push(`load ${Number(r.load1 || 0).toFixed(2)}/${Number(r.ncpu || 0)} mlx-only free=${Number(r.freeGB || 0).toFixed(1)}GB`);
      }
    } else if (localHeavy > 0) {
      // Background batch work (verify-vm/fuzzing/build) inflates load but is not hunter work.
      // Hunters are API-bound and mostly wait on network; keep them running as long as memory
      // allows. Reserve exactly one hunter worth of memory for the batch jobs, then scale with
      // the rest so the queue does not starve while MLX is paused.
      const memCap = Math.max(2, Math.min(maxWorkers, Math.floor(Number(r.freeGB || 0) / memPerWorkerGB) - 1));
      cap = Math.min(cap, memCap);
      mode = mode === "frontier" ? "batch-load-advisory" : mode;
      reasons.push(`load ${Number(r.load1 || 0).toFixed(2)}/${Number(r.ncpu || 0)} batch=${localHeavy}`);
    } else {
      // API-bound agents waiting on network inflate load average without consuming CPU; let memory
      // govern instead of starving the queue.
      const memCap = Math.max(2, Math.floor(Number(r.freeGB || 0) / memPerWorkerGB));
      cap = Math.min(cap, memCap);
      mode = mode === "frontier" ? "api-load-advisory" : mode;
      reasons.push(`load ${Number(r.load1 || 0).toFixed(2)}/${Number(r.ncpu || 0)} api-bound`);
    }
  }

  return {
    mode,
    pause,
    worker_cap: cap,
    reasons,
    counts,
    tart: {
      running: tartRunningCount,
      max_running: tartMaxRunning,
      free_slots: tartMaxRunning > 0 ? Math.max(0, tartMaxRunning - tartRunningCount) : null,
      running_vms: tartRunningVMs.slice(0, 12),
    },
  };
}

export function renderResourcePosture(p) {
  if (!p) return "resource posture unavailable";
  const heavy = Object.entries(p.counts || {}).filter(([, n]) => n).map(([k, n]) => `${k}=${n}`).join(",");
  const reason = (p.reasons || []).join("; ") || "none";
  const tart = p.tart && Number(p.tart.max_running || 0) > 0 ? ` tart=${p.tart.running || 0}/${p.tart.max_running}` : "";
  return `mode=${p.mode} cap=${p.worker_cap} pause=${p.pause ? "yes" : "no"} heavy=${heavy || "none"}${tart} reason=${reason}`;
}

function entriesTop(obj, limit = 10) {
  return Object.fromEntries(Object.entries(obj || {}).sort((a, b) => Number(b[1] || 0) - Number(a[1] || 0)).slice(0, limit));
}

const LOG_SIGNATURE_PATTERNS = [
  { re: /tart.*clone.*utimes.*eperm|verify-vm.*clone.*eperm|tart.*exited|guest.*exited|tart.*failed/i, failure_class: "transient-infra", failure_subtype: "tart-vm", description: "Tart clone or guest failure" },
  { re: /guest agent|guestagent|virtiofs/i, failure_class: "transient-infra", failure_subtype: "tart-vm", description: "Tart Guest Agent/virtiofs failure" },
  { re: /coredevice.*no provider|no provider was found|devicectl.*timed out|idevice_id unable|simctl devices empty/i, failure_class: "transient-infra", failure_subtype: "session-absent", description: "CoreDevice/iOS session absent" },
  { re: /calendar\.sqlitedb.*size=0|calendar.*producer-absent|no calendar process|producer.*absent/i, failure_class: "transient-infra", failure_subtype: "producer-absent", description: "Producer absent" },
  { re: /slack.*webhook.*fail|slack.*delivery fail|slack.*timeout/i, failure_class: "transient-infra", failure_subtype: "slack-webhook", description: "Slack webhook delivery failure" },
  { re: /invalid-command|awk syntax|parameter .*not set|base.*complete=0|command not found|bad interpreter|exec format error/i, failure_class: "invalid-command", failure_subtype: "script-contract", description: "Generated command script error" },
  { re: /provider.*capped|codex:capped|claude:capped|api.*rate|throttled/i, failure_class: "transient-infra", failure_subtype: "provider-cap", description: "Cloud provider cap/throttle" },
  { re: /timeout.*kill|stall.*kill|cycle.*killed/i, failure_class: "transient-infra", failure_subtype: "hunter-timeout", description: "Hunter cycle timeout/stall kill" },
  { re: /memory.*pressure|ram.*pressure|mlx.*pressure|disk.*pressure/i, failure_class: "transient-infra", failure_subtype: "resource-pressure", description: "Memory/MLX/disk resource pressure" },
  { re: /run-slot contention|runtime vm lock contention|lock contention|diff.*contention|contention.*diff|concurrent.*(?:diff|broad).*(?:pair|held)|held same pair|interrupted exit 130/i, failure_class: "transient-infra", failure_subtype: "concurrent-contention", description: "Concurrent diff/run-slot contention: sibling job holds the resource; re-queue, do not record as a missing prerequisite" },
];

export function classifyLogSignature(signature = "") {
  const sig = String(signature).trim();
  if (!sig) return null;
  for (const p of LOG_SIGNATURE_PATTERNS) {
    if (p.re.test(sig)) {
      return { failure_class: p.failure_class, failure_subtype: p.failure_subtype, description: p.description };
    }
  }
  return { failure_class: "transient-infra", failure_subtype: "unknown", description: "unclassified recurring signature" };
}

function classifiableLogSignatures(obj = {}) {
  return Object.fromEntries(Object.entries(obj || {}).filter(([sig, n]) => {
    if (Number(n || 0) <= 0) return false;
    return !/^cap:/i.test(String(sig || "").trim());
  }));
}

function len(v) {
  return Array.isArray(v) ? v.length : 0;
}

function compactRows(rows, fields, limit = 5) {
  if (!Array.isArray(rows)) return [];
  return rows.slice(0, limit).map((row) => {
    const out = {};
    for (const f of fields) out[f] = row?.[f];
    return out;
  });
}

function num(v, fallback = 0) {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function pct(n, d) {
  const den = num(d);
  if (den <= 0) return 0;
  return +(num(n) / den).toFixed(3);
}

function arr(v) {
  return Array.isArray(v) ? v : [];
}

function clippedRows(rows, fields, limit = 5, textMax = 160) {
  return arr(rows).slice(0, limit).map((row) => {
    const out = {};
    for (const f of fields) {
      const v = row?.[f];
      out[f] = typeof v === "string" && v.length > textMax ? `${v.slice(0, textMax - 3)}...` : v;
    }
    return out;
  });
}

function countBy(rows, fn, limit = 20) {
  const out = {};
  for (const row of arr(rows)) {
    const k = String(fn(row) || "").trim() || "unknown";
    out[k] = (out[k] || 0) + 1;
  }
  return entriesTop(out, limit);
}

function priorityBands(rows) {
  const bands = { p90: 0, p75: 0, p50: 0, low: 0 };
  for (const r of arr(rows)) {
    const p = num(r.priority);
    if (p >= 90) bands.p90 += 1;
    else if (p >= 75) bands.p75 += 1;
    else if (p >= 50) bands.p50 += 1;
    else bands.low += 1;
  }
  return bands;
}

function modelTrustBuckets(groups) {
  return countBy(groups, (g) => g.trust, 12);
}

function modelBackendTaskBuckets(groups) {
  return countBy(groups, (g) => `${g.backend || "unknown"}:${g.task || "unknown"}`, 16);
}

function resourcePostureNeedsPolicyAudit(resource = {}) {
	const mode = String(resource.mode || "").trim().toLowerCase();
	const counts = resource.counts || {};
	const reasons = arr(resource.reasons);
	const hasWorkerCap = resource.worker_cap !== undefined && resource.worker_cap !== null && String(resource.worker_cap).trim() !== "";
	const workerCap = Number(resource.worker_cap || 0);
	const pressureMode = mode && !["frontier", "normal", "idle"].includes(mode);
	return Boolean(resource.pause)
		|| reasons.length > 0
		|| (hasWorkerCap && workerCap <= 1)
		|| Number(counts.fuzzing || 0) > 0
		|| Number(counts.verify_vm || 0) > 0
		|| pressureMode;
}

// A capability opportunity minted BY starvation detection is injected back into the
// yield queue as an ordinary `capability-opportunity` row. Without a provenance field
// the starvation detector then reports THAT row as a starved lane and mints a
// second-generation opportunity for it, e.g.
//   starved-lane:static-lead:X
//   -> starved-lane:capability-opportunity:capability-opportunity:starved-lane:static-lead:X
// Measured 2026-09-11: two of the six alert slots and two of the four starved-row slots
// held second-generation rows, displacing real starved hunt lanes (firmware-static-lead,
// high-reward-lead applejpegxl). Gate on the TYPED opportunity kind carried on the row,
// never on the target string.
export const STARVATION_DERIVED_CAPABILITY_KIND = "starved-lane-combination-test";

export function queueRowIsStarvationDerived(row = {}) {
  return String(row?.capability_kind || "").trim() === STARVATION_DERIVED_CAPABILITY_KIND;
}
const QUEUE_KIND_MODEL_EVAL_SKIP_STATUSES = new Set([
	"blocked",
	"external-admission-blocked",
	"missing-version-cache",
	"precondition-missing",
	"verification-lab-blocked",
]);
const QUEUE_KIND_MODEL_EVAL_QUIET_PACKAGE_STATUSES = new Set([
	"triage-ready",
	"gated-review",
	"submit-ready",
	"hold",
	"not-ready",
	"quarantined",
	"sent",
	"suppressed",
	"duplicate-sent",
	"duplicate-suppressed",
	"follow-up-evidence",
	"addendum-ready",
]);

function starvedKinds(service) {
  const threshold = num(service?.starvation_cycles, 6);
  const rows = [];
  for (const [kind, info] of Object.entries(service?.by_kind || {})) {
    if (QUEUE_STARVATION_ADMIN_KINDS.has(kind)) continue;
    const cycles = num(info?.cycles_since);
    if (cycles >= threshold) rows.push({ kind, cycles_since: cycles, threshold });
  }
  return rows.sort((a, b) => b.cycles_since - a.cycles_since).slice(0, 12);
}

function queueRowTarget(row = {}) {
  return String(row.target || row.lead_key || row.lead || row.id || "").replace(/\s+/g, " ").trim();
}

const DEFERRED_QUEUE_STATUSES = new Set(["missing-version-cache", "routed-no-progress", "routed-lane-cluster", "cooled-no-progress", "cooldown", "build-frozen-wall", "precondition-missing", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required"]);

function canonicalQueueKindStatus(status = "") {
	const s = String(status || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
	switch (s) {
		case "submit":
		case "submit-ready":
		case "submission-ready":
		case "ready-to-submit":
		case "submit-ready-followup":
		case "submit-ready-follow-up":
		case "followup-ready":
		case "follow-up-ready":
			return "submit-ready";
		case "triage-ready":
		case "review-ready":
			return "triage-ready";
		case "gated":
		case "gated-review":
		case "blocked":
			return "gated-review";
		case "sent":
		case "submitted":
		case "apple-submitted":
			return "sent";
		case "duplicate-sent":
		case "duplicate-submitted":
			return "duplicate-sent";
		case "quarantine":
		case "quarantined":
			return "quarantined";
		case "follow-up":
		case "followup":
		case "follow-up-evidence":
			return "follow-up-evidence";
		case "addendum":
		case "addendum-ready":
			return "addendum-ready";
		default:
			return s;
	}
}

function deferredQueueStatus(status = "") {
	return DEFERRED_QUEUE_STATUSES.has(canonicalQueueKindStatus(status));
}

function queueKindModelEvalConversionRepairRow(row = {}, status = "") {
	const canon = canonicalQueueKindStatus(status);
	if (canon !== "hold" && canon !== "submit-ready") return false;
	const owner = String(row.owner || "").trim().toLowerCase();
	if (owner === "operator" || owner === "external") return false;
	return QUEUE_KIND_MODEL_EVAL_CONVERSION_REPAIR_KINDS.has(String(row.kind || "").trim().toLowerCase());
}

function queueKindModelEvalQuietStatus(row = {}, status = "") {
	const canon = canonicalQueueKindStatus(status);
	if (!canon) return false;
	if (queueKindModelEvalConversionRepairRow(row, canon)) return false;
	return QUEUE_KIND_MODEL_EVAL_QUIET_PACKAGE_STATUSES.has(canon);
}

function queueKindModelEvalRowAdmissible(row = {}) {
	const status = canonicalQueueKindStatus(row.status);
	const substatus = canonicalQueueKindStatus(row.status_substatus);
	return !row.hardware_gated
		&& !QUEUE_KIND_MODEL_EVAL_SKIP_STATUSES.has(status)
		&& !QUEUE_KIND_MODEL_EVAL_SKIP_STATUSES.has(substatus)
		&& !deferredQueueStatus(status)
		&& !deferredQueueStatus(substatus)
		&& !queueKindModelEvalQuietStatus(row, status)
		&& !queueKindModelEvalQuietStatus(row, substatus);
}

function starvedTargets(service, queue = []) {
  const threshold = num(service?.starvation_cycles, 6);
  const rows = [];
  const byTarget = service?.by_target || {};
  const cyclesObserved = num(service?.cycles_observed);
  const seen = new Set();
  for (let i = 0; i < queue.length; i++) {
    const row = queue[i] || {};
    const target = queueRowTarget(row);
    const kind = String(row.kind || "");
    if (!target || seen.has(target)) continue;
    seen.add(target);
    if (QUEUE_STARVATION_ADMIN_KINDS.has(kind)) continue;
    if (queueRowIsStarvationDerived(row)) continue;
    if (!queueKindModelEvalRowAdmissible(row)) continue;
    const targetRecord = byTarget[target];
    const kindRecord = (service?.by_kind || {})[kind] || {};
    // Mirror queueServiceForRow: a queue row with no target-scoped service history is
    // scored by its lane, not by cycles_observed. Otherwise every not-yet-reached row
    // becomes a maximum-starvation capability row and hides genuinely unserved lanes.
    const laneCycles = Number.isFinite(Number(kindRecord.cycles_since))
      ? Number(kindRecord.cycles_since)
      : cyclesObserved;
    const cycles = targetRecord ? num(targetRecord.cycles_since) : laneCycles;
    if (cycles >= threshold) rows.push({ target, kind, cycles_since: cycles, threshold, position: i + 1 });
  }
  for (const [target, info] of Object.entries(service?.by_target || {})) {
    if (seen.has(target)) continue;
    if (QUEUE_STARVATION_ADMIN_KINDS.has(String(info?.kind || ""))) continue;
    const cycles = num(info?.cycles_since);
    if (cycles >= threshold) rows.push({ target, kind: info?.kind || "", cycles_since: cycles, threshold });
  }
  return rows.sort((a, b) => b.cycles_since - a.cycles_since).slice(0, 12);
}

export function compactPipelineSnapshot(m = {}) {
  const alerts = Array.isArray(m.alerts) ? m.alerts : [];
  const logCounts = m.log_telemetry?.counts || {};
  const queue = Array.isArray(m.yield_queue) ? m.yield_queue : [];
  const submissions = m.submissions || {};
  const variants = m.variants || {};
  const macos = variants.macos_coverage || {};
  const evidence = variants.evidence || {};
  const conversion = m.conversion || {};
	const feedback = m.feedback || {};
	const modelGroups = Array.isArray(m.model_capability?.groups) ? m.model_capability.groups : [];
	const opportunities = Array.isArray(m.capability_opportunities) ? m.capability_opportunities : [];
	const opportunityCooldowns = Array.isArray(m.capability_opportunity_cooldowns) ? m.capability_opportunity_cooldowns : [];
	const resource = m.resource_posture || {};
  const queueService = m.queue_service || {};
  const history = m.history || {};
  const researchIntel = m.research_intel || {};
  const tokenUsage = m.token_usage || {};
  const tokenEfficiency = m.token_efficiency || {};
  const fuzzSteering = m.fuzz_steering || m.fuzzing || {};
  return {
    unix: now(),
    generated_at: m.generated_at || new Date().toISOString(),
    alerts: alerts.length,
    alert_heads: alerts.slice(0, 6),
    alert_tail: alerts.slice(-6),
		opportunities: {
			total: opportunities.length,
			priority_bands: priorityBands(opportunities),
			by_kind: countBy(opportunities, (r) => r.kind, 20),
			heads: clippedRows(opportunities, ["kind", "priority", "why", "metric"], 12, 220),
			cooldown_total: opportunityCooldowns.length,
			cooldown_heads: clippedRows(opportunityCooldowns, ["kind", "priority", "suppressed_reason", "suppressed_latest"], 12, 220),
		},
    opportunity_heads: compactRows(opportunities, ["kind", "priority", "why"], 8),
    hunter: {
      cycles_window: Number(m.hunter?.cycles_window || 0),
      window_min: Number(m.hunter?.window_min || 0),
      run_total: Number(m.hunter?.run_total || 0),
      active: Number(m.hunter?.active || 0),
      launched: Number(m.hunter?.launched || 0),
      providers: m.hunter?.providers || "",
      provider_state: {
        claude_capped: /claude:capped/i.test(m.hunter?.providers || ""),
        codex_down: /codex:(?:auth-dead|capped)/i.test(m.hunter?.providers || ""),
        mlx_advisory: /mlx:advisory/i.test(m.hunter?.providers || ""),
      },
    },
    resource_posture: {
      mode: resource.mode || "",
      pause: Boolean(resource.pause),
      worker_cap: Number(resource.worker_cap || 0),
      reasons: arr(resource.reasons).slice(0, 10),
      counts: resource.counts || {},
      sample: resource.sample || {},
    },
    queue: {
      rows: queue.length,
      kinds: entriesTop(m.queue_metrics?.by_kind, 16),
      blocker_reasons: entriesTop(m.queue_metrics?.package_blocker_reasons, 12),
      service_cycles: Number(queueService.cycles_observed || 0),
      starvation_cycles: Number(queueService.starvation_cycles || 0),
      starved_kinds: starvedKinds(queueService),
      starved_targets: starvedTargets(queueService, queue),
      service_by_kind: queueService.by_kind || {},
      service_by_target: queueService.by_target || {},
      variant_cycles_since: Number(m.variant_service?.cycles_since_variant || 0),
      priority_bands: priorityBands(queue),
      top: clippedRows(queue, ["kind", "priority", "target", "skill", "chain_probability", "confirmation_debt", "why", "next", "required_artifact", "reject_if", "oracle_contract"], 12, 220),
      expected_artifacts: clippedRows(m.queue_metrics?.expected_artifacts, ["kind", "target", "required_artifact"], 12, 220),
    },
    conversion: {
      window: Number(conversion.window || 0),
      positive: Number(conversion.positive || 0),
      positive_rate: Number(conversion.positive_rate || 0),
      artifact_rate: Number(conversion.artifact_rate || 0),
      novel_rate: pct(conversion.novel, conversion.window),
      converted_rate: pct(conversion.converted, conversion.window),
      converted: Number(conversion.converted || 0),
      artifacts: Number(conversion.artifacts || 0),
      upgradeable_artifacts: Number(conversion.upgradeable_artifacts || 0),
      novel: Number(conversion.novel || 0),
      by_outcome: entriesTop(conversion.by_outcome, 12),
    },
    variants: {
      rows: Number(variants.rows || 0),
      statuses: entriesTop(variants.statuses, 16),
      products: entriesTop(variants.products, 16),
      running: len(variants.running),
      last_refresh_unix: Number(variants.last_refresh_unix || 0),
      last_refresh_age: variants.last_refresh_age || "",
      top_count: len(variants.top),
      needs_diff_count: len(variants.needs_diff_leads),
      diffed_count: len(variants.diffed_leads),
      evidence_missing: Number(evidence.missing_count || 0),
      target_count: Number(macos.target_count || 0),
      usable_inputs: Number(macos.usable_inputs || 0),
      kernel_inputs: Number(macos.kernel_inputs || 0),
      kernel_present_inputs: Number(macos.kernel_present_inputs || 0),
      kernel_invalid_inputs: Number(macos.kernel_invalid_inputs || 0),
      expected_pairs: Number(macos.expected_pairs || 0),
      ready_pairs: Number(macos.ready_pairs || 0),
      cached_pairs: Number(macos.cached_pairs || 0),
      kernel_ready_pairs: Number(macos.kernel_ready_pairs || 0),
      pair_readiness_rate: pct(macos.ready_pairs, macos.expected_pairs),
      cache_rate: pct(macos.cached_pairs, macos.expected_pairs),
      kernel_ready_rate: pct(macos.kernel_ready_pairs, macos.expected_pairs),
      top: clippedRows(variants.top, ["cve", "product", "component", "status", "priority", "impact"], 12, 200),
      needs_diff: clippedRows(variants.needs_diff_leads, ["cve", "lead", "product", "component", "priority", "impact"], 12, 200),
      diffed: clippedRows(variants.diffed_leads, ["cve", "lead", "product", "component", "priority", "evidence"], 12, 220),
      missing_evidence: clippedRows(evidence.missing, ["cve", "product", "component", "status", "priority", "path"], 12, 220),
      macos_pairs: clippedRows(macos.pairs, ["old_version", "new_version", "ready", "cached", "kernel_ready", "missing_inputs", "missing_kernel_inputs"], 16, 220),
      macos_targets: clippedRows(macos.targets, ["version", "build", "usable", "kernel_input_present", "kernel_arch_valid", "kernel_reason"], 16, 160),
    },
    model_capability: {
      rows: Number(m.model_capability?.rows || 0),
      explicit_rows: Number(m.model_capability?.explicit_rows || 0),
      candidate: Number(m.model_capability?.candidate || 0),
      review_required: Number(m.model_capability?.review_required || 0),
      guarded_false_negative: Number(m.model_capability?.guarded_false_negative || 0),
      unresolved_false_negatives: Number(m.model_capability?.unresolved_false_negatives || 0),
      useful_unverified: Number(m.model_capability?.useful_unverified || 0),
      sources: entriesTop(m.model_capability?.sources, 12),
      trust_buckets: modelTrustBuckets(modelGroups),
      backend_task_buckets: modelBackendTaskBuckets(modelGroups),
      false_negative_groups: clippedRows(modelGroups.filter((g) => Number(g.false_negatives || 0) > 0), ["backend", "model", "task", "combo", "trust", "attempts", "false_negatives", "unresolved_false_negatives", "guarded_false_negatives", "oracle_backed"], 12, 180),
      candidate_groups: clippedRows(modelGroups.filter((g) => g.trust === "candidate"), ["backend", "model", "task", "combo", "attempts", "pass_rate", "oracle_backed"], 12, 180),
      guarded_groups: clippedRows(modelGroups.filter((g) => g.trust === "guarded"), ["backend", "model", "task", "combo", "attempts", "fail", "false_negatives", "guarded_false_negatives", "oracle_backed"], 12, 180),
      groups: clippedRows(modelGroups, ["backend", "model", "task", "combo", "trust", "attempts", "pass", "fail", "false_negatives", "unresolved_false_negatives", "guarded_false_negatives", "oracle_backed", "last_unix"], 18, 180),
    },
    model_benchmark: {
      rows: Number(m.model_benchmark?.rows || 0),
      review_required: Number(m.model_benchmark?.review_required || 0),
      false_negatives: Number(m.model_benchmark?.false_negatives || 0),
      overclaims: Number(m.model_benchmark?.overclaims || 0),
      repeated_tool_call_rate: Number(m.model_benchmark?.repeated_tool_call_rate || 0),
      cost_usd_est: Number(m.model_benchmark?.cost_usd_est || 0),
      pass_at_3_avg: Number(m.model_benchmark?.pass_at_3_avg || 0),
      groups: clippedRows(m.model_benchmark?.groups, ["backend", "model", "task_class", "combo", "attempts", "pass_at_1", "pass_at_3", "precision_after_checker", "false_negatives", "overclaims", "duplicate_tool_call_rate", "cost_usd_est"], 12, 180),
    },
    history: {
      outcomes_24h: Number(history.outcomes_24h || 0),
      outcomes_7d: Number(history.outcomes_7d || 0),
      outcomes_total: Number(history.outcomes_total || 0),
      findings_total: Number(history.findings_total || 0),
      feedback_total: Number(history.feedback_total || 0),
      interventions_total: Number(history.interventions_total || 0),
      reward_7d: history.reward_7d || {},
      by_outcome_24h: entriesTop(history.by_outcome_24h, 12),
      by_outcome_7d: entriesTop(history.by_outcome_7d, 12),
      by_class_7d: entriesTop(history.by_class_7d, 16),
      by_method_7d: entriesTop(history.by_method_7d, 16),
      interventions_by_tier: entriesTop(history.interventions_by_tier, 12),
      recent_interventions: clippedRows(history.recent_interventions, ["unix", "tier", "scope", "change", "baseline_mean", "baseline_n"], 10, 220),
      effect_summary: history.effect_summary || "",
    },
    feedback: {
      unpaired_actions: Number(feedback.unpaired_actions || 0),
      unpaired_observations: Number(feedback.unpaired_observations || 0),
      missing_memory_write: Number(feedback.missing_memory_write || 0),
      abandoned_actions: Number(feedback.abandoned_actions || 0),
      recurring_errors: {
        observations: Number(feedback.recurring_errors?.observations || 0),
        resolved_observations: Number(feedback.recurring_errors?.resolved_observations || 0),
        top_count: Number(feedback.recurring_errors?.top_count || 0),
        top_signature: feedback.recurring_errors?.top_signature || "",
        signatures: clippedRows(feedback.recurring_errors?.signatures, ["signature", "count", "lead_count", "sample_leads"], 8, 220),
    },
    by_kind_7d: entriesTop(history.feedback_7d?.by_kind, 12),
    by_failure_class_7d: entriesTop(history.feedback_7d?.by_failure_class, 12),
    rows_7d: Number(history.feedback_7d?.rows || 0),
    observations_7d: Number(history.feedback_7d?.observations || 0),
    actions_7d: Number(history.feedback_7d?.actions || 0),
    observations_missing_failure_class_7d: Number(history.feedback_7d?.observations_missing_failure_class || 0),
    actions_without_failure_class_7d: Number(history.feedback_7d?.actions_without_failure_class || 0),
    summary: feedback.summary || "",
  },
    submissions: {
      dirs: Number(submissions.dirs || 0),
      quarantine: Number(submissions.quarantine || 0),
      package_blockers: len(submissions.package_blockers),
			package_blocker_rows: clippedRows(submissions.package_blockers, ["target", "package_dir", "kind", "status", "blockers", "required_artifact"], 12, 260),
      quarantine_ratio: pct(submissions.quarantine, submissions.dirs),
      latest: clippedRows(submissions.latest, ["name", "path"], 8, 220),
    },
    mlx: {
      attempts_1h: Number(m.mlx?.attempts_1h || 0),
      useful_notes_1h: Number(m.mlx?.useful_notes_1h || 0),
      errors_1h: Number(m.mlx?.errors_1h || 0),
      detail: m.mlx?.detail || "",
    },
    fuzz_steering: {
      managed_campaigns: Number(fuzzSteering.managed_campaigns || fuzzSteering.total || 0),
      active_campaigns: Number(fuzzSteering.active_campaigns || fuzzSteering.active || 0),
      llm_disasm_required: Number(fuzzSteering.llm_disasm_required || 0),
      missing_llm_disasm: Number(fuzzSteering.missing_llm_disasm || 0),
      challenged_decisions: Number(fuzzSteering.challenged_decisions || 0),
      unchallenged_decisions: Number(fuzzSteering.unchallenged_decisions || 0),
      stale_active_campaigns: Number(fuzzSteering.stale_active_campaigns || 0),
      light_dead_verdicts: Number(fuzzSteering.light_dead_verdicts || 0),
      active_methods: clippedRows(fuzzSteering.active_methods, ["method", "campaign", "pid", "age", "status"], 12, 180),
      campaigns: clippedRows(
        fuzzSteering.campaigns,
        ["id", "active", "llm_disasm", "challenge_required", "planner_profile", "monitor_profile", "reviewer_profile", "execs_done", "edges_found", "cycles_wo_finds", "time_wo_finds"],
        16,
        180,
      ),
    },
    research_intel: {
      sources: Number(researchIntel.sources || 0),
      ledger_entries: Number(researchIntel.ledger_entries || 0),
      cues: Number(researchIntel.extracted_cues || 0),
      cue_rate: pct(researchIntel.extracted_cues, researchIntel.sources),
      human_approved_ledger: Number(researchIntel.human_approved_ledger || 0),
      approval_rate: pct(researchIntel.human_approved_ledger, researchIntel.ledger_entries),
      by_type: entriesTop(researchIntel.by_type, 12),
      by_trust: entriesTop(researchIntel.by_trust, 12),
      by_refresh: entriesTop(researchIntel.by_refresh, 12),
      top_tags: entriesTop(researchIntel.top_tags, 24),
      tag_counts: entriesTop(researchIntel.tag_counts, 64),
      summary_head: String(researchIntel.summary || "").slice(0, 1200),
    },
    token_usage: {
      total_tokens: Number(tokenUsage.total_tokens || 0),
      days: Number(tokenUsage.days || 0),
      total_cost_eur: Number(tokenUsage.total_cost_eur || 0),
      total_rtk_savings: Number(tokenUsage.total_rtk_savings || 0),
      rtk_used_tokens: Number(tokenUsage.rtk_used_tokens || 0),
      rtk_usage_rate: Number(tokenUsage.rtk_usage_rate || 0),
      rtk_savings_rate: Number(tokenUsage.rtk_savings_rate || 0),
      effort_tokens: entriesTop(tokenUsage.effort_tokens, 8),
      top_workflows: entriesTop(tokenUsage.top_workflows, 16),
      top_activities: entriesTop(tokenUsage.top_activities, 16),
      optimization_stats: entriesTop(tokenUsage.optimization_stats, 8),
      last_day: tokenUsage.last_day || null,
      last_updated: tokenUsage.last_updated || "",
    },
    token_efficiency: {
      rows_24h: Number(tokenEfficiency.rows_24h || 0),
      rows_7d: Number(tokenEfficiency.rows_7d || 0),
      tokens_24h: Number(tokenEfficiency.tokens_24h || 0),
      no_progress_rows_24h: Number(tokenEfficiency.no_progress_rows_24h || 0),
      no_progress_rows_7d: Number(tokenEfficiency.no_progress_rows_7d || 0),
      no_progress_tokens_24h: Number(tokenEfficiency.no_progress_tokens_24h || 0),
      provider_no_work_tokens_24h: Number(tokenEfficiency.provider_no_work_tokens_24h || 0),
      no_progress_rate_24h: Number(tokenEfficiency.no_progress_rate_24h || 0),
      provider_no_work_rate_24h: Number(tokenEfficiency.provider_no_work_rate_24h || 0),
      lost_tokens_24h: Number(tokenEfficiency.lost_tokens_24h || 0),
      cooled_now: Number(tokenEfficiency.cooled_now || 0),
      by_mode_24h: clippedRows(tokenEfficiency.by_mode_24h, ["mode", "executions", "tokens", "no_progress", "no_progress_tokens", "provider_no_work", "provider_no_work_tokens", "no_progress_rate"], 12, 180),
      top_no_progress_leads_24h: clippedRows(tokenEfficiency.top_no_progress_leads_24h, ["lead_key", "queue_kind", "mode", "tokens", "no_progress", "cooldown_until_unix"], 12, 180),
      top_provider_no_work_leads_24h: clippedRows(tokenEfficiency.top_provider_no_work_leads_24h, ["lead_key", "queue_kind", "mode", "tokens", "provider_no_work"], 12, 180),
      loss_buckets_24h: clippedRows(tokenEfficiency.loss_buckets_24h, ["kind", "tokens", "rows", "rate", "mode", "lead_key"], 8, 180),
    },
    logs: {
      errors: Number(logCounts.errors || 0),
      stalls: Number(logCounts.stalls || 0),
      caps: Number(logCounts.caps || 0),
      content_flags: Number(logCounts.content_flags || 0),
      resource: Number(logCounts.resource || 0),
      source_patch_pending: Number(logCounts.source_patch_pending || 0),
      signatures: entriesTop(m.log_telemetry?.signatures, 20),
    },
  };
}

function historyPath(root) {
  return path.join(root, "data", "learning", "pipeline_history.jsonl");
}

export function appendPipelineSnapshot(root, metrics, opts = {}) {
  if (!root || !metrics) return null;
  const row = compactPipelineSnapshot(metrics);
  const file = opts.file || historyPath(root);
  try {
    appendJsonlLockedSync(file, row);
    return row;
  } catch {
    return null;
  }
}

export function readPipelineHistory(root, opts = {}) {
  const maxRows = Number(opts.maxRows || 200);
  const rows = readJsonl(root, path.relative(root, opts.file || historyPath(root)));
  return maxRows > 0 && rows.length > maxRows ? rows.slice(-maxRows) : rows;
}

export function pipelineTrend(root, opts = {}) {
  const rows = readPipelineHistory(root, opts);
  if (!rows.length) return { rows: 0, deltas: {}, latest: null };
  const first = rows[0];
  const latest = rows[rows.length - 1];
  const delta = (fn) => Number(fn(latest) || 0) - Number(fn(first) || 0);
  return {
    rows: rows.length,
    window_sec: Number(latest.unix || 0) - Number(first.unix || 0),
    latest,
    deltas: {
      alerts: delta((r) => r.alerts),
      queue_rows: delta((r) => r.queue?.rows),
      queue_variant_cycles_since: delta((r) => r.queue?.variant_cycles_since),
      variant_cached_pairs: delta((r) => r.variants?.cached_pairs),
      variant_ready_pairs: delta((r) => r.variants?.ready_pairs),
      variant_kernel_ready_pairs: delta((r) => r.variants?.kernel_ready_pairs),
      variant_evidence_missing: delta((r) => r.variants?.evidence_missing),
      model_rows: delta((r) => r.model_capability?.rows),
      model_candidate: delta((r) => r.model_capability?.candidate),
      model_review_required: delta((r) => r.model_capability?.review_required),
      outcomes_24h: delta((r) => r.history?.outcomes_24h),
      outcomes_7d: delta((r) => r.history?.outcomes_7d),
      feedback_unpaired_actions: delta((r) => r.feedback?.unpaired_actions),
      feedback_missing_memory_write: delta((r) => r.feedback?.missing_memory_write),
      mlx_useful_notes_1h: delta((r) => r.mlx?.useful_notes_1h),
      research_sources: delta((r) => r.research_intel?.sources),
      research_cues: delta((r) => r.research_intel?.cues),
      token_total: delta((r) => r.token_usage?.total_tokens),
      log_errors: delta((r) => r.logs?.errors),
      log_stalls: delta((r) => r.logs?.stalls),
      log_caps: delta((r) => r.logs?.caps),
    },
  };
}

function recentInvalidCommandRepairGroups(recentMoved = {}) {
	const byGroup = new Map();
	const rows = arr(recentMoved.reviewed);
	const pairingWatchdogSummary = (text) =>
		/(?:doctor feedback watchdog|pairing-debt grace|without matching observation)/i.test(String(text || ""));
	const invalidCommandForRow = (row) => {
		const failure = String(row?.failure_class || "").toLowerCase();
		const outcome = String(row?.outcome || "").toLowerCase();
		const summary = firstNonEmpty(row?.summary, row?.detail, row?.oracle_result);
		if (pairingWatchdogSummary(summary)) return false;
		const looksLikeHarnessBreak =
			/\b(?:clang|swiftc|compile|build|sdk|api|expects?\s+\d+\s+arguments?|too\s+(?:few|many)\s+arguments?|undeclared|undefined\s+symbol|header|linker|command\s+not\s+found|no\s+such\s+file)\b/i.test(summary);
		const invalidOutcome = outcome === "invalid" || !outcome;
		return (failure === "invalid-command" && invalidOutcome) || (outcome === "invalid" && looksLikeHarnessBreak);
	};
	const concreteNonToolFailures = new Set(["format-gate", "no-distinct-victim", "reachability-wall", "self-boundary", "sip-artifact", "target-flag-provenance", "public-api-differential", "submitted-duplicate", "not-apple", "none", ""]);
	const quickLookAPIRecoveryText = (row) => {
		const text = [row?.summary, row?.detail, row?.oracle_result, row?.target, row?.input, row?.memory_write].map((x) => String(x || "")).join(" ");
		return (/(?:QLThumbnailGenerator|qlthumbnail|ThumbnailGenerator)/i.test(text) && /(?:ThumbnailsAgent|Hydra|PREVIEW_WINDOW_COMPLETE)/i.test(text)) ||
			/API delivery reached Hydra/i.test(text);
	};
	const quickLookAPIRecoveredRow = (candidate) => {
		if (invalidCommandForRow(candidate)) return false;
		const outcome = String(candidate?.outcome || "").toLowerCase();
		if (!["parsed", "completed_no_crash", "runnable", "crashed", "leaked", "hold"].includes(outcome)) return false;
		return quickLookAPIRecoveryText(candidate);
	};
	const quickLookQLOpenFailureRow = (row) => {
		const text = [row?.summary, row?.detail, row?.oracle_result, row?.target, row?.input, row?.memory_write].map((x) => String(x || "")).join(" ");
		return /qlmanage/i.test(text) && /(?:QuickLook|Hydra|QL_WINDOW_COMPLETE|thumbnail)/i.test(text) && /(?:run_error|before QL_WINDOW_COMPLETE|headless|managed)/i.test(text);
	};
	const invalidCommandRecovered = (row, groupKey) => {
		const rowUnix = Number(row?.unix || 0);
		if (quickLookQLOpenFailureRow(row) && quickLookAPIRecoveryText(row)) return true;
		if (quickLookQLOpenFailureRow(row) && rows.some((candidate) => firstNonEmpty(candidate?.group_key, candidate?.key, "unknown") === groupKey && quickLookAPIRecoveredRow(candidate))) return true;
		return rows.some((candidate) => {
			if (firstNonEmpty(candidate?.group_key, candidate?.key, "unknown") !== groupKey) return false;
			if (Number(candidate?.unix || 0) <= rowUnix) return false;
			if (invalidCommandForRow(candidate)) return false;
			const outcome = String(candidate?.outcome || "").toLowerCase();
			const failure = String(candidate?.failure_class || "").toLowerCase();
			const artifact = String(candidate?.artifact || "").trim();
			if (artifact && !/^none$/i.test(artifact)) return true;
			if (concreteNonToolFailures.has(failure) && ["parsed", "rejected", "hold", "wall", "completed_no_crash"].includes(outcome)) return true;
			return ["runnable", "completed_no_crash", "crashed", "crashed_unverified"].includes(outcome) && (!failure || failure === "none");
		});
	};
	for (const row of rows) {
		if (!invalidCommandForRow(row)) continue;
		const groupKey = firstNonEmpty(row?.group_key, row?.key, "unknown");
		if (invalidCommandRecovered(row, groupKey)) continue;
		const summary = firstNonEmpty(row?.summary, row?.detail, row?.oracle_result);
		const cur = byGroup.get(groupKey) || { group_key: groupKey, count: 0, latest_unix: 0, sample_key: "", summary: "", hint: invalidCommandRepairHint("") };
		cur.count += 1;
    const unix = Number(row?.unix || 0);
    if (unix >= Number(cur.latest_unix || 0)) {
			cur.latest_unix = unix;
			cur.sample_key = String(row?.key || "");
			cur.summary = summary.slice(0, 180);
			cur.hint = invalidCommandRepairHint(summary);
    }
    byGroup.set(groupKey, cur);
	}
	return [...byGroup.values()].sort((a, b) => b.count - a.count || b.latest_unix - a.latest_unix).slice(0, 4);
}

function invalidCommandRepairHint(summary = "") {
	const text = String(summary || "");
	if (/plutil/i.test(text) && /Key path not found/i.test(text) && /(?:dotted|com\.apple\.developer\.|entitlement)/i.test(text)) {
		return {
			experiment: "replace dotted-key plutil construction with /usr/libexec/PlistBuddy literal-key creation or a here-doc entitlement plist, verify plutil -lint and codesign entitlement dump before verify-vm",
			oracle: "plutil -lint succeeds, codesign -d --entitlements prints the literal dotted entitlement key, and the follow-up compile/smoke reaches guest runtime or records a separate non-tool blocker",
		};
	}
	if (/verify-vm/i.test(text) && /flag/i.test(text) && /integer seconds/i.test(text)) {
		return {
			experiment: "normalize verify-vm duration flags to bare integer seconds for -boot/-timeout, run help/argument smoke, then retry the target command once",
			oracle: "verify-vm accepts integer duration flags and the follow-up guest attempt reaches build/run or records a non-invalid-command blocker",
		};
	}
	if (/qlmanage/i.test(text) && /(?:quicklook|hydra|ql_window_complete|thumbnail)/i.test(text) && /(?:run_error|before ql_window_complete|headless|managed)/i.test(text)) {
		return {
			experiment: "replace qlmanage thumbnail delivery with a QLThumbnailGenerator API producer in the SIP-on VM; emit PREVIEW_OBSERVER_READY before trigger and PREVIEW_WINDOW_COMPLETE before classification; collect fresh IPS/log deltas",
			oracle: "QLThumbnailGenerator guest bundle reaches ThumbnailsAgent/Hydra or records a concrete non-tool blocker; qlmanage is not retried unless the row explicitly requires CLI parity",
		};
	}
	if (/(?:CGDataProviderCopyData|CGImageGetDataProvider|CGImageRelease|CoreGraphics)/i.test(text) && /(?:undefined symbols?|missing .*symbols?|link(?:er| failed)?)/i.test(text)) {
		return {
			experiment: "add the missing CoreGraphics framework link flags (-framework CoreGraphics; use ApplicationServices only if the harness already links umbrella frameworks), then rerun compile-only and one cheap consumer smoke",
			oracle: "clang link succeeds with CGDataProviderCopyData/CGImageGetDataProvider/CGImageRelease resolved; smoke reaches target or records a separate non-tool runtime blocker",
		};
	}
	if (/(?:open -a Safari failed|Unable to find application named Safari|application named Safari)/i.test(text)) {
		return {
			experiment: "replace `open -a Safari` with explicit Safari.app discovery (/System/Applications/Safari.app first, then LaunchServices/mdfind fallback), then rerun the cheap open/smoke",
			oracle: "Safari launch command exits zero using the resolved app path; any remaining AutoFill/RTI inactivity is recorded separately as a non-tool blocker",
		};
	}
	if (/(?:launchctl\s+debug|launchctl debug)/i.test(text) && /(?:requires root privileges|root privileges|required.*root|not privileged|operation not permitted|permission denied)/i.test(text)) {
		return {
			experiment: "add root-instrumentation preflight for `launchctl debug`: prove current lane is root or has an approved noninteractive root helper before debug setup, otherwise switch to non-root spawn/log/LLDB attach and record root-lane unavailable as a tooling blocker before retrying target",
			oracle: "preflight artifact shows root-capable debug setup or non-root fallback reaches service spawn; target result recorded separately from instrumentation privilege failure",
		};
	}
	return {
		experiment: "repair shared harness/tool/API contract, then rerun compile-only and one cheap target smoke before leasing sibling leads",
		oracle: "reproduced failing command or SDK mismatch plus passing compile/smoke artifact paired feedback action/observation",
	};
}

const RECURRING_FEEDBACK_RESOURCE_ABSENCE_SUBTYPES = RESOURCE_ABSENCE_SUBTYPES;

function recurringFeedbackSignatureField(signature = "", field = "") {
  const name = String(field || "").replace(/[^a-z0-9_-]/gi, "");
  if (!name) return "";
  const re = new RegExp(`(?:^|:)${name}=([\\s\\S]*?)(?=:(?:lead|failure|outcome|action|target|subtype|message|build)=|$)`, "i");
  const match = String(signature || "").match(re);
  return match ? String(match[1] || "").trim() : "";
}

function recurringFeedbackResourceAbsence(signature = "") {
  const subtype = recurringFeedbackSignatureField(signature, "subtype").toLowerCase();
  if (!RECURRING_FEEDBACK_RESOURCE_ABSENCE_SUBTYPES.has(subtype)) return null;
  return {
    subtype,
    lead: recurringFeedbackSignatureField(signature, "lead") || "unknown-lead",
  };
}

function recurringFeedbackDurableResourceBlocker(latest = "") {
  const text = String(latest || "");
  if (!/\b(?:EXTERNAL-BLOCKER|HARDWARE-BLOCKER|SETUP-BLOCKER|remains externally blocked)\b/i.test(text)) return false;
  return /\b(?:no [A-Za-z0-9_.-]+|missing|required|requires|absent|blocked by|evidence|next(?: action)?=|next_action=|sha256|producer-materializ|physical[- ]only)\b/i.test(text);
}

function recurringFeedbackErrorPlan(topFeedbackError = {}) {
  const signature = String(topFeedbackError.signature || "");
  const sipOnGui = signature.match(/^lane-precondition:sip-on-gui-producer-unavailable:build=([a-z0-9._:-]+)/i);
  if (sipOnGui) {
    const build = sipOnGui[1] || "unknown-build";
    return {
      experiment: `materialize one shared SIP-on GUI producer lane for build ${build}: inventory affected leads, choose retained signed GUI producers, run a clean SIP-on GUI/Tart producer smoke when available, or record one durable lane blocker; do not retry child leads alone`,
      oracle: "single lane artifact with affected lead list, host/SIP/GUI state, producer path/signature, exact launch command, SIP-on control, producer/delivery/victim counters, and the reason a GUI producer is or is not available",
      metric: "top recurring feedback signature count drops because affected leads route through the shared lane artifact instead of new per-lead transient-infra rows",
      identity: ["sip-on-gui-producer-unavailable", build],
    };
  }
  const sipDisabled = signature.match(/^method-blocker:verify-gate-sip-disabled:lead=([^:]+):build=([a-z0-9._:-]+)/i);
  if (sipDisabled) {
    const lead = sipDisabled[1] || "unknown-lead";
    const build = sipDisabled[2] || "unknown-build";
    return {
      experiment: `route ${lead} through a SIP-on verify contract for build ${build}: rerun only on a host-exact SIP-on Tart/GUI lane, or record a typed blocker tied to Tart base drift; do not retry the same SIP-disabled verifier`,
      oracle: "single artifact names host build, SIP state, Tart base, verify command, and either SIP-on victim execution or exact host-exact SIP-on base/provisioning blocker",
      metric: "top verify-gate-sip-disabled count drops because affected leads route through a SIP-on requirement or durable Tart blocker instead of repeated transient-infra observations",
      identity: ["verify-gate-sip-disabled", lead, build],
    };
  }
  const companion = signature.match(/^hardware-blocker:companion-device-unavailable:lead=([a-z0-9._:+/-]+)/i);
  if (companion) {
    const lead = companion[1] || "unknown-lead";
    return {
      experiment: `materialize one shared companion-device availability lane for ${lead}: inventory affected leads, capture USB/ioreg/devicectl/idevice_id/CoreDevice/AutoFill/RTI evidence once, try Simulator/lockdown replay/Handoff substitute if possible, or record exact physical iPhone/iPad requirement; do not retry child leads alone`,
      oracle: "single companion-lane artifact with affected lead list, USB/ioreg/devicectl/idevice_id/CoreDevice output, AutoFill/RTI/CompanionLink endpoint state, substitute attempts, and exact physical-only root cause when no faithful substitute exists",
      metric: "top companion-device recurring feedback count drops because affected leads route through the shared hardware-synthesis lane instead of new per-lead transient-infra rows",
      identity: ["companion-device-unavailable", lead],
    };
  }
  const resourceAbsence = recurringFeedbackResourceAbsence(signature);
  if (resourceAbsence) {
    const resource = resourceAbsence.subtype === "producer-absent" ? "producer" : "resource";
    return {
      experiment: `materialize the missing ${resource} for ${resourceAbsence.lead}, or record one exact external blocker with required artifact/hash, source build, failed materialization command, and next action; do not retry child leads without a resource delta`,
      oracle: "single resource-absence service row names affected lead, failure_subtype, required artifact/build/hash, inventory paths checked, and exact blocker or materialized producer evidence",
      metric: "top recurring feedback signature count drops because affected leads route through one typed resource blocker instead of repeated transient-infra rows",
      identity: ["resource-absence", resourceAbsence.subtype, resourceAbsence.lead],
    };
  }
  return {
    experiment: "root-cause the producer/tool/oracle behind this feedback signature and either fix it structurally or route affected leads to a typed retry/blocker lane",
    oracle: "recurring feedback signature regression plus feedback summary and representative lead ledger check",
    metric: "top recurring feedback signature count drops without suppressing target artifacts or marking transient infra as negative learning",
    identity: [signature],
  };
}

function recurringFeedbackErrorPriority(topFeedbackError = {}) {
  const signature = String(topFeedbackError.signature || "");
  const count = Number(topFeedbackError.count || 0);
  const leadCount = Number(topFeedbackError.lead_count || 0);
  const sharedLaneBlocker =
    /^lane-precondition:/i.test(signature) ||
    /^hardware-blocker:companion-device-unavailable:/i.test(signature);
  let priority = 72 + count;
  if (/^(?:lane-precondition|method-blocker):/i.test(signature)) priority = Math.max(priority, 106 + Math.min(14, count + leadCount));
  if (/^hardware-blocker:companion-device-unavailable:/i.test(signature)) priority = Math.max(priority, 112 + Math.min(12, count + leadCount));
  if (sharedLaneBlocker) priority = Math.max(priority, 188 + Math.min(30, count + (leadCount * 2)));
  if (/verify-gate-sip-disabled|sip-on-gui-producer-unavailable|launchservices-no-executable-before-app-main/i.test(signature)) priority = Math.max(priority, 118);
  return Math.min(sharedLaneBlocker ? 224 : 132, priority);
}

export function recurringFeedbackRoutedByYieldQueue(topFeedbackError = {}, queueRows = []) {
  const canonicalLead = (value) => {
    let lead = String(value || "").trim().toLowerCase();
    while (lead.startsWith("yield:yield:")) lead = lead.slice("yield:".length);
    return lead;
  };
  const leads = new Set();
  for (const raw of Array.isArray(topFeedbackError.sample_leads) ? topFeedbackError.sample_leads : []) {
    const lead = canonicalLead(raw);
    if (lead) leads.add(lead);
  }
  for (const match of String(topFeedbackError.signature || "").matchAll(/(?:^|:)lead=([^:]+)/gi)) {
    const lead = canonicalLead(match[1]);
    if (lead) leads.add(lead);
  }
  if (!leads.size) return null;
  const routedStatuses = new Set(["routed-no-progress", "routed-lane-cluster", "cooled-no-progress", "cooldown"]);
  for (const row of arr(queueRows)) {
    const rowLead = canonicalLead(row.lead_key || row.lead || row.target || row.package_dir);
    if (!rowLead) continue;
    const matchedLead = [...leads].find((lead) => lead && (
      rowLead === lead ||
      (lead.length >= 24 && rowLead.startsWith(lead)) ||
      (rowLead.length >= 24 && lead.startsWith(rowLead))
    ));
    if (!matchedLead) continue;
    const rowStatus = String(row.status || "").trim().toLowerCase();
    if (!routedStatuses.has(rowStatus)) continue;
    return {
      suppressed_reason: "recurring feedback already routed by yield queue",
      suppressed_cycles_since: 0,
      suppressed_latest: `lead ${matchedLead} queued as ${row.kind || "yield row"} priority=${row.priority ?? ""}: ${row.why || row.status_note || row.next || row.next_command || ""}`.slice(0, 220),
    };
  }
  return null;
}

// Blocker classes that mean the SIP-on provisioning ladder is exhausted for this
// host build: every one of them needs an operator/source change, not a retry.
// Keep this set in sync with the rung failure classes recorded by
// scripts/tart-base-refresh.sh; a new rung class that is missing here makes the
// SIP-disabled feedback resurface as an unroutable meta-evolve loop.
export const TART_DURABLE_PROVISIONING_BLOCKER_CLASSES = new Set([
	"no-host-exact-guest-agent-source",
	"host-exact-restore-ipsw-missing",
	"ipsw-created-guest-agent-verify-failed",
	"host-exact-guest-agent-source-verify-failed",
	"softwareupdate-host-build-unavailable",
	"sipon-ipsw-packer-template-invalid",
	"sipon-ipsw-packer-failed",
	"sipon-ipsw-packer-verify-failed",
]);

// Typed suffix contract with scripts/tart-base-refresh.sh `packer_failure_class`:
// a rung that failed because an external terminate/interrupt cancelled the build
// records `<durable-class-without--failed>-interrupted`, and one whose VZ VNC server
// stopped delivering frames records `-vnc-stall`. Both are host-side contention,
// not a template/source defect, so they route a retry instead of an operator
// source change. A `-setup-screen-drift` rung is the opposite: the guest's Setup
// Assistant flow no longer matches the template, a version-flow edit, so it is
// durable like the `-packer-failed` class it refines. Keying off the suffix (not a
// hardcoded class list) means a new packer-driven rung inherits the correct routing
// automatically.
const TART_TRANSIENT_PROVISIONING_SUFFIX = /-(interrupted|vnc-stall)$/;
const TART_DURABLE_PROVISIONING_SUFFIX = /-setup-screen-drift$/;

// The typed transient kind ("interrupted" | "vnc-stall"), or "" for any other class.
export function tartTransientProvisioningKind(klass = "") {
	const m = TART_TRANSIENT_PROVISIONING_SUFFIX.exec(String(klass).trim());
	return m ? m[1] : "";
}

export function tartTransientProvisioningBlocker(klass = "") {
	return tartTransientProvisioningKind(klass) !== "";
}

export function tartDurableProvisioningBlocker(klass = "") {
	const k = String(klass).trim();
	return TART_DURABLE_PROVISIONING_BLOCKER_CLASSES.has(k) || TART_DURABLE_PROVISIONING_SUFFIX.test(k);
}

function tartRefreshBlockerAction(blocker = {}) {
  const klass = String(blocker.class || "").trim();
  const next = String(blocker.next_action || "").trim();
  if (tartTransientProvisioningBlocker(klass)) {
    return `retry Tart refresh blocker ${klass}: the build was cancelled by an external terminate/interrupt before it could fail on its own; relaunch the refresh and serialize it against deploys/resource pressure instead of editing the Packer template`;
  }
  if (klass === "host-exact-guest-agent-source-verify-failed") {
    return `resolve Tart refresh blocker ${klass}: stop retrying the failed source; create a host-exact guest-agent base by updating a cloned existing guest-agent VM or by first-boot IPSW Guest Agent provisioning; then verify sw_vers/csrutil before promotion`;
  }
  if (klass === "host-exact-restore-ipsw-missing") {
    return `resolve Tart refresh blocker ${klass}: repair dynamic exact-IPSW staging from AppleDB/software-update catalog data or host disk/network state; do not pin tart.verification_target or hardcode a CDN URL`;
  }
  if (klass === "no-host-exact-guest-agent-source" || klass === "ipsw-created-guest-agent-verify-failed") {
    return `resolve Tart refresh blocker ${klass}: provide a host-exact guest-agent source or implement automated IPSW first-boot provisioning that installs Tart Guest Agent before promotion`;
  }
  if (klass === "sipon-ipsw-packer-verify-failed") {
    return `resolve Tart refresh blocker ${klass}: the Packer rung already provisioned first-boot Tart Guest Agent and the build succeeded, so read the verify failure in logs/tart-base-refresh.log and repair scripts/tart-guest-bootstrap.sh or the sw_vers/csrutil verification, not the IPSW provisioning path`;
  }
  if (klass === "sipoff-guest-agent-verify-failed") {
    return `resolve Tart refresh blocker ${klass}: repair SIP-off derivation so the verified SIP-on base retains Tart Guest Agent after the SIP-off boot-policy change; then verify sw_vers/csrutil before promotion`;
  }
  return `resolve Tart refresh blocker ${klass || "unknown"}: ${next || "provide host-exact guest-agent source or automated IPSW provisioning"}`;
}

export function tartRefreshBlocksFeedback(m = {}, topFeedbackError = {}) {
	const signature = String(topFeedbackError.signature || "");
	const sipDisabled = signature.match(/^method-blocker:verify-gate-sip-disabled:lead=([^:]+):build=([a-z0-9._:-]+)/i);
	const tartVm = /(?:^|:)subtype=tart-vm(?:$|:)/i.test(signature);
	if (!sipDisabled && !tartVm) return null;
	const lab = m.lab_health || {};
	const blocker = lab.refresh_blocker || {};
	const klass = String(blocker.class || "").trim();
	if (!lab.refresh_needed || !lab.refresh_blocked || !klass) return null;
	const hostBuild = String(lab.host?.build || blocker.host_build || "").trim().toLowerCase();
	const feedbackBuild = String(sipDisabled?.[2] || "").trim().toLowerCase();
	if (hostBuild && feedbackBuild && hostBuild !== feedbackBuild) return null;
	const blockerText = `${blocker.reason || ""} ${blocker.next_action || ""}`.toLowerCase();
	const transientProvisioningBlocker = tartTransientProvisioningBlocker(klass);
	const durableProvisioningBlocker =
		tartDurableProvisioningBlocker(klass) ||
		(klass === "softwareupdate-host-refresh-failed" && /sfr recovery volume|first-boot ipsw|guest-agent source/.test(blockerText));
	// A transient (externally cancelled) rung still covers the Tart-dependent
	// feedback for this cycle — the retry is already warranted by
	// runner/overseer.mjs — so suppress it here too rather than letting it
	// resurface as an unroutable meta-evolve loop.
	if (!durableProvisioningBlocker && !transientProvisioningBlocker) return null;
	return {
		suppressed_reason: transientProvisioningBlocker
			? "recurring Tart-dependent feedback covered by an in-flight Tart refresh retry"
			: "recurring Tart-dependent feedback covered by Tart refresh blocker",
		suppressed_cycles_since: 0,
		suppressed_latest: `Tart refresh ${transientProvisioningBlocker ? "interrupted" : "blocked"} by ${klass}: ${blocker.reason || blocker.next_action || "host-exact SIP-on base unavailable"}`.slice(0, 220),
	};
}

function queueRowHasOracleContract(row = {}) {
  const contract = row?.oracle_contract;
  if (!contract || typeof contract !== "object") return false;
  const required = String(contract.required_artifact || "").trim();
  const rejectIf = String(contract.reject_if || "").trim();
  const oracle = String(contract.oracle || "").trim();
  const metric = String(contract.metric || "").trim();
  return Boolean((required || rejectIf) && oracle && metric);
}

function topStructuredQuarantineCause(submissions = {}) {
	const causes = submissions?.quarantine_causes || {};
	const ruleCounts = causes.cause_rule_counts || {};
	const ignoredRuleCauses = new Set(["unstructured-reason", "invalid-meta", "other"]);
	const ruleRows = Object.entries(ruleCounts)
		.map(([causeRule, count]) => {
			const cause = String(causeRule || "").split(":")[0] || "";
			return { causeRule, cause, count: Number(count || 0) };
		})
		.filter((row) => row.causeRule && !ignoredRuleCauses.has(row.cause) && row.count > 0)
		.sort((a, b) => b.count - a.count);
	if (ruleRows.length) {
		const row = ruleRows[0];
		return {
			cause: row.cause,
			cause_rule: row.causeRule,
			count: row.count,
			samples: Array.isArray(causes.cause_rule_samples?.[row.causeRule]) ? causes.cause_rule_samples[row.causeRule].slice(0, 4) : [],
		};
	}
	const counts = causes.cause_counts || {};
	const ignored = new Set(["unstructured-reason", "invalid-meta", "other"]);
	const rows = Object.entries(counts)
		.filter(([cause, count]) => !ignored.has(cause) && Number(count || 0) > 0)
    .sort((a, b) => Number(b[1] || 0) - Number(a[1] || 0));
  if (!rows.length) return null;
  const [cause, count] = rows[0];
  return {
    cause,
    count: Number(count || 0),
    samples: Array.isArray(causes.cause_samples?.[cause]) ? causes.cause_samples[cause].slice(0, 4) : [],
  };
}

function quarantineCauseFilterPlan(cause = "") {
	switch (cause) {
	case "package-lint-blocker:rule-4":
		return {
			experiment: "route Rule-4 report-template placeholders before packaging: demote ready-ish packages with apple/REPORT.md EDIT markers and send active queue rows to fill report/evidence instead of package-lint -fix churn",
			oracle: "quarantine cause-rule regression plus package queue fixture where apple/REPORT.md EDIT emits blocker_reason=report-template-placeholder and required artifact names filled report fields",
			metric: "structured package-lint-blocker:rule-4 quarantine count stops growing; package_blocker_reasons.report-template-placeholder is serviced once then drops",
		};
	case "bijective-evidence-mapping":
		return {
			experiment: "harden package evidence selection so only manifest/report/lead-ledger referenced files are attachable; reject broad strategy/work glob attachments before package creation",
			oracle: "package scaffold/lint regression where off-surface evidence is refused before a submission package is created or moved",
        metric: "new structured bijective-evidence-mapping quarantine count drops while valid HOLD packages remain visible",
      };
    case "package-lint-blocker":
      return {
        experiment: "promote repeated package-lint blockers into pre-package cheap filters for placeholders, uncaptured Target Flags, missing runtime artifacts, and chain-only metadata",
        oracle: "package-lint JSON plus package scaffold regression proves blocker is caught before ready-ish status",
        metric: "structured package-lint-blocker quarantine count drops package_blockers stay explicit",
      };
    case "submitted-duplicate":
      return {
        experiment: "apply submitted/dead-surface denylist before package scaffold and require tier-changing evidence for duplicate surfaces",
        oracle: "submitted-surface regression rejects duplicate scaffold while preserving chain-upgrade rows",
        metric: "structured submitted-duplicate quarantine count drops without hiding upgrade backlog",
      };
    case "invalid-provenance":
    case "self-harness":
    case "contrived-runtime":
      return {
        experiment: "move provenance checks into pre-package Gate-0 validation: distinct victim, default runtime, no same-process harness or contrived allocator before scaffold",
        oracle: "package scaffold regression with self-harness/contrived-runtime artifact refused pre-package",
        metric: "structured invalid-provenance/self-harness quarantine count drops while HOLD leads remain open",
      };
    default:
      return {
        experiment: `add a narrow pre-package cheap filter for structured quarantine cause=${cause}`,
        oracle: "QUARANTINE_META.json sample plus package-lint/scaffold regression covering the cause",
        metric: `structured ${cause} quarantine count drops without suppressing valid HOLD packages`,
      };
  }
}

function servicedStructuredQuarantineCause(topCause = {}, m = {}) {
	const causeKey = String(topCause.cause_rule || topCause.cause || "").trim();
	if (causeKey !== "package-lint-blocker:rule-4") return null;
	const blockerReasons = m.queue_metrics?.package_blocker_reasons;
	if (!blockerReasons || typeof blockerReasons !== "object") return null;
	const activePlaceholderRows = Array.isArray(m.submissions?.package_blockers)
		? m.submissions.package_blockers.filter((row) => row?.blocker_reason === "report-template-placeholder").length
		: 0;
	const activePlaceholderReasons = Number(blockerReasons["report-template-placeholder"] || 0);
	if (activePlaceholderRows > 0 || activePlaceholderReasons > 0) return null;
	return {
		suppressed_reason: "historical package-lint Rule-4 quarantine has no active report-template-placeholder blockers",
		suppressed_cycles_since: 0,
		suppressed_latest: `cause_rule=${causeKey} quarantine_count=${Number(topCause.count || 0)}; package_blocker_reasons.report-template-placeholder=0`,
	};
}

function criticalOutputStaleOpportunity(submissions = {}, staleSec = null, nowUnix = now()) {
	const budget = Number.isFinite(Number(staleSec)) && Number(staleSec) > 0
		? Math.floor(Number(staleSec))
		: (() => {
			const n = Number(process.env.APPLEWORM_CRITICAL_OUTPUT_STALE_SEC);
			return Number.isFinite(n) && n > 0 ? Math.floor(n) : 7 * 24 * 3600;
		})();
	const last = submissions?.last_output_status || null;
	const lastUnix = Number(last?.updated_unix || 0);
	if (!last || lastUnix <= 0 || budget <= 0) return null;
	const counts = submissions?.package_status_counts || {};
	const activeOutput =
		Number(submissions?.submit_ready_status_count || 0) +
		Number(counts["triage-ready"] || 0) +
		Number(counts["gated-review"] || 0);
	if (activeOutput > 0) return null;
	const ageSec = Math.max(0, Number(nowUnix || 0) - lastUnix);
	if (ageSec <= budget) return null;
	const target = String(last.target || last.name || "last-output").trim();
	return {
		target,
		status: String(last.status || "unknown").trim(),
		ageDays: Math.floor(ageSec / 86400),
		budgetDays: Math.max(1, Math.floor(budget / 86400)),
	};
}

function criticalOutputStalePriority(ageDays = 0, budgetDays = 7) {
	const base = 94;
	const step = 15;
	const max = 220;
	const overBudget = Math.max(0, Number(ageDays || 0) - Number(budgetDays || 0));
	return Math.min(max, base + overBudget * step);
}

export function capabilityOpportunities(m = {}, opts = {}) {
  const out = [];
  const suppressed = [];
  const seen = new Set();
  const identityPart = (v) => {
    if (v === null || v === undefined) return "";
    if (typeof v === "number" || typeof v === "boolean") return v;
    if (Array.isArray(v)) return v.map(identityPart);
    if (typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, identityPart(v[k])]));
    return String(v);
  };
  const opportunityIdPart = (v, max = 96) => String(v || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._:+/-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, max);
  const opportunityIdParts = (v) => {
    if (v === null || v === undefined || v === "") return [];
    if (Array.isArray(v)) return v.flatMap(opportunityIdParts);
    if (typeof v === "object") {
      return Object.keys(v)
        .sort()
        .flatMap((k) => [k, ...opportunityIdParts(v[k])]);
    }
    return [v];
  };
  const queueService = m.queue_service || {};
  const serviceCooldownCycles = Math.max(1, Math.floor(Number(m.capability_opportunity_cooldown_cycles || queueService.starvation_cycles || 4)));
  const opportunityIdentityId = (kind, identity) => {
    if (identity && typeof identity === "object" && !Array.isArray(identity)) {
      const explicit = opportunityIdPart(identity.id || identity.target || identity.lead || "", 220);
      if (explicit) return explicit;
    }
    const parts = [kind, ...opportunityIdParts(identity)]
      .map((p) => opportunityIdPart(p, 64))
      .filter(Boolean);
    return (parts.join(":") || opportunityIdPart(kind) || "opportunity").slice(0, 220);
  };
	const push = (kind, priority, why, experiment, oracle, metric, identity = null) => {
		const key = JSON.stringify(identityPart(identity || [kind, priority, why, experiment, oracle, metric]));
		if (seen.has(key)) return;
		seen.add(key);
		const id = opportunityIdentityId(kind, identity);
		const row = { kind, id, priority, why, experiment, oracle, metric };
		if ((m.local_disabled || m.runtime?.local_disabled) && LOCAL_DISABLED_RUNTIME_CAPABILITY_KINDS.has(String(kind || "").trim())) {
			suppressed.push({
				...row,
				suppressed_reason: "local-disabled checkout; runtime-host capability belongs on M2",
				suppressed_cycles_since: 0,
				suppressed_latest: "data/APPLEWORM_LOCAL_DISABLED present; keep non-M2 staging checkout disabled",
			});
			return;
		}
		const cooldown = kind === "recurring-feedback-error"
			? recentRecurringFeedbackService(id, priority)
			: recentCapabilityOpportunityService(id, priority);
		if (cooldown) {
			suppressed.push({ ...row, ...cooldown });
			return;
		}
		out.push(row);
	};
	const suppress = (kind, priority, why, experiment, oracle, metric, identity, suppression) => {
		const key = JSON.stringify([kind, priority, identityPart(identity || []), why, experiment, oracle, metric]);
		if (seen.has(key)) return;
		seen.add(key);
		const id = opportunityIdentityId(kind, identity);
		suppressed.push({ kind, id, priority, why, experiment, oracle, metric, ...(suppression || {}) });
	};
	const mc = m.model_capability || {};
	const mb = m.model_benchmark || {};
  const hx = m.history || {};
  const ri = m.research_intel || {};
  const logs = m.log_telemetry?.counts || {};
  const timeHealth = m.hunter_time_health || {};
  const variants = m.variants || {};
  const macos = variants.macos_coverage || variants || {};
  const queueKinds = m.queue_metrics?.by_kind || {};
  const feedback = m.feedback || {};
  const submissions = m.submissions || {};
  const token = m.token_usage || {};
  const tokenEfficiency = m.token_efficiency || {};
  const hunterProviders = String(m.hunter?.providers || "");
  const evidence = variants.evidence || { missing_count: variants.evidence_missing };
  const conversion = m.conversion || {};
  const selfAudit = m.self_audit || {};
  const staleOutput = criticalOutputStaleOpportunity(submissions, m.critical_output_stale_sec, opts.nowUnix);
  if (staleOutput) {
    push(
			"critical-output-stale", criticalOutputStalePriority(staleOutput.ageDays, staleOutput.budgetDays),
      `no submit-ready/triage-ready/sent package transition in ${staleOutput.ageDays}d; last=${staleOutput.status} ${staleOutput.target}`,
      "repair the highest-EV conversion/package lane that should produce a Gate-0 artifact or mark complete hard-wall fields; do not spend the pass on unrelated hygiene",
      "PACKAGE_STATUS.json transitions to submit-ready/triage-ready/sent or the blocking lane records complete typed hard-wall evidence",
      `critical-output age falls under ${staleOutput.budgetDays}d or active submit-ready/triage-ready/gated-review package count becomes nonzero`,
      { id: "critical-output-stale" },
    );
  }
  if (selfAudit.available && !selfAudit.stale) {
    const nonactionableCrit = new Set(arr(selfAudit.nonactionable_crit_keys).map((k) => String(k)));
    for (const finding of arr(selfAudit.blocking)) {
      const key = String(finding?.key || "").trim();
      const level = String(finding?.level || "").trim().toUpperCase();
      if (!key || !["CRIT", "FAIL"].includes(level)) continue;
      // Exported by self_audit.py (single source): CRITs with a built-in intervention and no hunter-fixable producer.
      if (level === "CRIT" && nonactionableCrit.has(key)) continue;
      push(
        "self-audit-critical", 98,
        `self-audit ${level} [${key}]: ${String(finding.detail || "").slice(0, 220)}`,
        `inspect structured self-audit finding [${key}], fix the owning producer/control-plane path, rerun python3 scripts/self_audit.py --strict`,
        `data/self_audit_summary.json finding [${key}] becomes OK with focused producer/control-plane regression evidence`,
        `${level} finding [${key}] disappears from data/self_audit_summary.json`,
        { id: `self-audit-critical:${key}` },
      );
    }
    for (const warning of arr(selfAudit.warnings)) {
      const key = String(warning?.key || "").trim();
      if (!key || String(warning?.level || "").toUpperCase() !== "WARN") continue;
      push(
        "self-audit-warning", 76,
        `self-audit WARN [${key}]: ${String(warning.detail || "").slice(0, 220)}`,
        `inspect the structured self-audit finding [${key}], repair its producer or coverage ledger, then rerun python3 scripts/self_audit.py --strict`,
        `data/self_audit_summary.json finding [${key}] becomes OK with a focused producer or coverage regression`,
        `WARN finding [${key}] disappears from data/self_audit_summary.json`,
        { id: `self-audit-warning:${key}` },
      );
    }
  }
  const labHealth = m.lab_health || {};
  const topLogSigs = classifiableLogSignatures(m.log_telemetry?.signatures || {});
  const topFeedbackError = Array.isArray(feedback.recurring_errors?.signatures) ? feedback.recurring_errors.signatures[0] : null;
  const invalidCommandGroups = recentInvalidCommandRepairGroups(m.recent_moved_items);
  const groups = arr(mc.groups);
	const benchGroups = arr(mb.groups);
  const unresolvedFalseNegativeGroups = groups.filter((row) => Number(row.unresolved_false_negatives ?? row.false_negatives ?? 0) > 0 && row.trust === "review-required");
  const guardedFalseNegativeGroups = groups.filter((row) => Boolean(row.false_negative_guarded));
  const queueRows = arr(m.yield_queue);
  const resource = m.resource_posture || {};
  const trendDeltas = m.pipeline_trend?.deltas || {};
	const fuzz = m.fuzz_steering || m.fuzzing || {};
	const queueKindAdmissible = (kind) => {
		const k = String(kind || "").trim();
		return k && !QUEUE_KIND_MODEL_EVAL_SKIP_KINDS.has(k) && !QUEUE_STARVATION_ADMIN_KINDS.has(k);
	};
	const admissibleQueueKindRows = queueRows.filter((row) => queueKindAdmissible(row?.kind) && queueKindModelEvalRowAdmissible(row));
	const topQueueKinds = (() => {
		const out = [];
		const seenKinds = new Set();
		const add = (kind) => {
			const k = String(kind || "").trim();
			if (!queueKindAdmissible(k) || seenKinds.has(k)) return;
			seenKinds.add(k);
			out.push(k);
		};
		[...admissibleQueueKindRows]
			.sort((a, b) => Number(b?.priority || 0) - Number(a?.priority || 0))
			.slice(0, 16)
			.forEach((row) => add(row.kind));
		for (const kind of Object.keys(entriesTop(queueKinds, 8))) {
			if (queueRows.length > 0 && !admissibleQueueKindRows.some((row) => String(row?.kind || "") === String(kind))) continue;
			add(kind);
		}
		return out.slice(0, 8);
	})();
	const queueKindLabel = topQueueKinds.join(",") || "current queue";
	function recentCapabilityOpportunityService(id, priority) {
		if (Number(queueService.cycles_observed || 0) <= 0) return null;
		const want = opportunityIdPart(id, 220);
		for (const [target, service] of Object.entries(queueService.by_target || {})) {
			const targetId = opportunityIdPart(String(target || "").replace(/^capability-opportunity:/, ""), 220);
			if (targetId !== want) continue;
			const cyclesSince = Number(service?.cycles_since || 0);
			if (!Number.isFinite(cyclesSince) || cyclesSince > serviceCooldownCycles) return null;
			const latest = String(service?.latest || "");
			if (/\bMEMORY-ONLY-CHANGE-REJECTED\b/i.test(latest)) return null;
			const implemented = /\b(?:AUTO-COMMIT-OK|POST-CHANGE-VALIDATED|AUTO-REPAIR|durable artifact|artifact=|artifact:|model_task_outcomes\.jsonl|queue-kind eval auto-measure|package status auto-triage|package upgrade-review auto-finalize|package legacy layout migration|package zip-only auto-repair)\b/i.test(latest);
			const noChangeResolved = /\bNO-CHANGE:/i.test(latest)
				&& /\b(?:guarded|already implemented|already covered|functioning correctly|no new source change needed|no source change needed)\b/i.test(latest)
				&& /\b(?:oracle|artifact|test|verified|guard|source|metric)\b/i.test(latest);
			const exactExternalBlocker = /\b(?:EXTERNAL-BLOCKER|HARDWARE-BLOCKER|SETUP-BLOCKER|remains externally blocked)\b/i.test(latest)
				&& /\b(?:no [A-Za-z0-9_.-]+|missing|required|requires|blocked by|evidence|next(?: action)?=)\b/i.test(latest);
			const serviceRecorded = implemented || noChangeResolved || exactExternalBlocker;
			if (!serviceRecorded) return null;
			if (capabilityCooldownContradictsCurrentState(latest)) return null;
			const resolved = /\b(?:NO-CHANGE|resolved|functioning correctly|guarded)\b/i.test(latest);
			if (Number(priority || 0) >= 90 && !resolved) return null;
			return {
				suppressed_reason: `recent overseer service ${cyclesSince}/${serviceCooldownCycles} cycles ago`,
				suppressed_cycles_since: cyclesSince,
				suppressed_latest: latest.slice(0, 220),
			};
		}
		return null;
	}
	function capabilityCooldownContradictsCurrentState(latest = "") {
		const low = String(latest || "").toLowerCase();
		if (!/packagekit|pkcoreshove|com\.apple\.installd/.test(low)) return false;
		if (!/pending (?:a )?real [`']?commpage-user[`']? target flag capture|needs? (?:a )?real [`']?commpage-user[`']? target flag capture/.test(low)) return false;
		return queueRows.some((row) => {
			const hay = [
				row.target,
				row.package_dir,
				row.status,
				row.status_note,
				row.required_artifact,
				row.next,
			].filter(Boolean).join(" ").toLowerCase();
			return /packagekit|pkcoreshove|com\.apple\.installd/.test(hay) &&
				/target_flag_audit=captured-commpage-user-codeexec|target_flag=commpage-user:codeexec\s+captured|captured-commpage-user/.test(hay);
		});
	}
	function recentRecurringFeedbackService(id, priority) {
		const cooldown = recentCapabilityOpportunityService(id, priority);
		if (!cooldown) return null;
		const target = String(id || "");
		const latest = String(cooldown.suppressed_latest || "");
		const sharedLane =
			/companion-device-unavailable|sip-on-gui-producer-unavailable/i.test(target);
		const durableBlocker =
			/\bexternally blocked\b|\bphysical[- ]only\b|\bno (?:CoreDevice|paired|owned|active|faithful|companion|device|session)\b|\bpayload_sent=0\b|\bno faithful substitute\b/i.test(latest);
		if (sharedLane && durableBlocker) {
			return {
				...cooldown,
				suppressed_reason: `recent shared-lane blocker service ${cooldown.suppressed_cycles_since}/${serviceCooldownCycles} cycles ago`,
			};
		}
		if (/^recurring-feedback-error:resource-absence:/i.test(target) && recurringFeedbackDurableResourceBlocker(latest)) {
			return {
				...cooldown,
				suppressed_reason: `recent resource-absence blocker service ${cooldown.suppressed_cycles_since}/${serviceCooldownCycles} cycles ago`,
			};
		}
		return null;
	}
	function recentConcreteResourceService() {
		return recentCapabilityOpportunityService("heavy-job-coexistence-profile", 82)
			|| recentCapabilityOpportunityService("mlx-pressure-batch-sizing", 80)
			|| recentCapabilityOpportunityService("resource-posture-policy-audit", 71);
	}
	function currentDoctorHealthClean() {
		if (feedback.issues_clean !== true) return false;
		const debt = Number(feedback.unpaired_actions || 0)
			+ Number(feedback.unpaired_observations || 0)
			+ Number(feedback.missing_memory_write || 0)
			+ Number(feedback.abandoned_actions || 0);
		return debt === 0 && m.appleworm_mem?.ok === true;
	}
	const normalizedIdentity = (v) => String(v || "").trim().toLowerCase();
	const modelGroupIdentityParts = (g) => {
		const task = normalizedIdentity(g.task);
		const parts = [
			task,
			normalizedIdentity(g.combo),
			...String(g.combo || "").split("+").map(normalizedIdentity),
		];
		if (task.includes(":")) parts.push(task.split(":").pop());
		return new Set(parts.filter(Boolean));
	};
  const measuredQueueKind = (kind) => groups.some((g) => modelGroupIdentityParts(g).has(normalizedIdentity(kind)));
	const queueSampleForKind = (kind) => admissibleQueueKindRows.find((row) => String(row?.kind || "") === String(kind))
		|| queueRows.find((row) => String(row?.kind || "") === String(kind))
		|| {};
  const stalledTartGates = arr(m.capability_gates?.rows).filter((row) =>
    ["sip-on-tart", "verify-vm-tart"].includes(String(row?.key || "")) &&
    (String(row?.latest_state || "").toLowerCase() !== "healthy" || row?.fresh !== true)
  );

  const staleManagedBases = arr(labHealth.stale_managed_bases);
  if (labHealth.refresh_needed || staleManagedBases.length > 0 || (labHealth.refresh_blocked && stalledTartGates.length > 0)) {
    const host = `${labHealth.host?.version || "unknown"}/${labHealth.host?.build || "unknown"}`;
    const drift = [
      ...arr(labHealth.configured_bases)
        .filter((b) => arr(b.reasons).length > 0)
        .map((b) => `${b.name || b.role}:${arr(b.reasons).join(",")}`),
      ...staleManagedBases.map((n) => `${n}:unselected-stale-managed-base`),
    ].join("; ");
    const runtimeGate = stalledTartGates
      .map((row) => `${row.key}:${row.latest_state || "unknown"}/${row.fresh === true ? "fresh" : "stale"}`)
      .join(",");
    const ipsw = labHealth.exact_ipsw_present ? `exact IPSW staged at ${labHealth.exact_ipsw_path}` : "exact host IPSW not staged";
    const blocker = labHealth.refresh_blocker || {};
    const blocked = Boolean(labHealth.refresh_blocked && blocker.class);
    const refreshAction = blocked
      ? tartRefreshBlockerAction(blocker)
      : "run bounded Tart lab refresh: stage exact host IPSW if missing, create refreshed protected SIP-on/SIP-off bases, update lab-resources metadata, run verify-vm once per SIP mode";
    const refreshOracle = blocked
      ? "work/tart-base-refresh.blocker.json cleared by a successful refresh; tart list shows host-build SIP-on/SIP-off bases; appleworm-mem doctor no longer emits Tart VM health drift"
      : "appleworm-mem doctor Tart VM health plus tart list plus sw_vers plus verify-vm SIP-on/SIP-off smoke outputs";
    push(
      "tart-base-refresh",
      93,
      `configured Tart verification unhealthy for host ${host}: ${drift || "inventory metadata exact"}${runtimeGate ? `; runtime_gate=${runtimeGate}` : ""}; ${ipsw}${blocked ? `; refresh_blocker=${blocker.class}: ${blocker.reason || ""}` : ""}`,
      refreshAction,
      refreshOracle,
      "lab_health.refresh_needed=false and doctor no longer emits Tart VM health drift",
      ["tart-base-refresh", labHealth.host?.build || "", labHealth.exact_ipsw_present ? "ipsw-present" : "ipsw-missing"],
    );
  }

  for (const group of invalidCommandGroups.slice(0, 2)) {
		const hint = group.hint || invalidCommandRepairHint(group.summary);
		push(
      "harness-invalid-command-repair",
      Math.min(92, 84 + Math.min(6, Number(group.count || 0))),
      `${group.count} invalid-command moved item(s) in ${group.group_key}; latest=${group.summary || "no summary"}`,
			`${hint.experiment} for ${group.group_key}`,
			hint.oracle,
      "recent invalid-command count for the group drops to zero or converts into a concrete non-tool blocker",
      { group: group.group_key, sample: group.sample_key },
    );
  }

  if (Number(mc.rows || 0) === 0 && admissibleQueueKindRows.length === 0) {
    push(
      "model-eval-seed",
      95,
      "no measured model/task combinations exist",
      "run a small oracle-backed leadgen/backtest or summarization eval and append model_task_outcomes.jsonl",
      "known-finding backtest, blind judge, or deterministic excerpt diff",
      "model_capability.rows increases; review_required/candidate buckets become nonzero",
    );
  }
  if (Number(mb.review_required || 0) > 0) {
    const topBench = benchGroups.find((g) => Number(g.false_negatives || 0) > 0 || Number(g.overclaims || 0) > 0 || Number(g.provider_no_work || 0) > 0 || Number(g.killed || 0) > 0) || benchGroups[0] || {};
    push(
      "model-benchmark-review",
      Math.max(96, 88 + Math.min(8, Number(mb.review_required || 0))),
      `model benchmark has ${mb.review_required} review-required combo(s); top=${topBench.combo || topBench.model || "unknown"} fn=${topBench.false_negatives || 0} overclaims=${topBench.overclaims || 0} provider_no_work=${topBench.provider_no_work || 0}`,
      "freeze authoritative steering by the affected combo, replay at least three oracle-backed cases, and append corrected model_outcome/model_task_outcomes rows",
      "model_benchmark review_required decreases or exact combo stays barred with replay artifact",
      "model_benchmark.review_required returns to zero or affected combo has guarded replay rows",
      ["model-benchmark", topBench.backend || "", topBench.model || "", topBench.task_class || "", topBench.combo || ""],
    );
  }
  if (Number(mb.repeated_tool_call_rate || 0) >= 0.2 && Number(mb.rows || 0) >= 3) {
    push(
      "model-tool-repeat-waste",
      82,
      `model benchmark repeated-tool-call rate ${(Number(mb.repeated_tool_call_rate || 0) * 100).toFixed(1)}% over ${mb.rows} row(s)`,
      "tighten tool-use prompt/contracts or add duplicate-call guard, then rerun the same bench cases",
      "model_outcome rows show repeated_tool_calls/total_tool_calls drops below 20%",
      "duplicate tool-call rate falls without reducing pass@3 or Gate-0 artifact rate",
      ["model-benchmark", "tool-repeat"],
    );
  }
  if (Number(mb.rows || 0) > 0 && Number(mb.pass_at_3_avg || 0) < 0.34) {
    push(
      "model-pass3-low-recall",
      90,
      `model benchmark average pass@3=${mb.pass_at_3_avg} over ${mb.rows} row(s)`,
      "compare prompt/tool contract and reviewer split on the failed bench cases before routing this combo to new leads",
      "three-run replay artifact with pass@3, precision_after_checker, and failure class per case",
      "pass@3 rises or combo is demoted to advisory-only for that task class",
      ["model-benchmark", "pass-at-3"],
    );
  }
  if (Number(mc.candidate || 0) > 0) {
    push(
      "candidate-combo-promotion",
      72,
      `${mc.candidate} model/task combo(s) have enough oracle-backed passes to become candidate helpers`,
      "wire candidate combos only into advisory/draft lanes with deterministic reviewer checks, then record follow-up rows",
      "paired model_task_outcomes rows plus unchanged Gate-0 verifier behavior",
      "candidate usage increases without review_required or false-negative rows increasing",
    );
  }
  if (unresolvedFalseNegativeGroups.length > 0) {
    push(
      "false-negative-audit",
      100,
      `${unresolvedFalseNegativeGroups.length} model/task combo(s) have unresolved false-negative evidence`,
      "route those task classes through stronger reviewer or deterministic oracle before steering",
      "model_task_outcomes false_negative rows plus frontier/deterministic replay",
      "review_required stops increasing for the same combo",
    );
  }
  if (guardedFalseNegativeGroups.length > 0 && unresolvedFalseNegativeGroups.length === 0) {
    push(
      "guarded-false-negative-followup",
      61,
      `${guardedFalseNegativeGroups.length} historical false-negative combo(s) are replay-guarded`,
      "keep combo barred from authoritative negative steering unless a fresh miss appears",
      "model_task_outcomes guarded replay row newer than latest false_negative row",
      "guarded_false_negative remains stable and review_required stays zero",
    );
  }
  if (Number(mc.useful_unverified || 0) > 0) {
    push(
      "unverified-usefulness-oracle",
      78,
      `${mc.useful_unverified} useful model/task combo(s) lack oracle backing`,
      "rank useful-unverified combos by attempts and draft utility; for drafting/routing tasks use known-finding replay or deterministic excerpt diff, for verifier tasks use frontier reviewer spot-check, then append model_task_outcomes row",
      "same input replayed through the chosen oracle with reproducible artifact path",
      "useful_unverified decreases while candidate or guarded bucket explains outcome",
    );
  }
  if (m.mlx && Number(m.mlx.attempts_1h || 0) > 0 && Number(m.mlx.useful_notes_1h || 0) === 0) {
    push(
      "mlx-context-shaping",
      75,
      "MLX advisory attempts produced no useful notes",
      "change bounded excerpt selection or profile, then measure notes with external reviewer",
      "deterministic excerpt coverage plus human/frontier spot check",
      "mlx useful_notes_1h/attempts_1h improves without increasing review_required",
    );
  }
  if (m.mlx && Number(m.mlx.errors_1h || 0) > Number(m.mlx.useful_notes_1h || 0)) {
    push(
      "mlx-reliability-gate",
      74,
      `MLX errors exceed useful notes (${m.mlx.errors_1h}/${m.mlx.useful_notes_1h})`,
      "treat MLX as disabled for new advisory tasks until server/profile/RAM failure signature is fixed",
      "mlx-server status-detail plus ondemand log signature regression",
      "errors_1h drops below useful_notes_1h and resource posture no longer caps unexpectedly",
    );
  }
  if (Number(fuzz.missing_llm_disasm || 0) > 0) {
    push(
      "fuzz-llm-disasm-contract",
      91,
      `${fuzz.missing_llm_disasm} managed fuzz campaign(s) lack LLM/disassembly steering contract`,
      "restage campaign specs with deterministic disassembly sources, heavy planning/refresh profile, light monitoring profile, and mutation hypotheses",
      "validate-campaigns plus launcher refusal for missing LLM_DISASM_STEERING.md",
      "missing_llm_disasm reaches zero while active campaigns still run through AFL++/Frida",
    );
  }
  if (Number(fuzz.unchallenged_decisions || 0) > 0 || Number(fuzz.light_dead_verdicts || 0) > 0) {
    push(
      "fuzz-decision-challenge",
      96,
      `${Number(fuzz.unchallenged_decisions || 0)} unchallenged fuzz decision(s), ${Number(fuzz.light_dead_verdicts || 0)} light-model dead verdict(s)`,
      "route stop/rotate/dead decisions through heavy reviewer with disassembly/runtime evidence before accepting strategy changes",
      "campaign decision ledger includes challenged_decisions, evidence_required, rejection_rules, and escalation_actions",
      "unchallenged_decisions and light_dead_verdicts drop to zero without suppressing crash/hang routing",
    );
  }
  if (Number(fuzz.stale_active_campaigns || 0) > 0 && (resource.mode === "fuzzing" || Number(resource.counts?.fuzzing || 0) > 0)) {
    push(
      "fuzz-stagnation-rotation",
      84,
      `${fuzz.stale_active_campaigns} active fuzz campaign(s) stale while fuzzing resources are in use`,
      "ask heavy reviewer for alternate target leaf/seed grammar or yield intensive lease preserving corpus/history",
      "AFL++/Frida fuzzer_stats plus disassembly-backed refresh note",
      "stale_active_campaigns decreases and queue starvation does not increase",
    );
  }
  if (/claude:capped/i.test(hunterProviders)) {
    const codexOk = /codex:ok/i.test(hunterProviders);
    push(
      "cloud-cap-mode-shaping",
      codexOk ? 64 : 88,
      codexOk ? "Claude is capped but Codex is healthy; keep single-provider degradation advisory below Gate-0 conversion" : "Claude is capped; authoritative cloud capacity is constrained",
      "switch scheduled work toward deterministic diffs, packaging lint, research-intel extraction, and oracle-backed MLX evals instead of risky judgment tasks",
      "provider heartbeat plus no new hard-wall/package decisions from local-only outputs",
      "useful non-cloud pipeline metrics move while review_required stays flat",
    );
  }
  if (/codex:(?:auth-dead|capped)/i.test(hunterProviders)) {
    push(
      "codex-backend-recovery",
      92,
      `Codex backend degraded in provider string: ${hunterProviders}`,
      "repair auth/model route or pause fallback launches before leads are leased and burned",
      "startup probe plus codex-model route check",
      "provider string returns codex:ok and dual-outage pauses disappear",
    );
  }
  for (const [kind, service] of Object.entries(queueService.by_kind || {})) {
    const since = Number(service?.cycles_since || 0);
    if (since >= Number(queueService.starvation_cycles || 6)) {
      push(
        `queue-${kind}-service`,
        Math.min(89, 55 + since),
        `${kind} queue lane has not been serviced for ${since} observed cycles`,
        "add scheduler/yield routing experiment so this lane gets one bounded oracle-backed cycle",
        "hunt.log YIELD line or yield-plan next lease evidence",
        `${kind} cycles_since decreases in pipeline_history without starving higher-EV lanes`,
      );
    }
  }
  if (Number(macos.cached_pairs || 0) < Number(macos.expected_pairs || 0)) {
    push(
      "variant-diff-throughput",
      85,
      `macOS cached pairs ${macos.cached_pairs || 0}/${macos.expected_pairs || 0}`,
      "improve staging/diff scheduling under resource posture rather than in-cycle downloads",
      "diff cache files and appleworm-mem diff output",
      "cached_pairs and ready_pairs trend upward in pipeline_history",
    );
  }
  const actionableTargetCount = Number(macos.actionable_target_count ?? macos.target_count ?? 0);
  const actionableUsableInputs = Number(macos.actionable_usable_inputs ?? macos.usable_inputs ?? 0);
  const actionableKernelInputs = Number(macos.actionable_kernel_inputs ?? macos.kernel_inputs ?? 0);
  if (actionableUsableInputs < actionableTargetCount) {
    push(
      "variant-input-staging",
      84,
      `macOS inputs staged ${actionableUsableInputs}/${actionableTargetCount}`,
      "run or repair out-of-cycle IPSW/dyld staging under resource guard, not inside hunt cycle",
      "macos_variant_targets manifest plus staged cache file existence",
      "usable_inputs and ready_pairs increase in pipeline_history",
    );
  }
  if (actionableKernelInputs < actionableTargetCount) {
    push(
      "kernel-input-staging",
      86,
      `kernelcache inputs staged ${actionableKernelInputs}/${actionableTargetCount}`,
      "stage kernelcache inputs for same macOS target set and verify arm64/arm64e architecture",
      "file -bL kernelcache.release* plus kernel-func-diff smoke",
      "kernel_inputs and kernel_ready_pairs increase; arch-invalid stays zero",
    );
  }
  if (Number(macos.kernel_invalid_inputs || 0) > 0) {
    push(
      "kernel-arch-sanity",
      87,
      `${macos.kernel_invalid_inputs} kernel input(s) are present but arch-invalid`,
      "fix stager source selection so x86_64 or non-kernel placeholders cannot satisfy readiness",
      "file -bL validation and pipeline kernel-arch regression",
      "kernel_invalid_inputs drops to zero",
    );
  }
  if (Number(evidence.missing_count || 0) > 0) {
    push(
      "variant-evidence-path-repair",
      82,
      `${evidence.missing_count} variant evidence reference(s) are missing`,
      "repair evidence path persistence or downgrade rows whose artifacts are gone",
      "existing evidence files or explicit deferred/missing observation rows",
      "evidence_missing drops and package/yield rows stop pointing at absent files",
    );
  }
  const packageBlockerRows = Array.isArray(submissions.package_blockers) ? submissions.package_blockers : [];
  const packageReviewRank = (row = {}) => {
    const hay = [
      row.status_note || "",
      row.required_artifact || "",
      ...(Array.isArray(row.blockers) ? row.blockers : []),
    ].join("\n").toLowerCase();
    if (/analyst risk=\d+\s+verdict=hold-upgrade|target_flag_audit=captured-commpage-user-codeexec/.test(hay)) return 0;
    const status = String(row.status || "unset").trim().toLowerCase().replace(/[_\s]+/g, "-") || "unset";
    const rank = { unset: 1, draft: 1, "triage-ready": 2, "gated-review": 2, "not-ready": 3, "submit-ready": 5 };
    return rank[status] ?? 4;
  };
  const packageReviewRows = packageBlockerRows
    .filter((r) => r?.blocker_reason === "upgrade-review")
    .sort((a, b) => packageReviewRank(a) - packageReviewRank(b) || Number(b?.priority || 0) - Number(a?.priority || 0));
  for (const row of packageReviewRows.slice(0, 3)) {
    const target = String(row.target || row.package_dir || row.lead_key || "").trim();
    const status = String(row.status || "unset").trim() || "unset";
    push(
      "package-upgrade-review-finalizer",
      82,
      `${target || "package"} needs structured ${status} -> submit-ready/hold/not-ready decision`,
      "run package-lint plus red-team/maximality review using structured status/blockers, then set PACKAGE_STATUS to submit-ready, hold, or not-ready with exact blocker",
      "package-lint JSON clean, status note updated, and no Target Flag/SIP/default-runtime blocker hidden by wording",
      "upgrade-review package blocker count decreases or target package exits upgrade-review with explicit blocker",
      ["package-upgrade-review", target || status],
    );
  }
  if (packageBlockerRows.length > 0) {
    push(
      "package-hygiene-burn-down",
      83,
      `${packageBlockerRows.length} submission package repair/upgrade row(s) exist`,
      "use structured status/blockers to build or fix one missing package artifact/completeness path",
      "package-lint JSON before/after plus red-team checklist",
      "package_blockers decreases without moving HOLD/NEG packages to submit-ready",
    );
  }
  if (Number(submissions.quarantine || 0) > Number(submissions.dirs || 0)) {
    const quarantineCauses = submissions.quarantine_causes || {};
    const missingMeta = Number(quarantineCauses.missing_meta || 0);
    const invalidMeta = Number(quarantineCauses.invalid_meta || 0);
    const topCause = topStructuredQuarantineCause(submissions);
    if (missingMeta > 0 || invalidMeta > 0) {
      push(
        "quarantine-reason-schema-backfill",
        86,
        `${missingMeta + invalidMeta} quarantine package(s) lack valid structured cause metadata; quarantine count ${submissions.quarantine} exceeds live submissions ${submissions.dirs}`,
        "update every quarantine writer/backfill current quarantine rows with QUARANTINE_META.json cause enum, trigger_rule, package, and evidence refs; do not route new filters from free-text reason prose",
        "QUARANTINE_META.json schema sample plus pipeline metrics quarantine_causes missing_meta/invalid_meta regression",
        "quarantine_causes.missing_meta and invalid_meta drop to zero, then top structured cause drives a cause-specific cheap-filter row",
        ["quarantine-reason-schema", missingMeta ? "missing" : "", invalidMeta ? "invalid" : ""],
      );
		} else if (topCause) {
			const causeKey = topCause.cause_rule || topCause.cause;
			const plan = quarantineCauseFilterPlan(causeKey);
			const why = `${topCause.count} structured quarantine package(s) share ${topCause.cause_rule ? `cause_rule=${topCause.cause_rule}` : `cause=${topCause.cause}`}${topCause.samples.length ? ` samples=${topCause.samples.join(",")}` : ""}`;
			const identity = ["quarantine-cause-filter", causeKey];
			const serviced = servicedStructuredQuarantineCause(topCause, m);
			if (serviced) {
				suppress(
					"quarantine-cause-filter",
					84,
					why,
					plan.experiment,
					plan.oracle,
					plan.metric,
					identity,
					serviced,
				);
			} else {
				push(
					"quarantine-cause-filter",
					84,
					why,
					plan.experiment,
					plan.oracle,
					plan.metric,
					identity,
				);
			}
		} else {
			push(
        "quarantine-pattern-audit",
        62,
        `quarantine count ${submissions.quarantine} exceeds live submissions ${submissions.dirs}`,
        "extract recurring quarantine causes into package-generation cheap filters",
        "quarantine reason files plus package-lint regression",
        "new quarantine rate drops while valid HOLD packages remain visible",
      );
    }
  }
  if (Number(conversion.window || 0) >= 20 && Number(conversion.positive_rate || 0) < 0.05) {
    push(
      "low-conversion-strategy",
      81,
      `positive conversion rate ${(Number(conversion.positive_rate || 0) * 100).toFixed(1)}%/${conversion.window}`,
      "compare current class/method mix to last positive artifacts and alter one routing prior",
      "outcomes window plus appleworm-mem observe class/method metadata",
      "positive_rate or artifact_rate increases over next comparable window",
    );
  }
  // Gate on upgradeable_artifacts (typed crash_verdict), not the raw evidence-path count.
  // The raw count includes DoS-class and rotated-away crash rows the conversion lane cannot
  // steer, which is what kept re-leasing crashwatch-mdworker-shared three times in an hour.
  const upgradeableArtifacts = Number(conversion.upgradeable_artifacts ?? conversion.artifacts ?? 0);
  if (upgradeableArtifacts > 0 && Number(conversion.converted || 0) === 0) {
    push(
      "artifact-to-impact-upgrade",
      79,
      `${upgradeableArtifacts} upgradeable artifact(s) in window but zero converted outcomes`,
      "select the highest-potential held artifact by reward signal, run yield-plan stage, arm observer before trigger, and drive it to Target Flag/PC/PAC/distinct-victim; record hard-wall fields on failure",
      "failed/successful conversion artifact with hard-wall fields if it fails",
      "converted count increases or hard-wall observations become complete",
    );
  }
  if (Number(feedback.unpaired_actions || 0) || Number(feedback.unpaired_observations || 0) || Number(feedback.missing_memory_write || 0)) {
    push(
      "feedback-ledger-hygiene",
      91,
      `feedback debt actions=${feedback.unpaired_actions || 0} observations=${feedback.unpaired_observations || 0} missing_memory_write=${feedback.missing_memory_write || 0}`,
      "pair or close stale feedback rows so intervention effects are attributable",
      "appleworm-mem feedback summary before/after",
      "unpaired/missing counts return to zero",
    );
  }
  if (Number(feedback.abandoned_actions || 0) > 0) {
    push(
      "abandoned-action-audit",
      67,
      `${feedback.abandoned_actions} feedback action(s) abandoned`,
      "inspect abandoned action classes and either complete observation or mark retry-later/transient-infra",
      "feedback.jsonl action/observation pair or explicit retry-later row",
      "abandoned_actions stops growing for same failure class",
    );
  }
	if (topFeedbackError && Number(topFeedbackError.count || 0) >= 3) {
		const plan = recurringFeedbackErrorPlan(topFeedbackError);
		const kind = "recurring-feedback-error";
		const priority = recurringFeedbackErrorPriority(topFeedbackError);
		const why = `top feedback error repeats ${topFeedbackError.count}x across ${topFeedbackError.lead_count || 0} lead(s): ${String(topFeedbackError.signature || "").slice(0, 90)}`;
		const routed = recurringFeedbackRoutedByYieldQueue(topFeedbackError, queueRows);
		const tartBlocked = tartRefreshBlocksFeedback(m, topFeedbackError);
		const workspaceCooldown = topFeedbackError.workspace_cooldown;
		if (routed) {
			suppressed.push({
				kind,
				id: opportunityIdentityId(kind, plan.identity),
				priority,
        why,
        experiment: plan.experiment,
        oracle: plan.oracle,
        metric: plan.metric,
				...routed,
			});
		} else if (tartBlocked) {
			suppressed.push({
				kind,
				id: opportunityIdentityId(kind, plan.identity),
				priority,
				why,
				experiment: plan.experiment,
				oracle: plan.oracle,
				metric: plan.metric,
				...tartBlocked,
			});
		} else if (workspaceCooldown) {
			suppressed.push({
				kind,
				id: opportunityIdentityId(kind, plan.identity),
				priority,
				why,
				experiment: plan.experiment,
				oracle: plan.oracle,
				metric: plan.metric,
				...workspaceCooldown,
			});
		} else {
			push(
				kind,
				priority,
        why,
        plan.experiment,
        plan.oracle,
        plan.metric,
        plan.identity,
      );
    }
  }
  if (Number(logs.errors || 0) > 10 || Number(logs.stalls || 0) > 5) {
    push(
      "recurring-log-signature",
      80,
      `recent logs show errors=${logs.errors || 0} stalls=${logs.stalls || 0}`,
      "cluster top signatures and build a cheap classifier/action for the dominant non-target issue",
      "reproduced log signature plus regression command",
      "log error/stall counts drop in pipeline_history",
    );
  }
  const timingWarnings = arr(timeHealth.threshold_warnings);
  const killedCycles = Number(timeHealth.killed_cycles_window || 0);
  const earlyKills = Number(timeHealth.early_kills_window || 0);
  const stallDeferrals = Number(timeHealth.stall_deferrals_window || 0);
  const stallKills = Number(timeHealth.stall_kills_window || 0);
  if (killedCycles > 0 || timingWarnings.length > 0) {
    push(
      "hunter-timeout-stall-policy-audit",
      earlyKills > 0 ? 91 : stallDeferrals > 0 || stallKills >= 2 ? 86 : 78,
      `hunter timing kills=${killedCycles} timeout=${timeHealth.timeout_kills_window || 0} stall=${stallKills} early=${earlyKills} deferrals=${stallDeferrals} warnings=${timingWarnings.join(",") || "none"}`,
      "inspect exact killed-cycle progress/artifacts before changing timeout or stall thresholds; classify too-soon kill versus true no-progress",
      "hunt.log killed/stall lines plus recent_kills/recent_stalls typed fields and before/after pipeline_history",
      "early_kills/stall_deferrals/high-kill warnings drop without prioritizing leads-per-hour over conversion quality",
      ["hunter-time-health", killedCycles, earlyKills, stallDeferrals, stallKills, ...timingWarnings],
    );
  }
  if (Object.keys(topLogSigs).length > 0) {
    const [sig, n] = Object.entries(topLogSigs)[0];
    const classification = classifyLogSignature(sig);
    const cls = classification || { failure_class: "unknown", failure_subtype: "unknown", description: "unclassified" };
    let remediation = "record feedback issue with failure_class/failure_subtype";
    if (cls.failure_class === "transient-infra") {
      remediation = `route to feedback-failure-class-remediation:${cls.failure_class}:${cls.failure_subtype} and run the subtype-specific verify/remediation command`;
    } else if (cls.failure_class === "invalid-command") {
      remediation = "route to harness-invalid-command-repair for the affected lead";
    }
    push(
      "top-log-signature-classifier",
      76,
      `top log signature appears ${n} time(s): ${String(sig).slice(0, 90)}`,
      `classified failure_class=${cls.failure_class} failure_subtype=${cls.failure_subtype} (${cls.description}); ${remediation}; only suppress if signature is pure infra noise`,
      "top-recurring-errors reproduction and negative test preserving real crash/error signals",
      "top signature count drops without hiding target artifacts",
      ["top-log-signature", sig, cls.failure_class, cls.failure_subtype],
    );
  }
  if (Number(logs.caps || 0) > 0) {
    push(
      "provider-cap-budgeting",
      68,
      `${logs.caps} usage-cap/provider-cap log line(s) in sampled logs`,
      "shift capped windows toward deterministic/offline work and record which lanes still progress",
      "provider heartbeat plus pipeline_history movement in non-cloud lanes",
      "caps do not correlate with queue starvation or lead burn",
    );
  }
  if (Number(ri.sources || 0) > 0 && Number(ri.extracted_cues || 0) === 0) {
    push(
      "research-intel-extraction",
      65,
      "research sources exist but no extracted cues are recorded",
      "run/repair research-intel extraction with human-approved ledger rows",
      "research-intel verify plus proof-note template",
      "extracted_cues increases; no source treated as proof",
    );
  }
  if (Number(ri.sources || 0) > 0 && Number(ri.human_approved_ledger || 0) < Number(ri.ledger_entries || 0)) {
    push(
      "research-ledger-approval",
      60,
      `research ledger approval ${ri.human_approved_ledger || 0}/${ri.ledger_entries || 0}`,
      "review unapproved source-derived cues and either approve, downgrade, or delete stale inspiration",
      "research-intel verify plus source/cue ledger diff",
      "human_approved_ledger approaches ledger_entries without adding proof claims",
    );
  }
  const researchTagCounts = ri.tag_counts || ri.top_tags || {};
  if (Number(ri.sources || 0) > 0 && !researchTagCounts["target-flag"]) {
    push(
      "target-flag-source-gap",
      58,
      "research-intel tag inventory does not include target-flag",
      "add or refresh official bounty/Target-Flag source cues for conversion shaping",
      "research source manifest plus proof-note template",
      "tag_counts includes target-flag and conversion prompts cite source as shaping only",
    );
  }
  const tokenTotal = Number(token.total_tokens || 0);
  const tokenWorkflowEntries = Object.entries(token.top_workflows || {})
    .map(([workflow, tokens]) => [workflow, Number(tokens || 0)])
    .filter(([workflow, tokens]) => workflow && tokens > 0)
    .sort((a, b) => b[1] - a[1]);
  const topTokenWorkflow = tokenWorkflowEntries[0];
  const topTokenShare = tokenTotal > 0 && topTokenWorkflow ? topTokenWorkflow[1] / tokenTotal : 0;
  if (topTokenWorkflow && topTokenShare >= 0.45) {
    push(
      "token-workflow-concentration",
      64,
      `tracked tokens concentrated in ${topTokenWorkflow[0]} (${Math.round(topTokenShare * 100)}%)`,
      "audit the named prompt lane, suppress non-actionable queue rows before prompt assembly, and reduce cadence only when an executable high-EV row remains serviced",
      "tokens report plus prompt high-water digest plus queue row before/after counts",
      "top workflow share drops below 45% or paired observation proves that lane is producing Gate-0 artifacts",
    );
  }
  const totalRtkSavings = Number(token.total_rtk_savings || 0);
  const rtkUsedTokens = Number(token.rtk_used_tokens || 0);
  const rtkSavingsRate = Number(token.rtk_savings_rate || 0);
  if (tokenTotal >= 1000000 && totalRtkSavings <= 0 && rtkUsedTokens <= 0) {
    push(
      "token-rtk-savings-zero",
      66,
      `RTK recorded 0 saved token(s) across ${tokenTotal} tracked token(s)`,
      "audit prompt assembly and command wrappers so deterministic CLI/file reads use RTK or equivalent bounded excerpts before model prompts",
      "tokens report plus one before/after prompt-size or RTK-savings measurement for a serviced queue lane",
      "rtk_used_tokens or total_rtk_savings becomes nonzero, or paired observation proves RTK is inapplicable for the dominant prompt lane",
      ["token-efficiency", "rtk-zero", Math.round(rtkSavingsRate * 1000)],
    );
  }
  const effortTokens = token.effort_tokens && typeof token.effort_tokens === "object" ? token.effort_tokens : {};
  const effortTokenTotal = Object.values(effortTokens).reduce((sum, value) => sum + Number(value || 0), 0);
  const lowEffortTokens = Number(effortTokens.low || 0);
  const mediumEffortTokens = Number(effortTokens.medium || 0);
  const maxEffortTokens = Number(effortTokens.max || 0);
  if (effortTokenTotal >= 50000 && lowEffortTokens <= 0 && maxEffortTokens + mediumEffortTokens >= effortTokenTotal * 0.9) {
    push(
      "token-effort-tier-skew",
      65,
      `tracked prompt effort has low=0 token(s), medium=${mediumEffortTokens}, max=${maxEffortTokens}`,
      "route scout/formatting/status and deterministic-reviewer tasks to low effort; reserve max effort for final Gate-0, Target Flag, and package judgement",
      "tokens daily effort distribution plus sampled model route before/after",
      "low-effort token share becomes nonzero without increasing false-negative or package-hard-wall errors",
      ["token-efficiency", "effort-tier-skew"],
    );
  }
  const noProgressTokens24h = Number(tokenEfficiency.action_no_progress_tokens_24h ?? tokenEfficiency.no_progress_tokens_24h ?? 0);
  const tokenEfficiencyRows24h = Number(tokenEfficiency.rows_24h || 0);
  const noProgressRate24h = Number(tokenEfficiency.action_no_progress_rate_24h ?? tokenEfficiency.no_progress_rate_24h ?? 0);
  if (noProgressTokens24h >= 50000 && noProgressRate24h >= 0.25) {
    const worstMode = Array.isArray(tokenEfficiency.by_mode_24h)
      ? tokenEfficiency.by_mode_24h
          .filter((row) => Number(row.action_no_progress_tokens ?? row.no_progress_tokens ?? 0) > 0)
          .sort((a, b) => Number(b.action_no_progress_tokens ?? b.no_progress_tokens ?? 0) - Number(a.action_no_progress_tokens ?? a.no_progress_tokens ?? 0))[0]
      : null;
    const actionNoProgressLeads = Array.isArray(tokenEfficiency.top_action_no_progress_leads_24h)
      ? tokenEfficiency.top_action_no_progress_leads_24h
      : tokenEfficiency.top_no_progress_leads_24h;
    const worstLead = Array.isArray(actionNoProgressLeads) ? actionNoProgressLeads[0] : null;
    push(
      "token-no-progress-cooldown-audit",
      Number(tokenEfficiency.cooled_now || 0) > 0 ? 82 : 89,
      `model cycles spent ${noProgressTokens24h} no-progress token(s) in 24h (${Math.round(noProgressRate24h * 100)}% of ${tokenEfficiencyRows24h} targeted cycles)${worstMode?.mode ? `; mode=${worstMode.mode}` : ""}${worstLead?.lead_key ? `; lead=${String(worstLead.lead_key).slice(0, 90)}` : ""}`,
      "inspect data/learning/model_cycle_progress.jsonl, keep cooled no-progress leads out of immediate retry, and repair the dominant mode/lead prompt or oracle contract before raising cadence",
      "model_cycle_progress row plus paired feedback/outcome/finding row after retry",
      "no_progress_tokens_24h falls or the cooled lead later records had_progress=true with an artifact",
      ["token-efficiency", worstMode?.mode || "", worstLead?.lead_key || ""],
    );
  }
  const providerNoWorkTokens24h = Number(tokenEfficiency.provider_no_work_tokens_24h || 0);
  const tokens24h = Number(tokenEfficiency.tokens_24h || 0);
  const providerNoWorkRate24h = Number(tokenEfficiency.provider_no_work_rate_24h || (tokens24h ? providerNoWorkTokens24h / tokens24h : 0));
  if (providerNoWorkTokens24h >= 25000 && providerNoWorkRate24h >= 0.2) {
    const providerMode = Array.isArray(tokenEfficiency.by_mode_24h)
      ? tokenEfficiency.by_mode_24h
          .filter((row) => Number(row.provider_no_work_tokens || 0) > 0)
          .sort((a, b) => Number(b.provider_no_work_tokens || 0) - Number(a.provider_no_work_tokens || 0))[0]
      : null;
    const providerLead = Array.isArray(tokenEfficiency.top_provider_no_work_leads_24h)
      ? tokenEfficiency.top_provider_no_work_leads_24h[0]
      : null;
    push(
      "token-provider-no-work-audit",
      86,
      `provider-no-work consumed ${providerNoWorkTokens24h} token(s) in 24h (${Math.round(providerNoWorkRate24h * 100)}% of tracked cycle tokens)${providerMode?.mode ? `; mode=${providerMode.mode}` : ""}${providerLead?.lead_key ? `; lead=${String(providerLead.lead_key).slice(0, 90)}` : ""}`,
      "reduce provider-no-work loss before raising cadence: gate capped/unavailable providers, switch to deterministic prechecks, or defer the affected mode until provider headroom returns",
      "model_cycle_progress provider_no_work rows plus provider/headroom log before-after counts",
      "provider_no_work_tokens_24h falls below threshold or affected mode records had_progress=true",
      ["token-efficiency", "provider-no-work", providerMode?.mode || "", providerLead?.lead_key || ""],
    );
  }
  if (Number(hx.outcomes_7d || 0) > 0 && Number(hx.reward_7d?.positive || 0) === 0) {
    push(
      "seven-day-no-positive",
      77,
      `${hx.outcomes_7d} outcomes in 7d but zero positive reward`,
      "pivot one routing prior toward historically paid/accepted or underexplored high-ceiling lanes",
      "appleworm-mem recall/coverage plus next outcomes window",
      "reward_7d.positive becomes nonzero or wall observations meet hard-wall criteria",
    );
  }
  if (Number(hx.effect_recent?.no_help_hurt || 0) > 0) {
    push(
      "intervention-effect-audit",
      70,
      `recent intervention effects contain ${hx.effect_recent.no_help_hurt}/${hx.effect_recent.recent_checked || hx.effect_recent.window || 0} NO-HELP/HURT verdict(s)`,
      "compare recent interventions to targeted outcome windows and suppress/revert repeated no-help pattern",
      "appleworm-mem effect plus scoped intervention baseline",
      "future interventions use scope and avoid repeating same no-help class",
    );
  }
  for (const proposal of arr(hx.memory_source_fix_proposals).slice(0, 5)) {
    const paths = arr(proposal.paths).map((p) => String(p || "").trim()).filter(Boolean);
    const primaryPath = paths[0] || "unknown-source-path";
    push(
      "memory-source-implementation",
      99,
      `memory-only source fix proposal still pending from ${proposal.source || "memory"}: ${String(proposal.detail || "").slice(0, 180)}`,
      `inspect ${paths.join(", ") || "the referenced APPLEWORM source path"}, implement the proposal as a source/control-plane patch, add a targeted regression test, and commit/deploy it; if already landed, record the validating commit/test artifact instead of another note`,
      `source commit touching ${paths.join(", ") || primaryPath} plus targeted regression test output or explicit rejection artifact proving the memory proposal is obsolete`,
      "memory_source_fix_pending drops and future overseer passes do not re-emit the same proposal",
      { id: `memory-source-implementation:${primaryPath}`, fingerprint: proposal.fingerprint || proposal.detail || "" },
    );
  }

  for (const g of unresolvedFalseNegativeGroups.slice(0, 5)) {
    push(
      "combo-false-negative-replay",
      98,
      `${g.combo || g.model || g.backend} has ${g.unresolved_false_negatives || g.false_negatives} unresolved false-negative(s) on task=${g.task || "unknown"}`,
      "replay exact missed inputs through stronger reviewer plus deterministic artifact check before this combo can steer any negative or hard-wall decision",
      "model_task_outcomes replay row with false_negative=false or combo remains review-required",
      "same combo false_negative count stops increasing; review_required trust does not steer decisions",
      ["model-capability", "false-negative", g.backend || "", g.model || "", g.task || "", g.combo || ""],
    );
  }
  for (const g of groups.filter((row) => row.trust === "candidate").slice(0, 4)) {
    push(
      "candidate-combo-routing-probe",
      73,
      `${g.combo || g.model || g.backend} is candidate for task=${g.task || "unknown"} and queue has ${queueKindLabel}`,
      "run one bounded advisory-only routing probe pairing this combo with a top queue lane, then append outcome row with oracle-backed pass/fail",
      "paired yield lease result plus model_task_outcomes row and unchanged Gate-0 verifier",
      "candidate helper increases useful movement for that lane without new false-negative or package/hard-wall steering",
      ["model-capability", "candidate", g.backend || "", g.model || "", g.task || "", g.combo || ""],
    );
  }
  for (const g of groups.filter((row) => row.trust === "useful-unverified").slice(0, 4)) {
    const comboLabel = g.combo || g.model || g.backend;
    const taskLabel = g.task ? ` task=${g.task}` : "";
    const taskLower = String(g.task || "").toLowerCase();
    let oracleHint = "known-finding replay or deterministic excerpt diff";
    if (taskLower.includes("triage") || taskLower.includes("verify") || taskLower.includes("gate")) {
      oracleHint = "frontier reviewer spot-check against deterministic criteria";
    } else if (taskLower.includes("leadgen") || taskLower.includes("research-cue")) {
      oracleHint = "known-finding backtest with exact CVE/input mapping";
    } else if (taskLower.includes("summarize") || taskLower.includes("bounded-excerpts")) {
      oracleHint = "deterministic excerpt diff or human spot-check";
    }
    const attempts = Number(g.attempts || 0);
    const experiment = attempts < 2
      ? `first collect one more measured attempt for ${comboLabel}${taskLabel}; then run ${oracleHint}`
      : `run ${oracleHint} for ${comboLabel}${taskLabel} and append a model_task_outcomes row`;
    push(
      "useful-combo-oracle-gap",
      77,
      `${comboLabel}${taskLabel} produced useful output but lacks oracle backing`,
      experiment,
      `model_task_outcomes row with oracle field (${oracleHint}) and reproducible input artifact`,
      "useful_unverified bucket shrinks into candidate or guarded without static promotion",
      ["model-capability", "useful-unverified", g.backend || "", g.model || "", g.task || "", g.combo || ""],
    );
  }
  for (const g of groups.filter((row) => row.trust === "guarded" && !row.false_negative_guarded).slice(0, 4)) {
    push(
      "guarded-combo-scope-isolation",
      69,
      `${g.combo || g.model || g.backend} is guarded after failures on task=${g.task || "unknown"}`,
      "split task/context/profile into narrower measured combos instead of banning or promoting the whole model",
      "A/B rows differing by task_class/combo plus same oracle",
      "guarded aggregate decomposes into candidate/review-required subcombos with explicit lane limits",
      ["model-capability", "guarded", g.backend || "", g.model || "", g.task || "", g.combo || ""],
    );
  }
  for (const g of groups.filter((row) => row.trust === "guarded" && row.false_negative_guarded).slice(0, 4)) {
    push(
      "guarded-combo-watch",
      54,
      `${g.combo || g.model || g.backend} has deterministic guarded replay covering task=${g.task || "unknown"}`,
      "keep combo advisory-only and prefer unmeasured queue-kind/oracle-contract work unless a newer false negative appears",
      "model_task_outcomes guarded replay row remains newer than latest false negative",
      "guarded_false_negative stays guarded without consuming top capability slots",
      ["model-capability", "guarded-watch", g.backend || "", g.model || "", g.task || "", g.combo || ""],
    );
  }
	for (const kind of topQueueKinds) {
		if (!measuredQueueKind(kind)) {
			const sample = queueSampleForKind(kind);
			const sampleTarget = sample.target || sample.lead || "";
			const sampleContract = [
				sample.required_artifact ? `required_artifact=${String(sample.required_artifact).slice(0, 180)}` : "",
				sample.reject_if ? `reject_if=${String(sample.reject_if).slice(0, 180)}` : "",
			].filter(Boolean).join(" | ");
			push(
				"queue-kind-eval-seed",
				Number(mc.rows || 0) === 0 ? 96 : 66,
				`${kind} appears in yield queue without measured model/task combo${sampleTarget ? `; sample=${sampleTarget}` : ""}`,
				`create one oracle-backed eval row for this exact queue kind/sample before letting local/cloud helper steer it${sample.next ? `; next=${String(sample.next).slice(0, 180)}` : ""}`,
				`yield queue sample plus deterministic reviewer or known-finding backtest${sampleContract ? `; ${sampleContract}` : ""}`,
				`model_capability has measured combo covering ${kind}`,
				["queue-kind", kind, sampleTarget],
			);
		}
	}
  const targetStarvedRows = starvedTargets(queueService, queueRows);
  const starvedRows = (targetStarvedRows.length ? targetStarvedRows : starvedKinds(queueService)).slice(0, 4);
  for (const row of starvedRows) {
    const rowKind = row.kind || row.target || "queue";
    const scopedId = row.target ? `starved-lane:${rowKind}:${row.target}` : `starved-lane:${rowKind}`;
    push(
      STARVATION_DERIVED_CAPABILITY_KIND,
      Math.min(94, 78 + row.cycles_since),
      `${rowKind} ${row.target ? `target=${row.target} ` : "lane "}is starved ${row.cycles_since} cycles while queue has ${queueKindLabel}`,
      "test a scheduler/model/tool combination that services this exact lane target once under resource guard, then compare next pipeline snapshot",
      "yield-plan lease plus pipeline_history queue service target delta",
      `${row.target || rowKind} cycles_since decreases and higher-priority lanes do not regress`,
      { id: scopedId, kind: rowKind, target: row.target || "", cycles_since: row.cycles_since },
    );
  }
	if (resourcePostureNeedsPolicyAudit(resource) && (resource.pause || !recentConcreteResourceService())) {
		const reason = arr(resource.reasons).join("; ") || "no reason recorded";
		push(
      "resource-posture-policy-audit",
      resource.pause ? 96 : 71,
      `resource mode=${resource.mode || "unknown"} cap=${resource.worker_cap ?? "?"} pause=${resource.pause ? "yes" : "no"} reason=${reason}`,
      "compare actual heavy-process counts/load/disk with worker cap and choose deterministic/offline lanes when expensive lanes are capped",
      "resource_posture sample plus next worker launch/cap log",
      "pipeline_history shows capped windows still move offline metrics and no lead burns from resource failure",
    );
  }
  if (Number(resource.counts?.fuzzing || 0) > 0 || Number(resource.counts?.verify_vm || 0) > 0) {
    push(
      "heavy-job-coexistence-profile",
      82,
      `heavy jobs active fuzzing=${resource.counts?.fuzzing || 0} verify_vm=${resource.counts?.verify_vm || 0}`,
      "learn which queue lanes can run beside fuzz/verify-vm and which must defer, recording resource mode in observations",
      "paired feedback action/observation plus resource_posture and queue service deltas",
      "worker_cap follows heavy load while non-conflicting offline lanes continue progressing",
    );
  }
  if (Number(resource.counts?.mlx || 0) > 0 && Number(resource.worker_cap || 0) <= 1) {
    push(
      "mlx-pressure-batch-sizing",
      80,
      "MLX process is active while worker cap is single-lane",
      "benchmark smaller excerpt batches/profile choice so MLX advisory work does not starve verifier or fuzz lanes",
      "mlx-recon row with profile, resource sample, useful note, and failure signature",
      "MLX useful_notes_1h improves while resource_posture stops forcing avoidable caps",
    );
  }
  if (Number(resource.open_deleted?.reapable_max_gb || 0) >= 1) {
    const top = resource.open_deleted?.reapable_top?.[0];
    const topLabel = top ? `${top.command || "process"} pid=${top.pid || "?"} ${top.size_gb || "?"}GB` : "unknown process";
    push(
      "open-deleted-space-reaper",
      91,
      `one process exclusively holds ${resource.open_deleted.reapable_max_gb}GB deleted; unique total=${resource.open_deleted.total_gb || 0}GB (${topLabel})`,
      "route a bounded host-reaper action to terminate or restart the owning stale task after preserving evidence paths",
      "lsof +L1 before/after plus df sample and process command audit",
      "open_deleted.total_gb drops and disk_free rises without evidence/submission loss",
    );
  }
  if (Number(resource.sample?.diskFreeGB || 999) < 25 || /disk/i.test(resource.mode || "")) {
    push(
      "disk-pressure-artifact-budget",
      89,
      `disk free sample ${resource.sample?.diskFreeGB ?? "unknown"}GB`,
      "move large staging/fuzz artifacts to budgeted cache policy and reserve disk for crash/evidence artifacts",
      "before/after disk sample plus evidence path audit",
      "disk_free rises and evidence_missing/package blocker counts do not increase",
    );
  }
  if (Number(logs.content_flags || 0) > 0) {
    push(
      "authorized-scope-retry-template",
      86,
      `${logs.content_flags} content-flag/auth-scope log line(s) sampled`,
      "tighten authorized-local wording and retry valid research task without weakening gates or evidence requirements",
      "provider log before/after plus unchanged Gate-0/Target-Flag prompt text",
      "content_flags drops while valid authorized tasks continue",
    );
  }
  if (Number(logs.resource || 0) > 0) {
    push(
      "resource-log-to-posture-link",
      72,
      `${logs.resource} resource-related log line(s) sampled`,
      "classify resource log signatures into posture reasons so caps become measured scheduling input",
      "log signature classifier test plus resource_posture reason",
      "resource log count stops producing unexplained stalls",
    );
  }
  if (Number(logs.source_patch_pending || 0) > 0) {
    push(
      "proven-patch-source-landing",
      93,
      `${logs.source_patch_pending} recent log line(s) indicate proven patch saved but not committed`,
      "land the saved proven patch as a reviewed source commit or explicitly reject it with a regression test",
      "git diff/commit plus targeted test proving built binary and source no longer diverge",
      "source_patch_pending log count drops and future deploy/rebuild preserves the fix",
    );
  }
  if (Number(trendDeltas.model_review_required || 0) > 0) {
    push(
      "trend-review-required-regression",
      94,
      `review-required model combos increased by ${trendDeltas.model_review_required}`,
      "freeze new steering by combos whose false-negative trend rose and replay their last misses",
      "pipeline_history delta plus replay outcome rows",
      "model_review_required delta returns non-positive over next snapshots",
    );
  }
  if (Number(trendDeltas.variant_evidence_missing || 0) > 0) {
    push(
      "trend-evidence-missing-regression",
      88,
      `missing variant evidence increased by ${trendDeltas.variant_evidence_missing}`,
      "audit the commit/change that introduced absent evidence references and add persistence check",
      "pipeline_history diff plus evidence-path regression",
      "variant_evidence_missing delta returns non-positive",
    );
  }
  if (Number(trendDeltas.log_errors || 0) > 0 || Number(trendDeltas.log_stalls || 0) > 0) {
    push(
      "trend-log-regression-bisect",
      83,
      `log errors/stalls deltas errors=${trendDeltas.log_errors || 0} stalls=${trendDeltas.log_stalls || 0}`,
      "tie top new log signature to the last self-change or resource posture before making more capability changes",
      "pipeline_history plus git/change id and reproduced signature",
      "log_errors/log_stalls deltas stop rising after targeted fix",
    );
  }
  const rewardPositive = Number(hx.reward_7d?.positive || 0);
  const classCounts = Object.values(hx.by_class_7d || {}).map((v) => Number(v || 0));
  const classTotal = classCounts.reduce((a, b) => a + b, 0);
  const classMax = classCounts.length ? Math.max(...classCounts) : 0;
  if (classTotal >= 6 && classMax / classTotal > 0.75 && rewardPositive === 0) {
    push(
      "class-mix-diversity-probe",
      74,
      "7d outcomes are concentrated in one class without positive reward",
      "run one measured probe in the best under-served high-ceiling lane using existing queue/research-intel cues",
      "outcome row with class/method and feedback observation",
      "by_class_7d becomes less concentrated or the dominant class produces reward/hard-wall proof",
    );
  }
  const failureClasses = hx.feedback_7d?.by_failure_class || {};
  const topFailure = Object.entries(failureClasses).sort((a, b) => Number(b[1] || 0) - Number(a[1] || 0))[0];
  if (topFailure && topFailure[0] && topFailure[0] !== "none" && !(topFailure[0] === "doctor-health" && currentDoctorHealthClean())) {
    push(
      "feedback-failure-class-remediation",
      76,
      `top feedback observation failure class ${topFailure[0]} count=${topFailure[1]}`,
      "make the next self-change target this measured failure class or explicitly choose NO-CHANGE",
      "feedback action/observation pair named with failure_class",
      "top failure class count stops increasing in 7d feedback view",
      ["feedback-failure-class", topFailure[0]],
    );
  }
  if (Number(token.total_tokens || 0) > 0 && Number(hx.outcomes_7d || 0) === 0) {
    push(
      "token-spend-without-outcomes",
      78,
      "tracked token spend exists but no 7d outcomes are recorded",
      "repair outcome/memory writes first, then compress or gate the largest prompt workflow",
      "token usage report plus outcomes.jsonl write proof",
      "outcomes_7d becomes nonzero and top workflow token share decreases",
    );
  }
  const blockerReasons = m.queue_metrics?.package_blocker_reasons || {};
  for (const [reason, count] of Object.entries(blockerReasons).slice(0, 4)) {
    if (Number(count || 0) <= 0) continue;
    push(
      "package-hygiene-reason-specialist",
      reason === "target-flag" ? 90 : 70,
      `package repair/upgrade reason ${reason} count=${count}`,
      "build or tune the narrow fixer/checker for this package reason and record before/after package-lint result",
      "package-lint JSON plus red-team checklist preserving HOLD/NEG boundaries",
      `${reason} package repair/upgrade count decreases without invalid submissions`,
      ["package-hygiene-reason", reason],
    );
  }
	for (const row of queueRows.slice(0, 4)) {
		if (!row.required_artifact && !row.reject_if) continue;
		if (queueRowHasOracleContract(row)) continue;
		push(
			"queue-row-oracle-contract",
      63,
      `${row.kind || "queue"} row has explicit artifact/reject contract for ${row.target || "unknown target"}`,
      "turn required_artifact/reject_if into a typed oracle before handing the row to a weaker or local model",
      "oracle command output or deterministic file/path assertion",
      "row either advances with artifact or exits with complete hard-wall/NEG fields",
      ["queue-row-oracle-contract", row.kind || "", row.target || row.lead_key || "", row.required_artifact ? "required_artifact" : "", row.reject_if ? "reject_if" : ""],
    );
  }
  if (Number(ri.sources || 0) > 0 && Number(ri.extracted_cues || 0) > 0 && topQueueKinds.length > 0) {
    const highPriorityTotal = Number(ri.high_priority_approved_cues || 0);
    const highPriorityQueued = Number(ri.queued_high_priority_approved_cues || 0);
    const unqueuedHighPriority = Number(ri.unqueued_high_priority_approved_cues || 0);
    const sample = (Array.isArray(ri.unqueued_high_priority_sample) ? ri.unqueued_high_priority_sample : [])
      .map((cue) => String(cue.id || "").trim())
      .filter(Boolean)
      .slice(0, 4)
      .join(",");
    const coverage = highPriorityTotal > 0 ? ` high-priority queued=${highPriorityQueued}/${highPriorityTotal}` : "";
    const gap = unqueuedHighPriority > 0 ? ` unqueued=${unqueuedHighPriority}${sample ? ` sample=${sample}` : ""}` : "";
    push(
      "research-cue-to-queue-prototype",
      unqueuedHighPriority > 0 ? 69 : 61,
      `research cues=${ri.extracted_cues} and queued lanes=${queueKindLabel}${coverage}${gap}`,
      sample ? `prototype queue binding for approved high-priority cue(s) ${sample}` : "prototype one skill/tool idea from approved cues and bind it to a queued lane with an oracle metric",
      "research ledger cue id plus feedback action/observation and regression command naming the queued lead or measured no-help reason",
      "queued_high_priority_approved_cues increases, unqueued_high_priority_approved_cues decreases, or prototype is retired with measured no-help reason",
    );
  }
	out.sort((a, b) => Number(b.priority || 0) - Number(a.priority || 0));
	const active = out.slice(0, 80);
	if (opts && opts.includeSuppressed) return { active, suppressed };
	return active;
}

export function renderCapabilityOpportunities(rows = []) {
  const list = Array.isArray(rows) ? rows : [];
  if (!list.length) return "CAPABILITY/R&D OPPORTUNITIES: none derived from current telemetry";
  return [
    "CAPABILITY/R&D OPPORTUNITIES (derived from telemetry, not static target list):",
    ...list.map((r, i) => `${i + 1}. [${r.kind}] id=${r.id || r.kind} p${r.priority} why=${r.why}; experiment=${r.experiment}; oracle=${r.oracle}; metric=${r.metric}`),
  ].join("\n");
}

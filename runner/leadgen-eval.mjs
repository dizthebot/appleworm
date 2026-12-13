#!/usr/bin/env node
// APPLEWORM lead-gen measurement rig — compare CLOUD vs LOCAL lead generation so we decide with data, not
// vibes. Standalone + isolated (never imported by the hunt loop): a bug here cannot touch the hunt.
//
// Why this exists: lead-gen quality is RECALL-dominated and its worst failure — a good lead you never
// generated (a false negative) — is unobservable. So we don't try to measure the misses directly; we
// (a) blind-judge quality head-to-head on a shared seed, and (b) BACKTEST against known findings (the
// only real FN ground truth: would local have surfaced a lead that actually became a finding?).
//
// Usage (run on the M2 with the mlx server up):
//   node runner/leadgen-eval.mjs compare  -class file-read/traversal [-n 6] [-cloud claude-sonnet-5] [-judge claude-opus-4-8]
//   node runner/leadgen-eval.mjs backtest [-n 8] [-cloud ...] [-judge ...]
//   node runner/leadgen-eval.mjs benchmark -findings findings.json [-bench runner/testdata/leadgen-benchmarks/apple-like.json]
// Output: a JSON report to stdout (+ data/learning/leadgen-eval/<ts>-<cmd>.json).

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import { localLLMChat, localLLMEnabled, localLLMModel } from "./local-llm.mjs";
import { resolveUserBinary } from "./lib/user-bin.mjs";
import { appendJsonlLockedSync, writeJsonLockedAtomicSync } from "./locked-file.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLAUDE_BIN = resolveUserBinary("claude", { envVar: "APPLEWORM_CLAUDE_BIN" }) || "claude";
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const OUT_DIR = path.join(ROOT, "data", "learning", "leadgen-eval");
const MODEL_TASK_OUTCOMES = process.env.APPLEWORM_MODEL_TASK_OUTCOMES || path.join(ROOT, "data", "learning", "model_task_outcomes.jsonl");
const DEFAULT_BENCHMARK_PATH = path.join(ROOT, "runner", "testdata", "leadgen-benchmarks", "apple-like.json");

function arg(flag, def) { const i = process.argv.indexOf(flag); return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : def; }
function sh(c, t = 15000) { try { return spawnSync("bash", ["-c", c], { encoding: "utf8", timeout: t, maxBuffer: 32 << 20 }).stdout.trim(); } catch { return ""; } }

// Extract the first JSON array/object from possibly-prose/markdown model output.
function extractJson(text) {
  const s = String(text || "");
  for (const [open, close] of [["[", "]"], ["{", "}"]]) {
    const a = s.indexOf(open), b = s.lastIndexOf(close);
    if (a > -1 && b > a) { try { return JSON.parse(s.slice(a, b + 1)); } catch {} }
  }
  return null;
}

function readJsonFile(file) {
  const raw = fs.readFileSync(file, "utf8");
  return JSON.parse(raw);
}

// One-shot cloud completion via `claude -p --output-format json` (own tool, safe to use json here).
function cloud(prompt, model, maxTokens = 2000) {
  const r = spawnSync(CLAUDE_BIN, ["-p", prompt, "--dangerously-skip-permissions", "--model", model, "--max-turns", "1", "--output-format", "json"],
    { encoding: "utf8", timeout: 240000, maxBuffer: 64 << 20 });
  if (r.status !== 0 || !r.stdout) return null;
  try { const j = JSON.parse(r.stdout); return j.result || j.text || null; } catch { return r.stdout; }
}

// Shared grounding seed so both generators see the SAME inputs (controls the comparison).
function grounding(cls) {
  const parsers = sh(`grep -i ${JSON.stringify(cls.split("/")[0])} '${path.join(ROOT, "data", "reachable_parsers.tsv")}' 2>/dev/null | head -25`) ||
    sh(`head -25 '${path.join(ROOT, "data", "reachable_parsers.tsv")}' 2>/dev/null`);
  const hot = sh(`'${MEM}' hot-targets -class ${JSON.stringify(cls)} -n 12 2>/dev/null`).slice(0, 1500);
  const skills = sh(`ls '${path.join(ROOT, "skills")}' 2>/dev/null | head -60`).replace(/\n/g, ", ");
  return `CLASS: ${cls}\nREACHABLE PARSERS (data/reachable_parsers.tsv):\n${parsers}\nHOT TARGETS:\n${hot}\nSKILL DOSSIERS: ${skills}`;
}

const GEN_SYS = `You generate candidate macOS/iOS vulnerability-research LEADS for the Apple Security Bounty. Ground every lead in the provided context — real components/paths/daemons only, no invented APIs. A lead is a concrete hypothesis worth a hunt cycle, not a finished bug.`;
function genPrompt(cls, n, g) {
  return `${GEN_SYS}\n\n${g}\n\nGenerate exactly ${n} DISTINCT candidate leads for class "${cls}". Output ONLY a JSON array of ${n} objects, each: {"surface":"component/daemon/path","hypothesis":"the specific bug idea","why_reachable":"attacker boundary","artifact":"the Gate-0 artifact that would prove it"}. JSON only, no prose.`;
}

async function generate(who, cls, n, models) {
  const g = grounding(cls);
  const p = genPrompt(cls, n, g);
  let raw;
  if (who === "local") raw = await localLLMChat({ system: GEN_SYS, user: p, maxTokens: 2200 });
  else raw = cloud(p, models.cloud, 2200);
  const arr = extractJson(raw) || [];
  return (Array.isArray(arr) ? arr : []).slice(0, n).map((l) => ({ ...l, _src: who }));
}

// Blind rubric judge: shuffle both sets, strip source, one strong-model grading pass.
function judge(leads, judgeModel) {
  const shuffled = leads.map((l, i) => ({ ...l, _i: i })).sort((a, b) => ((a.surface || "") + a._i).localeCompare((b.surface || "") + b._i));
  const blind = shuffled.map((l, id) => ({ id, surface: l.surface, hypothesis: l.hypothesis, why_reachable: l.why_reachable, artifact: l.artifact }));
  const p = `You are an Apple Security Bounty analyst blind-grading candidate vuln-research leads (source hidden). For EACH lead score 0-5 (integers): grounded (names a real component/path), reachable (a plausible attacker/privilege boundary), novel (NOT an obvious already-patched/known wall), specific (actionable, not vague). Output ONLY a JSON array [{"id":N,"grounded":,"reachable":,"novel":,"specific":}]. LEADS:\n${JSON.stringify(blind)}`;
  const scored = extractJson(cloud(p, judgeModel, 3000)) || [];
  const byId = new Map(scored.map((s) => [s.id, s]));
  return shuffled.map((l, id) => {
    const s = byId.get(id) || {};
    const total = ["grounded", "reachable", "novel", "specific"].reduce((a, k) => a + (Number(s[k]) || 0), 0);
    return { src: l._src, surface: l.surface, scores: { grounded: s.grounded, reachable: s.reachable, novel: s.novel, specific: s.specific, total } };
  });
}

function mean(xs) { return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0; }
export function modelTaskRowsForLeadgenEvalReport(report, opts = {}) {
  const unix = Number(opts.unix || report?.unix || report?.ts || Math.floor(Date.now() / 1000));
  const artifact = String(opts.artifact || report?.artifact || "").trim();
  const localModel = String(report?.models?.local || localLLMModel()).trim();
  if (report?.cmd === "backtest" && Array.isArray(report.results)) {
    return report.results.map((r) => {
      const hit = r?.local_surfaced_it === true;
      return {
        unix,
        backend: "local-llm",
        model: localModel,
        task_class: "leadgen:known-finding-backtest",
        combo: "local-llm+known-finding-backtest",
        outcome: hit ? "correct" : "miss",
        correct: hit,
        false_negative: !hit,
        oracle: "known finding backtest",
        artifact,
        note: `finding=${String(r?.finding || "").slice(0, 160)} class=${String(r?.class || "").slice(0, 80)} local_lead_count=${Number(r?.local_lead_count || 0)}`,
      };
    });
  }
  if (report?.cmd === "compare") {
    const threshold = Number(report.mean_accept_threshold || 10);
    return ["local", "cloud"].flatMap((src) => {
      const stats = report[src] || {};
      const meanTotal = Number(stats.mean_total);
      if (!Number.isFinite(meanTotal)) return [];
      const backend = src === "local" ? "local-llm" : "frontier";
      const model = src === "local" ? localModel : String(report?.models?.cloud || src).trim();
      return [{
        unix,
        backend,
        model,
        task_class: `leadgen:${report.class || "compare"}`,
        combo: `${src}+blind-judge`,
        outcome: meanTotal >= threshold ? "correct" : "miss",
        correct: meanTotal >= threshold,
        false_negative: false,
        oracle: "blind judge",
        artifact,
        note: `mean_total=${meanTotal} threshold=${threshold} count=${Number(stats.count || 0)}`,
      }];
    });
  }
  if (report?.cmd === "benchmark") {
    const stats = report.totals || {};
    const recall = Number(stats.recall || 0);
    const falsePositiveCount = Number(stats.false_positives || 0);
    const duplicateCount = Number(stats.duplicates || 0);
    const correct = recall >= 1 && falsePositiveCount === 0 && duplicateCount === 0;
    return [{
      unix,
      backend: String(report.backend || "deterministic-grader"),
      model: String(report.model || "exact-match-v1"),
      task_class: `leadgen:benchmark:${report.benchmark || "synthetic"}`,
      combo: "deterministic-grader+synthetic-benchmark",
      outcome: correct ? "correct" : "miss",
      correct,
      false_negative: Number(stats.missed || 0) > 0,
      false_positive: falsePositiveCount > 0,
      oracle: "synthetic ground truth exact match",
      artifact,
      note: `precision=${Number(stats.precision || 0)} recall=${recall} false_positives=${falsePositiveCount} duplicates=${duplicateCount}`,
    }];
  }
  return [];
}

export function appendModelTaskRowsForLeadgenEvalReport(report, opts = {}) {
  if (process.env.APPLEWORM_LEADGEN_EVAL_MODEL_TASK_LEDGER === "0") return 0;
  const rows = modelTaskRowsForLeadgenEvalReport(report, opts);
  const file = opts.file || MODEL_TASK_OUTCOMES;
  for (const row of rows) appendJsonlLockedSync(file, row);
  return rows.length;
}

function report(obj, cmd) {
  const unix = Math.floor(Date.now() / 1000);
  const artifact = path.join("data", "learning", "leadgen-eval", `${unix}-${cmd}.json`);
  const enriched = { ...obj, unix, artifact };
  try {
    writeJsonLockedAtomicSync(path.join(ROOT, artifact), enriched);
    appendModelTaskRowsForLeadgenEvalReport(enriched, { unix, artifact });
  } catch {}
  process.stdout.write(JSON.stringify(enriched, null, 2) + "\n");
}

async function cmdCompare(models) {
  const cls = arg("-class", "file-read/traversal"); const n = Number(arg("-n", "6")) || 6;
  const [local, cld] = [await generate("local", cls, n, models), await generate("cloud", cls, n, models)];
  const graded = judge([...local, ...cld], models.judge);
  const per = (src) => { const g = graded.filter((x) => x.src === src); return { count: g.length, mean_total: +mean(g.map((x) => x.scores.total)).toFixed(2), leads: g }; };
  // rough recall-overlap proxy: local surfaces that lexically match a cloud surface
  const cloudSurf = cld.map((l) => String(l.surface || "").toLowerCase());
  const overlap = local.filter((l) => cloudSurf.some((c) => c && String(l.surface || "").toLowerCase().split(/\W+/).some((w) => w.length > 5 && c.includes(w)))).length;
  return report({ cmd: "compare", class: cls, n, models, cloud: per("cloud"), local: per("local"), recall_overlap_localVsCloud: `${overlap}/${cld.length}` }, "compare");
}

async function cmdBacktest(models) {
  const n = Number(arg("-n", "8")) || 8;
  // Known findings = confirmed escalation leads (real ground truth for "this became a finding").
  const rows = extractJson(sh(`'${MEM}' escalate-list 2>/dev/null`)) || [];
  const findings = (Array.isArray(rows) ? rows : (rows.rows || rows.escalations || [])).slice(0, n)
    .map((r) => ({ lead: r.lead_key || r.lead || "", surface: (r.lead_key || "").split(":")[0], stage: r.stage }));
  const results = [];
  for (const f of findings) {
    const cls = f.surface || "memory-safety-codec";
    const leads = await generate("local", cls, 6, models);
    // Did local surface a lead matching this known finding? (lexical, then it's the recall signal)
    const key = String(f.lead).toLowerCase().split(/\W+/).filter((w) => w.length > 5);
    const hit = leads.some((l) => { const t = `${l.surface} ${l.hypothesis}`.toLowerCase(); return key.some((w) => t.includes(w)); });
    results.push({ finding: f.lead, class: cls, local_surfaced_it: hit, local_lead_count: leads.length });
  }
  const recall = results.length ? results.filter((r) => r.local_surfaced_it).length / results.length : 0;
  return report({ cmd: "backtest", n: findings.length, local_recall_vs_known_findings: +recall.toFixed(2), note: "lexical match; FN proxy — low recall = local misses leads that became real findings", results }, "backtest");
}

function normalizeBenchmarkValue(value) {
  return String(value || "").trim().toLowerCase().replace(/\s+/g, " ");
}

function benchmarkGroundTruth(benchmark) {
  const targets = Array.isArray(benchmark?.targets) ? benchmark.targets : [];
  return targets.flatMap((target) => {
    const rows = Array.isArray(target.ground_truth) ? target.ground_truth : [];
    return rows.map((gt) => ({
      target_id: target.id || "",
      target_domain: target.domain || "",
      match_fields: Array.isArray(gt.match_fields) && gt.match_fields.length
        ? gt.match_fields
        : (Array.isArray(benchmark.match_fields) && benchmark.match_fields.length ? benchmark.match_fields : ["surface", "bug_class", "boundary", "root_cause"]),
      ...gt,
    }));
  });
}

function findingMatchesTruth(finding, truth) {
  return truth.match_fields.every((field) => normalizeBenchmarkValue(finding?.[field]) === normalizeBenchmarkValue(truth?.[field]));
}

export function gradeBenchmarkFindings(findings, benchmark) {
  const truth = benchmarkGroundTruth(benchmark);
  const rows = Array.isArray(findings) ? findings : (Array.isArray(findings?.findings) ? findings.findings : []);
  const truthMatches = new Map();
  const findingMatches = new Map();

  rows.forEach((finding, findingIndex) => {
    truth.forEach((gt) => {
      if (!findingMatchesTruth(finding, gt)) return;
      const gtID = gt.id || `${gt.target_id}:${gt.root_cause}`;
      if (!truthMatches.has(gtID)) truthMatches.set(gtID, []);
      truthMatches.get(gtID).push(findingIndex);
      if (!findingMatches.has(findingIndex)) findingMatches.set(findingIndex, []);
      findingMatches.get(findingIndex).push(gtID);
    });
  });

  const matched = truth.filter((gt) => truthMatches.has(gt.id || `${gt.target_id}:${gt.root_cause}`)).map((gt) => ({
    id: gt.id,
    target_id: gt.target_id,
    matched_findings: truthMatches.get(gt.id || `${gt.target_id}:${gt.root_cause}`),
  }));
  const missed = truth.filter((gt) => !truthMatches.has(gt.id || `${gt.target_id}:${gt.root_cause}`)).map((gt) => ({
    id: gt.id,
    target_id: gt.target_id,
    surface: gt.surface,
    bug_class: gt.bug_class,
    boundary: gt.boundary,
    root_cause: gt.root_cause,
  }));
  const falsePositives = rows.map((finding, findingIndex) => ({ findingIndex, finding }))
    .filter(({ findingIndex }) => !findingMatches.has(findingIndex));
  const duplicates = matched
    .filter((m) => Array.isArray(m.matched_findings) && m.matched_findings.length > 1)
    .map((m) => ({ id: m.id, target_id: m.target_id, matched_findings: m.matched_findings }));
  const precision = rows.length ? (rows.length - falsePositives.length) / rows.length : (truth.length ? 0 : 1);
  const recall = truth.length ? matched.length / truth.length : 1;
  return {
    benchmark: benchmark?.name || "synthetic",
    totals: {
      ground_truth: truth.length,
      findings: rows.length,
      matched: matched.length,
      missed: missed.length,
      false_positives: falsePositives.length,
      duplicates: duplicates.reduce((n, d) => n + Math.max(0, d.matched_findings.length - 1), 0),
      precision: +precision.toFixed(4),
      recall: +recall.toFixed(4),
    },
    matched,
    missed,
    false_positives: falsePositives,
    duplicates,
  };
}

async function cmdBenchmark(models) {
  const benchPath = path.resolve(arg("-bench", DEFAULT_BENCHMARK_PATH));
  const findingsPathArg = arg("-findings", "");
  if (!findingsPathArg) {
    console.error("usage: leadgen-eval.mjs benchmark -findings findings.json [-bench benchmark.json]");
    process.exit(2);
  }
  const findingsPath = path.resolve(findingsPathArg);
  const benchmark = readJsonFile(benchPath);
  const findings = readJsonFile(findingsPath);
  const graded = gradeBenchmarkFindings(findings, benchmark);
  return report({
    cmd: "benchmark",
    benchmark: graded.benchmark,
    benchmark_path: path.relative(ROOT, benchPath),
    findings_path: path.relative(ROOT, findingsPath),
    backend: "deterministic-grader",
    model: "exact-match-v1",
    models,
    ...graded,
  }, "benchmark");
}

async function main() {
  const models = { cloud: arg("-cloud", "claude-sonnet-5-5"), judge: arg("-judge", "claude-sonnet-5-5"), local: localLLMModel() };
  const cmd = process.argv[2];
  const run = cmd === "compare" ? cmdCompare : cmd === "backtest" ? cmdBacktest : cmd === "benchmark" ? cmdBenchmark : null;
  if (!run) { console.error("usage: leadgen-eval.mjs {compare -class C [-n N] | backtest [-n N] | benchmark -findings F [-bench B]} [-cloud M] [-judge M]"); process.exit(2); }
  if (cmd !== "benchmark" && !localLLMEnabled()) { console.error("set APPLEWORM_LOCAL_LLM=1 and start scripts/mlx-server.sh first"); process.exit(2); }
  await run(models);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(() => process.exit(0)).catch((e) => { console.error("eval error:", e?.message || e); process.exit(1); });
}

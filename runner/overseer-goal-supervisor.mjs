import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { writeJsonLockedAtomicSync } from "./locked-file.mjs";
import { DISCOVERY_METHODS, HUNTABLE_QUEUE_KINDS, QUEUE_KIND } from "./queue-kinds.mjs";

export const DEFAULT_OVERSEER_GOAL_ID = "max-payout-critical-queue-to-gate0";
export const REQUIRED_OBSERVATION_SOURCES = [
  "architecture_rules",
  "runtime_health",
  "pipeline_snapshot",
  "top_hunt_queue",
  "feedback_ledger",
  "artifact_evidence",
  "package_status",
  "submission_lifecycle",
  "token_efficiency",
  "discovery_methods",
  "cve_lifecycle",
  "negative_verdicts",
  "learning_ledgers",
];

const ARCHITECTURE_RULE_FILES = [
  "AGENTS.md",
  "CLAUDE.md",
  "docs/architecture.md",
  "docs/appleworm-seams.md",
  "docs/appleworm-events.md",
  "skills/feedback-loop-optimizer/SKILL.md",
  "skills/appleworm-pass-provenance/SKILL.md",
];

const LEARNING_LEDGER_FILES = [
  "data/learning/feedback.jsonl",
  "data/learning/false_positives.jsonl",
  "data/learning/interventions.jsonl",
  "data/learning/model_task_outcomes.jsonl",
  "data/learning/outcomes.jsonl",
  "data/learning/verification_evidence.jsonl",
  "data/learning/suppress.json",
  "data/submitted_surfaces.json",
  "data/submitted_surfaces_portal_2026_07_10.json",
];

const NEGATIVE_OUTCOMES = new Set(["wall", "rejected", "dead", "suppressed", "quarantined", "illegal", "invalid", "hold"]);
const NEGATIVE_FAILURE_CLASSES = new Set([
  "stale-evidence",
  "reachability-wall",
  "legality-wall",
  "format-gate",
  "no-distinct-victim",
  "self-boundary",
  "sip-artifact",
  "target-flag-provenance",
  "public-api-differential",
  "submitted-duplicate",
  "witness-not-reproducible",
]);

const TERMINAL_STATUSES = new Set(["sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "quarantined"]);
const DEFERRED_STATUSES = new Set([
  "blocked",
  "cooled",
  "routed",
  "known-wall",
  "external-admission-blocked",
  "missing-version-cache",
  "routed-no-progress",
  "routed-lane-cluster",
  "cooled-no-progress",
  "cooldown",
  "build-frozen-wall",
  "precondition-missing",
  "prerequisite-gated",
  "verification-lab-blocked",
  "producer-materialization-required",
]);

function nowUnix() {
  return Math.floor(Date.now() / 1000);
}

function normalizeToken(raw = "") {
  return String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
}

function relPath(root, p) {
  return path.relative(root, p) || ".";
}

function clipText(value = "", limit = 400) {
  const text = String(value || "");
  return text.length > limit ? `${text.slice(0, limit)}...(truncated ${text.length - limit} chars)` : text;
}

function safeJson(value) {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value || "");
  }
}

function jsonClip(value, limit = 1000) {
  return clipText(safeJson(value), limit);
}

function stableHash(value) {
  return createHash("sha256").update(safeJson(value)).digest("hex").slice(0, 16);
}

function pathLikeArtifact(value = "") {
  const text = String(value || "").trim();
  if (!text || /\s/.test(text)) return false;
  return /^(?:\.?\/)?(?:work|submissions|data|logs|tmp|\/tmp|\/Users\/[^/]+\/(?:appleworm|Source)|[A-Za-z0-9._-]+\/)/.test(text)
    || /\.(?:ips|log|json|jsonl|md|txt|crash|panic|plist|zip|dSYM|trace|sqlite|db)$/i.test(text);
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function readJsonl(file, limit = 0) {
  try {
    const rows = fs.readFileSync(file, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        try { return JSON.parse(line); } catch { return null; }
      })
      .filter(Boolean);
    return limit > 0 ? rows.slice(-limit) : rows;
  } catch {
    return [];
  }
}

function recentJsonlRows(file, limit = 12) {
  return readJsonl(file, 0).slice(-limit);
}

function fileStatus(root, file) {
  try {
    const st = fs.statSync(file);
    return {
      status: "read",
      path: relPath(root, file),
      size: st.size,
      mtime_ms: Math.floor(st.mtimeMs),
    };
  } catch {
    return { status: "missing", path: relPath(root, file) };
  }
}

function readFileExcerpt(root, relOrAbs, limit = 1200) {
  if (!relOrAbs) return null;
  const file = path.isAbsolute(relOrAbs) ? relOrAbs : path.join(root, relOrAbs);
  let st;
  try {
    st = fs.statSync(file);
    if (!st.isFile()) return { status: "not-file", path: relPath(root, file) };
  } catch {
    return { status: "missing", path: relPath(root, file) };
  }
  const fd = fs.openSync(file, "r");
  try {
    const headSize = Math.min(limit, st.size);
    const head = Buffer.alloc(headSize);
    fs.readSync(fd, head, 0, headSize, 0);
    let text = head.toString("utf8");
    if (st.size > limit) {
      const tailSize = Math.min(Math.floor(limit / 2), st.size);
      const tail = Buffer.alloc(tailSize);
      fs.readSync(fd, tail, 0, tailSize, st.size - tailSize);
      text = `${head.slice(0, limit - tailSize).toString("utf8")}\n...(middle truncated; file size ${st.size})...\n${tail.toString("utf8")}`;
    }
    return {
      status: "read",
      path: relPath(root, file),
      size: st.size,
      mtime_ms: Math.floor(st.mtimeMs),
      excerpt: clipText(text, limit),
    };
  } finally {
    fs.closeSync(fd);
  }
}

function architectureRulesSource(root) {
  return ARCHITECTURE_RULE_FILES.map((file) => readFileExcerpt(root, file, 900));
}

function runtimeHealthSource(root, metrics = {}) {
  return {
    status: "read",
    self_audit_summary: metrics.self_audit || {},
    alerts: Array.isArray(metrics.alerts) ? metrics.alerts.slice(0, 12) : [],
    queue_metrics: metrics.queue_metrics || {},
    queue_consistency: metrics.queue_consistency || {},
    resource_posture: metrics.resource_posture || {},
    lab_health: metrics.lab_health || {},
    capability_gates: Array.isArray(metrics.capability_gates) ? metrics.capability_gates.slice(0, 8) : [],
    recent_moved_items: metrics.recent_moved_items || {},
    self_audit_findings: readFileExcerpt(root, "data/self_audit_findings.json", 1200),
    self_audit_log: readFileExcerpt(root, "logs/self-audit.log", 1200),
  };
}

function tokenEfficiencySource(metrics = {}) {
  return {
    status: "read",
    token_usage: metrics.token_usage || {},
    token_efficiency: metrics.token_efficiency || {},
    model_capability: metrics.model_capability || {},
    mlx: metrics.mlx || {},
    log_telemetry: metrics.log_telemetry || {},
  };
}

function defaultGoal(now = nowUnix()) {
  return {
    id: DEFAULT_OVERSEER_GOAL_ID,
    status: "active",
    objective: "Structurally keep APPLEWORM landing critical confirmed Apple vulnerabilities: advance max-payout leads from queue selection to Gate-0 evidence and package readiness without manual one-off steering.",
    current_hypothesis: "Critical-lead failures are usually queue/progress/read-set defects: the system did not correlate top queue row, runtime evidence, feedback ledger, package state, and artifact bytes before choosing the next bounded action.",
    next_action: "Read the current high-EV queue focus, feedback ledger, package lifecycle state, evidence artifact, discovery-method catalog, and negative/CVE verdict checks; repair the structural blocker if the next bounded queue action is not progressing toward critical confirmed vuln evidence.",
    expected_artifact: "A typed feedback observation, package status transition, or deterministic source/control-plane regression proving one high-EV lead moved toward critical Gate-0 evidence/package readiness.",
    stop_rule: "Each item stops at a checkable ledger delta, package delta, verified source fix, or typed external blocker; the pass then takes the next item until its deadline (resolve loop) and the runner bounds the continuation chain; no repeated action without a changed progress marker.",
    checker: "External checker only: yield-plan JSON, feedback ledger action/observation pair, verify-vm/verify-gate artifact, package lint/status, doctor, or self-audit.",
    ledger_delta: "One new or changed typed row/artifact must prove progress, retry-later, pivot, package, or hard-wall fields.",
    required_observation_sources: REQUIRED_OBSERVATION_SOURCES,
    created_unix: now,
    updated_unix: now,
    last_model_pass_unix: 0,
    last_model_progress_marker: "",
    pass_history: [],
  };
}

export function defaultOverseerGoalState(now = nowUnix()) {
  return {
    version: 1,
    updated_unix: now,
    active: [defaultGoal(now)],
  };
}

function normalizeGoalState(raw, now = nowUnix()) {
  const base = defaultOverseerGoalState(now);
  const rawGoals = Array.isArray(raw?.active) ? raw.active : (Array.isArray(raw?.goals) ? raw.goals : []);
  const byId = new Map(base.active.map((goal) => [goal.id, goal]));
  for (const goal of rawGoals) {
    const id = String(goal?.id || "").trim();
    if (!id) continue;
    byId.set(id, {
      ...(byId.get(id) || defaultGoal(now)),
      ...goal,
      id,
      required_observation_sources: Array.isArray(goal?.required_observation_sources) && goal.required_observation_sources.length
        ? goal.required_observation_sources
        : REQUIRED_OBSERVATION_SOURCES,
      pass_history: Array.isArray(goal?.pass_history) ? goal.pass_history.slice(-20) : [],
    });
  }
  if (!byId.has(DEFAULT_OVERSEER_GOAL_ID)) byId.set(DEFAULT_OVERSEER_GOAL_ID, defaultGoal(now));
  return {
    version: 1,
    updated_unix: now,
    active: [...byId.values()].filter((goal) => String(goal.status || "active") === "active"),
  };
}

function queueRowLead(row = {}) {
  return String(row.lead_key || row.lead || row.id || row.target || "").trim();
}

function rowInactive(row = {}) {
  const status = normalizeToken(row.status);
  const substatus = normalizeToken(row.status_substatus);
  return TERMINAL_STATUSES.has(status) || TERMINAL_STATUSES.has(substatus)
    || DEFERRED_STATUSES.has(status) || DEFERRED_STATUSES.has(substatus)
    || Boolean(row.hardware_gated);
}

function criticalQueueRows(metrics = {}) {
  const queue = Array.isArray(metrics.yield_queue) ? metrics.yield_queue : [];
  return queue
    .filter((row) => HUNTABLE_QUEUE_KINDS.has(String(row.kind || "")) && !rowInactive(row))
    .filter((row) => Number(row.reward_ceiling_usd || 0) >= 100000 || Number(row.priority || 0) >= 180)
    .sort((a, b) => {
      const rewardDiff = Number(b.reward_ceiling_usd || 0) - Number(a.reward_ceiling_usd || 0);
      if (rewardDiff) return rewardDiff;
      return Number(b.priority || 0) - Number(a.priority || 0);
    });
}

function compactQueueRow(row = {}) {
  return {
    kind: row.kind || "",
    lead_key: queueRowLead(row),
    priority: row.priority ?? "",
    reward_ceiling_usd: row.reward_ceiling_usd ?? "",
    stage: row.stage || "",
    status: row.status || "",
    status_substatus: row.status_substatus || "",
    skill: row.skill || "",
    next_command: clipText(row.next_command || row.next || "", 320),
    required_artifact: clipText(row.required_artifact || row.oracle_contract?.required_artifact || row.conversion_contract?.required_artifact || "", 260),
    reject_if: clipText(row.reject_if || row.oracle_contract?.reject_if || row.conversion_contract?.reject_if || "", 260),
  };
}

function collectStructuredArtifactCandidates(value, out = []) {
  if (!value || out.length >= 12) return out;
  if (Array.isArray(value)) {
    for (const item of value) collectStructuredArtifactCandidates(item, out);
    return out;
  }
  if (typeof value !== "object") return out;
  for (const [key, item] of Object.entries(value)) {
    const normalized = String(key || "").toLowerCase();
    if (typeof item === "string" && /(?:^|_)(?:artifact|evidence|source_evidence|triage_artifact|diff_evidence)(?:$|_)/.test(normalized) && pathLikeArtifact(item)) {
      out.push(item);
      continue;
    }
    if (item && typeof item === "object") collectStructuredArtifactCandidates(item, out);
  }
  return [...new Set(out.filter(Boolean))].slice(0, 12);
}

function compactFeedbackRow(row = {}) {
  return {
    unix: row.unix || 0,
    id: row.id || "",
    kind: row.kind || "",
    action_type: row.action_type || "",
    outcome: row.outcome || "",
    failure_class: row.failure_class || "",
    failure_subtype: row.failure_subtype || "",
    next_action: row.next_action || "",
    artifact: row.artifact || "",
    oracle_result: clipText(row.oracle_result || row.memory_write || "", 260),
  };
}

function rowMentionsLead(row = {}, lead = "") {
  if (!lead) return false;
  const cve = (lead.match(/cve-\d{4}-\d+/i) || [""])[0].toLowerCase();
  const values = [
    row.lead,
    row.lead_key,
    row.id,
    row.target,
    row.cve,
    row.cve_id,
    row.surface,
    row.strategy,
    row.note,
    row.claim,
    row.change,
    row.oracle_result,
    row.memory_write,
    row.artifact,
  ].map((v) => String(v || "").toLowerCase());
  return values.some((v) => v.includes(lead.toLowerCase()) || (cve && v.includes(cve)));
}

function recentFeedbackForLead(root, lead, limit = 12) {
  const file = path.join(root, "data", "learning", "feedback.jsonl");
  const rows = readJsonl(file, 0).filter((row) => String(row?.lead || "") === lead).slice(-limit);
  return { file, rows: rows.map(compactFeedbackRow) };
}

function negativeVerdictsForLead(root, lead, feedbackRows = [], limit = 16) {
  const falsePositiveFile = path.join(root, "data", "learning", "false_positives.jsonl");
  const outcomesFile = path.join(root, "data", "learning", "outcomes.jsonl");
  const fpRows = readJsonl(falsePositiveFile, 0).filter((row) => rowMentionsLead(row, lead)).slice(-limit);
  const outcomeRows = readJsonl(outcomesFile, 0).filter((row) => rowMentionsLead(row, lead)).slice(-limit);
  const negativeFeedback = (Array.isArray(feedbackRows) ? feedbackRows : []).filter((row) => {
    const outcome = normalizeToken(row.outcome);
    const failure = normalizeToken(row.failure_class);
    return NEGATIVE_OUTCOMES.has(outcome) || NEGATIVE_FAILURE_CLASSES.has(failure);
  });
  return {
    status: fs.existsSync(falsePositiveFile) || fs.existsSync(outcomesFile) ? "read" : "missing",
    files: [fileStatus(root, falsePositiveFile), fileStatus(root, outcomesFile)],
    lead_specific_false_positives: fpRows.map((row) => ({
      unix: row.unix || row.ts || 0,
      lead: row.lead || row.lead_key || "",
      surface: row.surface || "",
      strategy: row.strategy || "",
      outcome: row.outcome || "",
      disproof_class: row.disproof_class || row["-disproof-class"] || "",
      note: clipText(row.note || row.disproof || row.claim || "", 260),
      artifact: row.artifact || "",
    })),
    lead_specific_negative_feedback: negativeFeedback.map(compactFeedbackRow).slice(-limit),
    lead_specific_negative_outcomes: outcomeRows.map((row) => ({
      unix: row.unix || row.ts || 0,
      lead: row.lead || row.lead_key || "",
      surface: row.surface || "",
      strategy: row.strategy || "",
      outcome: row.outcome || "",
      reward: row.reward ?? "",
      note: clipText(row.note || row.claim || "", 260),
    })),
  };
}

function learningLedgersSource(root) {
  return {
    status: "read",
    files: LEARNING_LEDGER_FILES.map((file) => {
      const abs = path.join(root, file);
      const status = fileStatus(root, abs);
      const recent = file.endsWith(".jsonl") ? recentJsonlRows(abs, 5).map((row) => ({
        unix: row.unix || row.ts || "",
        kind: row.kind || row.type || "",
        lead: row.lead || row.lead_key || "",
        outcome: row.outcome || "",
        failure_class: row.failure_class || "",
        note: clipText(row.note || row.claim || row.change || row.oracle_result || row.memory_write || "", 220),
      })) : [];
      return { ...status, recent };
    }),
  };
}

function cveLifecycleForLead(metrics = {}, lead = "") {
  const variants = metrics.variants || {};
  const candidateLists = [
    variants.top,
    variants.needs_diff_leads,
    variants.diffed_leads,
    variants.terminal_sibling_drift,
    variants.lifecycle_audit?.rows,
    variants.lifecycle_audit?.samples,
  ].filter(Array.isArray);
  const matches = [];
  for (const list of candidateLists) {
    for (const row of list) {
      if (rowMentionsLead(row, lead)) matches.push(row);
    }
  }
  return {
    status: "read",
    summary: {
      rows: variants.rows || 0,
      statuses: variants.statuses || {},
      all_statuses: variants.all_statuses || {},
      miss_review_statuses: variants.miss_review_statuses || {},
      macos_coverage: variants.macos_coverage || {},
      lifecycle_audit: variants.lifecycle_audit || {},
      queue_admission: variants.queue_admission || {},
    },
    current_focus_matches: matches.slice(0, 12).map((row) => ({
      lead: row.lead || row.lead_key || "",
      cve: row.cve || row.cve_id || "",
      product: row.product || "",
      component: row.component || "",
      version: row.version || "",
      status: row.status || "",
      status_substatus: row.status_substatus || "",
      status_reason: clipText(row.status_reason || row.reason || "", 260),
      category: row.category || "",
      vuln_class: row.vuln_class || "",
      impact: clipText(row.impact || "", 260),
    })),
    negative_check_contract: "Before accepting dead/deferred/covered/duplicate/false-positive for this focus, re-check the lead-specific rows above against source/build/artifact provenance and current queue evidence; stale or missing proof is retry-later, not terminal.",
  };
}

// A lane-liveness count is an ABSENCE claim and requires having OBSERVED the
// queue. When the yield-plan producer is killed on its deadline (load spike) or
// returns no parsable row array, pipeline metrics sets
// queue_metrics.source_available=false and metrics.yield_queue holds only locally
// injected capability/hardware rows. Counting that as live:0 painted EVERY
// discovery lane STARVED in the overseer goal digest (observed 2026-10-15
// 15:41Z, apple-cves producer 1m7s at load 25 -> 9/9 lanes "STARVED"), steering
// the overseer at a starvation that never happened. Same contract as
// pipeline-metrics queueSourceIsObserved: unobserved -> live count unknown (null),
// never zero. A parsed-but-empty queue stays observed and still reports STARVED.
export function queueSourceObserved(metrics = {}) {
  return metrics?.queue_metrics?.source_available !== false;
}

export function discoveryMethodsSource(root, metrics = {}) {
  const queue = Array.isArray(metrics.yield_queue) ? metrics.yield_queue : [];
  const queueObserved = queueSourceObserved(metrics);
  const kindCounts = queue.reduce((acc, row) => {
    const kind = String(row.kind || "unknown");
    acc[kind] = (acc[kind] || 0) + 1;
    return acc;
  }, {});
  return {
    status: "read",
    token_policy: "catalog/counts/excerpts only; do not inline full docs, ledgers, disassembly, or artifacts unless the bounded goal checker requires one named file",
    queue_observed: queueObserved,
    queue_unobserved_reason: queueObserved ? "" : clipText(metrics?.queue_metrics?.source_unavailable_reason || "yield-plan producer returned no parsable row array", 200),
    live_signals: {
      queue_kinds: kindCounts,
      top_queue: queue.slice(0, 12).map(compactQueueRow),
      hunt_tactics: (Array.isArray(metrics.hunt_tactics) ? metrics.hunt_tactics : []).slice(0, 8).map((row) => ({
        tactic: row.tactic || row.kind || row.id || "",
        lead: row.lead || row.lead_key || row.target || "",
        score: row.score ?? row.priority ?? "",
        note: clipText(row.note || row.why || row.next || row.next_command || "", 220),
      })),
      hunt_recommendations: (Array.isArray(metrics.hunt_recommendations) ? metrics.hunt_recommendations : []).slice(0, 8).map((row) => ({
        kind: row.kind || row.id || "",
        lead: row.lead || row.lead_key || row.target || "",
        priority: row.priority ?? "",
        note: clipText(row.note || row.why || row.next || "", 220),
      })),
      research_intel: metrics.research_intel || {},
      variants: {
        rows: metrics.variants?.rows || 0,
        statuses: metrics.variants?.statuses || {},
        miss_review_statuses: metrics.variants?.miss_review_statuses || {},
        macos_coverage: metrics.variants?.macos_coverage || {},
      },
      conversion: metrics.conversion || {},
      fuzz_steering: metrics.fuzz_steering || metrics.fuzzing || {},
      capability_opportunities: (Array.isArray(metrics.capability_opportunities) ? metrics.capability_opportunities : []).slice(0, 8).map((row) => ({
        id: row.id || "",
        kind: row.kind || "",
        priority: row.priority ?? "",
        why: clipText(row.why || row.experiment || row.metric || "", 220),
      })),
      token_efficiency: metrics.token_efficiency || {},
    },
    method_catalog: DISCOVERY_METHODS.map((method) => ({
      id: method.id,
      label: method.label,
      source_files: method.source_files.map((file) => fileStatus(root, path.join(root, file))),
      queue_kinds: method.queue_kinds,
      live_queue_count: queueObserved ? method.queue_kinds.reduce((sum, kind) => sum + Number(kindCounts[kind] || 0), 0) : null,
      top_live_rows: queue
        .filter((row) => method.queue_kinds.includes(String(row.kind || "")))
        .slice(0, 5)
        .map(compactQueueRow),
    })),
  };
}

function packageRowsForLead(root, metrics = {}, lead = "") {
  const rows = [];
  const addMetricRows = (items = []) => {
    for (const row of Array.isArray(items) ? items : []) {
      const rowLead = String(row.lead_key || row.lead || row.target || "").trim();
      if (rowLead === lead) rows.push({
        source: "pipeline",
        target: row.target || row.lead_key || row.lead || "",
        status: row.status || "",
        status_substatus: row.status_substatus || "",
        blocker_class: row.blocker_class || "",
        blocker_reason: clipText(row.blocker_reason || row.status_reason || "", 220),
      });
    }
  };
  addMetricRows(metrics?.submissions?.package_blockers);
  addMetricRows(metrics?.submissions?.hardware_gated);

  const subRoot = path.join(root, "submissions");
  try {
    for (const entry of fs.readdirSync(subRoot, { withFileTypes: true }).slice(0, 500)) {
      if (!entry.isDirectory() || entry.name === "quarantine") continue;
      const statusFile = path.join(subRoot, entry.name, "PACKAGE_STATUS.json");
      const parsed = readJson(statusFile);
      if (!parsed || typeof parsed !== "object") continue;
      const structuredRefs = [
        parsed.lead_key,
        parsed.lead,
        parsed.target,
        parsed.finding_id,
        parsed.package_key,
      ].map((v) => String(v || "").trim()).filter(Boolean);
      if (!structuredRefs.includes(lead)) continue;
      rows.push({
        source: relPath(root, statusFile),
        package: path.join("submissions", entry.name),
        status: parsed.status || "",
        status_substatus: parsed.status_substatus || "",
        owner: parsed.owner || "",
        blocker_class: parsed.blocker_class || "",
        blocker_reason: clipText(parsed.blocker_reason || parsed.status_reason || "", 220),
      });
    }
  } catch {
    // Absence is represented in the read-set below.
  }
  return rows.slice(-12);
}

function submissionLifecycleSource(root) {
  const files = [
    path.join(root, "data", "submitted_surfaces.json"),
    path.join(root, "data", "submitted_surfaces_portal_2026_07_10.json"),
    path.join(root, "data", "learning", "suppress.json"),
  ];
  return files.map((file) => fileStatus(root, file));
}

function buildReadSet(root, metrics = {}, focusRow = null) {
  const lead = focusRow ? queueRowLead(focusRow) : "";
  const pipelineLatest = path.join(root, "data", "learning", "pipeline_latest.json");
  const feedback = lead ? recentFeedbackForLead(root, lead) : { file: path.join(root, "data", "learning", "feedback.jsonl"), rows: [] };
  const artifactCandidates = focusRow ? collectStructuredArtifactCandidates(focusRow) : [];
  const artifactReads = artifactCandidates.map((candidate) => readFileExcerpt(root, candidate, 1200));
  const packageRows = lead ? packageRowsForLead(root, metrics, lead) : [];
  const readSet = {
    required_sources: REQUIRED_OBSERVATION_SOURCES,
    sources: {
      architecture_rules: {
        status: "read",
        evidence: architectureRulesSource(root),
      },
      runtime_health: runtimeHealthSource(root, metrics),
      pipeline_snapshot: fileStatus(root, pipelineLatest),
      top_hunt_queue: focusRow
        ? { status: "read", evidence: "collectPipelineMetrics.yield_queue", row: compactQueueRow(focusRow) }
        : { status: "missing", evidence: "collectPipelineMetrics.yield_queue" },
      feedback_ledger: {
        status: fs.existsSync(feedback.file) ? (feedback.rows.length ? "read" : "read-empty") : "missing",
        path: relPath(root, feedback.file),
        recent_for_focus: feedback.rows,
      },
      artifact_evidence: {
        status: artifactCandidates.length
          ? (artifactReads.some((row) => row?.status === "read") ? "read" : "missing")
          : "read-empty",
        candidates: artifactReads.length ? artifactReads : artifactCandidates.map((candidate) => ({ status: "missing", path: candidate })),
      },
      package_status: {
        status: packageRows.length ? "read" : "read-empty",
        evidence: "submissions/*/PACKAGE_STATUS.json plus pipeline package rows",
        rows: packageRows,
      },
      submission_lifecycle: {
        status: "read",
        evidence: submissionLifecycleSource(root),
      },
      token_efficiency: tokenEfficiencySource(metrics),
      discovery_methods: discoveryMethodsSource(root, metrics),
      cve_lifecycle: cveLifecycleForLead(metrics, lead),
      negative_verdicts: negativeVerdictsForLead(root, lead, feedback.rows),
      learning_ledgers: learningLedgersSource(root),
    },
  };
  readSet.missing_required = REQUIRED_OBSERVATION_SOURCES.filter((source) => {
    const status = String(readSet.sources?.[source]?.status || "");
    return status === "missing" || status === "not-file";
  });
  return readSet;
}

function progressMarkerMaterial(goal = {}) {
  return {
    focus: goal.current_queue_focus || null,
    latest_feedback: goal.read_set?.sources?.feedback_ledger?.recent_for_focus?.slice(-4) || [],
    package_status: goal.read_set?.sources?.package_status?.rows || [],
    artifact_evidence: (goal.read_set?.sources?.artifact_evidence?.candidates || []).map((row) => ({
      status: row.status,
      path: row.path,
      size: row.size,
      mtime_ms: row.mtime_ms,
    })),
  };
}

export function loadOverseerGoalState(file, now = nowUnix()) {
  return normalizeGoalState(readJson(file), now);
}

// A held package whose runtime artifact is already captured and whose only blocker
// is an impact/verification/packaging class is far closer to a payout than a fresh
// hunt. Prefer converting it so the loop ships finished primitives instead of
// letting them rot in the hold queue (the standing bottleneck is conversion, not
// discovery). Hard blockers (reachability-wall, poc-missing, external-admission)
// are excluded — they need new work, not a conversion push.
const CONVERTIBLE_HOLD_BLOCKERS = new Set([
  // 2026-10-16: chain-only and insufficient-impact removed — a chain-only finding needs a full
  // exploit CHAIN and insufficient-impact needs new impact STEERING, both open-ended exploit-dev,
  // not a bounded conversion push. Including them made the goal supervisor fixate p200 on
  // un-shippable targets (AIFF/mdworker chain-only) with a frozen progress marker. impact-upgrade
  // and impact-conversion stay: bounded conversions on an already-sufficient primitive.
  QUEUE_KIND.IMPACT_UPGRADE,
  "impact-conversion",
  "oracle-validity",
  "sip-on-proof",
  "target-flag",
  "repackage-needed",
]);
const PREFER_CONVERSION = String(process.env.APPLEWORM_OVERSEER_PREFER_CONVERSION ?? "1") !== "0";
const PACKAGE_ARTIFACT_EXT = /\.(ips|crash|panic|log|txt|json|plist)$/i;

function packageHasRuntimeArtifact(dir) {
  for (const sub of ["apple/evidence", "evidence"]) {
    let entries = [];
    try { entries = fs.readdirSync(path.join(dir, sub)); } catch { continue; }
    if (entries.some((name) => PACKAGE_ARTIFACT_EXT.test(name))) return true;
  }
  return false;
}

// Scan submissions/ for the highest-value held package that already has a runtime
// artifact and a convertible blocker; return it as a focus row (compatible with
// compactQueueRow) so the overseer drives its conversion. null when none qualifies
// or when APPLEWORM_OVERSEER_PREFER_CONVERSION=0.
function convertibleHeldPackageFocus(root) {
  if (!PREFER_CONVERSION || !root) return null;
  let names = [];
  try { names = fs.readdirSync(path.join(root, "submissions")); } catch { return null; }
  const candidates = [];
  for (const name of names) {
    const dir = path.join(root, "submissions", name);
    let status;
    try { status = JSON.parse(fs.readFileSync(path.join(dir, "PACKAGE_STATUS.json"), "utf8")); } catch { continue; }
    if (String(status.status || "") !== "hold") continue;
    const blocker = String(status.blocker_class || "");
    if (!CONVERTIBLE_HOLD_BLOCKERS.has(blocker)) continue;
    if (!packageHasRuntimeArtifact(dir)) continue;
    candidates.push({ name, status, blocker, reward: Number(status.reward_ceiling_usd || status.reward || 0) });
  }
  if (!candidates.length) return null;
  candidates.sort((a, b) => (b.reward - a.reward) || (a.name < b.name ? 1 : -1)); // reward desc, then newest unix-prefixed dir
  const top = candidates[0];
  const lead = String(top.status.lead_key || top.name);
  return {
    kind: "package-conversion",
    lead_key: lead,
    priority: 200,
    reward_ceiling_usd: top.reward || top.status.reward_ceiling_usd || "",
    stage: "conversion",
    status: "hold",
    status_substatus: top.blocker,
    skill: "high-reward-recovery",
    next_command: `./bin/appleworm-mem workspace -lead ${lead} ; convert held package ${top.name} (blocker=${top.blocker}): upgrade impact or produce the missing Gate-0 proof, then set the package ready`,
    required_artifact: `Converted ${top.name}: resolve ${top.blocker} (${clipText(String(top.status.blocker_reason || ""), 120)}) with a shippable Gate-0 artifact`,
    reject_if: `${top.blocker} is irreducible after a bounded conversion push`,
    package_dir: path.join("submissions", top.name),
  };
}

export function refreshOverseerGoalState({ root, file, metrics = {}, now = nowUnix() } = {}) {
  const state = loadOverseerGoalState(file, now);
  const focusRow = convertibleHeldPackageFocus(root) || criticalQueueRows(metrics)[0] || null;
  const readSet = buildReadSet(root, metrics, focusRow);
  const focus = focusRow ? compactQueueRow(focusRow) : null;
  state.updated_unix = now;
  state.active = state.active.map((goal) => {
    if (goal.id !== DEFAULT_OVERSEER_GOAL_ID) return { ...goal, updated_unix: now };
    const nextGoal = {
      ...goal,
      status: "active",
      updated_unix: now,
      current_queue_focus: focus,
      read_set: readSet,
      next_action: focus?.next_command || goal.next_action,
      expected_artifact: focus?.required_artifact || goal.expected_artifact,
      stop_rule: focus?.reject_if
        ? `Bounded pass ends when required_artifact is produced; reject/pivot if ${focus.reject_if}`
        : goal.stop_rule,
      checker: "Derived external checker: yield-plan JSON, feedback action/observation pair, evidence artifact, package status, doctor/self-audit.",
    };
    nextGoal.current_progress_marker = stableHash(progressMarkerMaterial(nextGoal));
    nextGoal.progress_marker_material = progressMarkerMaterial(nextGoal);
    return nextGoal;
  });
  writeOverseerGoalState(file, state);
  return state;
}

export function writeOverseerGoalState(file, state) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  writeJsonLockedAtomicSync(file, state);
}

export function overseerGoalModelSignal(state = {}, now = nowUnix(), staleSec = 6 * 60 * 60) {
  const goal = (Array.isArray(state.active) ? state.active : []).find((row) => row?.id === DEFAULT_OVERSEER_GOAL_ID && String(row.status || "active") === "active");
  if (!goal) return "";
  const missing = Array.isArray(goal.read_set?.missing_required) ? goal.read_set.missing_required : [];
  if (missing.length) return `goal:${goal.id}:read-set-gap:${missing.slice(0, 3).join(",")}`;
  if (!Number(goal.last_model_pass_unix || 0)) return `goal:${goal.id}:bootstrap`;
  if (goal.current_progress_marker && goal.current_progress_marker !== goal.last_model_progress_marker) {
    return `goal:${goal.id}:progress-marker-changed`;
  }
  const age = now - Number(goal.last_model_pass_unix || 0);
  if (age >= staleSec) return `goal:${goal.id}:stale-no-progress`;
  return "";
}

function extractGoalUpdate(result = "") {
  const text = String(result || "");
  const fields = {};
  for (const field of ["current_hypothesis", "next_action", "expected_artifact", "stop_rule", "checker", "ledger_delta"]) {
    const re = new RegExp(`(?:^|\\n)\\s*(?:GOAL-UPDATE\\s+)?${field}\\s*[:=]\\s*(.+)`, "i");
    const hit = text.match(re);
    if (hit) fields[field] = clipText(hit[1].trim(), 500);
  }
  return fields;
}

export function recordOverseerGoalPassResult({ file, state = {}, result = "", signals = [], now = nowUnix() } = {}) {
  const next = normalizeGoalState(state, now);
  const update = extractGoalUpdate(result);
  next.updated_unix = now;
  next.active = next.active.map((goal) => {
    if (goal.id !== DEFAULT_OVERSEER_GOAL_ID) return goal;
    const history = Array.isArray(goal.pass_history) ? goal.pass_history.slice(-19) : [];
    history.push({
      unix: now,
      signals,
      progress_marker: goal.current_progress_marker || "",
      result: clipText(result, 800),
    });
    return {
      ...goal,
      ...update,
      last_model_pass_unix: now,
      last_model_progress_marker: goal.current_progress_marker || "",
      last_model_result: clipText(result, 1200),
      pass_history: history,
      updated_unix: now,
    };
  });
  writeOverseerGoalState(file, next);
  return next;
}

export function renderOverseerGoalContext(state = {}) {
  const active = Array.isArray(state.active) ? state.active : [];
  if (!active.length) return "goal_state=empty";
  return [
    `goal_state_version=${state.version || 1} updated_unix=${state.updated_unix || ""}`,
    ...active.map((goal) => [
      `goal=${goal.id} status=${goal.status || "active"}`,
      `objective=${goal.objective || ""}`,
      `current_hypothesis=${goal.current_hypothesis || ""}`,
      `current_queue_focus=${safeJson(goal.current_queue_focus || null)}`,
      `next_action=${goal.next_action || ""}`,
      `expected_artifact=${goal.expected_artifact || ""}`,
      `stop_rule=${goal.stop_rule || ""}`,
      `checker=${goal.checker || ""}`,
      `ledger_delta=${goal.ledger_delta || ""}`,
      `progress_marker=${goal.current_progress_marker || ""} last_model_progress_marker=${goal.last_model_progress_marker || ""} last_model_pass_unix=${goal.last_model_pass_unix || 0}`,
      `required_observation_sources=${(goal.required_observation_sources || REQUIRED_OBSERVATION_SOURCES).join(",")}`,
      renderGoalReadSetSummary(goal.read_set || {}),
      `recent_goal_passes=${safeJson((goal.pass_history || []).slice(-3))}`,
    ].join("\n")),
  ].join("\n");
}

export const OVERSEER_GOAL_STATE_FILE_REL = "data/learning/overseer-goals.json";

// The overseer prompt is at the hard 80000-char cap (static rulebook ~35k +
// dynamic reserve ~45k), so there is no free budget: the goal context must earn a
// small, fixed footprint. It therefore carries only the actionable DIGEST of the
// goal read-set - strategic thread, active focus, lane liveness (live:0 = starved
// structural blocker), CVE + lead-scoped negative verdicts - and a pointer to the
// FULL read-set on disk (OVERSEER_GOAL_STATE_FILE_REL, every source + per-lane
// source_files + full catalog + ledgers). Global pipeline detail already lives in
// the SNAPSHOT/PIPELINE/PACKAGES prompt sections. Nothing is blinded: the prompt is
// a map, the file is the territory, read on demand.
export const OVERSEER_GOAL_CHANNELS = [
  { id: "goal_core", label: "GOAL CORE - strategic thread + active focus", weight: 46 },
  { id: "discovery_digest", label: "DISCOVERY LANES - liveness (live:0 = starved blocker)", weight: 16 },
  { id: "system_pointer", label: "SYSTEM + FULL READ-SET POINTER (cat for depth)", weight: 14 },
  { id: "focus_evidence", label: "FOCUS EVIDENCE - Gate-0 progress for the active lead", weight: 14 },
  { id: "cve_negative", label: "CVE + NEGATIVE VERDICTS - re-verify a stale dead", weight: 10 },
];

function activeGoalForPrompt(state = {}) {
  const active = Array.isArray(state.active) ? state.active : [];
  return (
    active.find((g) => g && g.id === DEFAULT_OVERSEER_GOAL_ID && String(g.status || "active") === "active") ||
    active[0] ||
    null
  );
}

// Thread-first ordering: objective/next_action/stop_rule lead so a tight clip
// never drops the strategic continuity the supervisor needs across passes.
function goalCoreLines(goal) {
  const focus = goal.current_queue_focus || null;
  const readSet = goal.read_set || {};
  const required = readSet.required_sources || REQUIRED_OBSERVATION_SOURCES;
  const statusSummary = required
    .map((s) => `${s}:${String(readSet.sources?.[s]?.status || "missing")}`)
    .join(",");
  const lines = [
    `objective=${clipText(goal.objective || "", 240)}`,
    `next_action=${clipText(goal.next_action || "", 280)}`,
    `stop_rule=${clipText(goal.stop_rule || "", 220)}`,
    `hypothesis=${clipText(goal.current_hypothesis || "", 200)}`,
  ];
  if (focus) {
    lines.push(
      `focus=${focus.lead_key || ""} kind:${focus.kind || ""} prio:${focus.priority ?? ""} reward:${focus.reward_ceiling_usd ?? ""} stage:${focus.stage || ""} status:${focus.status || ""}/${focus.status_substatus || ""}`,
      `focus_next=${clipText(focus.next_command || "", 180)}`,
    );
  } else {
    lines.push("focus=none (no critical queue row at reward>=100k or priority>=180)");
  }
  lines.push(
    `read_set_missing=${(readSet.missing_required || []).join(",") || "none"}`,
    `progress=marker:${goal.current_progress_marker || ""} last_marker:${goal.last_model_progress_marker || ""} last_pass_unix:${goal.last_model_pass_unix || 0}`,
    `read_set=${statusSummary}`,
    `checker=${clipText(goal.checker || "", 140)}`,
    `ledger_delta=${clipText(goal.ledger_delta || "", 120)}`,
  );
  return lines;
}

function focusEvidenceLines(sources) {
  const lines = [];
  const fb = sources.feedback_ledger?.recent_for_focus || [];
  if (fb.length) {
    for (const row of fb.slice(-2)) {
      lines.push(`fb u:${row.unix || 0} ${row.kind || ""} out:${row.outcome || ""} fail:${row.failure_class || ""} next:${clipText(row.next_action || "", 60)}`);
    }
  } else {
    lines.push("fb none-for-focus");
  }
  const pkgs = sources.package_status?.rows || [];
  if (pkgs.length) {
    for (const row of pkgs.slice(0, 2)) {
      lines.push(`pkg ${row.package || row.target || row.source || ""} status:${row.status || ""}/${row.status_substatus || ""} blocker:${row.blocker_class || ""}:${clipText(row.blocker_reason || "", 70)}`);
    }
  } else {
    lines.push("pkg none-for-focus");
  }
  const arts = sources.artifact_evidence?.candidates || [];
  lines.push(`artifacts=${arts.length}${arts[0] ? " e.g. " + (typeof arts[0] === "string" ? arts[0] : (arts[0].path || "")) : ""}`);
  return lines;
}

export function discoveryDigestLines(sources) {
  const dm = sources.discovery_methods || {};
  const lines = [];
  if (dm.queue_observed === false) {
    lines.push(`queue UNOBSERVED this pass (${dm.queue_unobserved_reason || "yield-plan producer unavailable"}); lane liveness unknown, NOT starved - do not act on lane starvation until a snapshot with source_available=true`);
    for (const m of dm.method_catalog || []) lines.push(`lane ${m.id} live:? UNOBSERVED`);
    if (!lines.length) lines.push("lane none (discovery catalog empty)");
    return lines;
  }
  for (const m of dm.method_catalog || []) {
    const top = (m.top_live_rows || [])[0];
    const topStr = top ? `${top.lead_key || top.lead || ""}:p${top.priority ?? ""}` : "-";
    const starved = Number(m.live_queue_count || 0) === 0 ? " STARVED" : "";
    lines.push(`lane ${m.id} live:${m.live_queue_count || 0} top:${topStr}${starved}`);
  }
  if (!lines.length) lines.push("lane none (discovery catalog empty)");
  return lines;
}

function cveNegativeLines(sources) {
  const cve = sources.cve_lifecycle || {};
  const neg = sources.negative_verdicts || {};
  const summary = cve.summary || {};
  const fp = neg.lead_specific_false_positives || [];
  const nfb = neg.lead_specific_negative_feedback || [];
  const nout = neg.lead_specific_negative_outcomes || [];
  const lines = [
    `cve rows:${summary.rows || 0} statuses:${clipText(safeJson(summary.statuses || {}), 120)}`,
    `negatives fp:${fp.length} neg_fb:${nfb.length} neg_out:${nout.length}`,
  ];
  if (fp[0]) lines.push(`fp ${fp[0].disproof_class || ""}:${clipText(fp[0].note || "", 80)}`);
  return lines;
}

function systemPointerLines(sources) {
  const rh = sources.runtime_health || {};
  const alerts = Array.isArray(rh.alerts) ? rh.alerts : [];
  return [
    `FULL_READ_SET=${OVERSEER_GOAL_STATE_FILE_REL} - all ${REQUIRED_OBSERVATION_SOURCES.length} sources, per-lane source_files, full catalog, ledgers; cat it for any STARVED lane or focus negative before trusting a dead/deferred verdict.`,
    `alerts=${alerts.length}:${alerts.slice(0, 3).map((a) => clipText(typeof a === "string" ? a : safeJson(a), 56)).join("|")}`,
  ];
}

const GOAL_CHANNEL_BUILDERS = {
  goal_core: (goal) => goalCoreLines(goal),
  discovery_digest: (goal) => discoveryDigestLines(goal.read_set?.sources || {}),
  system_pointer: (goal) => systemPointerLines(goal.read_set?.sources || {}),
  focus_evidence: (goal) => focusEvidenceLines(goal.read_set?.sources || {}),
  cve_negative: (goal) => cveNegativeLines(goal.read_set?.sources || {}),
};

function clipChannelToBudget(text, budget) {
  if (text.length <= budget) return text;
  const suffix = "\n...[clipped; full read-set on disk]";
  return text.slice(0, Math.max(0, budget - suffix.length)) + suffix;
}

// Build the lean, weight-budgeted prompt channels from structured goal state.
// Each channel is an actionable digest (never a copy of the pipeline); an absent
// source degrades to a short marker so a channel is never silently empty.
// contentBudget is split by weight; builders put the most actionable line first so
// clipping sheds only nice-to-have detail (which remains on disk).
export function overseerGoalPromptChannels(state = {}, contentBudget = 2700) {
  const total = Number(contentBudget) > 0 ? Number(contentBudget) : 2700;
  const weightSum = OVERSEER_GOAL_CHANNELS.reduce((s, c) => s + c.weight, 0) || 1;
  const goal = activeGoalForPrompt(state);
  return OVERSEER_GOAL_CHANNELS.map((channel) => {
    const budget = Math.max(60, Math.round((total * channel.weight) / weightSum));
    const lines = goal ? (GOAL_CHANNEL_BUILDERS[channel.id](goal) || []) : [];
    return {
      id: channel.id,
      label: channel.label,
      budget,
      text: clipChannelToBudget(lines.filter(Boolean).join("\n").trim(), budget),
    };
  });
}

// Assemble the channels into the final goal-context string the overseer prompt
// embeds. totalBudget bounds the whole section (channel content + labels) so the
// dynamic-prompt reserve accounting in buildPrompt stays honest.
export function renderOverseerGoalPromptContext(state = {}, totalBudget = 3000) {
  const total = Number(totalBudget) > 0 ? Number(totalBudget) : 3000;
  const labelOverhead = OVERSEER_GOAL_CHANNELS.reduce((s, c) => s + c.label.length + 6, 0);
  const contentBudget = Math.max(600, total - labelOverhead);
  const body = overseerGoalPromptChannels(state, contentBudget)
    .filter((c) => c.text)
    .map((c) => `[${c.label}]\n${c.text}`)
    .join("\n\n");
  return body || "goal_state=empty";
}

function sourceStatus(readSet = {}, source = "") {
  return String(readSet.sources?.[source]?.status || "missing");
}

function renderGoalReadSetSummary(readSet = {}) {
  const sources = readSet.sources || {};
  const statusSummary = (readSet.required_sources || REQUIRED_OBSERVATION_SOURCES)
    .map((source) => `${source}:${sourceStatus(readSet, source)}`)
    .join(",");
  const artifactRows = (sources.artifact_evidence?.candidates || []).slice(0, 4).map((row) => ({
    status: row.status,
    path: row.path,
    size: row.size,
    mtime_ms: row.mtime_ms,
    excerpt: row.excerpt ? clipText(row.excerpt, 180) : "",
  }));
  const packageRows = (sources.package_status?.rows || []).slice(0, 5).map((row) => ({
    package: row.package || row.target || row.source || "",
    status: row.status || "",
    substatus: row.status_substatus || "",
    blocker_class: row.blocker_class || "",
    blocker_reason: clipText(row.blocker_reason || "", 120),
  }));
  const negative = sources.negative_verdicts || {};
  const cve = sources.cve_lifecycle || {};
  const discovery = sources.discovery_methods || {};
  const variantSummary = discovery.live_signals?.variants || {};
  const compactCoverage = (coverage = {}) => ({
    target_count: coverage.target_count || 0,
    usable_inputs: coverage.usable_inputs || 0,
    ready_pairs: coverage.ready_pairs || 0,
    cached_pairs: coverage.cached_pairs || 0,
    kernel_ready_pairs: coverage.kernel_ready_pairs || 0,
    kernel_diffed_pairs: coverage.kernel_diffed_pairs || 0,
    missing_sample: (coverage.pairs || []).filter((row) => Array.isArray(row.missing_inputs) && row.missing_inputs.length).slice(0, 3).map((row) => ({
      old_build: row.old_build || "",
      new_build: row.new_build || "",
      missing_inputs: row.missing_inputs,
      missing_kernel_inputs: row.missing_kernel_inputs || [],
    })),
  });
  const methods = (discovery.method_catalog || []).map((row) => ({
    id: row.id,
    live_queue_count: row.live_queue_count ?? null,
    top_live_rows: (row.top_live_rows || []).slice(0, 2).map((r) => `${r.kind}:${r.lead_key || ""}:p${r.priority || ""}`),
  }));
  const ledgers = (sources.learning_ledgers?.files || []).map((row) => `${row.path}:${row.status}:size=${row.size || 0}`).slice(0, 12);
  return [
    `read_set_status=${statusSummary}`,
    `read_set_missing=${(readSet.missing_required || []).join(",") || "none"}`,
    `runtime_health=${jsonClip({
      alerts: sources.runtime_health?.alerts || [],
      queue_metrics: sources.runtime_health?.queue_metrics || {},
      queue_consistency: sources.runtime_health?.queue_consistency || {},
      resource_posture: sources.runtime_health?.resource_posture || {},
    }, 1200)}`,
    `token_efficiency=${jsonClip(sources.token_efficiency || {}, 1000)}`,
    `discovery_methods_token_policy=${discovery.token_policy || ""}`,
    `discovery_methods=${jsonClip(methods, 1800)}`,
    `discovery_live_signals=${jsonClip({
      queue_kinds: discovery.live_signals?.queue_kinds || {},
      variants: {
        rows: variantSummary.rows || 0,
        statuses: variantSummary.statuses || {},
        miss_review_statuses: variantSummary.miss_review_statuses || {},
        macos_coverage: compactCoverage(variantSummary.macos_coverage || {}),
      },
      conversion: discovery.live_signals?.conversion || {},
      research_intel: discovery.live_signals?.research_intel || {},
      fuzz_steering: discovery.live_signals?.fuzz_steering || {},
    }, 1500)}`,
    `artifact_evidence=${jsonClip(artifactRows, 1000)}`,
    `package_status=${jsonClip(packageRows, 1000)}`,
    `cve_lifecycle=${jsonClip({
      summary: {
        rows: cve.summary?.rows || 0,
        statuses: cve.summary?.statuses || {},
        all_statuses: cve.summary?.all_statuses || {},
        miss_review_statuses: cve.summary?.miss_review_statuses || {},
        macos_coverage: compactCoverage(cve.summary?.macos_coverage || {}),
        lifecycle_audit: {
          missing_count: cve.summary?.lifecycle_audit?.missing_count || 0,
          blocked_needs_diff: cve.summary?.lifecycle_audit?.blocked_needs_diff || 0,
          empty_locations: cve.summary?.lifecycle_audit?.empty_locations || 0,
          uncertified_diffs: cve.summary?.lifecycle_audit?.uncertified_diffs || 0,
        },
        queue_admission: {
          counts: cve.summary?.queue_admission?.counts || {},
          ready: cve.summary?.queue_admission?.ready || {},
        },
      },
      current_focus_matches: (cve.current_focus_matches || []).slice(0, 5),
      negative_check_contract: cve.negative_check_contract || "",
    }, 1800)}`,
    `negative_verdicts=${jsonClip({
      false_positive_count: (negative.lead_specific_false_positives || []).length,
      negative_feedback_count: (negative.lead_specific_negative_feedback || []).length,
      negative_outcome_count: (negative.lead_specific_negative_outcomes || []).length,
      false_positive_samples: (negative.lead_specific_false_positives || []).slice(0, 3),
      negative_feedback_samples: (negative.lead_specific_negative_feedback || []).slice(0, 3),
      negative_outcome_samples: (negative.lead_specific_negative_outcomes || []).slice(0, 3),
    }, 1400)}`,
    `learning_ledgers=${ledgers.join(",")}`,
    `architecture_rules=${(sources.architecture_rules?.evidence || []).map((row) => `${row.path}:${row.status}:size=${row.size || 0}`).join(",")}`,
  ].join("\n");
}

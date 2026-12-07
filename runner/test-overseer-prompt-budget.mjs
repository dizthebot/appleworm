#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import { clipPromptMiddle, clipPromptSection } from "./prompt-budget.mjs";
import { QUEUE_KIND, queueRowIsBlockerUnlock } from "./queue-kinds.mjs";
import { actionabilityOrderedYieldRows } from "./hunt-actionability.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const deploy = fs.readFileSync(path.join(root, "scripts", "deploy-m2.sh"), "utf8");

const short = "short context";
assert.equal(clipPromptSection(short, 100, "memory"), short, "short prompt sections must pass through unchanged");

const clipped = clipPromptSection("x".repeat(200), 80, "memory recall");
assert.ok(clipped.length <= 80, "clipped prompt section must not exceed its budget");
assert.match(clipped, /truncated \d+ chars from memory recall/, "clip marker must name the oversized section");
assert.ok(clipped.startsWith("x"), "clipper must preserve leading context");

const longPrompt = [
  "CORE INSTRUCTIONS",
  "x".repeat(300),
  "FINAL OUTPUT CONTRACT",
].join("\n");
const middleClipped = clipPromptMiddle(longPrompt, 120, "Claude overseer prompt");
assert.ok(middleClipped.length <= 120, "middle-clipped prompt must not exceed Claude budget");
assert.ok(middleClipped.startsWith("CORE INSTRUCTIONS"), "middle clipper must preserve prompt opening");
assert.ok(middleClipped.endsWith("FINAL OUTPUT CONTRACT"), "middle clipper must preserve final instructions");
assert.match(middleClipped, /truncated \d+ chars from Claude overseer prompt middle/, "middle clip marker must name the oversized prompt");

assert.match(
  source,
  /boundedPromptMemory\("current memory recall", \["recall"\], resourcePreflight\)/,
  "overseer prompt must bound appleworm-mem recall before model submission",
);
assert.match(
  source,
  /boundedPromptMemory\("intervention effect", \["effect"\], resourcePreflight, OVERSEER_PROMPT_EFFECT_CHARS\)/,
  "overseer prompt must bound appleworm-mem effect before model submission",
);
assert.match(
  source,
  /clipPromptSection\(pipelineSnapshot, OVERSEER_PROMPT_SNAPSHOT_CHARS, "full APPLEWORM snapshot"\)/,
  "overseer prompt must bound the rendered full snapshot section",
);
assert.match(
  source,
  /renderOverseerGoalPromptContext\(overseerGoalState, OVERSEER_PROMPT_GOAL_CHARS\)/,
  "overseer must assemble the lean channelized goal context from structured state",
);
assert.match(
  source,
  /clipPromptSection\(overseerGoalContext, OVERSEER_PROMPT_GOAL_CHARS, "overseer durable goal state"\)/,
  "overseer prompt must bound the lean goal context before model submission",
);
assert.match(
  source,
  /clipPromptSection\(pipeline, OVERSEER_PROMPT_PIPELINE_CHARS, "pipeline metrics prompt"\)/,
  "overseer prompt must bound the rendered pipeline metrics section",
);
for (const [expression, constant, label] of [
  ["recentPackages\\(\\)", "OVERSEER_PROMPT_PACKAGES_CHARS", "recent packages"],
  ["feedbackIssues\\(resourcePreflight\\)", "OVERSEER_PROMPT_FEEDBACK_CHARS", "structured issues"],
  ["loopHealth\\(\\)", "OVERSEER_PROMPT_LOOP_HEALTH_CHARS", "loop health"],
  ["topRecurringErrors\\(\\)", "OVERSEER_PROMPT_RECURRING_ERRORS_CHARS", "recurring errors"],
  ["stale", "OVERSEER_PROMPT_STALE_CHARS", "stale runtime"],
  ["caps", "OVERSEER_PROMPT_CAPS_CHARS", "capability health"],
  ["cli", "OVERSEER_PROMPT_CLI_CHARS", "CLI health"],
  ["dups", "OVERSEER_PROMPT_DUPS_CHARS", "duplicate audit"],
  ["intel", "OVERSEER_PROMPT_INTEL_CHARS", "CVE intel"],
]) {
  assert.match(
    source,
    new RegExp(`clipPromptSection\\(${expression}, ${constant}, "${label}"\\)`),
    `${label} must be clipped before prompt assembly`,
  );
}
const dynamicBudgetNames = [
  "OVERSEER_PROMPT_RECALL_CHARS",
  "OVERSEER_PROMPT_EFFECT_CHARS",
  "OVERSEER_PROMPT_SNAPSHOT_CHARS",
  "OVERSEER_PROMPT_WORK_MEMORY_CHARS",
  "OVERSEER_PROMPT_GOAL_CHARS",
  "OVERSEER_PROMPT_PIPELINE_CHARS",
  "OVERSEER_PROMPT_PACKAGES_CHARS",
  "OVERSEER_PROMPT_FEEDBACK_CHARS",
  "OVERSEER_PROMPT_LOOP_HEALTH_CHARS",
  "OVERSEER_PROMPT_RECURRING_ERRORS_CHARS",
  "OVERSEER_PROMPT_STALE_CHARS",
  "OVERSEER_PROMPT_CAPS_CHARS",
  "OVERSEER_PROMPT_CLI_CHARS",
  "OVERSEER_PROMPT_DUPS_CHARS",
  "OVERSEER_PROMPT_INTEL_CHARS",
];
const dynamicBudget = dynamicBudgetNames.reduce((sum, name) => {
  const match = source.match(new RegExp(`const ${name} = positiveInt\\([^,]+, (\\d+)\\)`));
  assert.ok(match, `missing ${name}`);
  return sum + Number(match[1]);
}, 0);
assert.ok(dynamicBudget <= 45000, `dynamic prompt budgets total ${dynamicBudget}, exceeding 45000-char reserve`);
assert.match(
  source,
  /const claudePrompt = clipPromptMiddle\(prompt, OVERSEER_CLAUDE_PROMPT_CHARS, "Claude overseer prompt"\)/,
  "overseer must clip the assembled prompt before Claude SDK submission",
);
assert.match(
  source,
  /prompt chars=\$\{prompt\.length\} cap=\$\{OVERSEER_CLAUDE_PROMPT_CHARS\}/,
  "overseer must report assembled prompt size on every model pass",
);
assert.match(
  source,
  /prompt is too long/i,
  "Claude overlength errors must be classified as fallback-worthy instead of aborting the overseer pass",
);
const claudePromptCap = source.match(/OVERSEER_CLAUDE_PROMPT_CHARS = positiveInt\(process\.env\.APPLEWORM_OVERSEER_CLAUDE_PROMPT_CHARS, (\d+)\)/);
assert.ok(claudePromptCap, "overseer must define a default Claude prompt cap");
assert.ok(
  Number(claudePromptCap[1]) <= 80000,
  "default Claude prompt cap must leave room for SDK/tool overhead",
);
assert.match(
  source,
  /prompt: claudePrompt,/,
  "Claude SDK query must receive the clipped overseer prompt",
);
assert.match(
  source,
  /const OVERSEER_PROMPT_SNAPSHOT_CHARS = positiveInt\(process\.env\.APPLEWORM_OVERSEER_PROMPT_SNAPSHOT_CHARS, 10000\)/,
  "default full-snapshot prompt budget must stay below the final Claude prompt cap",
);
assert.match(
  source,
  /const OVERSEER_PROMPT_PIPELINE_CHARS = positiveInt\(process\.env\.APPLEWORM_OVERSEER_PROMPT_PIPELINE_CHARS, 7000\)/,
  "default pipeline prompt budget must stay below the final Claude prompt cap",
);
assert.match(
  source,
  /overseerGoalModelSignal\(overseerGoalState, Math\.floor\(Date\.now\(\) \/ 1000\), OVERSEER_GOAL_STALE_SEC\)/,
  "durable goal signal must be part of model-pass gating",
);
assert.match(
  source,
  /recordOverseerGoalPassResult\(\{[\s\S]*file: OVERSEER_GOALS_FILE,[\s\S]*signals: overseerSignals,/,
  "overseer must persist durable goal pass results after model execution",
);
assert.match(
  source,
  /oracle_contract: compactPromptContract\(r\.oracle_contract \|\| null\)/,
  "overseer top queue snapshot must compact but preserve row oracle contracts",
);
assert.match(
  source,
  /conversion_contract: compactPromptContract\(r\.conversion_contract \|\| null\)/,
  "overseer top queue snapshot must compact but preserve variant-diff conversion contracts",
);

const snapshotStart = source.indexOf("function clip(s, n)");
const snapshotEnd = source.indexOf("function readJsonlFile", snapshotStart);
assert.ok(snapshotStart >= 0 && snapshotEnd > snapshotStart, "could not locate overseer snapshot rendering helpers");
const queueStatusStart = source.indexOf("function normalizedQueueStatusToken");
const queueStatusEnd = source.indexOf("function huntActionabilityStatusDeferred", queueStatusStart);
assert.ok(queueStatusStart >= 0 && queueStatusEnd > queueStatusStart, "could not locate queue status normalization helper");
const snapshotSandbox = {
  path,
  ROOT: root,
  QUEUE_KIND,
  overseerQueueRowIsBlockerUnlock: queueRowIsBlockerUnlock,
  __APPLEWORM_TEST_QUEUE_KINDS: { QUEUE_KIND },
  PIPELINE_LATEST_FILE: path.join(root, "data", "learning", "pipeline_latest.json"),
  OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS: 120,
  OVERSEER_SNAPSHOT_LONG_TEXT_CHARS: 180,
  OVERSEER_SNAPSHOT_CONTRACT_TEXT_CHARS: 90,
  OVERSEER_SNAPSHOT_ARRAY_ITEMS: 4,
  OVERSEER_SNAPSHOT_OBJECT_KEYS: 8,
  OVERSEER_SNAPSHOT_MAX_DEPTH: 2,
  clipPromptSection,
  overseerVisibleQueueRows(metrics = {}) {
    return metrics.yield_queue || [];
  },
  localDisabledRuntimeRowsHidden() {
    return 0;
  },
  canonicalPackageStatus(raw = "") {
    return String(raw || "").trim().toLowerCase();
  },
  packageStatusIsTerminal() {
    return false;
  },
  submitReadyHumanPackageHandoffRow() {
    return false;
  },
  huntActionabilityStatusDeferred() {
    return false;
  },
  // overseer.mjs imports the real orderer (be5c8e16); use it, not a stub.
  actionabilityOrderedYieldRows,
};
vm.runInNewContext(`${source.slice(queueStatusStart, queueStatusEnd)}
${source.slice(snapshotStart, snapshotEnd)}
globalThis.renderPipelineSnapshotContext = renderPipelineSnapshotContext;`, snapshotSandbox);

const hugeTail = "TAIL_SHOULD_NOT_SURVIVE_PROMPT_COMPACTION";
const hugeText = `${"x".repeat(12000)}${hugeTail}`;
const oversizedQueue = Array.from({ length: 15 }, (_, i) => ({
  rank: i + 1,
  kind: "hunt",
  lead_key: `lead-${i + 1}`,
  target: `target-${i + 1}`,
  priority: 100 - i,
  next_command: hugeText,
  why: hugeText,
  required_artifact: `required-${i + 1} ${hugeText}`,
  reject_if: `reject-${i + 1} ${hugeText}`,
  oracle_contract: {
    required_artifact: `oracle-required-${i + 1} ${hugeText}`,
    reject_if: `oracle-reject-${i + 1} ${hugeText}`,
    extra: hugeText,
  },
  conversion_contract: {
    required_artifact: `conversion-required-${i + 1} ${hugeText}`,
    reject_if: `conversion-reject-${i + 1} ${hugeText}`,
  },
  blockers: Array.from({ length: 12 }, (_, j) => ({ reason: `${j}-${hugeText}` })),
}));
const renderedSnapshot = snapshotSandbox.renderPipelineSnapshotContext({
  ok: true,
  path: "data/learning/pipeline_latest.json",
  payload: {
    generated_at: "2026-08-21T00:00:00.000Z",
    head: "5b5c6b1274d9aa0b6de262abb670b34f3bf3eaf1",
    metrics: {
      yield_queue: oversizedQueue,
      feedback_ledger: { recurring_errors: { signatures: Array.from({ length: 20 }, () => hugeText) } },
      history: { rows: Array.from({ length: 20 }, () => ({ note: hugeText })) },
      hunt_tactics: Array.from({ length: 10 }, () => ({ tactic: hugeText })),
    },
  },
});
assert.ok(
  renderedSnapshot.length < 60000,
  `oversized snapshot context must be compact before section clipping, got ${renderedSnapshot.length} chars`,
);
assert.match(renderedSnapshot, /lead-1/, "compacted snapshot must keep the top lead identity");
assert.match(renderedSnapshot, /oracle_contract/, "compacted snapshot must keep oracle contract field names");
assert.match(renderedSnapshot, /oracle-required-1/, "compacted snapshot must keep oracle contract required_artifact signal");
assert.match(renderedSnapshot, /reject-1/, "compacted snapshot must keep reject_if signal");
assert.doesNotMatch(renderedSnapshot, new RegExp(hugeTail), "compacted snapshot must drop oversized field tails");
assert.match(
  deploy,
  /'runner\/test-\*\.mjs'/,
  "M2 deploy gate must cover overseer prompt budget regression",
);

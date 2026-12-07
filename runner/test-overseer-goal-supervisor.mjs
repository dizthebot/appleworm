#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  DEFAULT_OVERSEER_GOAL_ID,
  REQUIRED_OBSERVATION_SOURCES,
  OVERSEER_GOAL_CHANNELS,
  OVERSEER_GOAL_STATE_FILE_REL,
  refreshOverseerGoalState,
  renderOverseerGoalContext,
  renderOverseerGoalPromptContext,
  overseerGoalModelSignal,
  overseerGoalPromptChannels,
  recordOverseerGoalPassResult,
  discoveryMethodsSource,
  discoveryDigestLines,
} from "./overseer-goal-supervisor.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-goal-supervisor-"));

function write(rel, body) {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, body);
  return file;
}

for (const rel of [
  "AGENTS.md",
  "CLAUDE.md",
  "docs/architecture.md",
  "docs/appleworm-seams.md",
  "docs/appleworm-events.md",
  "skills/feedback-loop-optimizer/SKILL.md",
  "skills/appleworm-pass-provenance/SKILL.md",
]) write(rel, `${rel} fixture\n`);

for (const rel of [
  "cmd/appleworm-mem/yield_next.go",
  "cmd/appleworm-mem/yield_execute.go",
  "runner/hunt.mjs",
  "runner/hunt-orchestrator.mjs",
  "runner/hunt-codex.mjs",
  "cmd/appleworm-mem/chain_synthesize.go",
  "cmd/appleworm-mem/yield_chain_synthesis.go",
  "cmd/appleworm-mem/chain.go",
  "skills/lead-combiner/SKILL.md",
  "skills/sideeffect-to-impact-upgrade/SKILL.md",
  "cmd/appleworm-mem/apple_cves.go",
  "cmd/appleworm-mem/apple_cves_variant_demand.go",
  "cmd/appleworm-mem/diff.go",
  "scripts/sync_variant_targets_from_advisories.py",
  "scripts/kernel-func-diff.py",
  "scripts/variant-refresh.sh",
  "scripts/macos-variant-stage.sh",
  "scripts/variant-kernel-stage.sh",
  "scripts/variant-transactional-rollback-leads.py",
  "skills/appleworm-cross-build-variant-scan/SKILL.md",
  "skills/hardening-bypass-hunter/SKILL.md",
  "cmd/appleworm-mem/research_intel.go",
  "cmd/appleworm-mem/research_intel_feed.go",
  "cmd/appleworm-mem/apple_cve_research_feed.go",
  "skills/appleworm-external-research-synthesis/SKILL.md",
  "internal/runners/fuzzrunner/fuzzrunner_test.go",
  "internal/runners/fuzzrunner/gate_anchor.go",
  "scripts/validate-campaigns.py",
  "config/campaigns/coretext-font-afl.json",
  "config/campaigns/imageio-afl.json",
  "runner/exploit-pattern-eval.mjs",
  "cmd/appleworm-mem/static_lead.go",
  "scripts/firmware-static-lead-generator.py",
  "scripts/variant-firmware-static-leads.sh",
  "scripts/variant-bootrom-pattern-replay.sh",
  "skills/firmware-static-leads/SKILL.md",
  "skills/signature-scan/SKILL.md",
  "cmd/appleworm-mem/package_status.go",
  "cmd/appleworm-mem/bounty.go",
  "cmd/appleworm-mem/yield_next_ledger_index.go",
  "skills/high-reward-recovery/SKILL.md",
  "skills/confirmed-lead-push/SKILL.md",
  "skills/apple-target-flags/SKILL.md",
  "skills/attack-surface-map/SKILL.md",
  "skills/memory-unsafe-radar/SKILL.md",
  "skills/xpc-entitlement-audit/SKILL.md",
  "skills/sandbox-tcc-bypass/SKILL.md",
  "skills/device-served-parser/SKILL.md",
  "skills/network-daemon-parser/SKILL.md",
]) write(rel, `${rel} fixture\n`);

const lead = "apple-cve-cve-2026-43719-macos-27-smb";
const evidenceRel = `work/leads/${lead}/evidence/APPLEWORM-VARIANT-MUTATION.log`;
write(evidenceRel, "TARGET_TRIGGER_SENT=true\nstatus=completed_no_crash\n");
write("data/learning/pipeline_latest.json", "{}");
write("data/self_audit_findings.json", "[]");
write("logs/self-audit.log", "doctor: healthy\n");
write("data/submitted_surfaces.json", "{}");
write("data/submitted_surfaces_portal_2026_07_10.json", "{}");
write("data/learning/suppress.json", "{}");
write("data/learning/interventions.jsonl", JSON.stringify({ unix: 10, change: "loop source fixture" }) + "\n");
write("data/learning/model_task_outcomes.jsonl", JSON.stringify({ unix: 11, task_class: "queue-kind:variant-mutation", outcome: "correct" }) + "\n");
write("data/learning/verification_evidence.jsonl", JSON.stringify({ unix: 12, lead, artifact: evidenceRel }) + "\n");
write("data/learning/outcomes.jsonl", JSON.stringify({ unix: 13, lead, outcome: "dead", note: "stale negative fixture" }) + "\n");
write("data/learning/false_positives.jsonl", JSON.stringify({ unix: 14, lead, outcome: "killed-fp", disproof_class: "stale-provenance", note: "old build" }) + "\n");
write("data/learning/feedback.jsonl", [
  JSON.stringify({ unix: 15, id: "a1", kind: "action", lead, action_type: "mutation" }),
  JSON.stringify({ unix: 16, id: "a1", kind: "observation", lead, outcome: "parsed", failure_class: "none", next_action: "modify", artifact: evidenceRel, oracle_result: "target triggered no crash" }),
  JSON.stringify({ unix: 17, id: "a2", kind: "observation", lead, outcome: "wall", failure_class: "stale-evidence", next_action: "retry-later", oracle_result: "old negative" }),
].join("\n") + "\n");

const packageDir = `submissions/1791180000-${lead}`;
write(`${packageDir}/PACKAGE_STATUS.json`, JSON.stringify({
  lead_key: lead,
  status: "hold",
  blocker_class: "target-flag-upgrade",
  blocker_reason: "needs stronger Gate-0 artifact",
}));

const metrics = {
  self_audit: { status: "fresh" },
  alerts: [],
  queue_metrics: { by_kind: { "variant-mutation": 1, "chain-upgrade": 1 } },
  resource_posture: { mode: "normal" },
  token_usage: { total_tokens_24h: 1234 },
  token_efficiency: { waste: { breadth_forced: 2, yield_escalation: 1 } },
  model_capability: { groups: [{ task: "variant-mutation", trust: "useful-verified" }] },
  log_telemetry: { counts: { errors: 0 } },
  conversion: { artifacts: 1, converted: 0 },
  research_intel: { sources: 3, cues: 8 },
  hunt_tactics: [{ tactic: "mutation", lead, score: 99, note: "next SIP-on mutation" }],
  hunt_recommendations: [{ kind: "patch-bypass", lead, priority: 95, note: "retackle changed leaf" }],
  capability_opportunities: [{ id: "variant-diff-throughput", kind: "capability-opportunity", priority: 70, why: "coverage gap" }],
  variants: {
    rows: 10,
    statuses: { diffed: 1, "needs-diff": 9 },
    miss_review_statuses: { required: 2 },
    macos_coverage: { ready_pairs: 1 },
    top: [{ lead, cve_id: "CVE-2026-43719", product: "macOS", component: "SMB", status: "diffed", status_substatus: "mutation-required", category: "memory_corruption", vuln_class: "oob-write" }],
  },
  yield_queue: [
    {
      kind: "variant-mutation",
      lead_key: lead,
      priority: 187,
      reward_ceiling_usd: 100000,
      stage: "runtime-mutation",
      skill: "filesystem-kext",
      next_command: `./bin/appleworm-mem yield-plan execute -kind apple-cve-variant-mutation -lead ${lead}`,
      execution_intent: { apple_cve_variant_mutation: { source_artifact: evidenceRel } },
      required_artifact: "SIP-on verify-vm artifact with TARGET_TRIGGER_SENT and crash/leak/no-crash parsed",
      reject_if: "no TARGET_TRIGGER_SENT or stale build",
    },
    { kind: "chain-upgrade", lead_key: "chain-lead", priority: 181, reward_ceiling_usd: 100000 },
    { kind: "static-lead", lead_key: "static-lead", priority: 180, reward_ceiling_usd: 100000 },
  ],
};

const stateFile = path.join(root, "data", "learning", "overseer-goals.json");
const state = refreshOverseerGoalState({ root, file: stateFile, metrics, now: 100 });
const goal = state.active.find((row) => row.id === DEFAULT_OVERSEER_GOAL_ID);
assert.ok(goal, "default critical-vuln goal must exist");
assert.match(goal.objective, /critical confirmed Apple vulnerabilities/, "goal must optimize landing critical confirmed vulns");
assert.equal(goal.current_queue_focus.lead_key, lead, "goal must derive focus from highest-EV queue row");
assert.equal(goal.read_set.missing_required.length, 0, `read set must cover every required source: ${goal.read_set.missing_required.join(",")}`);
for (const required of [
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
]) {
  assert.ok(REQUIRED_OBSERVATION_SOURCES.includes(required), `required source ${required} must be declared`);
  assert.ok(goal.read_set.sources[required], `read set must include ${required}`);
}

assert.ok(goal.read_set.sources.discovery_methods.method_catalog.length >= 8, "discovery catalog must cover all major lead generation methods");
for (const id of [
  "yield-queue-hunting",
  "threat-model-chain-synthesis",
  "apple-cve-diff",
  "variant-analysis",
  "public-research-intel",
  "fuzzing-corpus-campaigns",
  "static-and-firmware-leads",
  "package-feedback-retackle",
  "surface-skill-methods",
]) {
  assert.ok(goal.read_set.sources.discovery_methods.method_catalog.some((row) => row.id === id), `missing discovery method ${id}`);
}
const cveDiffMethod = goal.read_set.sources.discovery_methods.method_catalog.find((row) => row.id === "apple-cve-diff");
assert.ok(cveDiffMethod.queue_kinds.includes("variant-needs-diff"), "goal discovery catalog must count variant-needs-diff lifecycle rows in the Apple CVE lane");
assert.ok(cveDiffMethod.queue_kinds.includes("variant-miss-review"), "goal discovery catalog must count variant miss-review lifecycle rows in the Apple CVE lane");
const fuzzingMethod = goal.read_set.sources.discovery_methods.method_catalog.find((row) => row.id === "fuzzing-corpus-campaigns");
assert.ok(fuzzingMethod.queue_kinds.includes("parser-audit-backlog"), "goal discovery catalog must count parser audit backlog rows");
const staticMethod = goal.read_set.sources.discovery_methods.method_catalog.find((row) => row.id === "static-and-firmware-leads");
assert.ok(staticMethod.queue_kinds.includes("finding-audit"), "goal discovery catalog must count finding audit rows");
assert.ok(staticMethod.queue_kinds.includes("webkit-sanitizer-lead"), "goal discovery catalog must count WebKit sanitizer rows");
assert.match(goal.read_set.sources.discovery_methods.token_policy, /catalog\/counts\/excerpts only/, "discovery read-set must be token-bounded");
assert.equal(goal.read_set.sources.artifact_evidence.status, "read", "named evidence artifact must be read");
assert.equal(goal.read_set.sources.package_status.rows[0].status, "hold", "package lifecycle state must be read");
assert.equal(goal.read_set.sources.negative_verdicts.lead_specific_negative_feedback.length, 1, "lead negative feedback must be visible");
assert.equal(goal.read_set.sources.negative_verdicts.lead_specific_false_positives.length, 1, "lead false-positive rows must be visible");
assert.equal(goal.read_set.sources.cve_lifecycle.current_focus_matches.length, 1, "focused CVE lifecycle row must be visible");

assert.match(overseerGoalModelSignal(state, 100, 3600), /bootstrap/, "fresh goal must request one bootstrap model pass");
const result = [
  "NO-CHANGE: hunter has a live bounded mutation row; let it run.",
  "GOAL-UPDATE current_hypothesis: queue is now advancing; watch for package/Gate-0 delta.",
  "GOAL-UPDATE next_action: wait for changed feedback artifact or package status before another model pass.",
  "GOAL-UPDATE expected_artifact: changed feedback observation or package status.",
  "GOAL-UPDATE stop_rule: no rerun until progress marker changes or six-hour stale window.",
  "GOAL-UPDATE checker: feedback ledger and package status.",
  "GOAL-UPDATE ledger_delta: none this pass.",
].join("\n");
const recorded = recordOverseerGoalPassResult({ file: stateFile, state, result, signals: ["goal:bootstrap"], now: 120 });
const recordedGoal = recorded.active.find((row) => row.id === DEFAULT_OVERSEER_GOAL_ID);
assert.match(recordedGoal.current_hypothesis, /queue is now advancing/, "GOAL-UPDATE fields must persist");
assert.equal(overseerGoalModelSignal(recorded, 121, 3600), "", "unchanged progress marker must not spend tokens again before stale window");
assert.match(overseerGoalModelSignal(recorded, 4000, 3600), /stale-no-progress/, "stale unchanged marker must wake the model");

const context = renderOverseerGoalContext(recorded);
assert.match(context, /discovery_methods/, "rendered context must include discovery catalog");
assert.match(context, /negative_verdicts/, "rendered context must include negative verdict checks");
assert.match(context, /critical confirmed Apple vulnerabilities/, "rendered context must preserve the strategic focus");

// Lean, weight-budgeted prompt channels built from structured goal state: the
// overseer prompt carries only the actionable digest, never a copy of the pipeline,
// and points to the full read-set on disk so no lane or verdict is blinded.
const goalChannels = overseerGoalPromptChannels(state, 2700);
const goalChannelById = Object.fromEntries(goalChannels.map((c) => [c.id, c]));
for (const expected of OVERSEER_GOAL_CHANNELS.map((c) => c.id)) {
  assert.ok(goalChannelById[expected], `goal channel ${expected} must exist`);
}
assert.match(goalChannelById.goal_core.text, /objective=/, "goal core retains the strategic objective");
assert.match(goalChannelById.goal_core.text, /focus=/, "goal core names the active focus lead");
assert.match(goalChannelById.discovery_digest.text, /lane /, "discovery digest lists the discovery lanes");
assert.match(goalChannelById.cve_negative.text, /negatives /, "cve/negative channel surfaces the negative-verdict counts");
assert.ok(goalChannelById.system_pointer.text.includes(OVERSEER_GOAL_STATE_FILE_REL), "system pointer names the on-disk full read-set so nothing is blinded");
for (const c of goalChannels) {
  assert.ok(c.text.length <= c.budget, `channel ${c.id} stays within its weight budget (${c.text.length}<=${c.budget})`);
}
// Budget invariant must hold even at a LOW configured budget: channel budgets
// must sum within the content budget, else the assembled digest overflows and
// buildPrompt's outer clip head/tail-guillotines it (regression: a hard per-channel
// floor broke this below ~1500).
const lowChannels = overseerGoalPromptChannels(state, 900);
const lowSum = lowChannels.reduce((s, c) => s + c.budget, 0);
assert.ok(lowSum <= 900 + OVERSEER_GOAL_CHANNELS.length, `channel budgets must sum within the content budget at a low budget: ${lowSum}`);

// Assembled context fits the goal budget AND keeps the anti-blinding signals.
const goalPrompt = renderOverseerGoalPromptContext(state, 3000);
assert.ok(goalPrompt.length <= 3000, `assembled goal context fits the 3000 budget: ${goalPrompt.length}`);
for (const needle of ["lane ", "negatives ", OVERSEER_GOAL_STATE_FILE_REL]) {
  assert.ok(goalPrompt.includes(needle), `assembled goal context must retain "${needle}"`);
}

// Conversion focus: a held package that already has a runtime artifact and a
// convertible blocker must be preferred over a new hunt lead, so the overseer
// ships finished primitives instead of hunting fresh ones.
{
  const convMetrics = { yield_queue: [{ kind: "high-reward-lead", lead_key: "new-hunt-lead", priority: 190, reward_ceiling_usd: 250000 }] };
  const convRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-conv-"));
  const pkg = path.join(convRoot, "submissions", "1790000001-held-with-artifact");
  fs.mkdirSync(path.join(pkg, "apple", "evidence"), { recursive: true });
  fs.writeFileSync(path.join(pkg, "PACKAGE_STATUS.json"), JSON.stringify({ status: "hold", blocker_class: "impact-upgrade", lead_key: "held-lead-xyz", reward_ceiling_usd: 100000 }));
  fs.writeFileSync(path.join(pkg, "apple", "evidence", "crash.ips"), "fake crash ips");
  const convState = refreshOverseerGoalState({ root: convRoot, file: path.join(convRoot, "data", "learning", "overseer-goals.json"), metrics: convMetrics, now: 200 });
  const convFocus = convState.active.find((g) => g.id === DEFAULT_OVERSEER_GOAL_ID).current_queue_focus;
  assert.equal(convFocus.kind, "package-conversion", "focus must prefer converting a built held package over a new hunt lead");
  assert.equal(convFocus.lead_key, "held-lead-xyz", "conversion focus must name the held package's lead");

  // No convertible package -> falls back to the top hunt lead.
  const convRoot2 = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-conv2-"));
  const convState2 = refreshOverseerGoalState({ root: convRoot2, file: path.join(convRoot2, "data", "learning", "overseer-goals.json"), metrics: convMetrics, now: 201 });
  const convFocus2 = convState2.active.find((g) => g.id === DEFAULT_OVERSEER_GOAL_ID).current_queue_focus;
  assert.equal(convFocus2.kind, "high-reward-lead", "with no convertible package, focus falls back to the top hunt lead");

  // A held package WITHOUT a runtime artifact must not become the conversion focus.
  const convRoot3 = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-conv3-"));
  const pkg3 = path.join(convRoot3, "submissions", "1790000002-held-no-artifact");
  fs.mkdirSync(pkg3, { recursive: true });
  fs.writeFileSync(path.join(pkg3, "PACKAGE_STATUS.json"), JSON.stringify({ status: "hold", blocker_class: "impact-upgrade", lead_key: "no-art" }));
  const convState3 = refreshOverseerGoalState({ root: convRoot3, file: path.join(convRoot3, "data", "learning", "overseer-goals.json"), metrics: convMetrics, now: 202 });
  const convFocus3 = convState3.active.find((g) => g.id === DEFAULT_OVERSEER_GOAL_ID).current_queue_focus;
  assert.equal(convFocus3.kind, "high-reward-lead", "a held package without a runtime artifact must not become the conversion focus");

  // A chain-only held package (even with a runtime artifact) must NOT become the conversion focus:
  // it needs a full exploit chain, not a bounded conversion push, so fixating on it froze the goal
  // marker (AIFF/mdworker 1789714494). It falls back to the hunt lead instead.
  const convRoot4 = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-conv4-"));
  const pkg4 = path.join(convRoot4, "submissions", "1790000003-chain-only-built");
  fs.mkdirSync(path.join(pkg4, "apple", "evidence"), { recursive: true });
  fs.writeFileSync(path.join(pkg4, "PACKAGE_STATUS.json"), JSON.stringify({ status: "hold", blocker_class: "chain-only", lead_key: "chain-only-lead", reward_ceiling_usd: 100000 }));
  fs.writeFileSync(path.join(pkg4, "apple", "evidence", "crash.ips"), "fake crash ips");
  const convState4 = refreshOverseerGoalState({ root: convRoot4, file: path.join(convRoot4, "data", "learning", "overseer-goals.json"), metrics: convMetrics, now: 203 });
  const convFocus4 = convState4.active.find((g) => g.id === DEFAULT_OVERSEER_GOAL_ID).current_queue_focus;
  assert.equal(convFocus4.kind, "high-reward-lead", "a chain-only held package must not become the conversion focus (needs a chain, not a conversion)");

  fs.rmSync(convRoot, { recursive: true, force: true });
  fs.rmSync(convRoot2, { recursive: true, force: true });
  fs.rmSync(convRoot3, { recursive: true, force: true });
  fs.rmSync(convRoot4, { recursive: true, force: true });
}


{
  // Unobserved queue (producer killed on deadline) must NOT paint lanes STARVED.
  const injectedOnly = [{ kind: "capability-opportunity", lead: "capability-opportunity:x", priority: 150 }];
  const unobserved = discoveryMethodsSource(os.tmpdir(), {
    yield_queue: injectedOnly,
    queue_metrics: { source_available: false, source_unavailable_reason: "producer exceeded the 120000ms deadline (SIGTERM)" },
  });
  assert.equal(unobserved.queue_observed, false);
  assert.ok(unobserved.method_catalog.length > 0);
  for (const m of unobserved.method_catalog) assert.equal(m.live_queue_count, null, `${m.id} live count must be unknown when queue unobserved`);
  const uLines = discoveryDigestLines({ discovery_methods: unobserved });
  assert.ok(uLines.every((l) => !/STARVED/.test(l)), "unobserved queue must not emit STARVED");
  assert.match(uLines[0], /UNOBSERVED/);
  assert.match(uLines[0], /120000ms deadline/);

  // Opposite edge: an OBSERVED but empty queue is a real absence and still alerts STARVED.
  const observedEmpty = discoveryMethodsSource(os.tmpdir(), { yield_queue: [], queue_metrics: { source_available: true } });
  assert.equal(observedEmpty.queue_observed, true);
  const eLines = discoveryDigestLines({ discovery_methods: observedEmpty });
  assert.ok(eLines.length > 0 && eLines.every((l) => /live:0 .*STARVED$/.test(l)), "observed empty queue must still report STARVED");

  // Observed queue with a live variant-diff row: that lane is live, not starved; legacy metrics with no queue_metrics stay observed.
  const live = discoveryMethodsSource(os.tmpdir(), { yield_queue: [{ kind: "variant-diff", lead_key: "v1", priority: 90 }] });
  assert.equal(live.queue_observed, true);
  const liveLane = live.method_catalog.find((m) => m.queue_kinds.includes("variant-diff"));
  assert.ok(liveLane && liveLane.live_queue_count >= 1);
  const lLines = discoveryDigestLines({ discovery_methods: live });
  assert.ok(lLines.some((l) => l.startsWith(`lane ${liveLane.id} live:`) && !l.endsWith("STARVED")));
}

fs.rmSync(root, { recursive: true, force: true });

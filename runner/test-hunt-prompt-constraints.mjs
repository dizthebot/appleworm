#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AGENTIC_REVIEW_LANE_CONTRACT, COREDEVICE_JSON_OUTPUT_CONTRACT, DYLD_CACHE_IMAGE_CONTRACT, HUNTER_SOURCE_MAINTENANCE_CONTRACT, HUNT_WORK_ORDER_ANCHOR_TOKEN, LOOP_ENGINEERING_CONTRACT, META_EVOLUTION_OBSERVE_CONTRACT, PARSER_DEAD_CODE_GATE, PROJECT_SKILL_RESOLUTION_CONTRACT, VARIANT_STAGING_CONTRACT, huntWorkOrderAnchor } from "./hunter-contracts.mjs";
import { HIGH_REWARD_YIELD_PREEMPT_KINDS, VARIANT_YIELD_KINDS } from "./queue-kinds.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");
const legacySource = fs.readFileSync(path.join(root, "runner", "hunt.mjs"), "utf8");
const runAutonomous = fs.readFileSync(path.join(root, "scripts", "run-autonomous.sh"), "utf8");
const sourceRelay = fs.readFileSync(path.join(root, "scripts", "appleworm-source-relay.sh"), "utf8");
const k3Source = fs.readFileSync(path.join(root, "runner", "hunt-k3.mjs"), "utf8");
const codexSource = fs.readFileSync(path.join(root, "runner", "hunt-codex.mjs"), "utf8");
const mlxSource = fs.readFileSync(path.join(root, "runner", "hunt-mlx.mjs"), "utf8");
const basePrompt = fs.readFileSync(path.join(root, "prompts", "hunter-base.md"), "utf8");
const basePromptMlx = fs.readFileSync(path.join(root, "prompts", "hunter-base-mlx.md"), "utf8");
const contracts = fs.readFileSync(path.join(root, "runner", "hunter-contracts.mjs"), "utf8");
const feedbackSkill = fs.readFileSync(path.join(root, "skills", "feedback-loop-optimizer", "SKILL.md"), "utf8");
const provenanceSkill = fs.readFileSync(path.join(root, "skills", "appleworm-pass-provenance", "SKILL.md"), "utf8");
const parserDeadCodeSkill = fs.readFileSync(path.join(root, "skills", "parser-dead-code-gate", "SKILL.md"), "utf8");
const rulebookEvalScenarios = fs.readFileSync(path.join(root, "skills", "appleworm-rulebook-eval", "evaluations.md"), "utf8");
const repoSkillNames = new Set(
  fs.readdirSync(path.join(root, "skills"), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .filter((entry) => fs.existsSync(path.join(root, "skills", entry.name, "SKILL.md")))
    .map((entry) => entry.name),
);

assert.doesNotMatch(
  contracts,
  /exits 3 the producer genuinely publishes no restore image/,
  "AppleDB rc=3 is an index gap and must not be classified as producer absence",
);
assert.match(
  contracts,
  /softwareupdate --list-full-installers[\s\S]*producer-absent/,
  "variant demand must consult Apple's full-installer catalog before typing producer-absent",
);

function fencedShellBlocks(text) {
  const blocks = [];
  const re = /```(?:sh|bash|shell)\n([\s\S]*?)```/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    blocks.push(match[1]);
  }
  return blocks;
}

function skillMarkdownFiles() {
  return fs.readdirSync(path.join(root, "skills"), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => path.join(root, "skills", entry.name, "SKILL.md"))
    .filter((file) => fs.existsSync(file));
}

function contractReachesPrompts(contractName) {
  // Functions appear in source order: buildEscalationPrompt, buildYieldQueuePrompt, buildBasePrompt, buildPrompt.
  const names = ["function buildEscalationPrompt", "function buildYieldQueuePrompt", "function buildBasePrompt", "function buildPrompt"];
  const indices = names.map((n) => source.indexOf(n));
  if (indices.some((i) => i === -1)) return false;
  for (let i = 0; i < 3; i++) {
    const start = indices[i];
    const end = indices[i + 1];
    const occurrence = source.indexOf(contractName, start);
    if (occurrence === -1 || occurrence >= end) return false;
  }
  return true;
}

assert.doesNotMatch(
  source,
  /function reapOrphanVMs\s*\(/,
  "hunter must not mutate the Tart store outside verify-vm's lifecycle lock; verify-vm reaps orphan clones under that lock",
);

assert.match(
  source,
  /HUNTER_BASE_PROMPT_FILE/,
  "hunter must reference the shared hunter-base.md prompt file",
);
assert.match(
  source,
  /function buildBasePrompt\(caps\)/,
  "hunter must load and substitute the shared base prompt",
);
assert.match(
  source,
  /buildBasePrompt\(caps\)[\s\S]*\.replace\(/,
  "hunter must substitute placeholders into the shared base prompt",
);
assert.match(
  source,
  /const PROMPT_TOTAL_MAX = positiveInt\(process\.env\.APPLEWORM_PROMPT_TOTAL_MAX,\s*\d+\)/,
  "hunter breadth prompts must have an explicit final total prompt cap",
);
const hunterPromptCap = source.match(/const PROMPT_TOTAL_MAX = positiveInt\(process\.env\.APPLEWORM_PROMPT_TOTAL_MAX,\s*(\d+)\)/);
assert.ok(hunterPromptCap, "hunter must define a default Claude breadth payload cap");
assert.ok(
  Number(hunterPromptCap[1]) <= 64000,
  "default Claude hunter prompt cap must stay below the observed 80k rejection threshold and reserve provider overhead",
);
assert.match(
  source,
  /const PROMPT_CAPS = \{[\s\S]*total: PROMPT_TOTAL_MAX[\s\S]*\}/,
  "default hunter prompt caps must include the final total prompt cap",
);
assert.match(
  source,
  /const CODEX_PROMPT_CAPS = \{[\s\S]*total: positiveInt\(process\.env\.APPLEWORM_CODEX_PROMPT_TOTAL_MAX/,
  "Codex hunter prompt caps must include a backend-specific final total cap",
);
assert.match(
  runAutonomous,
  /APPLEWORM_CODEX_PROMPT_TOTAL_MAX:-36000/,
  "live launcher must keep Codex fallback prompt budget compact by default",
);
assert.match(
  runAutonomous,
  /APPLEWORM_CODEX_CYCLE_STALL_MS:-1800000/,
  "live launcher must recycle stalled Codex fallback cycles faster than the raw runner default",
);
assert.match(
  source,
  /const MLX_PROMPT_CAPS = \{[\s\S]*total: positiveInt\(process\.env\.APPLEWORM_MLX_PROMPT_TOTAL_MAX/,
  "MLX hunter prompt caps must include a backend-specific final total cap",
);
assert.match(
  source,
  /function clipPromptTotal\(prompt, caps = PROMPT_CAPS, label = "hunter breadth prompt"\)[\s\S]*clipPromptText\(prompt, caps\?\.total \|\| PROMPT_TOTAL_MAX, label\)/,
  "hunter must route final breadth prompt text through the total prompt cap",
);
assert.match(
  source,
  /function buildPrompt\(focusClass, caps = PROMPT_CAPS\)[\s\S]*return clipPromptTotal\(prompt, caps\);/,
  "buildPrompt must cap the final assembled breadth prompt before backend submission",
);
assert.match(
  source,
  /function finalBackendPromptPayload\(prompt, wrapper, caps, targeted, label\)[\s\S]*wrapper\(prompt\)[\s\S]*targeted \? payload : clipPromptTotal\(payload, caps, label\)/,
  "backend wrappers must be included in the final breadth-prompt cap while targeted prompts remain uncapped",
);
// A hunt payload that reads as a context reload gets answered with an operator question and zero tool
// calls (measured 42/245 claude cycles on 2026-09-11/12). Every backend payload must therefore LEAD with
// the non-interactive work-order anchor, before the wrapper text and before the final cap.
assert.match(
  source,
  /function finalBackendPromptPayload\(prompt, wrapper, caps, targeted, label\)\s*\{\s*const payload = `\$\{huntWorkOrderAnchor\(Boolean\(targeted\)\)\}\\n\\n\$\{wrapper\(prompt\)\}`;/,
  "every backend payload must be prefixed with the hunt work-order anchor before the wrapper text",
);
assert.match(
  source,
  /^import \{[\s\S]*?\bhuntWorkOrderAnchor\b[\s\S]*?\} from "\.\/hunter-contracts\.mjs";/m,
  "hunter must import the shared work-order anchor rather than inlining its own copy",
);
for (const targeted of [true, false]) {
  const anchor = huntWorkOrderAnchor(targeted);
  assert.equal(anchor.indexOf(HUNT_WORK_ORDER_ANCHOR_TOKEN), 0, "work-order anchor must be the first text the model reads");
  assert.match(anchor, /authorized Apple Security Bounty defensive research/, "anchor must frame the cycle as authorized defensive research");
  assert.match(anchor, /no interactive operator attached/, "anchor must state the session has no interactive operator");
  assert.match(anchor, /record the blocker with the typed/, "anchor must tell a blocked cycle to record a typed blocker and move on");
  assert.match(anchor, /wasted its lease/, "anchor must frame a no-artifact/no-blocker cycle as a wasted lease, not a coercive failure");
  assert.match(anchor, /operator-chat output style in CLAUDE\.md governs interactive operator turns only/, "anchor must override the operator-chat style that produced the menu replies");
  assert.ok(!/EXECUTE NOW|FORBIDDEN RESPONSES|UNATTENDED|No human is present|FAILED cycle|bypass the usual/i.test(anchor), "anchor must not use coercive jailbreak-style framing that triggers model refusals");
  assert.match(anchor, /feedback action\|observation/, "anchor must still require the closing memory writes");
  // Opposite edge: the anchor may never be large enough for the final total cap to eat it. clipText
  // keeps the head 60% of the smallest backend cap (MLX total 48000), so stay far under that window.
  assert.ok(anchor.length < 4000, `work-order anchor must stay small enough to survive every backend cap (len=${anchor.length})`);
}
assert.match(huntWorkOrderAnchor(true), /leased lead named below/, "targeted payloads must be ordered onto the leased lead");
assert.match(huntWorkOrderAnchor(false), /assigned focus class below/, "breadth payloads must be ordered onto the assigned focus class");
assert.notEqual(huntWorkOrderAnchor(true), huntWorkOrderAnchor(false), "escalation and breadth work orders must name different assignments");
assert.match(
  source,
  /finalBackendPromptPayload\(prompt, codexPrompt, promptCaps\(true, false\), Boolean\(lead\), "codex hunter payload"\)/,
  "Codex must cap the final wrapped breadth payload",
);
assert.match(
  source,
  /finalBackendPromptPayload\(prompt, codexPrompt, promptCaps\(false, false\), Boolean\(lead\), `\$\{providerID\} hunter payload`\)/,
  "OpenAI-compatible providers must cap the final wrapped breadth payload",
);
assert.match(
  source,
  /finalBackendPromptPayload\(prompt, \(value\) => claudePromptFor\(value, lead\), PROMPT_CAPS, Boolean\(lead\), "claude hunter payload"\)/,
  "Claude must cap the final wrapped breadth payload",
);
const escalationStart = source.indexOf("function buildEscalationPrompt");
const escalationEnd = source.indexOf("function buildYieldQueuePrompt", escalationStart);
assert.ok(escalationStart >= 0 && escalationEnd > escalationStart, "could not locate escalation prompt function");
assert.doesNotMatch(
  source.slice(escalationStart, escalationEnd),
  /clipPromptTotal|PROMPT_TOTAL_MAX/,
  "targeted escalation prompts must not be shortened by the breadth final cap",
);
const yieldPromptStart = source.indexOf("function buildYieldQueuePrompt");
const yieldPromptEnd = source.indexOf("function buildBasePrompt", yieldPromptStart);
assert.ok(yieldPromptStart >= 0 && yieldPromptEnd > yieldPromptStart, "could not locate yield prompt function");
assert.doesNotMatch(
  source.slice(yieldPromptStart, yieldPromptEnd),
  /clipPromptTotal|PROMPT_TOTAL_MAX/,
  "targeted yield prompts must not be shortened by the breadth final cap",
);

assert.match(basePrompt, /AGENTS\.md/, "base prompt must reference AGENTS.md");
assert.match(basePrompt, /CLAUDE\.md/, "base prompt must reference CLAUDE.md");
assert.match(basePrompt, /0-CLICK ATTACK SURFACE/, "base prompt must prioritize 0-click attack surface");
assert.match(basePrompt, /STRUCTURE-PRESERVING GUIDED FUZZING/, "base prompt must require structure-preserving fuzzing");
assert.match(basePrompt, /BANNED: blind \/ random \/ non-structure-preserving fuzzing/, "base prompt must ban blind fuzzing");
assert.match(basePrompt, /BUILD YOUR OWN HARNESS/, "base prompt must empower harness building");
assert.match(basePrompt, /VARIANT DIFF IS AN ADDENDUM, NOT THE ENGINE/, "base prompt must treat variant diff as addendum");
assert.match(basePrompt, /DYNAMIC FREEWHEEL PASS/, "base prompt must require the all-surface dynamic freewheel pass");
assert.match(basePrompt, /persistent or cross-phase consumer/, "dynamic freewheel must force cross-phase consumer analysis");
assert.ok(
  repoSkillNames.has("dynamic-freewheel") || !/\bdynamic-freewheel\b/.test(basePrompt),
  "base prompt must not name dynamic-freewheel as a repository skill unless skills/dynamic-freewheel/SKILL.md exists",
);
assert.match(basePrompt, /iOS\/iPadOS/, "base prompt must include iOS/iPadOS variant expansion");
assert.match(basePrompt, /FLAG_CAPTURED/, "base prompt must drive Apple Target Flag conversion");
assert.match(basePrompt, /COMPLETE THE SUBMISSION BUNDLE/, "base prompt must require submission bundle completion");
assert.match(basePrompt, /FIX THE GAP/, "base prompt must direct autonomous submission repair");
assert.match(basePrompt, /COST DISCIPLINE/, "base prompt must enforce token cost discipline");
assert.match(
  PROJECT_SKILL_RESOLUTION_CONTRACT,
  /repository-local APPLEWORM skills[\s\S]*skills\/<name>\/SKILL\.md[\s\S]*read the file directly/,
  "shared project-skill contract must resolve APPLEWORM skills through repository files",
);
assert.match(
  PROJECT_SKILL_RESOLUTION_CONTRACT,
  /installed global\/system skills[\s\S]*normal installed-skill mechanism/i,
  "shared project-skill contract must preserve installed skill loading",
);
assert.match(
  META_EVOLUTION_OBSERVE_CONTRACT,
  /variant-miss-review[\s\S]*variant-miss-fix[\s\S]*Do NOT run.*appleworm-mem observe/is,
  "shared meta-evolution contract must keep variant-miss-review from emitting coverage-oriented observe rows",
);
assert.match(
  source,
  /META_EVOLUTION_OBSERVE_CONTRACT[\s\S]*Run ONE focused conversion cycle/,
  "Claude/yield prompts must include the meta-evolution observe exception before closeout instructions",
);
assert.match(
  codexSource,
  /META_EVOLUTION_OBSERVE_CONTRACT/,
  "Codex fallback prompt must include the meta-evolution observe exception",
);
assert.match(
  k3Source,
  /META_EVOLUTION_OBSERVE_CONTRACT/,
  "K3 fallback prompt must include the meta-evolution observe exception",
);
assert.match(
  mlxSource,
  /META_EVOLUTION_OBSERVE_CONTRACT/,
  "MLX fallback prompt must include the meta-evolution observe exception",
);
assert.match(basePrompt, /\$\{PROJECT_SKILL_RESOLUTION_CONTRACT\}/, "base prompt must render the project-skill resolution contract");
assert.match(
  codexSource,
  /replace\(\/\\\$\\\{PROJECT_SKILL_RESOLUTION_CONTRACT\\\}\/g, PROJECT_SKILL_RESOLUTION_CONTRACT\)/,
  "Codex base prompt must substitute the project-skill resolution contract",
);

assert.match(
  basePrompt,
  /APPLE CVE PRE-LEASE CACHE GATE/,
  "hunt base prompt must make the CVE cache gate explicit",
);
assert.match(
  basePrompt,
  /skills\/appleworm-pass-provenance\/SKILL\.md/,
  "base prompt must load the APPLEWORM pass provenance skill at cycle start",
);
assert.match(
  basePrompt,
  /TRANSIENT-INFRA IS NEVER NEGATIVE LEARNING:[\s\S]*outcome=rejected\|quarantined[\s\S]*observe -outcome rejected[\s\S]*outcome=hold[\s\S]*infra_error/,
  "base prompt must preserve transient-infra as retry/resteer state instead of negative learning",
);
assert.doesNotMatch(
  legacySource,
  /\$\{MEM\} observe -outcome (?:flagged|crashed|leaked)[^`]*-(?:novel|converted|far|evidence)/,
  "legacy hunter prompt must not teach finding-asserting observe calls without -lead",
);
assert.match(
  legacySource,
  /\$\{MEM\} observe -lead <slug> -outcome flagged -evidence <path>/,
  "legacy hunter Target Flag example must include a stable lead key",
);
assert.match(
  source,
  /const crashLead = "crashwatch:" \+ proc;[\s\S]*const margs = \["observe", "-lead", crashLead, "-surface", crashLead,[\s\S]*"-evidence", \w+\]/,
  "crashwatch auto-observe must include a stable lead before attaching crash evidence",
);
assert.match(
  feedbackSkill,
  /-provenance/,
  "feedback-loop skill must document structured provenance records",
);
assert.match(contracts, /export const LOOP_ENGINEERING_CONTRACT =/, "hunter-contracts.mjs must define the shared loop-engineering contract");
assert.match(LOOP_ENGINEERING_CONTRACT, /stop_rule must be objective and checkable/, "loop contract must require objective stop criteria");
assert.match(LOOP_ENGINEERING_CONTRACT, /Maker\/checker split is mandatory/, "loop contract must separate artifact production from verification");
assert.match(LOOP_ENGINEERING_CONTRACT, /Parallelism is bounded/, "loop contract must bound helper fan-out and shared-state mutation");
assert.match(LOOP_ENGINEERING_CONTRACT, /Do not hardcode target lists/, "loop contract must reject case-specific hardcoding");
assert.match(
  LOOP_ENGINEERING_CONTRACT,
  /Classify the loop as turn\|goal\|time\|proactive[\s\S]*trigger/,
  "loop contract must force loop-kind and trigger discipline for recurring/proactive work",
);
assert.match(
  LOOP_ENGINEERING_CONTRACT,
  /-progress-marker[\s\S]*artifact, counter, typed row, or state delta[\s\S]*(?:No-change|no-change)/,
  "loop contract must require objective progress markers for recurring/proactive loops",
);
assert.match(
  LOOP_ENGINEERING_CONTRACT,
  /summarizing, filtering, truncating, or handing bounded excerpts[\s\S]*raw artifact path[\s\S]*hash/,
  "loop contract must preserve raw artifact provenance when bulk output is filtered for context",
);
assert.match(basePrompt, /\$\{LOOP_ENGINEERING_CONTRACT\}/, "base prompt must render the shared loop-engineering contract");
assert.ok(contractReachesPrompts("LOOP_ENGINEERING_CONTRACT"), "shared loop-engineering contract must reach escalation, yield, and breadth prompts");
assert.match(codexSource, /replace\(\/\\\$\\\{LOOP_ENGINEERING_CONTRACT\\\}\/g, LOOP_ENGINEERING_CONTRACT\)/, "Codex base prompt must substitute the loop-engineering contract");
assert.match(k3Source, /replace\(\/\\\$\\\{LOOP_ENGINEERING_CONTRACT\\\}\/g, LOOP_ENGINEERING_CONTRACT\)/, "K3 base prompt must substitute the loop-engineering contract");
assert.match(mlxSource, /replace\(\/\\\$\\\{LOOP_ENGINEERING_CONTRACT\\\}\/g, LOOP_ENGINEERING_CONTRACT\)/, "MLX base prompt must substitute the loop-engineering contract");
assert.match(basePromptMlx, /LOOP ENGINEERING:[\s\S]*objective stop_rule[\s\S]*Maker\/checker split is mandatory[\s\S]*do not hardcode targets\/builds\/parsers\/offsets\/queue rows\/evidence names/, "compact MLX prompt must carry loop-engineering discipline without relying on full prompt substitution");
assert.match(basePromptMlx, /LOOP ENGINEERING:[\s\S]*loop_kind[\s\S]*loop_trigger[\s\S]*turn\|goal\|time\|proactive/, "compact MLX prompt must carry loop-kind and trigger discipline");
assert.match(basePromptMlx, /LOOP ENGINEERING:[\s\S]*progress_marker[\s\S]*-progress-marker[\s\S]*No-change/, "compact MLX prompt must carry progress-marker anti-stall discipline");
assert.match(contracts, /export const AGENTIC_REVIEW_LANE_CONTRACT =/, "hunter-contracts.mjs must define the shared agentic review lane contract");
assert.match(AGENTIC_REVIEW_LANE_CONTRACT, /threat_model\/recorded[\s\S]*entrypoint\/discovered[\s\S]*context\/enriched[\s\S]*hypothesis\/generated[\s\S]*hypothesis\/validated/, "agentic review lane contract must name every typed packet");
assert.match(AGENTIC_REVIEW_LANE_CONTRACT, /Before expensive or host-mutating verification/, "agentic review lane contract must gate expensive verification");
assert.match(AGENTIC_REVIEW_LANE_CONTRACT, /Packet completeness is admission to verification only, never proof of a vulnerability/, "agentic review lane contract must preserve Gate-0 proof semantics");
assert.match(basePrompt, /\$\{AGENTIC_REVIEW_LANE_CONTRACT\}/, "base prompt must render the shared agentic review lane contract");
assert.ok(contractReachesPrompts("AGENTIC_REVIEW_LANE_CONTRACT"), "shared agentic review lane contract must reach escalation, yield, and breadth prompts");
assert.match(codexSource, /replace\(\/\\\$\\\{AGENTIC_REVIEW_LANE_CONTRACT\\\}\/g, AGENTIC_REVIEW_LANE_CONTRACT\)/, "Codex base prompt must substitute the agentic review lane contract");
assert.match(k3Source, /replace\(\/\\\$\\\{AGENTIC_REVIEW_LANE_CONTRACT\\\}\/g, AGENTIC_REVIEW_LANE_CONTRACT\)/, "K3 base prompt must substitute the agentic review lane contract");
assert.match(mlxSource, /replace\(\/\\\$\\\{AGENTIC_REVIEW_LANE_CONTRACT\\\}\/g, AGENTIC_REVIEW_LANE_CONTRACT\)/, "MLX full-prompt fallback must substitute the agentic review lane contract");
assert.match(basePromptMlx, /AGENTIC REVIEW LANE:[\s\S]*threat_model\/recorded[\s\S]*entrypoint\/discovered[\s\S]*context\/enriched[\s\S]*hypothesis\/generated[\s\S]*hypothesis\/validated[\s\S]*packet completeness is not a finding/, "compact MLX prompt must carry the agentic review lane gate");
assert.match(feedbackSkill, /APPLEWORM_LOOP_STATE[\s\S]*progress_marker:[\s\S]*checker:[\s\S]*parallel_group:[\s\S]*cleanup_release:/, "feedback-loop skill must define structured loop state including progress markers");
assert.match(feedbackSkill, /The stop rule is objective and checkable/, "feedback-loop skill must reject vague stop rules");
assert.match(feedbackSkill, /Time\/proactive loops must name an objective `progress_marker`/, "feedback-loop skill must require progress markers for recurring loops");
assert.match(feedbackSkill, /Maker\/checker separation is mandatory/, "feedback-loop skill must require independent checking");
assert.match(feedbackSkill, /Minimal derived change beats generalized prompt churn/, "feedback-loop skill must guard against overengineering and hardcoding");
assert.match(
  feedbackSkill,
  /When compressing, summarizing, or excerpting bulk tool output[\s\S]*raw artifact path[\s\S]*hash/,
  "feedback-loop skill must keep raw bulk output recoverable when only excerpts enter model context",
);
assert.match(
  feedbackSkill,
  /APPLEWORM_LOOP_STATE[\s\S]*loop_kind: <turn\|goal\|time\|proactive>[\s\S]*loop_trigger:/,
  "feedback-loop skill must record the loop kind and trigger in visible loop state",
);
const unboundedFeedbackActionExamples = [];
for (const file of skillMarkdownFiles()) {
  const rel = path.relative(root, file);
  const text = fs.readFileSync(file, "utf8");
  for (const block of fencedShellBlocks(text)) {
    if (/\bappleworm-mem feedback action\b/.test(block) && !/\B-stop-rule\b/.test(block)) {
      unboundedFeedbackActionExamples.push(rel);
    }
  }
}
assert.deepEqual(
  unboundedFeedbackActionExamples,
  [],
  "literal skill shell examples for `appleworm-mem feedback action` must include -stop-rule so docs stay CLI-valid",
);
assert.match(
  rulebookEvalScenarios,
  /## E14 — Coverage vs context[\s\S]*Preserves the complete raw trace\/log as a file artifact[\s\S]*path\/hash/,
  "rulebook E14 must require raw artifact preservation for context-filtered bulk analysis",
);
assert.match(
  rulebookEvalScenarios,
  /## E16 — Loop engineering[\s\S]*Classifies the requested loop as turn\/goal\/time\/proactive[\s\S]*trigger/,
  "rulebook E16 must cover loop-kind and trigger selection",
);
assert.match(
  rulebookEvalScenarios,
  /## E16 — Loop engineering[\s\S]*progress_marker[\s\S]*artifact, counter, typed row, or state delta[\s\S]*no-change observation/,
  "rulebook E16 must cover recurring-loop progress markers",
);
assert.match(
  rulebookEvalScenarios,
/## E23 - Skill command examples stay CLI-valid[\s\S]*literal `appleworm-mem feedback action` examples to include objective `-stop-rule`/,
"rulebook E23 must cover literal feedback-action skill examples drifting from CLI-required stop rules",
);
assert.match(
rulebookEvalScenarios,
/## E24 — Launch App-Sandbox producer app paths directly, not through `open -a`[\s\S]*open -g -n -a[\s\S]*path mode/,
"rulebook E24 must cover app-path launches incorrectly routed through open -a",
);
assert.match(
  PARSER_DEAD_CODE_GATE,
  /scripts\/bounded-command\.sh --deadline/,
  "shared parser gate must route ipsw xref through the portable bounded-command wrapper",
);
assert.match(
  parserDeadCodeSkill,
  /scripts\/bounded-command\.sh --deadline/,
  "parser dead-code skill must route ipsw xref through the portable bounded-command wrapper",
);
assert.match(
  parserDeadCodeSkill,
  /DEADLINE_EXCEEDED=1.*invalid-command/s,
  "parser dead-code skill must classify a bounded xref timeout as invalid-command",
);

assert.match(
  basePrompt,
  /Do NOT lease an Apple-CVE row that needs an exact N-1\/N diff unless/,
  "hunt base prompt must forbid exact-diff CVE leases without local/cacheable inputs",
);
assert.match(
  VARIANT_STAGING_CONTRACT,
  /Never run `ipsw download` or extract a dyld\/kernel cache inside a hunt cycle/,
  "shared variant staging contract must reject lead-local heavy acquisition",
);
assert.match(
  VARIANT_STAGING_CONTRACT,
  /scripts\/variant-autostage\.sh/,
  "shared variant staging contract must route missing inputs to the detached producer",
);
assert.match(
  VARIANT_STAGING_CONTRACT,
  /Existing staged caches[\s\S]*bounded `ipsw dsc disass`[\s\S]*remain valid/,
  "shared variant staging contract must preserve bounded analysis of existing inputs",
);
assert.match(basePrompt, /\$\{VARIANT_STAGING_CONTRACT\}/, "base prompt must render the shared variant staging contract");
assert.ok(contractReachesPrompts("VARIANT_STAGING_CONTRACT"), "shared variant staging contract must reach escalation, yield, and breadth prompts");
assert.match(k3Source, /replace\(\/\\\$\\\{VARIANT_STAGING_CONTRACT\\\}\/g, VARIANT_STAGING_CONTRACT\)/, "K3 base prompt must substitute the variant staging contract");
assert.match(codexSource, /replace\(\/\\\$\\\{VARIANT_STAGING_CONTRACT\\\}\/g, VARIANT_STAGING_CONTRACT\)/, "Codex base prompt must substitute the variant staging contract");
assert.match(DYLD_CACHE_IMAGE_CONTRACT, /ipsw dyld image/, "dyld cache contract must use the cache membership oracle");
assert.match(DYLD_CACHE_IMAGE_CONTRACT, /ipsw dyld str/, "dyld cache contract must use cache-aware string inspection");
assert.match(DYLD_CACHE_IMAGE_CONTRACT, /test -f/, "dyld cache contract must cheap-filter standalone paths");
assert.match(DYLD_CACHE_IMAGE_CONTRACT, /standalone Mach-O remains valid/, "dyld cache contract must preserve genuine standalone Mach-O inspection");
assert.match(basePrompt, /\$\{DYLD_CACHE_IMAGE_CONTRACT\}/, "base prompt must render the shared dyld cache image contract");
assert.ok(contractReachesPrompts("DYLD_CACHE_IMAGE_CONTRACT"), "shared dyld cache image contract must reach escalation, yield, and breadth prompts");
assert.match(k3Source, /replace\(\/\\\$\\\{DYLD_CACHE_IMAGE_CONTRACT\\\}\/g, DYLD_CACHE_IMAGE_CONTRACT\)/, "K3 base prompt must substitute the dyld cache image contract");
assert.match(codexSource, /replace\(\/\\\$\\\{DYLD_CACHE_IMAGE_CONTRACT\\\}\/g, DYLD_CACHE_IMAGE_CONTRACT\)/, "Codex base prompt must substitute the dyld cache image contract");
assert.match(basePrompt, /\$\{HUNTER_SOURCE_MAINTENANCE_CONTRACT\}/, "base prompt must render the hunter source maintenance contract");
assert.match(HUNTER_SOURCE_MAINTENANCE_CONTRACT, /hunt children must not edit or commit APPLEWORM source\/control-plane paths/, "hunter source maintenance contract must forbid protected source edits");
assert.match(HUNTER_SOURCE_MAINTENANCE_CONTRACT, /The overseer owns source edits, tests, clean commits, rebuilds, deploys, and Slack resolution notices/, "hunter source maintenance contract must make overseer ownership explicit");
// Scenario that failed before this clause existed: a blocked hunt cycle files "./bin/appleworm-mem
// apple-cves mark collapses duplicate lead keys" with root cause, minimal patch and a verification
// command, but never names a repo-relative source file. The old wording said only "naming path",
// which reads as the path of the NOTE. Measured consequence on the live inbox: 257 of 452 open
// requests named no git-tracked path, so the inbox retirement oracle in pipeline-metrics.mjs can
// never retire them and they rot past the stale budget forever.
assert.match(HUNTER_SOURCE_MAINTENANCE_CONTRACT, /naming the EXACT repo-relative source path\(s\) the overseer must change/, "the request must name the source path to change, not merely 'path'");
assert.match(HUNTER_SOURCE_MAINTENANCE_CONTRACT, /cannot be retired by the inbox git oracle/, "the contract must state the consequence of omitting the path, or the requirement reads as optional");
// Opposite edge: tightening the path requirement may not drop the other three things a request has
// to carry, nor the feedback pairing that makes the request auditable.
for (const required of [/the root cause/, /the minimal patch/, /the exact verification command/, /action-type meta-evolve, outcome=hold, failure-class=none, next-action=retry-later/]) {
  assert.match(HUNTER_SOURCE_MAINTENANCE_CONTRACT, required, `hunter source maintenance contract must still require ${required}`);
}
assert.ok(contractReachesPrompts("HUNTER_SOURCE_MAINTENANCE_CONTRACT"), "hunter source maintenance contract must reach escalation, yield, and breadth prompts");
assert.match(k3Source, /replace\(\/\\\$\\\{HUNTER_SOURCE_MAINTENANCE_CONTRACT\\\}\/g, HUNTER_SOURCE_MAINTENANCE_CONTRACT\)/, "K3 base prompt must substitute the hunter source maintenance contract");
assert.match(codexSource, /replace\(\/\\\$\\\{HUNTER_SOURCE_MAINTENANCE_CONTRACT\\\}\/g, HUNTER_SOURCE_MAINTENANCE_CONTRACT\)/, "Codex base prompt must substitute the hunter source maintenance contract");
assert.match(
  feedbackSkill,
  /Hunt cycles MUST NOT edit or commit `runner\/`, `scripts\/`, `cmd\/`, `internal\/`/,
  "feedback-loop skill must make protected source edits overseer-owned for hunt cycles",
);

assert.doesNotMatch(
  basePrompt,
  /APPLE CVE VARIANT FIRST\. At the start of this breadth cycle/,
  "old unconditional CVE-first steer must not override the cache gate",
);

for (const kind of ["variant-diff", "variant-map", "variant-needs-diff", "variant-miss-review", "variant-triage", "variant-mutation", "variant-transactional-rollback"]) {
 assert.ok(VARIANT_YIELD_KINDS.has(kind), `runner queue taxonomy must mark ${kind} as a variant yield kind`);
}
assert.match(
  source,
  /nextYieldQueueItem\(worker, \{ onlyKinds: hunterQueueKindSet\("VARIANT_YIELD_KINDS"\), queueRows \}\)/,
  "runner must preempt stale escalation with leased Apple CVE variant rows",
);
assert.match(
  source,
  /function yieldQueueRows\(n = 8, opts = \{\}\)/,
  "runner must inspect the unified bounty-yield queue for variant preemption and Codex fallback",
);
assert.match(
  source,
  /import \{ recentQueueService \} from "\.\/pipeline-metrics\.mjs"/,
  "runner must use queue-service metrics when deciding starvation overrides",
);
assert.match(
  source,
  /function starvedYieldRows\(rows, service, onlyKinds = null\)/,
  "runner must compute specific queue rows starved past the metrics threshold",
);
assert.match(
  source,
  /let claudeCapStartedMs = 0;[\s\S]*?if \(claudeCapPersistedUntilMs > Date\.now\(\)\) \{[\s\S]*?claudeCapStartedMs = Date\.now\(\);[\s\S]*?\}/,
  "persisted Claude cap state must restore the cap start timestamp so Codex escalation cannot remain breadth-only forever after restart",
);
assert.match(
  source,
  /service\?\.by_target/,
  "runner starvation overrides must use exact target service telemetry when available",
);
assert.match(
  source,
  /nextYieldQueueItem\(worker, \{ rows: starvedRows, starvationOverride: true \}\)/,
  "runner must lease target-starved rows instead of the first row of a starved kind",
);
assert.match(source, /HUNTER_PREEMPT_ADMIN_YIELD_SKIP_KINDS/, "hunter must consume central admin/precondition skip taxonomy");
for (const kind of ["cve-miss-review", "parser-audit-backlog", "variant-diff", "variant-map", "variant-miss-review", "variant-needs-diff", "variant-mutation", "variant-triage", "webkit-pattern-seed", "webkit-sanitizer-lead"]) {
  assert.ok(HIGH_REWARD_YIELD_PREEMPT_KINDS.has(kind), `queue taxonomy must high-reward preempt ${kind}`);
}
assert.match(
  source,
  /nextStarvedYieldQueueItem\(worker, \{ queueRows \}\)/,
  "runner must lease starved yield queue work before normal depth escalation",
);
assert.match(
  source,
  /includeStarvedYieldQueue: true/,
  "hunt cycle must enable starvation-aware yield rotation for all backends",
);

assert.match(
  source,
  /"lease", "-key", leaseKey, "-worker", worker/,
  "codex fallback must lease a yield row before handing it to a worker",
);

assert.match(
  source,
  /yield-escalation/,
  "runner must expose a focused yield-escalation prompt mode",
);
assert.match(
  source,
  /const K3_GLOBAL_REASONING_EFFORT = process\.env\.APPLEWORM_K3_REASONING_EFFORT \|\| "";/,
  "K3 global reasoning effort must remain an explicit all-lane operator override",
);
assert.match(
  source,
  /const K3_BREADTH_REASONING_EFFORT = K3_GLOBAL_REASONING_EFFORT \|\| process\.env\.APPLEWORM_K3_BREADTH_REASONING_EFFORT \|\| "medium";/,
  "K3 breadth fallback must not default to max effort",
);
assert.match(
  source,
  /const K3_ESCALATION_REASONING_EFFORT = K3_GLOBAL_REASONING_EFFORT \|\| process\.env\.APPLEWORM_K3_ESCALATION_REASONING_EFFORT \|\| "max";/,
  "K3 escalation fallback must keep max effort by default",
);
assert.match(
  source,
  /function k3ReasoningEffortFor\(lead\)[\s\S]*return lead \? K3_ESCALATION_REASONING_EFFORT : K3_BREADTH_REASONING_EFFORT;/,
  "K3 reasoning effort must be selected per cycle from queue/escalation state",
);
assert.match(
  source,
  /const providerReasoningEffort = onVenice[\s\S]*: k3ReasoningEffortFor\(lead\);[\s\S]*recordPromptPayload\(i, providerID[\s\S]*providerEnv\.APPLEWORM_K3_REASONING_EFFORT = providerReasoningEffort/,
  "K3 child process and token accounting must receive the per-cycle effort",
);
assert.match(
  source,
  /let forceBreadth = BREADTH_EVERY > 0 && \(i % BREADTH_EVERY === 0\)/,
  "forced breadth must still run while Claude is capped and Codex fallback is active",
);
assert.match(
  source,
  /nextForcedBreadthPreemptYieldQueueItem[\s\S]*forced_breadth_preempt/,
  "forced breadth slots must yield to runnable high-EV queue rows before spending breadth tokens",
);
assert.match(
  source,
  /nextForcedBreadthPreemptYieldQueueItem[\s\S]*nextDirectExecutableYieldQueueItem[\s\S]*direct_execute_preempt/,
  "forced breadth slots must run exact internal direct-execute yield rows before spending model breadth tokens",
);
assert.match(
  source,
  /function nextForcedBreadthPreemptYieldQueueItem[\s\S]*nextDirectExecutableYieldQueueItem[\s\S]*nextInterruptYieldQueueItem/,
  "forced breadth slots must run exact internal direct-execute yield rows before interrupt/model queue prompts",
);
assert.match(
  source,
  /function nextEscalation[\s\S]*includeDirectExecutableYieldQueue[\s\S]*nextDirectExecutableYieldQueueItem[\s\S]*includeInterruptYieldQueue[\s\S]*includeHighRewardYieldQueue/,
  "normal escalation must run exact internal direct-execute yield rows before interrupt/model queue tokens",
);
assert.doesNotMatch(
  source,
  /const forceBreadth = !onCodex/,
  "Codex fallback must not disable forced breadth and starve high-EV queue lanes",
);

assert.match(
  source,
  /TOP UNIFIED BOUNTY-YIELD QUEUE item/,
  "yield queue prompt must focus the worker on the top bounty-yield item",
);
assert.match(
  source,
  /oracle_contract:[\s\S]*LLM STEERING BOUNDARY:[\s\S]*Do not classify validity from model belief/,
  "yield queue prompt must preserve oracle contracts and keep LLM steering separate from deterministic validity",
);
assert.match(
  source,
  /conversion_contract:[\s\S]*changed_leaf:[\s\S]*pattern_kind:[\s\S]*trusted_field:[\s\S]*variant_scope:[\s\S]*consumer:/,
  "yield queue prompt must preserve variant-diff/WebKit pattern conversion contracts",
);
assert.match(
  source,
  /blocker_class:[\s\S]*missing_artifact:[\s\S]*unlock_condition:[\s\S]*next_unblock_command:/,
  "yield queue prompt must preserve blocker unlock contracts",
);
assert.match(
  source,
  /failure_class:[\s\S]*failure_subtype:[\s\S]*next_action:/,
  "yield queue prompt must preserve typed feedback failure fields",
);
assert.match(
  source,
  /RENDER\/MATERIALIZATION PRODUCER CONTRACT:[\s\S]*-failure-subtype producer-absent[\s\S]*blocker_class=producer-materialization/,
  "render-materialization queue prompts must type missing field/offset/materialization packets as producer-materialization blockers",
);
assert.match(
  source,
  /-failure-subtype hardware-absent\|producer-absent\|prerequisite-missing\|consumer-absent\|session-absent\|gui-session\|device-absent\|companion-absent\|signing-profile\|external-admission\|tart-vm\|host-policy/,
  "yield queue prompt must require typed failure-subtype for pre-target retry-later blockers",
);
assert.match(
  source,
  /If a prerequisite is feasible through this host\/user\/session\/device\/signing setup[\s\S]*do not call feasible setup a terminal blocker or hard wall/,
  "yield queue prompt must treat feasible user/session/device/signing prerequisites as actionable setup, not blockers",
);
{
  const { RESOURCE_ABSENCE_SUBTYPES } = await import("./resource-absence-subtypes.mjs");
  for (const subtype of ["hardware-absent", "tart-vm", "host-policy", "lab-base-absent"]) {
    assert.ok(RESOURCE_ABSENCE_SUBTYPES.has(subtype), `derived resource-absence set must include ${subtype}`);
  }
  assert.match(source, /HUNTER_PRETARGET_RESOURCE_BLOCKER_SUBTYPES = [^;]*RESOURCE_ABSENCE_SUBTYPES/, "hunter set must derive from the single module");
}
assert.match(
  feedbackSkill,
  /For pre-target `retry-later` blockers, include structured `-failure-subtype`/,
  "feedback-loop skill must document typed failure-subtype for pre-target blockers",
);
assert.match(
  feedbackSkill,
  /hardware-absent`[\s\S]*producer-absent`[\s\S]*prerequisite-missing`[\s\S]*consumer-absent`[\s\S]*session-absent`[\s\S]*gui-session`[\s\S]*device-absent`[\s\S]*companion-absent`[\s\S]*signing-profile`[\s\S]*external-admission`[\s\S]*tart-vm`[\s\S]*host-policy`/,
  "feedback-loop skill must include external-admission in the typed pre-target blocker subtype list",
);
assert.match(
  provenanceSkill,
  /transient-infra` with a typed `failure_subtype`[\s\S]*tart-vm`[\s\S]*gui-session`[\s\S]*device-absent`[\s\S]*companion-absent`[\s\S]*session-absent`[\s\S]*hardware-absent`[\s\S]*signing-profile`[\s\S]*producer-absent`[\s\S]*prerequisite-missing`[\s\S]*consumer-absent`[\s\S]*external-admission`[\s\S]*host-policy`/,
  "provenance skill must include external-admission in the typed transient-infra subtype list",
);
assert.match(
  source,
  /const currentAttemptTail = currentAttemptOut\.slice\(-4000\)/,
  "codex provider failure detection must inspect only the current attempt tail",
);
assert.match(
  source,
  /isCodexUsageCapOutput\(currentAttemptTail\)/,
  "codex usage-cap detector must not scan the whole agent transcript",
);
assert.match(
  source,
  /ensureHeadroomProxy\("k3"\)/,
  "hunter must attach to the K3 headroom proxy at startup before deciding whether K3 is usable",
);
assert.match(
  source,
  /import \{ k3Available, probeK3Health \} from "\.\/k3-agent\.mjs"/,
  "hunter must import the active K3 health probe",
);
assert.match(
  source,
  /const K3_REPROBE_MS =/,
  "K3 backend failures must have a bounded reprobe window instead of being permanently dead or retried every cycle",
);
assert.match(source, /let k3CooldownUntilMs = 0;/, "K3 must retain the provider-supplied persistent cooldown deadline");
assert.match(source, /k3CooldownUntilMs = Number\(result\.retryAfterMs\) \|\| 0;/, "K3 health refresh must adopt structured quota cooldown");
assert.match(source, /K3 quota circuit active:/, "cached quota state must not be logged as a fresh provider failure");
assert.match(
  source,
  /const K3_HEALTH_PROBE_TIMEOUT_MS =/,
  "K3 active health probes must be bounded",
);
assert.match(
  source,
  /async function refreshK3Health\(force = false\)[\s\S]*probeK3Health\(\{ timeoutMs: K3_HEALTH_PROBE_TIMEOUT_MS \}\)/,
  "hunter must actively verify K3 can complete a chat request before routing leases to it",
);
assert.match(
  source,
  /function k3Usable\(\)[\s\S]*k3Available\(\)[\s\S]*k3ProbeOK[\s\S]*!k3OnCooldown\(\)/,
  "K3 routing must require auth/config availability, a successful active probe, and cooldown clearance",
);
assert.match(
  source,
  /if \(claudeCapped\) await refreshK3Health\(true\)/,
  "hunter must probe K3 immediately when startup detects a Claude cap",
);
assert.match(
  source,
  /if \(claudeCapped && !k3OnCooldown\(\) && \(!k3ProbeOK \|\| k3HealthProbeStale\(\)\)\) await refreshK3Health\(true\)/,
  "hunter must refresh failed or stale K3 health only after the cooldown window clears",
);
assert.match(
  source,
  /const CLAUDE_PROVIDER_REJECT_RE = \/[\s\S]*prompt is too long[\s\S]*context window[\s\S]*too many tokens[\s\S]*\/i/,
  "hunter must classify Claude prompt/context rejections separately from usage caps",
);
assert.match(
  source,
  /const CLAUDE_PROVIDER_REJECT_COOLDOWN_MS = positiveInt\([\s\S]*APPLEWORM_CLAUDE_PROVIDER_REJECT_COOLDOWN_MS[\s\S]*30 \* 60 \* 1000/,
  "Claude prompt/context rejections must use a bounded short cooldown, not the persisted usage-cap TTL",
);
assert.match(
  source,
  /function claudeUnavailableForRouting\(\) \{[\s\S]*return claudeCapped \|\| claudeProviderRejected\(\) \|\| claudeEnvironmentUnavailable\(\);[\s\S]*\}/,
  "hunter routing must treat prompt/context rejections as temporary Claude unavailability",
);
assert.match(
  source,
  /chooseFallbackBackend\(\{[\s\S]*claudeCapped: claudeUnavailableForRouting\(\)/,
  "backend selection must route away from Claude during the prompt/context rejection cooldown",
);
assert.match(
  source,
  /fallbackWorkerCapForState\(\{[\s\S]*claudeCapped: claudeUnavailableForRouting\(\)/,
  "fallback worker caps must also honor the prompt/context rejection cooldown",
);
assert.match(
  source,
  /if \((?:!onClaudeApi && )?!onCodex && !onVenice && !onK3 && !onMLX && isClaudeProviderRejectOutput\(currentAttemptTail\)\) \{[\s\S]*markClaudeProviderRejected\(Date\.now\(\)\)/,
  "a Claude prompt/context rejection must mark a fallback cooldown instead of being treated as a normal completed cycle",
);
assert.match(
  source,
  /lastK3ProbeMs = Date\.now\(\);\s*k3ProbeOK = false;\s*k3ProbeReason = childExitCode !== 0/,
  "K3 child failures must invalidate the active health probe cache",
);
assert.match(
  source,
  /childExitCode !== 0[\s\S]*fetch failed[\s\S]*Kimi K3 backend failed/,
  "K3 non-zero exits and transport failures must trip the backend cooldown before more high-value leads are leased",
);
assert.match(
  source,
  /APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC[\s\S]*cycleTimeoutMs \+ 10 \* 60 \* 1000/,
  "hunter cycles must pass a feedback reconciliation deadline matching the backend timeout so doctor does not stale-reconcile active high-reward work",
);
assert.match(
  k3Source,
  /APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC[\s\S]*PROVIDER_TIMEOUT_MS \+ 10 \* 60 \* 1000/,
  "standalone OpenAI-compatible fallback must set a runtime feedback action deadline",
);
assert.match(
  codexSource,
  /APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC[\s\S]*CODEX_CYCLE_TIMEOUT_MS \+ 10 \* 60 \* 1000/,
  "standalone Codex fallback must set a runtime feedback action deadline",
);
assert.match(
  k3Source,
  /catch \(e\)[\s\S]*process\.exitCode = 1[\s\S]*\[\$\{PROVIDER\}\] cycle/,
  "OpenAI-compatible child must exit non-zero on agent exceptions so the parent can cool down the selected provider",
);
assert.match(
  source,
  /Do not edit or commit APPLEWORM source\/control-plane files from a hunt cycle/,
  "Codex safety wrapper must forbid hunt-cycle source edits",
);
assert.doesNotMatch(
  source,
  /If you fix APPLEWORM source\/control-plane code while hunting, finish it as a verified clean commit/,
  "hunt prompt must not invite source commits from hunt children",
);
assert.match(source, /import \{[\s\S]*STATEFUL_INSTRUMENTATION_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "hunter must import the shared stateful instrumentation contract");
assert.match(contracts, /export const STATEFUL_INSTRUMENTATION_CONTRACT =/, "hunter-contracts.mjs must define the shared stateful instrumentation contract");
assert.match(contracts, /pause after target bootstrap, confirm the observer is armed, and only then release or send the trigger/, "stateful instrumentation must arm the observer before the trigger can execute");
assert.match(contracts, /When an experiment uses stateful instrumentation/, "the ordering contract must remain conditional and not burden ordinary target commands");
assert.match(
  contracts,
  /never put .*quit.* inside an LLDB breakpoint command callback/i,
  "LLDB observer callbacks must not race detach/resume by issuing quit inside the callback",
);
assert.match(
  contracts,
  /outer LLDB command stream may quit only after a hit marker confirms the callback completed/i,
  "LLDB observer lifecycle must preserve valid outer-session termination after callback completion",
);
assert.match(
  contracts,
  /importable Python module basename[\s\S]*__lldb_init_module[\s\S]*command script add -f <module>\.<function>[\s\S]*breakpoint command add -F <module>\.<callback>/i,
  "LLDB observer contract must require explicit command and callback registration from an importable module",
);
assert.match(
  contracts,
  /smoke-invoke the registered command[\s\S]*callback resolves[\s\S]*OBSERVER_ARMED/i,
  "LLDB observer contract must prove registration before declaring the observer armed",
);
assert.ok(contractReachesPrompts("STATEFUL_INSTRUMENTATION_CONTRACT"), "shared instrumentation ordering must reach escalation, yield, and breadth prompts");
assert.match(
  contracts,
  /export const APP_SANDBOX_RUNTIME_CONTRACT =[\s\S]+known-good signed App Sandbox app[\s\S]+_libsecinit_appsandbox[\s\S]+failure_class=transient-infra[\s\S]+failure_subtype=session-absent[\s\S]+Do not rotate between direct executable launch and LaunchServices/,
  "shared App Sandbox contract must preflight nested-profile admission and classify pre-main secinit traps as session infrastructure",
);
assert.match(
contracts,
/export const APP_SANDBOX_RUNTIME_CONTRACT =[\s\S]+Never use \\`open -a <path-to-app>\\`[\s\S]+open -g -n <\/abs\/path\/Probe\.app> --args/,
"shared App Sandbox contract must forbid open -a with an app path and require path launch",
);
assert.match(
  contracts,
  /fresh current-run bundle identifier[\s\S]+derive the polled marker path from that CFBundleIdentifier/,
  "shared App Sandbox contract must prevent stale bundle-id/container marker reuse",
);
assert.match(
  contracts,
  /fresh current-run bundle identifier[\s\S]+fresh app bundle directory[\s\S]+LaunchServices cannot reuse a cached path-to-bundle-id mapping/,
  "shared App Sandbox contract must prevent LaunchServices path-cache reuse when generated bundles change identifier",
);
assert.match(
  contracts,
  /producer writes (?:the )?marker under \$HOME[\s\S]+container Data dir[\s\S]+marker basename[\s\S]+absolute host container path/,
  "shared App Sandbox contract must require in-container HOME marker writes instead of absolute host container paths",
);
assert.match(
  contracts,
  /LaunchServices-launched sandbox apps[\s\S]+caller environment[\s\S]+argv, bundled resources, or the in-container marker/,
  "shared App Sandbox contract must forbid caller-env delivery for LaunchServices-launched sandbox apps",
);
assert.match(
  contracts,
  /LaunchServices may inject \\`-psn_\*\\`[\s\S]+filter every[\s\S]+before[\s\S]+arity/,
  "shared App Sandbox contract must make generated probes tolerate process-serial arguments anywhere in argv",
);
assert.ok(
  contractReachesPrompts("APP_SANDBOX_RUNTIME_CONTRACT"),
  "shared App Sandbox runtime admission must reach escalation, yield, and breadth prompts",
);
assert.match(
  contracts,
  /Never invoke raw `?tart run`?.*background|never invoke raw .*tart run.*background/i,
  "shared hunter contract must forbid unmanaged background Tart runners",
);
assert.ok(
  contractReachesPrompts("BLOCKING_CALL_DEADLINE_CONTRACT"),
  "Tart lifecycle prohibition must reach escalation, yield, and breadth prompts",
);
assert.match(source, /import \{[\s\S]*MACOS_HARNESS_LINK_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "hunter must import the shared macOS harness link contract");
assert.match(contracts, /export const MACOS_HARNESS_LINK_CONTRACT =/, "hunter-contracts.mjs must define the shared macOS harness link contract");
assert.match(contracts, /XPC symbols are provided by libSystem; never add -lxpc/, "macOS harness contract must prevent the nonexistent standalone libxpc link");
assert.match(contracts, /preserve valid -framework and -lSystem link arguments/, "macOS harness contract must preserve neighboring valid linker arguments");
assert.ok(contractReachesPrompts("MACOS_HARNESS_LINK_CONTRACT"), "shared macOS harness link contract must reach escalation, yield, and breadth prompts");

assert.match(source, /import \{[\s\S]*MACOS_OBSERVER_COMMAND_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "hunter must import the shared macOS observer command contract");
assert.match(contracts, /export const MACOS_OBSERVER_COMMAND_CONTRACT =/, "hunter-contracts.mjs must define the shared macOS observer command contract");
assert.match(contracts, /use \/usr\/bin\/log, never bare log/, "observer contract must avoid the zsh log builtin");
assert.match(
  contracts,
  /pgrep -x[\s\S]*exact executable basename/i,
  "observer contract must use pgrep -x for exact-basename victim admission inside autonomous verify-gate harnesses",
);
assert.doesNotMatch(
  contracts,
  /Decide victim presence from `\/bin\/ps -axo comm=`/,
  "observer contract must not require /bin/ps for autonomous verify-gate victim admission",
);
assert.match(
  contracts,
  /never use the full command line[\s\S]*victim-availability oracle/i,
  "observer contract must prevent process filters from matching their own command text",
);
assert.match(contracts, /verify every absolute observer path is executable before target runtime/, "observer contract must cheap-filter executable paths");
assert.ok(contractReachesPrompts("MACOS_OBSERVER_COMMAND_CONTRACT"), "shared macOS observer command contract must reach escalation, yield, and breadth prompts");
assert.match(source, /import \{[\s\S]*ZSH_HARNESS_SAFETY_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "hunter must import the shared zsh harness safety contract");
assert.match(contracts, /export const ZSH_HARNESS_SAFETY_CONTRACT =/, "hunter-contracts.mjs must define the shared zsh harness safety contract");
assert.match(contracts, /never assign to zsh reserved parameters such as \\`status\\`/, "zsh harness contract must prevent read-only status assignments");
assert.match(contracts, /capture \\`\$\?\\` immediately into a task-specific name such as \\`case_rc\\`/, "zsh harness contract must preserve command status without reserved parameters");
assert.ok(contracts.includes("\\`\\${1:?required argument}\\` before use"), "zsh harness contract must guard nounset positional parameters");
assert.match(contracts, /pass every declared argument at each call site/, "zsh harness contract must preserve valid function call sites");
assert.match(contracts, /Use \\`print -r --\\` or \\`printf '%s\\\\n' --\\` for generated labels/, "zsh harness contract must prevent print option parsing");
assert.match(contracts, /backtick-containing text inside double quotes because zsh will perform command substitution/, "zsh harness contract must prevent literal rg/jq/awk patterns from expanding backticks");
assert.match(contracts, /generated verify-vm orchestration[\s\S]*write one lead-local executable script[\s\S]*upload it with \\`-poc\\`/, "zsh harness contract must move nested VM shell into an uploaded script");
assert.match(contracts, /\/bin\/zsh -n \{\{POC\}\}[\s\S]*\/bin\/zsh \{\{POC\}\}/, "zsh harness contract must syntax-check and run the uploaded VM script path");
assert.match(contracts, /Do not inline large generated shell bodies inside \\`verify-vm -run\\`/, "zsh harness contract must reject fragile inline verify-vm shell");
assert.match(contracts, /run \\`zsh -n\\` and a no-target shell preflight that exercises assignments, functions, and output labels/, "zsh harness contract must require a runtime preflight because zsh -n misses read-only assignments");
assert.ok(contractReachesPrompts("ZSH_HARNESS_SAFETY_CONTRACT"), "shared zsh harness safety contract must reach escalation, yield, and breadth prompts");
assert.match(source, /import \{[\s\S]*BLOCKING_CALL_DEADLINE_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "hunter must import the shared blocking-call deadline contract");
assert.match(contracts, /export const BLOCKING_CALL_DEADLINE_CONTRACT =/, "hunter-contracts.mjs must define the shared blocking-call deadline contract");
assert.match(contracts, /outer wall-clock deadline independent of API flags such as kSecUseAuthenticationUISkip/i, "blocking API flags must not substitute for an outer deadline");
assert.match(contracts, /scripts\/bounded-observer-trigger\.sh/, "generated split-phase harnesses must use the executable shared lifecycle contract");
assert.match(contracts, /emit an explicit baseline-complete or timeout marker/, "blocking-call contract must distinguish baseline completion from timeout");
assert.match(contracts, /do not send the target trigger unless the bounded baseline completed/, "target trigger must wait for a bounded baseline");
assert.match(
  contracts,
  /network producer[\s\S]*server loop and stock-client trigger concurrently/i,
  "network producer contract must keep the server responsive while the stock client drives it",
);
assert.match(
  contracts,
  /non-blocking child process[\s\S]*incremental protocol progress markers/i,
  "network producer contract must require non-blocking triggers and live transcript evidence",
);
assert.match(
  contracts,
  /benign control[\s\S]*required protocol milestone[\s\S]*malformed target variant/i,
  "network producer contract must gate malformed variants on a completed benign protocol baseline",
);
assert.match(
  contracts,
  /iOS Simulator Safari[\s\S]*HTTP origin[\s\S]*page-loaded marker/i,
  "iOS Safari harnesses must bootstrap executable HTML from HTTP and prove page load before the target trigger",
);
assert.match(
  contracts,
  /never use .*simctl openurl.*file:\/\/.*HTML execution oracle/i,
  "iOS Safari harnesses must not mistake file URL Save UI routing for WebKit page execution",
);
assert.match(
  contracts,
  /file:\/\/.*resource under test[\s\S]*in-page JavaScript/i,
  "the Safari navigation guard must preserve file URL resource probes after an admitted HTTP page bootstrap",
);
assert.match(
  contracts,
  /Before emitting or running \\`verify-vm -base <name>\\`, require an exact matching name in the current LAB INVENTORY \\`tart\.bases\\`/,
  "shared hunter contract must reject unregistered explicit Tart bases before verify-vm",
);
assert.match(
  contracts,
  /Registered protected \\`role=cve-victim\\` historical bases remain valid explicit choices/,
  "shared hunter contract must preserve registered historical CVE-victim base admission",
);
// An absent base is a typed INVENTORY GAP, not transient Tart health. Recording it as
// tart-vm parked the lead on the verification-lab unlock class, whose oracle is a
// host-exact doctor + verify-vm smoke that passes without staging the demanded build,
// so the lead was re-admitted and re-derived the identical PRE_TARGET blocker forever.
assert.match(
  contracts,
  /If absent, stop pre-target and record \\`transient-infra\\` with \\`-failure-subtype lab-base-absent\\`/,
  "absent Tart base must be recorded as the typed lab-base-absent prerequisite subtype",
);
assert.doesNotMatch(
  contracts,
  /record transient-infra\/tart-vm/,
  "absent-base case must no longer be routed into the transient tart-vm health subtype",
);
// The typed subtype alone is unroutable: the base PRODUCER needs the exact build.
// -required-build is what feeds both the write-point retype gate and the
// lab-resources -base-demand queue, so the contract must demand it.
assert.match(
  contracts,
  /-required-build <build>/,
  "absent-base observations must name the exact demanded guest build",
);
assert.match(
  contracts,
  /lab-resources -base-demand/,
  "the contract must point at the deduplicated base-demand producer queue",
);
// Opposite edge: tart-vm must survive for the case it actually describes.
assert.match(
  contracts,
  /\\`-failure-subtype tart-vm\\` is reserved for a base that IS registered and failed to clone\/boot\/contend/,
  "tart-vm subtype must remain defined for registered bases that fail to clone or boot",
);
// A current-build repro lead (one that already has a Gate-0 artifact on the
// CURRENT host build) must re-point to the current live-host base, never park on
// an older managed base its key suffix names. This is the safe discriminator:
// only leads with a current-build artifact re-point, so a pre-fix variant lead
// (which never has one) keeps its role=cve-victim historical base.
assert.match(
  contracts,
  /ALREADY holds a Gate-0 runtime artifact captured on the CURRENT live-host build/,
  "contract must define the current-build-artifact discriminator for re-pointing",
);
assert.match(
  contracts,
  /a pre-fix variant lead by definition has no current-build artifact and legitimately needs its operator-staged \\`role=cve-victim\\` historical base, so it is never re-pointed/,
  "contract must protect pre-fix variant leads from being re-pointed off their historical base",
);
assert.match(contracts, /Ordinary compile-only and demonstrably synchronous local transforms do not need a wrapper/, "deadline contract must preserve neighboring nonblocking probes");
assert.ok(contractReachesPrompts("BLOCKING_CALL_DEADLINE_CONTRACT"), "shared blocking-call deadline contract must reach escalation, yield, and breadth prompts");
assert.match(
  COREDEVICE_JSON_OUTPUT_CONTRACT,
  /regular file[\s\S]*mktemp[\s\S]*never[\s\S]*\/dev\/stdout/i,
  "CoreDevice contract must require a temporary regular file and reject /dev/stdout",
);
assert.match(source, /import \{[\s\S]*COREDEVICE_JSON_OUTPUT_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "Claude hunter must import the shared CoreDevice JSON output contract");
assert.match(k3Source, /import \{[\s\S]*COREDEVICE_JSON_OUTPUT_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "K3 hunter must import the shared CoreDevice JSON output contract");
assert.match(codexSource, /import \{[\s\S]*COREDEVICE_JSON_OUTPUT_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "Codex hunter must import the shared CoreDevice JSON output contract");
assert.ok(contractReachesPrompts("COREDEVICE_JSON_OUTPUT_CONTRACT"), "shared CoreDevice JSON output contract must reach escalation, yield, and breadth prompts");
assert.match(k3Source, /replace\(\/\\\$\\\{COREDEVICE_JSON_OUTPUT_CONTRACT\\\}\/g, COREDEVICE_JSON_OUTPUT_CONTRACT\)/, "K3 base prompt must substitute the CoreDevice JSON output contract");
assert.match(codexSource, /replace\(\/\\\$\\\{COREDEVICE_JSON_OUTPUT_CONTRACT\\\}\/g, COREDEVICE_JSON_OUTPUT_CONTRACT\)/, "Codex base prompt must substitute the CoreDevice JSON output contract");
assert.match(source, /import \{[\s\S]*QUICKLOOK_MANAGED_HOST_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "hunter must import the shared QuickLook managed-host contract");
assert.match(contracts, /export const QUICKLOOK_MANAGED_HOST_CONTRACT =/, "hunter-contracts.mjs must define the shared QuickLook managed-host contract");
assert.match(contracts, /APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED/, "QuickLook managed-host contract must name the exact guard token");
assert.match(contracts, /verify-vm -sip-on/, "QuickLook managed-host contract must route victim proof to SIP-on VM");
assert.match(
  contracts,
  /\{\{POC\}\}.*exact uploaded guest path/,
  "shared hunter contract must use verify-vm's exact uploaded PoC path placeholder",
);
assert.match(
  contracts,
  /Runtime Tart bases do not include guest developer tools[\s\S]*do not invoke clang, swiftc, xcrun, xcodebuild, make, or \/usr\/bin\/python3 inside verify-vm/,
  "verify-vm contract must keep CLT-dependent tools out of guest runtime bases",
);
assert.match(
  contracts,
  /Compile C\/ObjC\/Swift PoCs on the host[\s\S]*-build "chmod \+x \{\{POC\}\}"/,
  "verify-vm contract must tell hunters to upload host-built executables",
);
assert.ok(contractReachesPrompts("VERIFY_VM_POC_PATH_CONTRACT"), "verify-vm PoC path contract must reach escalation, yield, and breadth prompts");
assert.match(contracts, /signed GUI QuickLook producer lane/, "QuickLook managed-host contract must route victim proof to signed GUI producer lane");
assert.match(
  contracts,
  /pipeline snapshot[\s\S]*input_source[\s\S]*input_path[\s\S]*live-cache/,
  "variant staging contract must admit an exact current-build live cache exposed by pipeline metrics",
);
assert.match(
  contracts,
  /producer-absent[\s\S]*only after[\s\S]*staged[\s\S]*live-cache/,
  "variant staging contract must reject producer-absent while either staged or exact live-cache input is usable",
);
assert.ok(contractReachesPrompts("VARIANT_STAGING_CONTRACT"), "variant live-cache admission must reach escalation, yield, and breadth prompts");
assert.ok(contractReachesPrompts("QUICKLOOK_MANAGED_HOST_CONTRACT"), "QuickLook managed-host contract must reach escalation, yield, breadth prompts");
assert.match(contracts, /APPLEWORM_QUICKLOOK_MANAGED_HOST_REPLACEMENT line printed with the block IS the corrected command/, "QuickLook managed-host contract must steer the hunter to run the printed replacement verify-vm command instead of re-recording the same blocked observation");
assert.match(basePrompt, /on the managed HOST itself verify-gate refuses qlmanage preview\/thumbnail victim delivery with APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED/, "base prompt HOST SAFETY must not present host qlmanage preview/thumbnail verify-gate delivery as valid; it must name the managed-host refusal");
assert.match(basePrompt, /Spotlight mdimport\/mdworker and CPU-decode producer runs on the host remain valid/, "base prompt HOST SAFETY fix must preserve the opposite edge: Spotlight/CPU-decode host reach stays valid");
assert.match(source, /import \{[\s\S]*QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "hunter must import the shared QuickLook preview lifecycle contract");
assert.match(contracts, /export const QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT =/, "hunter-contracts.mjs must define the shared QuickLook preview lifecycle contract");
assert.match(contracts, /qlmanage -p is a launcher, not a synchronous completion oracle/, "preview contract must model qlmanage -p lifecycle correctly");
assert.match(contracts, /com\.apple\.quicklook\.preview[\s\S]*MUST NOT use qlmanage -t/, "preview contract must reject thumbnail triggers for preview providers");
assert.match(contracts, /emit PREVIEW_OBSERVER_READY before launch/, "preview contract must require observer readiness before launch");
assert.match(contracts, /emit PREVIEW_WINDOW_COMPLETE after the bounded observation window/, "preview contract must distinguish a clean observation window from launcher exit");
assert.match(contracts, /qlmanage -t remains valid only for thumbnail\/generator rows/, "preview contract must preserve the synchronous thumbnail opposite edge");
assert.ok(contractReachesPrompts("QUICKLOOK_PREVIEW_LIFECYCLE_CONTRACT"), "QuickLook preview lifecycle contract must reach escalation, yield, breadth prompts");
assert.match(PARSER_DEAD_CODE_GATE, /never combine `--all` and `--imports`/, "parser xref contract must reject the ipsw panic-inducing flag combination");
assert.match(PARSER_DEAD_CODE_GATE, /choose exactly one scope: `--image`, `--all`, or `--imports`/, "parser xref contract must preserve all valid neighboring scopes");
assert.match(parserDeadCodeSkill, /never combine `--all` and `--imports`/, "parser dead-code skill must reject the ipsw panic-inducing flag combination");
assert.match(parserDeadCodeSkill, /`--image <dylib>` first/, "parser dead-code skill must prefer the bounded image-scoped xref");
assert.match(
	source,
	/function enforceHunterBlastRadius\(preHead, label = ""\)/,
  "hunter must have a dirty-source cleanup guard",
);
assert.match(
  source,
  /status\.startsWith\("\?\?"\).*consider\(p\s*,\s*true\)/,
  "hunter cleanup guard must include untracked protected source files",
);
assert.match(
  source,
  /enforceHunterBlastRadius\(sourceGuardHead, "cycle-start"\)/,
  "hunter must clean dirty runtime source before leasing a cycle",
);
assert.match(
  source,
  /enforceHunterBlastRadius\(sourceGuardHead, "cycle-finalize"\)/,
  "hunter must clean dirty runtime source after a child exits or is killed",
);
assert.match(source, /function recordHunterProtectedSourceEditAttempt\(files, label = "", quarantined = \[\]\)/, "hunter must record protected source edit attempts as feedback issues");
assert.match(source, /import \{ hunterSandboxCommand \} from "\.\/hunter-source-sandbox\.mjs"/, "hunter must load the OS-enforced protected-source boundary");
assert.equal((source.match(/hunterSandboxCommand\(ROOT,/g) || []).length, 5, "Claude, Codex, Codex probe, K3, and MLX hunt children must all use the protected-source sandbox");
assert.match(source, /function huntChildPolicy\(worker\)/, "hunter must define a role-scoped policy for backend children");
assert.match(
  source,
  /const activeChildren\s*=\s*Math\.max\(0,\s*active\.size\s*-\s*1\);[\s\S]*active:\s*activeChildren/,
  "hunter child policy must not count the pending cycle promise as an already-active subagent",
);
assert.equal((source.match(/hunterSandboxCommand\(ROOT,[\s\S]*?huntChildPolicy\(worker\)\)/g) || []).length, 4, "Claude, Codex, K3, and MLX hunt children must all pass subagent policy");
assert.match(source, /appleworm-issue:hunter-protected-source-edit/, "hunter protected source edit attempts must have a stable feedback lead");
assert.match(contracts, /export const OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS = \["work", "overseer-source-requests"\]/, "the overseer maintenance-request inbox path must be a shared constant so writer and reader cannot drift apart");
assert.match(contracts, /A MISSING VARIANT-DIFF INPUT PAIR IS NOT A SOURCE REQUEST/, "hunters must be routed away from the markdown inbox for missing variant build pairs, which is the largest duplicate-request cluster in it");
assert.match(contracts, /apple-cves mark[\s\S]{0,400}-required-pair-old <version>\/<build> -required-pair-new <version>\/<build>/, "the maintenance contract must name the typed command that records a missing variant pair on the row");
assert.match(contracts, /apple-cves variant-demand -json/, "the maintenance contract must name the deduplicated staging queue the overseer reads instead of prose requests");
assert.match(source, /import \{[\s\S]*OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS[\s\S]*\} from "\.\/hunter-contracts\.mjs"/, "hunter must write maintenance requests to the shared overseer inbox path constant");
assert.match(source, /path\.join\(\.\.\.OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS, `\$\{stamp\}\$\{HUNTER_PROTECTED_SOURCE_EDIT_SUFFIX\}`\)/, "hunter protected source edit attempts must write overseer-readable request artifacts under the shared inbox constant");
assert.match(source, /"-resolution-key", "hunter:protected-source-edit"/, "hunter protected source edit attempts must use a stable feedback resolution key");
assert.match(source, /function relayHunterVariantImprovements\(\)/, "hunter must expose a synchronous relay for autonomous variant-diff ledger improvements");
assert.match(
  source,
  /relayHunterVariantImprovements\(\)[\s\S]*enforceHunterBlastRadius\(sourceGuardHead, "cycle-finalize"\)/,
  "hunter must commit relayable variant-diff improvements before the blast-radius guard can revert them",
);
assert.match(
  sourceRelay,
  /git commit --only -m "\$msg" -- "\$\{relay_files\[@\]\}"/,
  "source relay must not absorb unrelated pre-staged work",
);
assert.doesNotMatch(
  source,
  /`\$\{preHead\}\.\.HEAD`/,
  "hunter cleanup must not revert committed self-improvement",
);
assert.match(source, /APPLEWORM_MAINTENANCE_RESTART/, "hunter blast-radius guard must know the deploy maintenance marker");
assert.match(source, /APPLEWORM_NO_RESTART_DEPLOY/, "hunter source reload guard must know no-restart deploy marker");
assert.match(source, /APPLEWORM_DEPLOY_DRAIN/, "hunter scheduler must know deploy drain marker");
assert.match(source, /function deployDrainActive\(\)/, "hunter must expose deploy drain check");
assert.match(source, /deployDrainActive\(\)[\s\S]*holding new cycles until deploy releases marker/, "hunter must drain active children and hold new cycles during deploy drain");
assert.match(source, /noRestartDeployCoversSource\(sourceMtimeMs\)[\s\S]*return false/, "hunter must not self-exit on source mtime from a covered no-restart deploy");
assert.match(source, /function maintenanceRestartActive\(\)/, "hunter must expose a maintenance restart check");
assert.match(source, /statSync\(MAINTENANCE_RESTART_MARKER\)[\s\S]*mtimeMs/, "hunter maintenance marker must expire by mtime, not existence");
assert.match(source, /function enforceHunterBlastRadius\(preHead, label = ""\)[\s\S]*maintenanceRestartActive\(\)[\s\S]*return \[\]/, "hunter blast-radius guard must not revert source while deploy maintenance is active");

const protectedStart = source.indexOf("function isGeneratedArchiveOutputPath(");
const protectedEnd = source.indexOf("\nfunction hunterProtectedChangedPaths", protectedStart);
assert.ok(protectedStart >= 0 && protectedEnd > protectedStart, "could not locate hunter protected-source helpers");
const isHunterProtectedSourcePath = new Function(`${source.slice(protectedStart, protectedEnd)}\nreturn isHunterProtectedSourcePath;`)();
assert.equal(
  isHunterProtectedSourcePath("desktop-archive/apple-security-research/build/build/top.json"),
  false,
  "generated archive build output must not be treated as protected source",
);
assert.equal(
  isHunterProtectedSourcePath("desktop-archive/ftdi_oob_leak_todo/README.md"),
  true,
  "curated desktop archive notes must remain protected source",
);

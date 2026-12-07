#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function overseerSlackSummary(");
const end = source.indexOf("\n// Optional LOCAL-FIRST", start);
assert.ok(start >= 0 && end > start, "could not locate overseer memory-only guard helpers");

const clip = (value, limit) => {
  const s = String(value || "");
  return s.length > limit ? s.slice(0, limit) + "\n...(truncated)..." : s;
};

const {
  overseerSlackSummary,
  finalDeclaresNoChange,
  finalClaimsSelfChange,
  durableImplementationEvidence,
  externalBlockerEvidence,
  memoryOnlyChangeAlreadyRejected,
  memoryOnlyChangeRejection,
} = new Function(
  "clip",
  `${source.slice(start, end)}\nreturn { overseerSlackSummary, finalDeclaresNoChange, finalClaimsSelfChange, durableImplementationEvidence, externalBlockerEvidence, memoryOnlyChangeAlreadyRejected, memoryOnlyChangeRejection };`,
)(clip);

const memoryOnly = "LOOP change + intervene recorded: wrote a new memory rule saying the producer should materialize runtime PoCs next time.";
assert.equal(finalClaimsSelfChange(memoryOnly), true, "intervene prose must still be recognized as a claimed self-change");
assert.equal(durableImplementationEvidence(memoryOnly), false, "memory/intervention prose alone must not be implementation evidence");
assert.match(memoryOnlyChangeRejection(memoryOnly), /^MEMORY-ONLY-CHANGE-REJECTED:/, "memory-only claimed change must be rejected");
const rejected = `${memoryOnly}\nMEMORY-ONLY-CHANGE-REJECTED: already rejected.`;
assert.equal(finalClaimsSelfChange(rejected), true, "work memory must preserve the original claimed-change signal after rejection is appended");
assert.equal(memoryOnlyChangeAlreadyRejected(rejected), true, "work memory must preserve memory_only_change=true after rejection is appended");
assert.equal(memoryOnlyChangeRejection(rejected), "", "already-rejected output must not duplicate the rejection note");

const committed = [
  "LOOP change + intervene recorded: capability-opportunity:producer-materialization now writes durable harness artifacts.",
  "Verification: node runner/test-overseer-memory-only-guard.mjs",
  "POST-CHANGE-VALIDATED: runner/overseer.mjs passed 4 self-change check(s).",
].join("\n");
assert.equal(finalClaimsSelfChange(committed), true);
assert.equal(durableImplementationEvidence(committed), true);
assert.equal(memoryOnlyChangeRejection(committed), "");

for (const diagnostic of [
  "UNATTRIBUTED-SOURCE-PRESERVED: runner/example.mjs; ownership unproven; shared HEAD/index/worktree left unchanged.",
  "INTERRUPTED-SOURCE-CANDIDATES: runner/example.mjs; ownership unproven; preserving shared HEAD/index/worktree unchanged.",
  "UNATTRIBUTED-PROTECTED-SOURCE-PRESERVED: runner/example.mjs; ownership unproven; shared HEAD/index/worktree left unchanged.",
]) {
  for (const claim of [
    "LOOP change: fixed runner/example.mjs; artifact=runner/example.mjs",
    "LOOP change: committed runner/example.mjs; verification passed.",
  ]) {
    const preservedClaim = `${claim}\n${diagnostic}`;
    assert.equal(finalClaimsSelfChange(preservedClaim), true, "preservation must retain the claimed-change signal");
    assert.equal(durableImplementationEvidence(preservedClaim), false, "preserved source claims need independent verified implementation evidence");
    assert.match(memoryOnlyChangeRejection(preservedClaim), /^MEMORY-ONLY-CHANGE-REJECTED:/);
  }
  for (const verifiedEvidence of [
    "POST-CHANGE-VALIDATED: runner/other.mjs passed 4 self-change check(s).",
    "AUTO-COMMIT-OK: runner/other.mjs; verified and pushed.",
    "AUTO-REPAIR: skill index regenerated and committed.",
  ]) {
    const verifiedClaim = `LOOP change: fixed runner/other.mjs\n${diagnostic}\n${verifiedEvidence}`;
    assert.equal(finalClaimsSelfChange(verifiedClaim), true);
    assert.equal(durableImplementationEvidence(verifiedClaim), true, "preservation must not reject independently verified unrelated changes");
    assert.equal(memoryOnlyChangeRejection(verifiedClaim), "");
  }
}

const partiallyRolledBackButCommitted = [
  "Change: verify-gate managed-host QuickLook refusal is now self-describing and mechanically recoverable + intervene recorded",
  "Changed files: cmd/appleworm-mem/main.go, cmd/appleworm-mem/main_test.go — commit `79cd5417`.",
  "Verification: go test ./cmd/appleworm-mem ./internal/huntstrategy/learning -count=1",
  "VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK: memory-snapshot/project_airdrop_preauth_paper_audit_2026-08-21.md; self-audit --strict regressed.",
  "POST-CHANGE-VALIDATED: cmd/appleworm-mem/main.go, cmd/appleworm-mem/main_test.go passed 3 self-change check(s).",
].join("\n");
assert.equal(finalClaimsSelfChange(partiallyRolledBackButCommitted), true, "intervene-recorded source change is still a claimed self-change");
assert.equal(
  durableImplementationEvidence(partiallyRolledBackButCommitted),
  true,
  "a rolled-back non-source artifact must not hide a separately validated source implementation",
);
assert.equal(memoryOnlyChangeRejection(partiallyRolledBackButCommitted), "");

const artifact = "SKILL change + intervene recorded: capability-opportunity:queue-kind-eval wrote durable artifact: work/overseer_conversion_pressure_queue_eval_20260727.md and model_task_outcomes.jsonl.";
assert.equal(durableImplementationEvidence(artifact), true, "durable artifacts and model_task_outcomes rows count as implementation");
assert.equal(memoryOnlyChangeRejection(artifact), "");

const sourceRequestRetirement = [
  "CHANGE - retired the 1 candidate-fixed overseer source-request (verified closure) + intervene recorded:",
  "- Drain confirm -> --apply: file moved to work/overseer-source-requests/resolved/, receipt appended to RETIREMENT_RECEIPTS.jsonl naming fixing commit dee81937.",
  "- Declaration commit efd5f574 with Closes-source-request: 2026-09-03-xnu-core-memory-initialization-class-detector.md trailer.",
].join("\n");
assert.equal(finalClaimsSelfChange(sourceRequestRetirement), true);
assert.equal(
  durableImplementationEvidence(sourceRequestRetirement),
  true,
  "verified source-request retirement receipt plus declaration commit is durable implementation evidence",
);
assert.equal(memoryOnlyChangeRejection(sourceRequestRetirement), "");

const blocker = "LOOP change + intervene recorded: EXTERNAL-BLOCKER: blocked by missing physical iPhone; reproduce=verify-vm cannot emulate Continuity peer; evidence=data/lab_resources.yaml; next action=attach device.";
assert.equal(externalBlockerEvidence(blocker), true, "exact external blockers are allowed when implementation is outside source authority");
assert.equal(memoryOnlyChangeRejection(blocker), "");

assert.equal(finalClaimsSelfChange("NO-CHANGE: capability-opportunity:foo already covered by a verified oracle artifact; no new source change needed."), false);
assert.equal(
  finalClaimsSelfChange("capability-opportunity:tart-base-refresh:tart-base-refresh:25g72:ipsw-missing — NO-CHANGE: exact external blocker confirmed.\nintervene recorded for measurement."),
  false,
  "capability-prefixed NO-CHANGE must remain a non-change",
);

const sourceFixStart = source.indexOf("const OVERSEER_SOURCE_PATH_RE");
const sourceFixEnd = source.indexOf("\nconst HUNTABLE_QUEUE_KINDS", sourceFixStart);
assert.ok(sourceFixStart >= 0 && sourceFixEnd > sourceFixStart, "could not locate overseer source-fix guard helpers");
const recordedIssues = [];
const receiptBackedClosure = JSON.stringify({
  file: "20260814-dyld-image-ambiguous-name-contract.md",
  applied: true,
  declared_closure_commits: [
    "1790603564 e8f6ee8dac79 overseer: declare verified source-request closure",
  ],
  fixing_commits: [
    "1790594174 294f17a7b58cd2fcc99fc3e738b803babb75a5f4 appleworm: reject ambiguous dyld image names before launch",
  ],
}) + "\n";
const receiptFs = {
  readFileSync(file) {
    if (String(file).endsWith("RETIREMENT_RECEIPTS.jsonl")) return receiptBackedClosure;
    throw new Error(`unexpected read: ${file}`);
  },
};
const {
  referencedPriorSourceImplementation,
  recordOverseerMemoryOnlySourceFix,
} = new Function(
  "gitHeadSha",
  "gitChangedPathsSince",
  "isOverseerEditablePath",
  "recordFeedbackIssue",
  "clip",
  "console",
  "finalDeclaresNoChange",
  "overseerSlackSummary",
  "execFileSync",
  "ROOT",
  "fs",
  "path",
  `${source.slice(sourceFixStart, sourceFixEnd)}\nreturn { referencedPriorSourceImplementation, recordOverseerMemoryOnlySourceFix };`,
)(
  () => "same-head",
  () => [],
  () => true,
  (issue) => recordedIssues.push(issue),
  clip,
  { log() {} },
  finalDeclaresNoChange,
  (raw) => overseerSlackSummary(raw),
  (_command, args) => {
    const subcommand = String(args[0] || "");
    const ref = String(args.at(-1) || "");
    const sha = ref.replace(/\^\{commit\}$/, "");
    const valid = ["44118833", "ee3ccf42", "473a7b45", "e8f6ee8", "294f17a7"].some((prefix) => sha.startsWith(prefix));
    if (subcommand === "cat-file") {
      if (valid) return "";
      throw new Error(`not a commit: ${sha}`);
    }
    if (ref.startsWith("44118833")) return "internal/huntstrategy/learning/feedback.go\ninternal/huntstrategy/learning/feedback_test.go\n";
    if (ref.startsWith("ee3ccf42")) return "cmd/appleworm-mem/apple_cves.go\nrunner/overseer.mjs\n";
    if (ref.startsWith("473a7b45")) return "scripts/deploy-m2.sh\nrunner/test-hunt-prompt-constraints.mjs\n";
    if (ref.startsWith("294f17a7")) return "scripts/bounded-command.sh\nscripts/test-bounded-command.sh\n";
    return "";
  },
  root,
  receiptFs,
  path,
);

const priorImplementation = [
  "LOOP change + intervene recorded: exact historical reconciliation.",
  "Structural prevention already exists in commit `44118833`; its regression confirms duplicate unresolved actions are rejected.",
  "Durable reconciliation artifact: work/overseer_producer_materialization_watchdog_reconciliation_2026-07-28.md.",
].join("\n");
assert.equal(
  referencedPriorSourceImplementation(priorImplementation, (sha) => sha === "44118833"
    ? ["internal/huntstrategy/learning/feedback.go", "internal/huntstrategy/learning/feedback_test.go"]
    : []),
  true,
  "an existing source commit plus a verified regression/reconciliation artifact is durable prior implementation",
);
assert.equal(
  referencedPriorSourceImplementation(priorImplementation.replace("44118833", "deadbeef"), () => []),
  false,
  "an unverifiable commit reference must not suppress the source-fix issue",
);
assert.equal(
  recordOverseerMemoryOnlySourceFix(priorImplementation, "same-head"),
  "",
  "a reconciliation pass backed by a real prior source commit must not be re-queued as memory-only",
);
assert.equal(recordedIssues.length, 0, "prior committed implementation must not enqueue a source-fix issue");

const deploymentParityImplementation = [
  "LOOP change + intervene recorded: finalized structural native-CVE auto-mapping at commit `ee3ccf42`.",
  "Verified focused native-fileset tests, opposite-edge rejection/dry-run tests, full Go tests, Node regression, and build.",
  "Evidence: [deployment parity audit](/Users/example/appleworm/work/overseer_deployment_parity_2026-07-29.md).",
].join("\n");
assert.equal(
  referencedPriorSourceImplementation(deploymentParityImplementation, (sha) => sha === "ee3ccf42"
    ? ["cmd/appleworm-mem/apple_cves.go", "runner/overseer.mjs"]
    : []),
  true,
  "a deployment parity report naming a real source commit plus work/ evidence is durable prior implementation",
);
assert.equal(
  recordOverseerMemoryOnlySourceFix(deploymentParityImplementation, "same-head"),
  "",
  "already-landed deployment parity reports must not be re-queued as memory-only source fixes",
);
assert.equal(recordedIssues.length, 0, "deployment parity evidence must not enqueue a false source-fix issue");

const committedTestedImplementation = [
  "LOOP change + intervene recorded: repository-local skill resolution commit `473a7b45` is pushed to origin/main and deployed to M2.",
  "Focused prompt regressions passed; local and M2 checkouts match and are clean.",
].join("\n");
assert.equal(
  referencedPriorSourceImplementation(committedTestedImplementation, (sha) => sha === "473a7b45"
    ? ["scripts/deploy-m2.sh", "runner/test-hunt-prompt-constraints.mjs"]
    : []),
  true,
  "a verifiable editable-source commit plus a named regression is durable implementation without a redundant work artifact",
);
assert.equal(
  recordOverseerMemoryOnlySourceFix(committedTestedImplementation, "same-head"),
  "",
  "a committed, regression-tested source fix must not be re-queued as memory-only merely because no work artifact is named",
);
assert.equal(recordedIssues.length, 0, "committed tested implementation must not enqueue a false source-fix issue");

const receiptBackedDeclaration = [
  "LOOP change + intervene recorded: Retired the verified dyld image source request under declaration commit `e8f6ee8`.",
  "A bare `WebKit` image name exits immediately with code 64; exact WebCore install names enumerate correctly.",
  "The focused regression and `appleworm-mem doctor` pass.",
  "No source files were changed.",
].join("\n");
assert.equal(
  referencedPriorSourceImplementation(receiptBackedDeclaration, (sha) => sha.startsWith("294f17a7")
    ? ["scripts/bounded-command.sh", "scripts/test-bounded-command.sh"]
    : []),
  true,
  "a declaration commit with a retirement receipt that points to source commits is durable prior implementation",
);
assert.equal(
  recordOverseerMemoryOnlySourceFix(receiptBackedDeclaration, "same-head"),
  "",
  "a receipt-backed source-request closure must not be re-queued as memory-only",
);
assert.equal(recordedIssues.length, 0, "receipt-backed closure must not enqueue a false source-fix issue");

const receiptBackedDeclarationWithoutRegressionWord = [
  "## CHANGE",
  "**Verification-only closure of 3 stale `cmd/appleworm-mem/yield_plan.go` source-requests (the top alert) + intervene recorded.**",
  "Root cause of the alert: fixing commits never carried `Closes-source-request:` trailers, so the drain could not retire already-fixed requests.",
  "Changed files/artifacts: declaration commit `e8f6ee8` (empty, with `Closes-source-request:` trailers); requests retired to `work/overseer-source-requests/resolved/` with drain receipts.",
  "Tree clean; doctor healthy.",
].join("\n");
assert.equal(
  referencedPriorSourceImplementation(receiptBackedDeclarationWithoutRegressionWord, (sha) => sha.startsWith("294f17a7")
    ? ["scripts/bounded-command.sh", "scripts/test-bounded-command.sh"]
    : []),
  true,
  "a source-request retirement receipt is enough durable prior implementation evidence even when the summary says acceptance/closure instead of regression",
);
assert.equal(
  recordOverseerMemoryOnlySourceFix(receiptBackedDeclarationWithoutRegressionWord, "same-head"),
  "",
  "a receipt-backed closure summary must not be re-queued merely because it lacks the word regression/test",
);
assert.equal(recordedIssues.length, 0, "receipt-backed closure without regression wording must not enqueue a false source-fix issue");

assert.match(
  recordOverseerMemoryOnlySourceFix(priorImplementation.replace("44118833", "deadbeef"), "same-head"),
  /^MEMORY-ONLY-SOURCE-FIX-BLOCKED:/,
  "a fake commit reference must still be rejected as an uncommitted source fix",
);
assert.equal(recordedIssues.length, 1, "fake commit reference must enqueue exactly one source-fix issue");
recordedIssues.length = 0;

const gitLookupCalls = [];
const { recordOverseerMemoryOnlySourceFix: recordOverseerMemoryOnlySourceFixWithGitTrace } = new Function(
  "gitHeadSha",
  "gitChangedPathsSince",
  "isOverseerEditablePath",
  "recordFeedbackIssue",
  "clip",
  "console",
  "finalDeclaresNoChange",
  "overseerSlackSummary",
  "execFileSync",
  "ROOT",
  "fs",
  "path",
  `${source.slice(sourceFixStart, sourceFixEnd)}\nreturn { recordOverseerMemoryOnlySourceFix };`,
)(
  () => "same-head",
  () => [],
  () => true,
  (issue) => recordedIssues.push(issue),
  clip,
  { log() {} },
  finalDeclaresNoChange,
  (raw) => overseerSlackSummary(raw),
  (_command, args) => {
    gitLookupCalls.push(args);
    if (String(args[0] || "") === "show" && String(args.at(-1) || "").startsWith("1783717421")) {
      throw new Error("package timestamp must not reach git show");
    }
    throw new Error("not a commit");
  },
  root,
  receiptFs,
  path,
);
const packageTimestampSourceFix = [
  "LOOP change + intervene recorded: fixed runner/overseer.mjs source issue admission.",
  "Package path: submissions/1783717421-backupd-clean-review-only.",
  "Verification: node runner/test-overseer-memory-only-guard.mjs",
].join("\n");
assert.match(
  recordOverseerMemoryOnlySourceFixWithGitTrace(packageTimestampSourceFix, "same-head"),
  /^MEMORY-ONLY-SOURCE-FIX-BLOCKED:/,
  "a package timestamp is not a commit and must not suppress a real uncommitted source-fix issue",
);
assert.equal(
  gitLookupCalls.some((args) => String(args[0] || "") === "show" && String(args.at(-1) || "").startsWith("1783717421")),
  false,
  "non-commit package IDs must be rejected before git show so overseer logs stay clean",
);
assert.equal(recordedIssues.length, 1, "timestamp-only source-fix text must enqueue exactly one issue");
recordedIssues.length = 0;

const noChangeExternalBlocker = [
  "capability-opportunity:tart-base-refresh:tart-base-refresh:25g72:ipsw-missing — NO-CHANGE: exact external Tart provisioning blocker confirmed.",
  "Source preservation tests passed; no source defect was found.",
  "Paired feedback action/observation and intervene recorded for measurement.",
  "Evidence: work/overseer_tart_base_refresh_25g72_external_blocker_2026-07-28.md",
].join("\n");
assert.equal(
  recordOverseerMemoryOnlySourceFix(noChangeExternalBlocker, "same-head"),
  "",
  "leading NO-CHANGE external blockers must not be reclassified as uncommitted source fixes",
);
assert.equal(recordedIssues.length, 0, "NO-CHANGE external blocker must not enqueue a source-fix issue");

const durableQueueEvaluation = [
  "Next: service `apple-cve-cve-2026-28896-macos-14-8-8-ppp` and map its concrete PPP kernel component.",
  "1. QUARANTINE: none; package lint returned `[]`.",
  "2. Durable artifact created: [PPP queue evaluation](/Users/example/appleworm/work/overseer_variant_map_queue_eval_ppp_2026-07-29.md), SHA-256 `f0d08638`.",
  "3. Recorded matching `model_task_outcomes`, feedback action/observation, and loop intervention.",
  "4. Verification passed: queue-kind regression, starvation regression, strict self-audit, doctor, and clean git state.",
  "5. No source files changed, so no commit was required.",
].join("\n");
assert.equal(
  recordOverseerMemoryOnlySourceFix(durableQueueEvaluation, "same-head"),
  "",
  "a durable queue-evaluation artifact with explicit no-source-change semantics must not be reclassified as an uncommitted source fix",
);
assert.equal(recordedIssues.length, 0, "durable non-source implementation must not enqueue a source-fix issue");

const committedQuarantine = [
  "QUARANTINE actions taken: Four scaffolding-only packages failed Rule 1 and moved to submissions/quarantine/.",
  "LOOP change + intervene recorded:",
  "- Commit `e96c7de2` permanently quarantines these packages with structured metadata.",
  "- Verification: pipeline package_blockers=0 and strict self-audit passed.",
].join("\n");
assert.equal(
  recordOverseerMemoryOnlySourceFix(committedQuarantine, "same-head"),
  "",
  "a committed quarantine is a durable non-source implementation, not an uncommitted source fix",
);
assert.equal(recordedIssues.length, 0, "committed quarantine must not enqueue a false source-fix issue");

const uncommittedRunnerFix = [
  "LOOP change + intervene recorded: fixed runner/overseer.mjs source issue admission.",
  "Verification: node runner/test-overseer-memory-only-guard.mjs",
].join("\n");
assert.match(
  recordOverseerMemoryOnlySourceFix(uncommittedRunnerFix, "same-head"),
  /^MEMORY-ONLY-SOURCE-FIX-BLOCKED:/,
  "a genuine uncommitted runner source fix must remain rejected",
);
assert.equal(recordedIssues.length, 1, "uncommitted source fix must enqueue one issue");
recordedIssues.length = 0;

const durableQueueEvaluationWithPrompt = [
  "OpenAI Codex v0.144.1",
  "workdir: /Users/example/appleworm",
  "user",
  "Source/control-plane edits in runner/, scripts/, cmd/, internal/, skills/, and docs/ must be committed.",
  "After any change, run appleworm-mem intervene and report intervene recorded.",
  durableQueueEvaluation,
].join("\n");
assert.equal(
  recordOverseerMemoryOnlySourceFix(durableQueueEvaluationWithPrompt, "same-head"),
  "",
  "prompt source-edit instructions must not turn a durable non-source final into an uncommitted source-fix claim",
);
assert.equal(recordedIssues.length, 0, "prompt text must not enqueue a source-fix issue");

{
  const enforceStart = source.indexOf("function enforceCommittedOverseerEdits(");
  const enforceEnd = source.indexOf("\n// Run fn() with the candidate paths", enforceStart);
  assert.ok(enforceStart >= 0 && enforceEnd > enforceStart, "could not locate enforceCommittedOverseerEdits");
  const gitCalls = [];
  const enforceCommittedOverseerEdits = new Function(
    "gitStatusEntries",
    "isOverseerEditablePath",
    "needsApplewormMemRebuild",
    "applewormMemPrecommitBuildOutput",
    "overseerPostChangeChecks",
    "runPostChangeCheck",
    "doctorRollbackBlockingNewFailLinesSince",
    "selfAuditStrictOk",
    "execFileSync",
    "ROOT",
    `${source.slice(enforceStart, enforceEnd)}\nreturn enforceCommittedOverseerEdits;`,
  )(
    () => [{ file: "runner/hunt-orchestrator.mjs" }, { file: "runner/test-yield-queue-lease.mjs" }],
    () => true,
    () => false,
    () => "",
    () => [
      { label: "node --check runner/hunt-orchestrator.mjs", cmd: "node", args: ["--check", "runner/hunt-orchestrator.mjs"] },
      { label: "node runner/test-yield-queue-lease.mjs", cmd: "node", args: ["runner/test-yield-queue-lease.mjs"] },
    ],
    (label) => ({ ok: true, label }),
    () => [],
    () => true,
    (cmd, args) => {
      gitCalls.push([cmd, ...args]);
      if (cmd === "git" && args[0] === "add") return "";
      if (cmd === "git" && args[0] === "diff" && args[1] === "--cached") return "";
      throw new Error(`unexpected execFileSync call: ${cmd} ${args.join(" ")}`);
    },
    "/tmp/appleworm-test-root",
  );
  const msg = enforceCommittedOverseerEdits(new Set(), { doctorFails: [], selfAuditOk: true }, "pre-head", "");
  assert.match(msg, /^UNATTRIBUTED-SOURCE-PRESERVED: runner\/hunt-orchestrator\.mjs, runner\/test-yield-queue-lease\.mjs;/);
  assert.equal(gitCalls.length, 0, "unattributed edits must not trigger any git mutation");
  assert.doesNotMatch(msg, /VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK/);
  assert.equal(gitCalls.some((args) => args[0] === "git" && args[1] === "commit"), false, "already-clean validated source must not attempt an empty commit");
}

console.log("ok - test-overseer-memory-only-guard");

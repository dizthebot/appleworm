#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { tartTransientProvisioningBlocker, tartTransientProvisioningKind } from "./adaptive-control.mjs";
import { actionabilityOrderedYieldRows } from "./hunt-actionability.mjs";
import {
  HUNTABLE_QUEUE_KINDS,
  PACKAGE_CONVERSION_REPAIR_KINDS,
  PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS,
  PACKAGE_REPAIR_OR_BLOCKER_KINDS,
  PACKAGE_STALE_HOLD_FINALIZER_KINDS,
  QUEUE_KIND,
} from "./queue-kinds.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const makefile = fs.readFileSync(path.join(root, "Makefile"), "utf8");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
globalThis.__APPLEWORM_TEST_QUEUE_KINDS = {
  HUNTABLE_QUEUE_KINDS,
  PACKAGE_CONVERSION_REPAIR_KINDS,
  PACKAGE_LAB_BASE_RESOLVED_FINALIZER_KINDS,
  PACKAGE_REPAIR_OR_BLOCKER_KINDS,
  PACKAGE_STALE_HOLD_FINALIZER_KINDS,
  QUEUE_KIND,
};
const deploy = fs.readFileSync(path.join(root, "scripts", "deploy-m2.sh"), "utf8");
const relay = fs.readFileSync(path.join(root, "scripts", "appleworm-source-relay.sh"), "utf8");
const huntPlist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.hunt.plist"), "utf8");
const overseerPlist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.overseer.plist"), "utf8");
const operatorReviewPlist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.operator-review.plist"), "utf8");
const mlxOndemandPlist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.mlx-ondemand.plist"), "utf8");
const jackalopePlist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.jackalope.plist"), "utf8");
const variantRefreshPlist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.variant-refresh.plist"), "utf8");
const fuzzilliPlist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.fuzzilli.plist"), "utf8");
const tartBaseRefreshPlist = fs.readFileSync(path.join(root, "scripts", "com.appleworm.tart-base-refresh.plist"), "utf8");
const installLaunchd = fs.readFileSync(path.join(root, "scripts", "install-launchd.sh"), "utf8");
const runAutonomous = fs.readFileSync(path.join(root, "scripts", "run-autonomous.sh"), "utf8");
const runOverseer = fs.readFileSync(path.join(root, "scripts", "run-overseer.sh"), "utf8");
const runOperatorReview = fs.readFileSync(path.join(root, "scripts", "run-operator-review.sh"), "utf8");
const runMlxOndemand = fs.readFileSync(path.join(root, "scripts", "run-mlx-ondemand.sh"), "utf8");
const runActiveParserCampaign = fs.readFileSync(path.join(root, "scripts", "run-active-parser-campaign.sh"), "utf8");
const runFuzzilli = fs.readFileSync(path.join(root, "scripts", "run-fuzzilli-appleworm.sh"), "utf8");
const statusDigest = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");
const tartBaseRefresh = fs.readFileSync(path.join(root, "scripts", "tart-base-refresh.sh"), "utf8");
const trackedWork = execFileSync("git", ["ls-files", "work"], { cwd: root, encoding: "utf8" }).trim();

function plistProgramArguments(plist, label) {
  const match = plist.match(/<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/);
  assert.ok(match, `${label} plist must define ProgramArguments`);
  return [...match[1].matchAll(/<string>([\s\S]*?)<\/string>/g)].map((m) => m[1]);
}

function assertNonLoginRuntimeLauncher(label, script) {
  assert.doesNotMatch(script, /^#!\/bin\/zsh\s+-l\b/m, `${label} must not source login profiles from shebang`);
  assert.doesNotMatch(script, /lockf[^\n]*\/bin\/zsh\s+-l\b/, `${label} lockf re-entry must not source login profiles`);
}

for (const entry of [
  {
    label: "hunter LaunchAgent",
    plist: huntPlist,
    args: ["/Users/example/appleworm/scripts/run-autonomous.sh"],
    script: runAutonomous,
  },
  {
    label: "overseer LaunchDaemon",
    plist: overseerPlist,
    args: ["/Users/example/appleworm/scripts/run-overseer.sh"],
    script: runOverseer,
  },
  {
    label: "operator-review LaunchDaemon",
    plist: operatorReviewPlist,
    args: ["/Users/example/appleworm/scripts/run-operator-review.sh"],
    script: runOperatorReview,
  },
  {
    label: "mlx-ondemand LaunchAgent",
    plist: mlxOndemandPlist,
    args: ["/Users/example/appleworm/scripts/run-mlx-ondemand.sh"],
    script: runMlxOndemand,
  },
  {
    label: "jackalope LaunchAgent",
    plist: jackalopePlist,
    args: [
      "/usr/bin/nice",
      "-n",
      "10",
      "/bin/zsh",
      "/Users/example/appleworm/scripts/run-active-parser-campaign.sh",
    ],
    script: runActiveParserCampaign,
  },
  {
    label: "variant-refresh LaunchDaemon",
    plist: variantRefreshPlist,
    args: ["/Users/example/appleworm/scripts/variant-autostage.sh"],
  },
  {
    label: "fuzzilli LaunchAgent",
    plist: fuzzilliPlist,
    args: ["/usr/bin/nice", "-n", "10", "/Users/example/appleworm/scripts/run-fuzzilli-appleworm.sh"],
    script: runFuzzilli,
  },
]) {
  assert.deepEqual(
    plistProgramArguments(entry.plist, entry.label),
    entry.args,
    `${entry.label} must exec its launcher without a login shell`,
  );
  if (entry.script) {
    assertNonLoginRuntimeLauncher(entry.label, entry.script);
  }
}

function assertDeployDiscoversHarness(relativePath, message) {
  assert.ok(fs.existsSync(path.join(root, relativePath)), `${relativePath} must exist`);
  const discoveryPattern = relativePath.endsWith(".py")
    ? /'scripts\/test_\*\.py'/
    : relativePath.startsWith("scripts/") && relativePath.endsWith(".mjs")
      ? /'scripts\/test-\*\.mjs'/
      : relativePath.startsWith("scripts/")
        ? /'scripts\/test-\*\.sh'/
        : /'runner\/test-\*\.mjs'|'runner\/\*\.test\.mjs'/;
  assert.match(deploy, discoveryPattern, message);
}

assert.match(source, /import \{ AGENTIC_REVIEW_LANE_CONTRACT, LOOP_ENGINEERING_CONTRACT, OVERSEER_OPERATOR_GOAL_CONTRACT, OVERSEER_RESOLVE_LOOP_CONTRACT, PROJECT_SKILL_RESOLUTION_CONTRACT, UNBOUNDED_SEARCH_CONTRACT \} from "\.\/hunter-contracts\.mjs"/, "overseer must import shared project-skill, loop-engineering, review-lane, operator-goal, resolve-loop, and unbounded-search contracts");
// Resolve loop (operator directive 2026-10-20): the prompt carries the operator goal and the resolve-loop contract ahead
// of the loop-engineering contract, and no longer tells the model to stop after ONE change per pass.
assert.match(source, /\$\{OVERSEER_OPERATOR_GOAL_CONTRACT\}\s*\$\{OVERSEER_RESOLVE_LOOP_CONTRACT\}[\s\S]*\$\{LOOP_ENGINEERING_CONTRACT\}/, "overseer prompt must lead with the operator goal and resolve loop");
assert.doesNotMatch(source, /\bONE change\b|choosing the one highest-EV|choose the one highest-EV/, "overseer prompt must not limit a pass to one change");
assert.match(source, /overseerPassContextSection\(passContext\)/, "overseer prompt must carry the pass deadline and continuation brief");
assert.match(source, /UNBOUNDED_SEARCH_CONTRACT/, "overseer must import the shared unbounded-search contract");
assert.match(source, /\$\{PROJECT_SKILL_RESOLUTION_CONTRACT\}[\s\S]*First read \.\/AGENTS\.md/, "overseer prompt must resolve repository skills before naming them");
assert.match(source, /\$\{LOOP_ENGINEERING_CONTRACT\}[\s\S]*STRUCTURAL-FIX MANDATE/, "overseer prompt must apply loop-engineering before structural source changes");
assert.match(source, /recordCLIProbeFailure[\s\S]*"-loop-kind", "proactive"[\s\S]*"-loop-trigger", "event"/, "overseer CLI probe feedback actions must persist proactive event loop shape");
assert.match(source, /recordCLIProbeFailure[\s\S]*"-progress-marker", `cliFlagHealth status for this probe changes or typed \$\{failureClass\} observation is paired`/, "overseer CLI probe feedback actions must name an objective progress marker");
assert.match(source, /\$\{AGENTIC_REVIEW_LANE_CONTRACT\}[\s\S]*STRUCTURAL-FIX MANDATE/, "overseer prompt must apply review-lane packets before host-mutating maintenance");
assert.match(source, /\$\{UNBOUNDED_SEARCH_CONTRACT\}[\s\S]*STRUCTURAL-FIX MANDATE/, "overseer prompt must ban unbounded recursive searches before structural source changes");

const claudeFallbackStart = source.indexOf("function isUsageCapText");
const claudeFallbackEnd = source.indexOf("function pruneClaudeDebugBeforeModel");
assert.ok(claudeFallbackStart >= 0 && claudeFallbackEnd > claudeFallbackStart, "overseer Claude fallback classifier must be extractable");
const claudeFallbackSandbox = {};
vm.runInNewContext(`${source.slice(claudeFallbackStart, claudeFallbackEnd)}
globalThis.isClaudeFallbackText = isClaudeFallbackText;`, claudeFallbackSandbox);
assert.equal(
  claudeFallbackSandbox.isClaudeFallbackText("Claude Code returned an error result: Reached maximum number of turns (60)"),
  true,
  "overseer must route Claude max-turn termination to fallback instead of crashing the launcher pass",
);

assert.match(source, /QUARANTINE_META\.json/, "overseer quarantine flow must write structured metadata beside the prose reason");
assert.match(
  source,
  /const packageQuarantineMetaBackfill = packageQuarantineMetaAutoBackfill\(\);[\s\S]*collectPipelineMetrics\(\{ root: ROOT, mem: MEM \}\)/,
  "overseer must repair missing quarantine metadata before pipeline metrics and queue generation",
);
assert.match(source, /bijective-evidence-mapping\|invalid-provenance\|self-harness/, "overseer quarantine metadata must use stable cause enums");
assert.match(source, /cheap filters must key on this JSON cause enum, not free-text reason prose/, "overseer must not route quarantine automation from prose reason text");
assert.match(source, /function selfAuditHealthSummary\(\)/, "overseer must read self-audit summary");
assert.match(source, /data", "self_audit_summary\.json"/, "overseer must read data/self_audit_summary.json");
assert.match(source, /package_blockers=\$\{JSON\.stringify\(packageBlockers\)\}/, "overseer snapshot must expose structured package blocker rows");
assert.match(source, /function packageZipOnlyAutoRepair\(metrics = \{\}\)/, "overseer must have bounded zip-only package auto-repair");
assert.match(source, /function researchIntelFreshnessAutoRepair\(\)/, "overseer must autonomously service due research-intel sources");
assert.match(source, /function publicResearchAutoSync\(runMem = runMemCapture\)/, "overseer must autonomously refresh apple-cve.com public research/PoC links");
assert.match(source, /\["apple-cves", "enrich-public-research", "-json"\]/, "overseer public research refresh must call the supported apple-cves PoC enrichment CLI");
assert.match(source, /APPLEWORM_PUBLIC_RESEARCH_REFRESH_HOURS/, "overseer public research refresh must be TTL-bound to avoid per-pass network churn");
assert.ok(
  source.indexOf("researchIntelFreshnessAutoRepair()") < source.indexOf("const audit = selfAuditHealthSummary()"),
  "research-intel freshness repair must run before doctor/self-audit health sensing",
);
assert.ok(
  source.indexOf("publicResearchAutoSync()") > source.indexOf("advisoryIngestAutoSync()") &&
    source.indexOf("publicResearchAutoSync()") < source.indexOf("variantTargetMapAutoResolve()"),
  "apple-cve public research refresh must run after advisory ingest and before variant target resolution",
);
assert.match(
  source,
  /const advisorySync = advisoryIngestAutoSync\(\);[\s\S]*const publicResearchSync = publicResearchAutoSync\(\);[\s\S]*const variantTargetResolve = variantTargetMapAutoResolve\(\);[\s\S]*if \(advisorySync\.changed \|\| publicResearchSync\.changed \|\| variantTargetResolve\.changed\) \{[\s\S]*pipelineMetrics = collectPipelineMetrics\(\{ root: ROOT, mem: MEM \}\);/,
  "overseer must refresh pipeline metrics after advisory/research/target-map mutations before autostage and Slack visibility",
);
assert.match(source, /"-fix-zip-only"/, "overseer package auto-repair must not use text-rewriting package-lint -fix");
assert.match(source, /codes\.length === 1[\s\S]*"missing-root-zip"/, "overseer package auto-repair must only run for sole typed missing-ZIP blockers");
assert.match(source, /function packageLegacyLayoutAutoMigrate\(metrics = \{\}\)/, "overseer must bounded legacy package layout migration");
assert.match(source, /"-migrate-legacy"/, "overseer legacy package migration must use the non-overwriting migrator");
assert.match(source, /scanActiveLegacyPackageLayoutTargets\(\)/, "overseer legacy package migration must scan active package statuses even when package_blockers is empty");
assert.match(source, /packageLegacyMigration\.changed[\s\S]*package legacy layout migration/, "overseer cycle must record legacy package migrations");
assert.match(source, /quarantineRoot[\s\S]*abs\.startsWith\(quarantineRoot \+ path\.sep\)/, "overseer package auto-repair must reject quarantined package paths");
assert.match(source, /function verifyVMUtimesAutoRecovery\(metrics = \{\}\)/, "overseer must have bounded verify-vm utimes recovery");
assert.match(source, /method-blocker:verify-vm-clone-utimes-eperm/, "verify-vm recovery must target the exact recurring utimes signature");
assert.match(source, /"verify-vm"[\s\S]*"-lab-config"[\s\S]*"config", "lab-resources\.yaml"|"verify-vm"[\s\S]*"-lab-config"[\s\S]*labConfig/, "verify-vm recovery must use explicit lab resources config");
assert.match(source, /parsed\?\.status === "completed_no_crash" && parsed\?\.sip_enabled === true/, "verify-vm recovery must require SIP-on completed_no_crash");
assert.match(source, /recordVerifyVMUtimesRecoveryAction[\s\S]*"-loop-kind", "proactive"[\s\S]*"-loop-trigger", "feedback-row"/, "verify-vm recovery must persist proactive feedback-row loop shape");
assert.match(source, /recordVerifyVMUtimesRecoveryAction[\s\S]*"-progress-marker", "method-blocker:verify-vm-clone-utimes-eperm count decreases or paired retry-later observation records unchanged blocker"/, "verify-vm recovery feedback action must name an objective progress marker");
assert.match(source, /recordVerifyVMUtimesRecoveryAction\([\s\S]*"feedback", "action"[\s\S]*recordVerifyVMUtimesRecoveryObservation/, "verify-vm recovery must write paired feedback ledger rows");
assert.match(source, /method-blocker:verify-vm-clone-utimes-eperm recovery passed[\s\S]*"-failure-class", ok \? "none" : "transient-infra"/, "verify-vm recovery observation must retire the recurring signature only on a passing SIP-on control");
assert.match(source, /verifyVMUtimesRecovery\.changed[\s\S]*collectPipelineMetrics/, "overseer must refresh metrics after verify-vm recovery");
assert.match(source, /function tartSmokeContentionAutoRecovery\(\)/, "overseer must have bounded Tart smoke contention recovery");
assert.match(source, /const resourceContention =[\s\S]*failure_subtype=tart-vm[\s\S]*run-slot contention/, "Tart smoke recovery must target typed doctor resource-contention warnings");
assert.match(source, /const interruptedSmoke =[\s\S]*terminated by interrupt before writing its own observation/, "Tart smoke recovery must target interrupted smoke rows");
assert.match(source, /verifyVMProcessRunning\(\)[\s\S]*verify-vm already running/, "Tart smoke recovery must defer while verify-vm is already active");
assert.match(source, /"verify-vm"[\s\S]*"-smoke"/, "Tart smoke recovery must rerun verify-vm smoke, not a payload command");
assert.match(source, /APPLEWORM_VERIFY_VM_ENV_PROOF_TIMEOUT[\s\S]*"4m"[\s\S]*420000/, "Tart smoke recovery must grant a bounded longer Guest Agent proof window");
assert.match(source, /tartSmokeContentionRecovery\.changed[\s\S]*collectPipelineMetrics/, "overseer must refresh metrics after Tart smoke contention recovery");
assert.match(source, /function packageStatusAutoTriage\(metrics = \{\}\)/, "overseer must have bounded package status auto-triage");
assert.match(source, /row\.blocker_reason === "chain-only"/, "overseer package status auto-triage must use structured blocker reasons");
assert.ok(PACKAGE_STALE_HOLD_FINALIZER_KINDS.has("package-quarantine"), "overseer package status auto-triage must consume package-quarantine rows");
assert.match(source, /"package-status"[\s\S]*"-status"[\s\S]*"suppressed"/, "overseer chain-only package auto-triage must set PACKAGE_STATUS suppressed");
assert.match(source, /function packageUpgradeReviewAutoFinalize\(metrics = \{\}\)/, "overseer must have bounded package upgrade-review auto-finalizer");
assert.match(source, /"package-lint", "-dir", target, "-structured-json"/, "package upgrade-review finalizer must verify structured package-lint JSON before status changes");
assert.doesNotMatch(source, /import \{ query \} from "@anthropic-ai\/claude-agent-sdk"/, "auto-only overseer startup must not require Claude SDK at module load time");
assert.match(source, /import\("@anthropic-ai\/claude-agent-sdk"\)/, "overseer must lazy-load Claude SDK only when a model pass is actually needed");
assert.match(source, /for await \(const m of await claudeAgentQuery\(/, "Claude model pass must use the lazy-loaded query helper");
assert.match(source, /node runner\/test-hunt-package-scaffold\.mjs/, "overseer self-change validation must run package scaffold regression tests");
assertDeployDiscoversHarness("runner/test-overseer-tart-smoke-recovery.mjs", "M2 deploy gate must cover Tart smoke contention recovery");
assert.match(source, /const TERMINAL_PACKAGE_STATUSES = new Set\(\[[^\]]*"duplicate-suppressed"/, "overseer package auto-repair must share duplicate terminal package statuses");
assert.match(source, /const LIFECYCLE_QUIET_PACKAGE_STATUSES = new Set\(\["follow-up-evidence", "addendum-ready"\]\)/, "overseer package auto-repair must share lifecycle quiet package statuses");
assert.match(source, /function packageStatusIsTerminal\(raw = ""\)/, "overseer package auto-repair must centralize terminal package status checks");
assert.match(source, /function submitReadyHumanPackageHandoffRow\(row = \{\}\)[\s\S]*row\.status_substatus/, "overseer human package handoff predicate must check status_substatus");
assert.match(source, /function packageRowSuppressesAutoMutation\(row = \{\}\)[\s\S]*row\.status_substatus/, "overseer package auto-mutation helpers must check status_substatus as part of the row status contract");
assert.match(source, /const raw = String\(row\.package_dir \|\| row\.target \|\| row\.lead_key \|\| ""\)\.trim\(\)/, "overseer package auto-repair must prefer package_dir before lead_key/target");
assert.match(source, /verdict=hold-upgrade[\s\S]*status: "hold"/, "analyst hold-upgrade package blockers must become explicit hold, not submit-ready");
assert.match(source, /target_flag_audit=captured-commpage-user-codeexec[\s\S]*status: "hold"/, "captured Target Flag audit packages must become explicit hold, not remain gated-review");
assert.match(source, /claimed FLAG_CAPTURED packages on HOLD pending human provenance\/boundary audit/, "captured Target Flag hold note must preserve the human provenance/boundary audit blocker");
assert.match(source, /status === "hold" \|\| packageRowSuppressesAutoMutation\(row\)[\s\S]*return null/, "package upgrade-review finalizer must not rewrite terminal or quiet package rows every pass");
assert.match(source, /OVERSEER ACTION STATE INVARIANT/, "overseer prompt must classify unowned/unfresh limbo as unhealthy typed state, not prose");
assert.match(source, /"stale-package-hold"[\s\S]*packageStaleHoldDecision/, "package finalizer must actuate stale typed holds, not only upgrade-review rows");
assert.match(source, /packageReviewArtifactsClear[\s\S]*human\\s\+red-team/, "submit-ready promotion must reject packages whose structured notes still require human review");
assert.match(source, /packageUpgradeReview\.changed[\s\S]*package upgrade-review finalize/, "overseer cycle must record package upgrade-review auto-finalizer work");
const packageFinalizeStart = source.indexOf("const TERMINAL_PACKAGE_STATUSES");
const packageFinalizeEnd = source.indexOf("// Deterministic suppression", packageFinalizeStart);
assert.ok(packageFinalizeStart >= 0 && packageFinalizeEnd > packageFinalizeStart, "could not locate package auto-finalizer helpers");
const packageFinalizeTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-package-finalize-"));
for (const name of ["skip-a", "skip-b", "skip-c", "skip-duplicate", "terminal-reject", "fixable-d", "stale-lint", "stale-clean", "stale-operator"]) {
  fs.mkdirSync(path.join(packageFinalizeTmp, "submissions", name), { recursive: true });
}
fs.mkdirSync(path.join(packageFinalizeTmp, "submissions", "quarantine", "skip-quarantine"), { recursive: true });
fs.mkdirSync(path.join(packageFinalizeTmp, "submissions", "status-duplicate-json"), { recursive: true });
fs.mkdirSync(path.join(packageFinalizeTmp, "submissions", "status-duplicate-legacy"), { recursive: true });
fs.mkdirSync(path.join(packageFinalizeTmp, "submissions", "status-follow-up-json"), { recursive: true });
fs.mkdirSync(path.join(packageFinalizeTmp, "submissions", "status-addendum-json"), { recursive: true });
fs.writeFileSync(
  path.join(packageFinalizeTmp, "submissions", "status-duplicate-json", "PACKAGE_STATUS.json"),
  JSON.stringify({ status: "duplicate-submitted" }) + "\n",
);
fs.writeFileSync(
  path.join(packageFinalizeTmp, "submissions", "status-duplicate-legacy", "PACKAGE_STATUS.json"),
  "PACKAGE_STATUS=duplicate submitted\n",
);
fs.writeFileSync(
  path.join(packageFinalizeTmp, "submissions", "status-follow-up-json", "PACKAGE_STATUS.json"),
  JSON.stringify({ status: "follow-up" }) + "\n",
);
fs.writeFileSync(
  path.join(packageFinalizeTmp, "submissions", "status-addendum-json", "PACKAGE_STATUS.json"),
  JSON.stringify({ status: "addendum" }) + "\n",
);
const packageStatusWrites = [];
const packageRepairCalls = [];
const packageFinalizeSandbox = {
  fs,
  path,
  ROOT: packageFinalizeTmp,
  MEM: "appleworm-mem",
  MEM_TIMEOUT_MS: 1000,
  __APPLEWORM_TEST_QUEUE_KINDS: globalThis.__APPLEWORM_TEST_QUEUE_KINDS,
  console: { log() {} },
  clip: (s, n = 200) => String(s || "").slice(0, n),
  execFileSync: (_cmd, args) => {
    if (args[0] === "package-lint" && (args.includes("-fix-zip-only") || args.includes("-migrate-legacy"))) {
      packageRepairCalls.push(args);
      return "package-lint: OK\n";
    }
    if (args[0] === "package-lint" && args.includes("-structured-json")) {
      const target = args[args.indexOf("-dir") + 1];
      if (target === "submissions/terminal-reject") {
        return JSON.stringify([
          {
            code: "analyst-reject-before-triage",
            message: "analyst: risk=90 verdict=reject-before-triage; do not package; fix listed rejection grounds or use as chain component",
            terminal: true,
            status: "hold",
            blocker_class: "analyst-reject",
            owner: "autonomous",
            required_artifact: "listed analyst rejection grounds fixed or explicit downgrade/quarantine",
          },
        ]);
      }
      if (target === "submissions/stale-lint") {
        return JSON.stringify([
          {
            code: "missing-poc-source",
            message: "apple/REPORT.md claims packaged PoC/reproducer but apple/ contains no PoC source",
            blocker_class: "poc-missing",
            owner: "autonomous",
            required_artifact: "packaged PoC source under apple/poc or apple/xcode-poc",
          },
        ]);
      }
      return "[]";
    }
    if (args[0] === "package-status") {
      packageStatusWrites.push(args);
      return "package-status: gated-review\n";
    }
    throw new Error(`unexpected command ${args.join(" ")}`);
  },
};
vm.runInNewContext(`${source.slice(packageFinalizeStart, packageFinalizeEnd)}
globalThis.packageZipOnlyAutoRepair = packageZipOnlyAutoRepair;
globalThis.packageLegacyLayoutAutoMigrate = packageLegacyLayoutAutoMigrate;
globalThis.packageStatusAutoTriage = packageStatusAutoTriage;
globalThis.packageUpgradeReviewAutoFinalize = packageUpgradeReviewAutoFinalize;
globalThis.safePackageQueueTarget = safePackageQueueTarget;
globalThis.packageStatusFromFile = packageStatusFromFile;`, packageFinalizeSandbox);
assert.equal(
  packageFinalizeSandbox.safePackageQueueTarget({
    lead_key: "submissions/skip-quarantine",
    package_dir: "submissions/quarantine/skip-quarantine",
    status: "draft",
  }),
  "",
  "overseer package auto-repair must reject quarantine package_dir even when lead_key names active submissions path",
);
assert.equal(
  packageFinalizeSandbox.packageStatusFromFile(path.join(packageFinalizeTmp, "submissions", "status-duplicate-json")),
  "duplicate-sent",
  "overseer must canonicalize duplicate-submitted JSON package status as terminal duplicate-sent",
);
assert.equal(
  packageFinalizeSandbox.packageStatusFromFile(path.join(packageFinalizeTmp, "submissions", "status-follow-up-json")),
  "follow-up-evidence",
  "overseer must canonicalize follow-up JSON package status as follow-up-evidence",
);
assert.equal(
  packageFinalizeSandbox.packageStatusFromFile(path.join(packageFinalizeTmp, "submissions", "status-addendum-json")),
  "addendum-ready",
  "overseer must canonicalize addendum JSON package status as addendum-ready",
);
assert.equal(
  packageFinalizeSandbox.packageStatusFromFile(path.join(packageFinalizeTmp, "submissions", "status-duplicate-legacy")),
  "",
  "overseer must not accept malformed text-form PACKAGE_STATUS.json as terminal duplicate-sent",
);
const zipOnlyResult = packageFinalizeSandbox.packageZipOnlyAutoRepair({
  submissions: {
    package_blockers: [
      { kind: "package-repair", target: "submissions/skip-duplicate-substatus", status: "open", status_substatus: "duplicate-submitted", blocker_codes: ["missing-root-zip"] },
      { kind: "package-repair", target: "submissions/skip-follow-up-substatus", status: "draft", status_substatus: "follow-up-evidence", blocker_codes: ["missing-root-zip"] },
      { kind: "package-repair", target: "submissions/fix-zip", status: "draft", blocker_codes: ["missing-root-zip"] },
    ],
  },
});
assert.equal(zipOnlyResult.changed, true, "zip-only auto-repair must still repair active package rows");
assert.deepEqual(
  packageRepairCalls.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/fix-zip"],
  "zip-only auto-repair must not mutate terminal substatus package rows",
);
packageRepairCalls.length = 0;
const legacyMigrateResult = packageFinalizeSandbox.packageLegacyLayoutAutoMigrate({
  submissions: {
    package_blockers: [
      { kind: "package-blocker", target: "submissions/skip-quarantined-substatus", status: "draft", status_substatus: "quarantined", blocker_codes: ["legacy-layout"] },
      { kind: "package-blocker", target: "submissions/skip-addendum-substatus", status: "unset", status_substatus: "addendum-ready", blocker_codes: ["zip-legacy-layout"] },
      { kind: "package-repair", target: "submissions/fix-legacy", status: "draft", blocker_codes: ["payload-not-directory"] },
    ],
  },
});
assert.equal(legacyMigrateResult.changed, true, "legacy auto-migrate must still migrate active package rows");
assert.deepEqual(
  packageRepairCalls.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/fix-legacy"],
  "legacy auto-migrate must not mutate lifecycle/quarantine substatus package rows",
);
const packageTriageResult = packageFinalizeSandbox.packageStatusAutoTriage({
  submissions: {
    package_blockers: [
      { kind: "package-upgrade", target: "submissions/skip-chain-only-duplicate-substatus", status: "unset", status_substatus: "duplicate-submitted", blocker_reason: "chain-only" },
      { kind: "package-upgrade", target: "submissions/fix-chain-only", status: "draft", blocker_reason: "chain-only" },
    ],
  },
});
assert.equal(packageTriageResult.changed, true, "chain-only package auto-triage must still suppress active chain-only rows");
assert.deepEqual(
  packageStatusWrites.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/fix-chain-only"],
  "chain-only package auto-triage must not rewrite terminal substatus package rows",
);
packageStatusWrites.length = 0;
const packageFinalizeResult = packageFinalizeSandbox.packageUpgradeReviewAutoFinalize({
  submissions: {
    package_blockers: [
      { kind: "package-upgrade", blocker_reason: "upgrade-review", target: "submissions/skip-a", status: "submit-ready" },
      { kind: "package-upgrade", blocker_reason: "upgrade-review", target: "submissions/skip-b", status: "submit-ready" },
      { kind: "package-upgrade", blocker_reason: "upgrade-review", target: "submissions/skip-c", status: "submit-ready" },
      { kind: "package-upgrade", blocker_reason: "upgrade-review", target: "submissions/skip-duplicate", status: "duplicate-submitted" },
      { kind: "package-upgrade", blocker_reason: "upgrade-review", lead_key: "submissions/skip-quarantine", package_dir: "submissions/quarantine/skip-quarantine", status: "draft" },
      { kind: "package-upgrade", blocker_reason: "upgrade-review", target: "submissions/skip-duplicate-substatus", status: "unset", status_substatus: "duplicate-submitted", required_artifact: "already submitted" },
      { kind: "package-upgrade", blocker_reason: "upgrade-review", target: "submissions/skip-follow-up-substatus", status: "draft", status_substatus: "follow-up-evidence", required_artifact: "same-ticket follow-up" },
      { kind: "package-upgrade", blocker_reason: "upgrade-review", target: "submissions/terminal-reject", status: "draft", required_artifact: "terminal analyst rejection" },
      { kind: "package-upgrade", blocker_reason: "upgrade-review", target: "submissions/fixable-d", status: "unset", required_artifact: "operator decision" },
    ],
  },
});
assert.equal(packageFinalizeResult.changed, true, "skipped upgrade-review rows must not starve later safe transitions");
assert.deepEqual(
  packageStatusWrites.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/terminal-reject", "submissions/fixable-d"],
  "auto-finalizer must quiet terminal structured lint blockers and still reach later safe transitions",
);
const terminalRejectWrite = packageStatusWrites[0];
assert.equal(terminalRejectWrite[terminalRejectWrite.indexOf("-status") + 1], "hold");
assert.equal(terminalRejectWrite[terminalRejectWrite.indexOf("-blocker-class") + 1], "analyst-reject");
assert.equal(terminalRejectWrite[terminalRejectWrite.indexOf("-owner") + 1], "autonomous");
assert.equal(terminalRejectWrite[terminalRejectWrite.indexOf("-next-action") + 1], "suppress");
assert.match(
  terminalRejectWrite[terminalRejectWrite.indexOf("-note") + 1],
  /analyst-reject-before-triage/,
  "terminal lint status note must preserve the structured issue code",
);
packageStatusWrites.length = 0;
const staleHoldFinalizeResult = packageFinalizeSandbox.packageUpgradeReviewAutoFinalize({
  submissions: {
    package_blockers: [
      { kind: "package-upgrade", blocker_reason: "stale-package-hold", target: "submissions/stale-lint", status: "hold", reason: "missing-artifact", blocker_class: "producer-materialization", owner: "autonomous" },
      { kind: "package-upgrade", blocker_reason: "stale-package-hold", target: "submissions/stale-clean", status: "hold", reason: "insufficient-impact", blocker_class: "insufficient-impact", owner: "autonomous", next_action: "run impact conversion" },
      { kind: "package-upgrade", blocker_reason: "stale-package-hold", target: "submissions/stale-operator", status: "hold", reason: "operator-review", blocker_class: "operator-review", owner: "operator", next_action: "operator portal decision" },
    ],
  },
});
assert.equal(staleHoldFinalizeResult.changed, true, "stale package holds must be actuated from typed status/lint rows, not left as inert queue warnings");
assert.deepEqual(
  packageStatusWrites.map((args) => args[args.indexOf("-dir") + 1]),
  ["submissions/stale-lint", "submissions/stale-clean"],
  "stale hold finalizer must refresh autonomous holds but not overwrite operator-owned holds",
);
const staleLintWrite = packageStatusWrites[0];
assert.equal(staleLintWrite[staleLintWrite.indexOf("-reason") + 1], "missing-poc-source");
assert.equal(staleLintWrite[staleLintWrite.indexOf("-blocker-class") + 1], "poc-missing");
assert.equal(staleLintWrite[staleLintWrite.indexOf("-owner") + 1], "autonomous");
assert.match(staleLintWrite[staleLintWrite.indexOf("-next-action") + 1], /packaged PoC source/);
const staleCleanWrite = packageStatusWrites[1];
assert.equal(staleCleanWrite[staleCleanWrite.indexOf("-reason") + 1], "insufficient-impact");
assert.equal(staleCleanWrite[staleCleanWrite.indexOf("-blocker-class") + 1], "insufficient-impact");
assert.equal(staleCleanWrite[staleCleanWrite.indexOf("-next-action") + 1], "run impact conversion");
assert.ok(
  staleHoldFinalizeResult.results.some((r) => r.target === "submissions/stale-operator" && r.state === "blocked" && r.ok === false),
  "operator-owned stale holds must stay visible as blocked instead of being silently skipped or mutated",
);
assert.match(source, /APPLEWORM_OVERSEER_AUTO_ONLY[\s\S]*auto-only complete/, "overseer must support deterministic auto-repair-only passes without model invocation");
assert.match(runOverseer, /APPLEWORM_OVERSEER_INTERVAL_MS:-3600000/, "overseer launcher default must review APPLEWORM hourly");
assert.match(source, /Do not record blockers for fixable APPLEWORM queue, doctor, research-intel, cache, generated-data, routing, or launcher defects/, "overseer must fix internal APPLEWORM blockers instead of only flagging them");
assert.match(source, /python3 scripts\/test_self_audit\.py/, "overseer provenance must list self-audit regression tests");
assert.match(source, /python3 scripts\/test_appleworm_fp_trap_eval\.py/, "overseer provenance must list APPLEWORM false-positive trap regression tests");
assert.match(source, /node runner\/test-overseer-memory-only-guard\.mjs/, "overseer validation must cover memory-only self-change rejection");
assert.match(source, /node runner\/test-overseer-process-lifetime\.mjs/, "overseer validation must cover fresh-process scheduling");
assertDeployDiscoversHarness("runner/test-overseer-process-lifetime.mjs", "M2 deploy gate must cover fresh-process scheduling");
assertDeployDiscoversHarness("runner/test-overseer-memory-only-guard.mjs", "M2 deploy gate must cover memory-only self-change rejection");
assert.match(source, /zsh scripts\/test-mlx-server\.sh/, "overseer validation must run MLX server fallback regression tests");
assertDeployDiscoversHarness("scripts/test_self_audit.py", "M2 deploy gate must run self-audit regression tests");
assertDeployDiscoversHarness("scripts/test_appleworm_fp_trap_eval.py", "M2 deploy gate must run APPLEWORM false-positive trap regression tests");
assert.match(deploy, /go run \.\/cmd\/appleworm-mem skill-index/, "M2 deploy gate must reject stale skill index drift before rebuild");
assertDeployDiscoversHarness("scripts/test_top_recurring_errors.py", "M2 deploy gate must run top recurring error recovery regression tests");
assert.match(makefile, /for t in scripts\/test_\*\.py scripts\/test-\*\.py/, "local verify must derive and execute every Python regression test");
assert.doesNotMatch(makefile, /python3 scripts\/test_top_recurring_errors\.py/, "local verify must not regress to a hand-maintained singleton Python test");
assert.match(deploy, /REMOTE="\$\{APPLEWORM_DEPLOY_REMOTE:-m2-ts\}"/, "M2 deploy must default to the reachable Tailscale M2 alias, not a stale LAN IP");
assert.doesNotMatch(deploy, /REMOTE="\$\{APPLEWORM_DEPLOY_REMOTE:-user@192\.168\.0\.254\}"/, "M2 deploy must not default to the stale 192.0.2.10 address");
assert.match(deploy, /SELF_HOST_DEPLOY=0[\s\S]*LOCAL_HOST="\$\(hostname -s/, "M2 deploy must detect whether it is already running on the runtime host");
assert.match(deploy, /SELF_HOST_OVERSEER_DEPLOY=0[\s\S]*XPC_SERVICE_NAME[\s\S]*com\.appleworm\.overseer/, "self-host deploy must detect when it is running under the overseer service");
assert.match(deploy, /runtime_zsh\(\) \{[\s\S]*if \[\[ "\$SELF_HOST_DEPLOY" == "1" \]\]; then[\s\S]*\/bin\/zsh -l -s -- "\$@"/, "self-host deploy must run runtime verification locally instead of SSHing to itself");
assert.match(deploy, /else[\s\S]*ssh "\$\{SSH_OPTS\[@\]\}" "\$REMOTE" \/bin\/zsh -l -s -- "\$@"/, "non-M2 deploys must preserve the SSH runtime path");
assert.match(deploy, /self-host runtime checkout detected at \$LOCAL_ROOT; skipping SSH source sync/, "self-host deploy must skip the SSH tar/push source-sync leg");
assert.match(deploy, /runtime_zsh "\$REMOTE_ROOT" "\$DEPLOY_RESTART" "\$DRAIN_DEPLOY" "\$\{APPLEWORM_DEPLOY_ALLOW_DIRTY:-0\}" "\$SELF_HOST_DEPLOY" "\$SELF_HOST_OVERSEER_DEPLOY"/, "runtime verification shell must receive the self-host deploy decisions explicitly");
assert.match(deploy, /APPLEWORM_DEPLOY_ALLOW_DIRTY="\$4"[\s\S]*SELF_HOST_DEPLOY="\$5"[\s\S]*SELF_HOST_OVERSEER_DEPLOY="\$6"/, "runtime verification shell must bind the explicit self-host deploy decisions under set -u");
// Overseer landing + worktree self-host deploy (2026-10-17): the 58 recorded "192.0.2.10:22 timed out" deploy failures came from a
// worktree-local LOCAL_ROOT that never matched REMOTE_ROOT, so self-host detection fell through to SSH against a dead alias.
assert.match(deploy, /self_host_worktree_of_runtime\(\) \{[\s\S]*--path-format=absolute --git-common-dir[\s\S]*--path-format=absolute --git-dir/, "a linked worktree of the runtime checkout on the runtime host must be recognised as a self-host deploy by its git common dir");
assert.match(deploy, /elif \[\[ "\$\(self_host_worktree_of_runtime "\$LOCAL_ROOT" "\$REMOTE_ROOT" "\$LOCAL_HOST" "\$REMOTE_HOST"\)" == "1" \]\]; then\s+SELF_HOST_DEPLOY=1\s+SELF_HOST_WORKTREE_DEPLOY=1/, "worktree self-host detection must set both decisions");
assert.match(deploy, /--self-host-deploy --root "\$REMOTE_ROOT"[\s\S]*--tip "\$\(git rev-parse HEAD\)" --source-root "\$LOCAL_ROOT"/, "a worktree deploy must fast-forward the runtime checkout to its committed HEAD, never copy files");
assert.match(deploy, /current\|cli-rebuilt\)[\s\S]*reload-scheduled\)[\s\S]*export APPLEWORM_DEPLOY_DRAIN="\$\{APPLEWORM_DEPLOY_DRAIN:-1\}"[\s\S]*DEPLOY_VERIFY_MODE="focused"[\s\S]*refused-\*\)[\s\S]*exit 3/, "self-host overseer deploys must answer with typed results, reuse the existing graceful drain, and never fall into the full suite");
assert.match(deploy, /--record-deployed-head --root "\$REMOTE_ROOT"/, "reload-scheduled is only recorded complete after the drain/verify/restart flow succeeded");
assert.match(runOverseer, /export APPLEWORM_OVERSEER_GIT_EMAIL=/, "the launcher must export the overseer git identity that the landing trust rule keys on");
assert.match(runOverseer, /child_status == 75 && launcher_reloads < 3/, "the launcher must restart immediately and boundedly on the overseer's exit-75 reload signal");
assert.match(source, /const landingStep = overseerLandingStep\(\);[\s\S]*if \(landingStep\.reload\) \{[\s\S]*process\.exit\(75\);[\s\S]*enforceOverseerBlastRadius\(gitHeadSha\(\)\);/, "landing runs before the blast-radius step and reuses the exit-75 source-reload path");
assert.match(source, /Object\.assign\(process\.env, overseerGitEnv\(process\.env, OVERSEER_PASS_ID\)\)/, "every git child of an overseer pass must inherit the overseer identity and pass id");
assert.match(source, /drainDeclaredClosures\(ROOT, \{ apply: true \}\)/, "landed Closes-source-request declarations must retire their requests on the same pass");
assert.match(deploy, /stage managed campaign \$\{campaign_id\}/, "M2 deploy gate must stage the managed parser campaign before self-audit checks scratch health");
assert.match(deploy, /python3 scripts\/stage-campaign\.py "\$campaign_id" --tier smoke --reuse --json/, "M2 deploy gate must use tracked campaign staging, not ad hoc scratch writes");
assertDeployDiscoversHarness("runner/test-hunt-package-scaffold.mjs", "M2 deploy gate must run package scaffold regression tests");
assertDeployDiscoversHarness("scripts/test_host_reaper.py", "M2 deploy gate must run host-reaper regression tests");
assertDeployDiscoversHarness("scripts/test-mlx-server.sh", "M2 deploy gate must run MLX server fallback regression tests");
assertDeployDiscoversHarness("scripts/test-dyld-cache-lib.sh", "M2 deploy gate must reject incomplete split dyld caches before variant refresh");
assert.match(deploy, /run_health_gate "remote-verify"/, "M2 deploy gate must print doctor/self-audit results during remote verify");
assert.match(deploy, /run_health_gate "post-restart"/, "M2 deploy gate must print doctor/self-audit results after restart");
const runLoggedFunction = deploy.match(/^run_logged\(\) \{[\s\S]*?^\}/m)?.[0] || "";
assert.ok(runLoggedFunction, "M2 deploy must define run_logged");
const runLoggedRetryProbe = execFileSync("/bin/zsh", ["-c", `
set -e
${runLoggedFunction}
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
set +e
run_logged "$tmp/probe.log" /bin/zsh -c 'exit 75'
rc="$?"
set -e
[[ "$rc" == 75 ]]
print survived
`], { encoding: "utf8" });
assert.match(runLoggedRetryProbe, /survived/, "run_logged must return nonzero without re-enabling errexit inside a caller-controlled retry window");
const doctorRetryableFunction = deploy.match(/^doctor_retryable_exit\(\) \{[\s\S]*?^\}/m)?.[0] || "";
assert.ok(doctorRetryableFunction, "M2 deploy must classify retryable doctor exits explicitly");
const doctorRetryableProbe = execFileSync("/bin/zsh", ["-c", `
set -e
${doctorRetryableFunction}
doctor_retryable_exit 75
! doctor_retryable_exit 1
! doctor_retryable_exit 0
print classified
`], { encoding: "utf8" });
assert.match(doctorRetryableProbe, /classified/, "only temporary doctor lock contention may consume the retry budget");
assert.match(deploy, /doctor_retryable_exit "\$rc" \|\| break/, "doctor retry loop must stop immediately for permanent health failures");
assert.match(deploy, /relay_runtime_source_improvements\(\) \{/, "M2 deploy must relay bounded runtime source improvements before self-audit");
assert.match(deploy, /bash scripts\/appleworm-source-relay\.sh/, "M2 deploy source relay must use the bounded relay script");
assert.match(
  deploy,
 /relay_runtime_source_improvements "\$phase"[\s\S]*env APPLEWORM_SELF_AUDIT_SLACK=0 APPLEWORM_JACKALOPE_AUTOFIX=0(?: APPLEWORM_DEPLOY_ALLOW_DIRTY="\$\{APPLEWORM_DEPLOY_ALLOW_DIRTY:-0\}")?(?: APPLEWORM_DEPLOY_GATE_BASELINE="\$\{APPLEWORM_DEPLOY_GATE_BASELINE:-data\/self_audit_summary\.pre-deploy\.json\}")? python3 scripts\/self_audit\.py --deploy-gate/,
  "M2 deploy must preserve relayable intel edits before the dirty-source self-audit gate runs",
);
assert.match(
  deploy,
  /REMOTE_RESTART_VERIFIED=0[\s\S]*remote_recover_hunter_on_failed_restart[\s\S]*cleanup\(\)[\s\S]*remote_recover_hunter_on_failed_restart/,
  "M2 deploy cleanup must recover the remote hunter when a restart deploy exits before survival verification",
);
assert.match(
  deploy,
  /run_health_gate "post-restart"[\s\S]*REMOTE_RESTART_VERIFIED=1/,
  "M2 deploy must mark restart verification only after the post-restart health gate succeeds",
);
assert.match(
  deploy,
  /remote_recover_hunter_on_failed_restart[\s\S]*appleworm_bootstrapped_agent_domain "\$uid"[\s\S]*launchctl bootstrap "\$hunt_domain" "\$plist"[\s\S]*appleworm_proc_alive 'runner\/hunt-\(orchestrator\|claude\)\\\.mjs'/,
  "failed-deploy recovery must re-bootstrap the installed hunter plist into a domain that exists and prove the runner process exists",
);
assert.match(
  deploy,
  /appleworm_bootstrapped_agent_domain\(\) \{[\s\S]*for d in "gui\/\$uid" "user\/\$uid" system[\s\S]*launchctl print "\$d"/,
  "hunter recovery must fall through gui -> user -> system so a headless host (no Aqua session) is not stranded",
);
assert.match(
  deploy,
  /remote_recover_hunter_on_failed_restart[\s\S]*com\.appleworm\.overseer[\s\S]*launchctl bootstrap system "\$overseer_plist"/,
  "failed-deploy recovery must also re-bootstrap the overseer if deploy stops it before source tests",
);
assert.match(
  deploy,
  /remote_recover_hunter_on_failed_restart[\s\S]*appleworm_proc_alive 'runner\/hunt-\(orchestrator\|claude\)\\\.mjs'[\s\S]*appleworm_proc_alive 'scripts\/run-overseer\\\.sh'[\s\S]*rm -f "\$ROOT\/data\/APPLEWORM_MAINTENANCE_RESTART"/,
  "failed-deploy recovery must not clear maintenance until both hunter and overseer are running",
);
assert.match(
  deploy,
  /recover_overseer_launchd\(\)[\s\S]*launchctl_cmd print system\/com\.appleworm\.overseer[\s\S]*appleworm_proc_alive 'scripts\/run-overseer\\\.sh'[\s\S]*deploy-m2: overseer LaunchDaemon failed to recover/,
  "overseer reload helper must prove launchd and persistent launcher liveness instead of swallowing bootstrap failures",
);
assert.match(
  deploy,
  /recover_overseer_launchd\(\)[\s\S]*launchctl (?:bootstrap|load)[\s\S]*launchctl enable system\/com\.appleworm\.overseer[\s\S]*launchctl kickstart -k system\/com\.appleworm\.overseer/,
  "overseer reload helper must kickstart the LaunchDaemon after loading it",
);

// macOS pgrep hides the calling process AND every one of its ancestors. deploy-m2.sh is
// normally launched BY the overseer, so a pgrep-based liveness probe reports the live
// overseer as dead and the recovery gate fails the deploy. Every runner-liveness probe in
// deploy must therefore go through the ancestor-safe ps helper.
const deployLivenessPgrep = deploy.match(/pgrep -f[l]? '[^']*(?:overseer|hunt-(?:orchestrator|claude))[^']*'/g) || [];
assert.deepEqual(
  deployLivenessPgrep,
  [],
  `deploy-m2.sh must not probe runner liveness with ancestor-blind pgrep: ${deployLivenessPgrep.join(", ")}`,
);
const procAliveBodies = [...deploy.matchAll(/appleworm_proc_alive\(\) \{\n([\s\S]*?)\n\}\n/g)].map((m) => m[1]);
assert.ok(
  procAliveBodies.length >= 2,
  `deploy-m2.sh must define appleworm_proc_alive in each remote shell context, found ${procAliveBodies.length}`,
);
assert.equal(
  new Set(procAliveBodies).size,
  1,
  "every appleworm_proc_alive copy in deploy-m2.sh must share one body so the probes cannot drift",
);
{
  // Behavioural proof, not text matching: run the extracted helper from a grandchild of a
  // uniquely-named ancestor and assert it sees the ancestor that pgrep cannot.
  const marker = `appleworm-proc-alive-probe-${process.pid}`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-proc-alive-"));
  const ancestor = path.join(dir, `${marker}.sh`);
  const probe = path.join(dir, "probe.sh");
  fs.writeFileSync(ancestor, `#!/bin/zsh\n/bin/zsh ${probe}\n`);
  fs.writeFileSync(
    probe,
    `#!/bin/zsh\nset -uo pipefail\nappleworm_proc_alive() {\n${procAliveBodies[0]}\n}\n` +
      `if pgrep -f '${marker}' >/dev/null 2>&1; then echo pgrep=1; else echo pgrep=0; fi\n` +
      `if appleworm_proc_alive '${marker}'; then echo helper=1; else echo helper=0; fi\n` +
      `if appleworm_proc_alive 'appleworm-absent-pattern-${marker}'; then echo absent=1; else echo absent=0; fi\n`,
  );
  const out = execFileSync("/bin/zsh", [ancestor], { encoding: "utf8" });
  assert.match(out, /pgrep=0/, "expected macOS pgrep to be blind to the calling process's ancestor");
  assert.match(out, /helper=1/, "appleworm_proc_alive must see an ancestor process that pgrep hides");
  assert.match(out, /absent=0/, "appleworm_proc_alive must still return non-zero for a genuinely absent process");
  fs.rmSync(dir, { recursive: true, force: true });
}
assert.match(
  deploy,
 /run_go_verify\(\) \{[\s\S]*GOCACHE="\$deploy_go_cache" go test[\s\S]*stop_overseer_launchd_for_deploy_tests "pre-test"[\s\S]*run_go_verify/,
  "M2 deploy must stop the source-mutating overseer before proving the synced commit with Go tests",
);
assert.match(
  deploy,
  /stop_overseer_launchd_for_deploy_tests\(\)[\s\S]*SELF_HOST_DEPLOY[\s\S]*self-host deploy preserving overseer parent[\s\S]*return 0[\s\S]*launchctl bootout system\/com\.appleworm\.overseer/,
  "self-host deploy must not kill the overseer parent before it can recover the LaunchDaemon",
);
assert.match(
  deploy,
 /OVERSEER_STOPPED_FOR_DEPLOY_TESTS=0[\s\S]*runtime_verification_cleanup\(\)[\s\S]*OVERSEER_STOPPED_FOR_DEPLOY_TESTS[\s\S]*recover_overseer_launchd "pre-test-cleanup"[\s\S]*trap runtime_verification_cleanup EXIT[\s\S]*stop_overseer_launchd_for_deploy_tests "pre-test"[\s\S]*run_go_verify/,
  "remote deploy verification must recover the overseer if tests exit after bootout and before pre-verify recovery",
);
assert.match(
  deploy,
  /recover_overseer_launchd "pre-verify"[\s\S]*OVERSEER_STOPPED_FOR_DEPLOY_TESTS=0[\s\S]*run_health_gate "remote-verify"/,
  "remote deploy verification must disarm the pre-test overseer recovery trap only after pre-verify recovery succeeds",
);
assert.match(
  deploy,
  /SELF_HOST_OVERSEER_DEPLOY" == "1"[\s\S]*preserving overseer parent during pre-verify recovery[\s\S]*elif deploy_restart_enabled; then[\s\S]*recover_overseer_launchd "pre-verify"/,
  "self-host overseer deploy must not kill its own overseer parent during pre-verify recovery",
);
const recoverHunterBeforeOverseer = deploy.indexOf('recover_hunter_launchd\nif [[ "$SELF_HOST_OVERSEER_DEPLOY" == "1" ]]');
assert.ok(
  recoverHunterBeforeOverseer >= 0,
  "restart deploy must recover the hunter before deciding whether to restart or preserve the overseer",
);
const preRestartRecovery = deploy.indexOf('recover_overseer_launchd "pre-verify"');
const remoteVerifyGate = deploy.indexOf('run_health_gate "remote-verify"');
assert.ok(preRestartRecovery >= 0, "restart deploy must recover stale overseer wrappers before the pre-restart health gate");
assert.ok(preRestartRecovery < remoteVerifyGate, "overseer recovery must precede remote-verify so duplicate wrappers cannot block their own repair");
assert.match(
  deploy,
  /if deploy_restart_enabled; then[\s\S]*recover_overseer_launchd "pre-verify"[\s\S]*fi[\s\S]*run_health_gate "remote-verify"/,
  "pre-verify overseer recovery must be restart-only so APPLEWORM_DEPLOY_RESTART=0 preserves live processes",
);
assert.match(deploy, /Leave the marker in place[\s\S]*launchd settle window/, "M2 deploy must retain maintenance marker until health checks expire it");
assert.match(deploy, /DEPLOY_RESTART" == "0"[\s\S]*rm -f "\$ROOT\/data\/APPLEWORM_MAINTENANCE_RESTART"/, "M2 no-restart deploys must clear their short sync marker");
assert.match(deploy, /APPLEWORM_NO_RESTART_DEPLOY[\s\S]*deploy-m2 no-restart sync/, "M2 no-restart deploys must mark source syncs that should not trigger runtime self-reload");
assert.match(deploy, /APPLEWORM_DEPLOY_DRAIN/, "M2 deploy must support child-safe drain marker");
assert.match(deploy, /Only report model children whose ancestor tree includes runner\/hunt-orchestrator\.mjs/, "M2 deploy drain must not wait on overseer-owned model children");
assert.match(deploy, /hunter\[pid\] = 1[\s\S]*if \(hunter\[parent_pid\]\)[\s\S]*print line\[pid\]/, "M2 deploy drain must key active model children to the hunter process tree");
assert.doesNotMatch(deploy, /\/codex --ask-for-approval\/[^\n]*\{print\}/, "M2 deploy drain must not globally match every Codex child");
assert.match(deploy, /remote_request_deploy_drain[\s\S]*remote_refuse_active_hunter_child[\s\S]*remote_mark_maintenance_restart/, "M2 deploy must drain before active-child refusal and source sync");
assert.match(
  deploy,
  /APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER[\s\S]*skipping passive drain wait[\s\S]*return 0[\s\S]*while true/,
  "M2 deploy active-hunter override must bypass passive drain wait so the interrupt path can run",
);
assert.match(deploy, /rm -f data\/APPLEWORM_DEPLOY_DRAIN data\/APPLEWORM_NO_RESTART_DEPLOY/, "drained no-restart deploy must release drain and allow hunter source reload");
assert.match(deploy, /deploy-launchd\.sh "\$ROOT"/, "M2 deploy must install changed launchd plists before restarting jobs");
assert.match(
  deploy,
  /process_ancestry_matches\(\)[\s\S]*ps -p "\$pid" -o command=[\s\S]*runner\/overseer\\\.mjs\|scripts\/run-overseer\\\.sh/,
  "self-host detection must recognize overseer ancestry when launchd environment is not inherited",
);
assert.match(
  deploy,
  /SELF_HOST_DEPLOY" == "1"[\s\S]*XPC_SERVICE_NAME[\s\S]*process_ancestry_matches 'runner\/overseer\\\.mjs\|scripts\/run-overseer\\\.sh'[\s\S]*SELF_HOST_OVERSEER_DEPLOY=1/,
  "self-host overseer deploy must preserve its LaunchDaemon from descendant model shells",
);
assert.match(deploy, /APPLEWORM_DEPLOY_LAUNCHD_SKIP_OVERSEER=1 scripts\/deploy-launchd\.sh "\$ROOT"/, "self-host overseer deploy must skip self-destructive launchd reloads");
assert.match(deploy, /SELF_HOST_OVERSEER_DEPLOY" == "1"[\s\S]*preserving overseer parent during final launchd reload[\s\S]*else[\s\S]*recover_overseer_launchd/, "self-host overseer deploy must not restart the LaunchDaemon from its own process tree");
assert.match(overseerPlist, /<key>ThrottleInterval<\/key><integer>30<\/integer>/, "overseer launchd respawn throttle must not create multi-minute deploy recovery gaps");
assert.match(deploy, /APPLEWORM_DOCTOR_DEPLOY_STRICT=1/, "post-restart deploy doctor must ignore maintenance-marker softening");
assert.match(deploy, /launchd restart windows; retrying \(\$\{attempt\}\/\$\{DEPLOY_DOCTOR_RETRIES\}\)/, "M2 deploy gate must retry appleworm-mem doctor during launchd restart windows");
assert.match(deploy, /self-audit deploy gate exited \$rc during launchd restart windows; retrying \(\$\{attempt\}\/\$\{DEPLOY_SELF_AUDIT_RETRIES\}\)/, "M2 deploy gate must retry self-audit during launchd restart windows");
assert.doesNotMatch(deploy, /\[\[ "\$rc" == "0" \]\] && break/, "M2 deploy retry loops must not use errexit-sensitive conditional break one-liners");
assert.match(deploy, /WARN hunter absent after 45s; deferring to post-restart doctor retry gate/, "M2 deploy restart preflight must defer to doctor retry gate");
assert.doesNotMatch(deploy, /hunter did not come up within 30s/, "M2 deploy must not fail before post-restart doctor retry gate");
assert.match(deploy, /self-audit summary blockers\/context/, "M2 deploy failures must include self-audit blocker context");
assert.match(source, /APPLEWORM_MAINTENANCE_RESTART/, "overseer blast-radius guard must know the deploy maintenance marker");
assert.match(source, /APPLEWORM_NO_RESTART_DEPLOY/, "overseer source reload guard must know no-restart deploy marker");
assert.match(source, /noRestartDeployCoversSource\(sourceMtimeMs\)[\s\S]*return false/, "overseer must not self-exit on source mtime from a covered no-restart deploy");
assert.match(source, /function maintenanceRestartActive\(\)/, "overseer must expose a maintenance restart check");
assert.match(source, /statSync\(MAINTENANCE_RESTART_MARKER\)[\s\S]*mtimeMs/, "overseer maintenance marker must expire by mtime, not existence");
assert.match(source, /function enforceOverseerBlastRadius\(preHead\)[\s\S]*maintenanceRestartActive\(\)[\s\S]*return/, "overseer blast-radius guard must not revert source while deploy maintenance is active");
assert.match(runAutonomous, /-d "\$\{CLAUDE_CODE_DEBUG_LOGS_DIR:-\}"/, "hunter must repair inherited directory-valued Claude debug log env");
assert.match(runAutonomous, /CLAUDE_CODE_DEBUG_LOGS_DIR="\$ROOT\/logs\/claude-debug\/hunt-\$\$\.txt"/, "hunter must route Claude debug logs to bounded APPLEWORM log files");
assert.match(runOverseer, /-d "\$\{CLAUDE_CODE_DEBUG_LOGS_DIR:-\}"/, "overseer must repair inherited directory-valued Claude debug log env");
assert.match(runOverseer, /CLAUDE_CODE_DEBUG_LOGS_DIR="\$ROOT\/logs\/claude-debug\/overseer-\$\$\.txt"/, "overseer must route Claude debug logs to bounded APPLEWORM log files");
assert.match(deploy, /git update-ref "refs\/remotes\/appleworm-audit\/\$audit_branch" "\$HEAD_HASH"/, "M2 deploy must refresh relay audit ref for push health");
assert.match(deploy, /git clean -dff -- "\$\{source_pathspec\[@\]\}"/, "M2 deploy cleanup must prune synced source files via the shared pathspec");
assert.match(deploy, /data\/APPLEWORM_LOCAL_DISABLED\$/, "M2 deploy source selection must exclude the non-M2 local-disable sentinel");
assert.match(deploy, /rm -f data\/APPLEWORM_LOCAL_DISABLED/, "M2 deploy must remove stale local-disable sentinels before runtime health gates");
assert.match(
  deploy,
  /core\.sparseCheckout[\s\S]*git sparse-checkout add docs campaigns/,
  "local deploy source selection must materialize tracked prompt-required docs and campaign assets in sparse source checkouts",
);
const sparseCheckoutAdds = deploy.match(/git sparse-checkout add docs campaigns/g) || [];
assert.equal(sparseCheckoutAdds.length, 1, "M2 deploy must not run sparse-checkout updates inside the runtime work tree");
assert.match(
  deploy,
  /git rm -r --cached --ignore-unmatch work[\s\S]*git reset --mixed --quiet "\$HEAD_HASH"/,
  "M2 deploy must drop accidental tracked work/ paths before syncing the runtime index",
);
assert.doesNotMatch(
  deploy,
  /echo "deploy-m2: syncing M2 git index[\s\S]*git sparse-checkout add docs campaigns[\s\S]*git reset --mixed --quiet "\$HEAD_HASH"/,
  "M2 deploy must not let remote sparse checkout reconciliation touch ignored runtime assets",
);
assert.ok(
  deploy.indexOf("git sparse-checkout add docs campaigns") < deploy.indexOf("git ls-files -c -m -o --exclude-standard"),
  "local deploy source selection must materialize prompt-required docs and campaign assets before selecting source files",
);
assert.equal(trackedWork, "", "work/ is runtime-only; tracked work/ files can make deploy/sparse checkout prune staged assets");
assert.match(deploy, /source_pathspec=\( \$\{\(f\)"[\s\S]*ls-tree HEAD --name-only[\s\S]*\)"\} data\/intel \)/, "M2 deploy pathspec must be derived (default-open) from the deployed tree, not hand-copied");
assert.match(deploy, /reset --mixed --quiet "\$HEAD_HASH" -- "\$\{source_pathspec\[@\]\}"/, "M2 deploy reset must use the shared derived pathspec, and prune must reuse it");
// 2026-10-28: reports/ and research_notes/ (top-level source trees) were absent from all three
// hand-copied pathspecs, so a deploy staged their DELETION and left them as untracked dirt.
assert.doesNotMatch(deploy, /reset --mixed --quiet "\$HEAD_HASH" -- cmd internal runner/, "M2 deploy reset must not use a hand-copied literal pathspec");
assert.doesNotMatch(deploy, /^prune_pathspec=\(cmd /m, "M2 deploy prune pathspec must reuse the shared source_pathspec");

// Behavioural guard (not just a source-regex): run the derived pathspec expression against the real
// tree and assert it covers EVERY tracked top-level source tree except the two deliberate runtime
// omissions. A future top-level dir added without touching deploy-m2.sh now fails HERE, instead of
// silently shipping staged deletions + untracked dirt to the runtime (the 2026-10-28 reports/ and
// research_notes/ regression).
// 2026-10-29: the pathspec listed trees only (`ls-tree -d`), so the 4909161d AGENTS.md/CLAUDE.md
// change reached the runtime with its OLD index entries still staged (MM). A plain `git commit`
// there would have reverted the rulebook. Top-level files are covered now, and the guard evaluates
// the script's own source_pathspec line instead of a re-typed copy of it.
{
  const pathspecLine = deploy.match(/^source_pathspec=\(.*\)$/m)?.[0];
  assert.ok(pathspecLine, "deploy-m2.sh must define source_pathspec on one line");
  const derived = execFileSync(
    "/bin/zsh",
    ["-c", `${pathspecLine}; print -rl -- "\${source_pathspec[@]}"`],
    { cwd: root, encoding: "utf8" },
  ).trim().split("\n").filter(Boolean).sort();
  const trackedTopLevel = execFileSync("git", ["ls-tree", "HEAD", "--name-only"], { cwd: root, encoding: "utf8" })
    .trim().split("\n").filter(Boolean);
  const uncovered = trackedTopLevel.filter((p) => !derived.includes(p) && p !== "data" && p !== "submissions");
  assert.deepEqual(uncovered, [], "deploy source pathspec must be default-open: every tracked top-level entry, files included, must be covered");
  assert.ok(derived.includes("AGENTS.md") && derived.includes("CLAUDE.md"), "deploy source pathspec must reset the rulebook's index entries");
  assert.ok(derived.includes("data/intel"), "deploy source pathspec must keep the curated data/intel exception");
  assert.ok(!derived.includes("data"), "deploy source pathspec must exclude runtime data/");
  assert.ok(!derived.includes("submissions"), "deploy source pathspec must exclude runtime submissions/");
}
// 2026-10-27: the index prune + this `git clean` DELETED the two tar-excluded research-intel
// JSONs (absent from the tarball by design, so nothing restored them) and the next feed cycle
// silently rebuilt a manifest with only generator cues. Deploy must re-materialize any
// HEAD-tracked path the prune orphaned, and it must `git add -f` because some of those paths are
// gitignored (a plain `git add` would skip them and leave them untracked/un-relayable).
assert.match(
  deploy,
  /comm -23 "\$prune_tracked" "\$prune_indexed"/,
  "M2 deploy must diff HEAD-tracked against indexed paths to find prune-orphaned files",
);
assert.match(
  deploy,
  /git add -f -- "\$prune_path"/,
  "M2 deploy prune repair must force-add, or gitignored tracked paths stay untracked and un-relayable",
);
assert.match(
  deploy,
  /git cat-file -p "HEAD:\$prune_path" > "\$prune_path"/,
  "M2 deploy must restore a pruned path from HEAD when it is absent from disk",
);
assert.ok(
  deploy.indexOf("git clean -dff --") < deploy.indexOf("comm -23 \"$prune_tracked\""),
  "M2 deploy prune repair must run AFTER the delete-aware git clean",
);
assert.match(
  deploy,
  /prune_pathspec=\("\$\{source_pathspec\[@\]\}"\)/,
  "M2 deploy prune repair must use the same shared pathspec as the git clean it repairs",
);
assert.doesNotMatch(
  deploy,
  /\[ -e "\$prune_path" \] && continue\n\s*git cat-file/,
  "a path still on disk must be re-added from the worktree, never overwritten from HEAD",
);
assert.match(deploy, /git clean -dffX -- [^\n]*desktop-archive\/apple-security-research\/build/, "M2 deploy cleanup must prune ignored archive build output");
assert.match(statusDigest, /function statusDigestActionable\(d\)/, "status digest must classify actionable snapshots before Slack");
assert.match(statusDigest, /slack-skipped-non-actionable/, "healthy status digests must not spam Slack");
assert.match(statusDigest, /APPLEWORM_STATUS_DIGEST_SLACK \|\| "0"/, "status digest Slack must be opt-in by default");
assert.match(runOverseer, /APPLEWORM_STATUS_DIGEST_SLACK="\$\{APPLEWORM_STATUS_DIGEST_SLACK:-1\}"/, "overseer launcher must opt into status-digest Slack because self-audit is sensor-only");
assert.match(statusDigest, /PACKAGE_STATUS\.json/, "status digest must read explicit package status files");
assert.match(statusDigest, /packageHandoffSnapshotFromPipeline/, "status digest must build package handoff rows separately from autonomous queue rows");
assert.match(statusDigest, /packageHandoffSnapshot\.rows/, "status digest must pass package handoff rows to submission inbox separately");
assert.match(statusDigest, /status_summary/, "status digest must expose package status counts");
assert.match(statusDigest, /package_ready/, "status digest must expose actionable package-ready rows");
assert.match(source, /SELF-AUDIT \/ DOCTOR HEALTH/, "prompt must expose doctor/self-audit health");
assert.match(source, /do not wait for the operator to paste Slack output back to you/, "prompt must not rely on Slack pasteback");
assert.match(
  source,
  /recurring-feedback:<exact full signature>[\s\S]*-resolved-by/,
  "recurring-error repairs must retire the exact historical signature while preserving later recurrences",
);
assert.match(source, /const audit = selfAuditHealthSummary\(\)/, "overseer cycle must refresh audit health each pass");
assert.match(source, /runtimeResourcePosture/, "overseer must reuse structured resource posture for early prompt preflight");
assert.match(source, /function resourceThrottledPromptPreflight\(\)[\s\S]*runtimeResourcePosture\(ROOT, \{\}, ""\)/, "overseer must compute cheap resource posture before heavy prompt helpers");
assert.match(source, /resource-throttled prompt preflight: skipped heavy helper probes/, "overseer must log explicit resource-throttled lightweight prompt mode");
assert.match(source, /const resourcePreflight = resourceThrottledPromptPreflight\(\);[\s\S]*ingestLogFeedback\(resourcePreflight\)[\s\S]*cveIntel\(resourcePreflight\)[\s\S]*usageDigest\(resourcePreflight\)[\s\S]*capHealth\(resourcePreflight\)/, "overseer heavy health helpers must be called only after resource preflight is available");
assert.match(source, /function cveIntel\(preflight = \{\}\)[\s\S]*if \(!resourcePreflightActive\(preflight\)\)[\s\S]*intel sync[\s\S]*intel stats/, "resource-throttled overseer must skip CVE network sync but keep cached stats");
assert.match(source, /function ingestLogFeedback\(preflight = \{\}\)[\s\S]*resourcePreflightLogLimit\(preflight\)[\s\S]*feedback ingest-logs[\s\S]*-n \$\{limit\}/, "resource-throttled overseer must keep bounded log feedback ingestion");
assert.match(source, /function ingestStaticLeads\(preflight = \{\}\)[\s\S]*work", "static-ingest"[\s\S]*static-lead", "ingest-dir"/, "overseer must ingest manifest-backed static analyzer bundles before queue planning");
assert.match(source, /static lead ingest: \$\{ingestStaticLeads\(resourcePreflight\)\.trim\(\)\}/, "overseer pass must run static lead ingestion");
assert.match(source, /function feedbackIssues\(preflight = \{\}\)[\s\S]*resourcePreflightActive\(preflight\) \? 8 : 20[\s\S]*feedback issues -n \$\{limit\}/, "resource-throttled overseer must keep bounded feedback issue scans");
assert.match(source, /function feedbackIssues\(preflight = \{\}\)[\s\S]*APPLEWORM_FEEDBACK_LIVE_PIPELINE=0[\s\S]*feedback issues -n \$\{limit\}/, "overseer text issue reads must use the fresh pipeline snapshot instead of spawning a recursive live collector");
assert.match(source, /function feedbackIssueStatus\(limit = 20\)[\s\S]*env: \{ \.\.\.process\.env, APPLEWORM_FEEDBACK_LIVE_PIPELINE: "0" \}/, "overseer JSON issue reads must use the fresh pipeline snapshot instead of spawning a recursive live collector");
assert.match(source, /function latestDoctorRecordsByKey\(records = \[\]\)/, "doctor resolution notifier must deduplicate issue records by stable key");
assert.match(source, /function doctorResolvedStoredIssueUnix\(entry = \{\}\)/, "doctor resolution notifier must remember the resolved issue unix, not only notification time");
assert.match(source, /resolved_issue_unix: Number\(rec\.unix \|\| 0\)/, "doctor resolution state must store the issue unix that was notified");
assert.match(source, /Number\(rec\.unix \|\| 0\) > doctorResolvedStoredIssueUnix\(prior\)/, "doctor resolution notifier must notify repeated same-key resolutions when the issue unix advances");
assert.match(source, /function usageDigest\(preflight = \{\}\)[\s\S]*mem\(\["recall"\]\)[\s\S]*unknown\(resource-throttled lightweight lane\)/, "resource-throttled overseer must keep usageDigest memory calls with a bounded fallback");
assert.match(source, /boundedPromptMemory\("current memory recall", \["recall"\], resourcePreflight\)[\s\S]*boundedPromptMemory\("intervention effect", \["effect"\], resourcePreflight, OVERSEER_PROMPT_EFFECT_CHARS\)/, "resource-throttled overseer prompt must guard recall/effect memory calls");
assert.match(source, /buildPrompt\(intel, stale, caps, dups, cli, audit, pipeline, pipelineSnapshot, overseerMemory, overseerGoalContext, resourcePreflight, passContext\)/, "resource preflight must pass through prompt construction");
assert.match(source, /let earlyPipelineMetrics = collectPipelineMetrics\(\{ root: ROOT, mem: MEM \}\)/, "overseer cycle must refresh deterministic pipeline metrics each pass");
assert.match(source, /let pipelineMetrics = earlyPipelineMetrics;/, "overseer must reuse the fresh early pipeline snapshot when no repair mutated state");
assert.match(source, /if \(packageQuarantineMetaBackfill\.changed\) \{\s*pipelineMetrics = collectPipelineMetrics\(/, "package metadata mutation must refresh reused pipeline metrics");
assert.match(source, /pipeline alerts: \$\{pipelineMetrics\.alerts\.length/, "overseer cycle must log deterministic pipeline alert counts");
assert.ok(
  source.indexOf("postStatusDigest();") > source.indexOf("const variantAutoStage = maybeLaunchVariantAutoStage(pipelineMetrics);"),
  "overseer must refresh status JSON after deterministic sensing/auto-repair",
);
assert.ok(
  source.indexOf("postStatusDigest();") < source.indexOf("no actionable signal (doctor healthy, no pipeline alerts/backlog, no auto-repair); skipping model pass"),
  "overseer must refresh status JSON before the healthy no-model early return",
);
assert.match(source, /function maybeLaunchVariantAutoStage\(metrics\)/, "overseer must have deterministic macOS5 variant autostage remediation");
assert.match(source, /scripts\/variant-autostage\.sh/, "overseer must launch the guarded variant autostage wrapper, not just prompt about it");
assert.match(source, /\["scripts\/variant-autostage\.sh", "--force"\]/, "metric-triggered variant autostage must bypass the periodic cooldown");
assert.match(source, /maybeLaunchVariantAutoStage\(pipelineMetrics\)/, "overseer cycle must evaluate variant autostage from deterministic pipeline metrics");
assert.match(source, /for \(const platform of \["macos", "ios", "ipados"\]\)/, "variant autostage must trigger from mobile cache deficits, not macOS-only state");
assert.match(source, /function maybeLaunchTartRestoreStage\(metrics\)/, "overseer must deterministically stage exact host IPSW for Tart refresh");
assert.match(source, /scripts\/tart-restore-stage\.sh/, "overseer must launch guarded Tart restore stager, not just prompt about it");
assert.match(source, /maybeLaunchTartRestoreStage\(pipelineMetrics\)/, "overseer cycle must evaluate Tart restore staging from deterministic pipeline metrics");
const tartRestoreLauncherSource = source.slice(
  source.indexOf("function maybeLaunchTartRestoreStage(metrics)"),
  source.indexOf("function tartBaseRefreshReason(metrics)"),
);
assert.doesNotMatch(tartRestoreLauncherSource, /launchNote/, "Tart restore staging must not reference the base-refresh launchNote local");
assert.match(source, /function maybeLaunchTartBaseRefresh\(metrics\)/, "overseer must deterministically refresh Tart bases once the exact IPSW is staged or auto-stage is still untried");
assert.match(source, /scripts\/tart-base-refresh\.sh/, "overseer must launch guarded Tart base refresh, not just prompt about it");
assert.match(source, /maybeLaunchTartBaseRefresh\(pipelineMetrics\)/, "overseer cycle must evaluate Tart base refresh from deterministic pipeline metrics");
assert.match(source, /"\/bin\/launchctl", "kickstart", `system\/\$\{label\}`/, "long-lived Tart refresh must be started through its installed one-shot LaunchDaemon");
assert.doesNotMatch(source, /\["submit"/, "overseer must not invoke launchctl submit, which is rejected on the runtime host");
assert.doesNotMatch(source, /spawn\("bash", \["scripts\/tart-base-refresh\.sh"\]/, "Tart refresh must not remain a detached child of the overseer process");
assert.match(tartBaseRefreshPlist, /<key>Label<\/key><string>com\.appleworm\.tart-base-refresh<\/string>/, "Tart refresh must have a durable launchd label");
assert.match(tartBaseRefreshPlist, /<key>UserName<\/key><string>user<\/string>/, "Tart refresh daemon must run as the Tart store owner");
assert.match(tartBaseRefreshPlist, /<string>\/Users\/user\/appleworm\/bin\/appleworm-mem<\/string>\s*<string>tart-base-refresh<\/string>/, "Tart refresh daemon must enter through the Go-owned appleworm-mem tart-base-refresh command");
assert.match(tartBaseRefreshPlist, /<string>--force<\/string>/, "overseer-gated Tart refresh must bypass the independent periodic cooldown");
assert.match(tartBaseRefreshPlist, /\/Users\/user\/\.local\/bin:\/opt\/homebrew\/bin:\/usr\/bin:\/bin:\/usr\/sbin:\/sbin/, "Tart refresh daemon must resolve Tart and Packer under launchd's minimal environment");
assert.doesNotMatch(tartBaseRefreshPlist, /<key>KeepAlive<\/key>/, "completed Tart refreshes must not relaunch continuously");
assert.match(installLaunchd, /com\.appleworm\.tart-base-refresh\.plist/, "launchd renderer must install the Tart refresh daemon");
const tartBaseLauncherSource = source.slice(
  source.indexOf("function maybeLaunchTartBaseRefresh(metrics)"),
  source.indexOf("async function overseerCycle(i)"),
);
assert.match(tartBaseLauncherSource, /return `launched launchd job=\$\{label\} \(\$\{reason\}\)\$\{launchNote/, "Tart base refresh must report why it bypassed an unchanged upstream source");
assert.doesNotMatch(tartBaseLauncherSource, /"kickstart",\s*"-k"/, "Tart base refresh launcher must not kill an active one-shot refresh while trying to start it");
const tartBaseActiveProcessSource = source.match(/function tartBaseRefreshProcessRunning\(\) \{[\s\S]*?\n\}/)?.[0] || "";
assert.match(tartBaseActiveProcessSource, /packer build \.\*appleworm-refresh-macos-\.\*-sipon/, "Tart base refresh running guard must catch an orphaned Packer IPSW build");
assert.match(tartBaseActiveProcessSource, /tart create --from-ipsw \.\*appleworm-refresh-macos-/, "Tart base refresh running guard must catch an orphaned Tart IPSW create child");
assert.match(source, /function tartBaseRefreshBlockedNote\(metrics\)/, "overseer must surface structured Tart refresh blockers instead of silently suppressing refresh");
assert.match(source, /queued blocker remediation instead of relaunching the same refresh source/, "overseer must explain blocked Tart refresh without retrying same source");
assert.match(source, /function tartUntriedLocalProvisioningRung\(lab = \{\}, blocker = \{\}\)/, "overseer must decide relaunch from the structured rungs_attempted field");

// Behavioural coverage for the relaunch gate. A blocker produced by a rung that
// is not the rung that would run next must NOT suppress the refresh, otherwise a
// dead registry source permanently parks every sip-on-tart capability row.
{
  const src = [
    source.match(/function tartUntriedLocalProvisioningRung\(lab = \{\}, blocker = \{\}\) \{[\s\S]*?\n\}/)?.[0],
    source.match(/function tartRefreshImplementationFiles\(root = ROOT\) \{[\s\S]*?\n\}/)?.[0],
    source.match(/function tartRefreshSourceMtimeUnix\(root = ROOT\) \{[\s\S]*?\n\}/)?.[0],
    source.match(/function tartRefreshBlockerSourceStale\(blocker = \{\}, sourceMtimeUnix\) \{[\s\S]*?\n\}/)?.[0],
    source.match(/function tartRefreshBlockerTransient\(blocker = \{\}\) \{[\s\S]*?\n\}/)?.[0],
    source.match(/function tartRefreshRelaunchWarrant\(lab = \{\}, blocker = \{\}, sourceMtimeUnix\) \{[\s\S]*?\n\}/)?.[0],
    source.match(/function tartBaseRefreshBlockedNote\(metrics\) \{[\s\S]*?\n\}/)?.[0],
    source.match(/function tartRefreshBlockerSuppresses\(lab = \{\}\) \{[\s\S]*?\n\}/)?.[0],
    source.match(/function tartBaseRefreshReason\(metrics\) \{[\s\S]*?\n\}/)?.[0],
  ];
  assert.ok(src.every(Boolean), "tart relaunch gate functions must be extractable for behavioural test");
  // Fake refresh-implementation tree with controlled mtimes, so the staleness
  // rule is exercised against real fs.statSync rather than a stub.
  const fakeRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-tart-src-"));
  fs.mkdirSync(path.join(fakeRoot, "cmd", "appleworm-mem"), { recursive: true });
  fs.mkdirSync(path.join(fakeRoot, "runner"), { recursive: true });
  fs.mkdirSync(path.join(fakeRoot, "scripts"), { recursive: true });
  const implFiles = [
    path.join(fakeRoot, "cmd", "appleworm-mem", "tart_base_refresh.go"),
    path.join(fakeRoot, "runner", "overseer.mjs"),
    path.join(fakeRoot, "scripts", "tart-base-refresh.sh"),
    path.join(fakeRoot, "scripts", "tart-sipon-ipsw.pkr.hcl"),
  ];
  for (const f of implFiles) fs.writeFileSync(f, "x");
  const setImplMtime = (unix) => {
    for (const f of implFiles) fs.utimesSync(f, unix, unix);
  };
  const ctx = vm.createContext({ fs, path, ROOT: fakeRoot, tartTransientProvisioningBlocker, tartTransientProvisioningKind });
  vm.runInContext(`${src.join("\n")}\nglobalThis.note = tartBaseRefreshBlockedNote;\nglobalThis.rung = tartUntriedLocalProvisioningRung;\nglobalThis.suppresses = tartRefreshBlockerSuppresses;\nglobalThis.reason = tartBaseRefreshReason;\nglobalThis.implFiles = tartRefreshImplementationFiles;\nglobalThis.srcMtime = tartRefreshSourceMtimeUnix;\nglobalThis.stale = tartRefreshBlockerSourceStale;\nglobalThis.warrant = tartRefreshRelaunchWarrant;`, ctx);
  const note = ctx.note;
  const rung = ctx.rung;
  const suppresses = ctx.suppresses;
  const reason = ctx.reason;

  // RED: registry rung failed, host-exact IPSW staged, IPSW rung never attempted.
  const registryOnly = {
    lab_health: {
      refresh_needed: true,
      refresh_blocked: true,
      exact_ipsw_present: true,
      refresh_blocker: {
        class: "host-exact-guest-agent-source-verify-failed",
        rungs_attempted: "registry",
        next_action: "do not retry this source",
      },
    },
  };
  registryOnly.lab_health.exact_ipsw_path = "/Users/x/ipsw-macos/27.0/UniversalMac_27.0_26A5421a_Restore.ipsw";
  registryOnly.lab_health.host = { version: "27.0", build: "26A5421a" };
  registryOnly.lab_health.configured_bases = [{ name: "macos-27.0-26a5416b-sipon", reasons: ["build=26A5416b-host-26A5421a"] }];
  assert.equal(note(registryOnly), "", "a registry-rung failure with a staged host-exact IPSW must not suppress relaunch");
  assert.match(rung(registryOnly.lab_health, registryOnly.lab_health.refresh_blocker), /rungs_attempted=registry/);
  assert.equal(suppresses(registryOnly.lab_health), false, "an untried local rung must not count as a suppressing blocker");
  // RED against the pre-fix overseer: tartBaseRefreshReason() short-circuited on
  // ANY blocker class, so maybeLaunchTartBaseRefresh() returned before either
  // later gate ran and the whole relaunch fix was dead code on the live host.
  assert.match(
    reason(registryOnly),
    /exact restore IPSW ready at .*26A5421a_Restore\.ipsw/,
    "tartBaseRefreshReason must still produce a launch reason when a local rung is untried",
  );

  // Opposite edge: the ladder reached the local IPSW rung, so relaunching just
  // repeats a multi-hour build. Must stay suppressed.
  const ladderExhausted = {
    lab_health: {
      refresh_needed: true,
      refresh_blocked: true,
      exact_ipsw_present: true,
      refresh_blocker: {
        class: "sipon-ipsw-packer-failed",
        rungs_attempted: "registry,softwareupdate,ipsw-packer",
        next_action: "inspect the Setup Assistant Packer log",
      },
    },
  };
  ladderExhausted.lab_health.exact_ipsw_path = "/Users/x/UniversalMac_27.0_26A5421a_Restore.ipsw";
  assert.match(note(ladderExhausted), /blocked by sipon-ipsw-packer-failed/, "an exhausted ladder must still suppress relaunch");
  assert.equal(rung(ladderExhausted.lab_health, ladderExhausted.lab_health.refresh_blocker), "");
  assert.equal(suppresses(ladderExhausted.lab_health), true, "an exhausted ladder must count as a suppressing blocker");
  assert.equal(
    reason(ladderExhausted),
    "",
    "an exhausted ladder must not hand maybeLaunchTartBaseRefresh a reason, or every overseer pass repeats a multi-hour Packer build",
  );

  // RED: no staged host-exact IPSW used to mean there was no local rung to try.
  // The Packer rung now owns dynamic restore-stage fallback, so absence of the
  // file is not terminal until that rung has actually run.
  const noIpsw = {
    lab_health: {
      refresh_needed: true,
      refresh_blocked: true,
      exact_ipsw_present: false,
      refresh_blocker: { class: "host-exact-guest-agent-source-verify-failed", rungs_attempted: "registry" },
    },
  };
  noIpsw.lab_health.host = { version: "27.0.1", build: "26A434" };
  noIpsw.lab_health.configured_bases = [{ name: "macos-27.0-26a428-sipon", reasons: ["build=26A428-host-26A434"] }];
  assert.equal(note(noIpsw), "", "missing IPSW must not suppress relaunch before the auto-stage/Packer rung runs");
  assert.match(rung(noIpsw.lab_health, noIpsw.lab_health.refresh_blocker), /auto-stage host-exact IPSW\/Packer rung untried/);
  assert.equal(suppresses(noIpsw.lab_health), false, "an untried auto-stage/Packer rung must not count as a suppressing blocker");
  assert.match(reason(noIpsw), /exact restore IPSW missing; base refresh will auto-stage it/, "missing-IPSW auto-stage must hand maybeLaunchTartBaseRefresh a launch reason");

  // Opposite edge: once restore-stage itself failed, relaunching without a source/disk/network
  // delta repeats the same producer failure.
  const restoreMissing = JSON.parse(JSON.stringify(noIpsw));
  restoreMissing.lab_health.refresh_blocker = {
    class: "host-exact-restore-ipsw-missing",
    rungs_attempted: "registry,ipsw-packer",
    next_action: "repair dynamic exact-IPSW staging",
  };
  assert.equal(rung(restoreMissing.lab_health, restoreMissing.lab_health.refresh_blocker), "");
  assert.equal(suppresses(restoreMissing.lab_health), true, "a completed restore-stage failure must suppress relaunch until the producer changes");
  assert.match(note(restoreMissing), /blocked by host-exact-restore-ipsw-missing/);

  // Opposite edge: healthy lab health is never a blocked note.
  assert.equal(note({ lab_health: { refresh_needed: false } }), "");

  // Source-provenance staleness. The refresh implementation files must all be
  // discovered, including a Packer template that is not named in any list.
  assert.deepEqual(
    Array.from(ctx.implFiles(fakeRoot), (f) => path.relative(fakeRoot, f)).sort(),
    ["cmd/appleworm-mem/tart_base_refresh.go", "runner/overseer.mjs", "scripts/tart-base-refresh.sh", "scripts/tart-sipon-ipsw.pkr.hcl"],
    "refresh implementation set must be derived from scripts/, not a hardcoded template list",
  );

  const blockerUnix = 1787677559;
  const staleLadder = JSON.parse(JSON.stringify(ladderExhausted));
  staleLadder.lab_health.refresh_blocker.unix = blockerUnix;

  // RED: the exact live-host state. The ipsw-packer rung was recorded failed at
  // blocker.unix, then the launcher/ladder/template were edited afterwards. The
  // pre-fix gate suppressed forever, so the fix that makes the retry viable
  // could never run and 100 sip-on-tart/verify-vm-tart rows stayed parked.
  setImplMtime(blockerUnix + 277);
  assert.equal(ctx.srcMtime(fakeRoot), blockerUnix + 277, "source mtime must be the newest implementation file");
  assert.match(
    ctx.stale(staleLadder.lab_health.refresh_blocker),
    /source_mtime=1787677836 > blocker_unix=1787677559/,
    "a blocker recorded before the implementation was edited must be reported stale",
  );
  assert.match(ctx.warrant(staleLadder.lab_health, staleLadder.lab_health.refresh_blocker), /refresh implementation edited/);
  assert.equal(suppresses(staleLadder.lab_health), false, "an exhausted ladder whose implementation was since edited must not suppress relaunch");
  assert.equal(note(staleLadder), "", "a stale blocker must not keep emitting the blocked note");
  assert.match(
    reason(staleLadder),
    /exact restore IPSW ready at/,
    "a stale blocker must hand maybeLaunchTartBaseRefresh a launch reason",
  );

  // Opposite edge 1: blocker recorded AFTER the last implementation edit. That
  // is genuine evidence about the code that runs now, so it must still suppress
  // -- otherwise every pass relaunches the same multi-hour failing Packer build.
  setImplMtime(blockerUnix - 60);
  assert.equal(ctx.stale(staleLadder.lab_health.refresh_blocker), "", "a blocker newer than the implementation is not stale");
  assert.equal(ctx.warrant(staleLadder.lab_health, staleLadder.lab_health.refresh_blocker), "");
  assert.equal(suppresses(staleLadder.lab_health), true, "a blocker newer than the implementation must keep suppressing relaunch");
  assert.match(note(staleLadder), /blocked by sipon-ipsw-packer-failed/);
  assert.equal(reason(staleLadder), "");

  // Opposite edge 2: identical mtime and blocker timestamp is not "edited after",
  // so it must stay suppressed (strict >, matching the shell's blocker_unix >= script_mtime).
  setImplMtime(blockerUnix);
  assert.equal(ctx.stale(staleLadder.lab_health.refresh_blocker), "", "an equal timestamp must not count as a later edit");
  assert.equal(suppresses(staleLadder.lab_health), true);

  // Opposite edge 3: a blocker with no structured `unix` fails CLOSED. Never
  // infer staleness from prose or from a missing field.
  setImplMtime(blockerUnix + 277);
  assert.equal(ctx.stale({ class: "sipon-ipsw-packer-failed" }), "", "a blocker without a timestamp must not be treated as stale");
  assert.equal(ctx.stale({ class: "x", unix: "not-a-number" }), "");
  assert.equal(suppresses(ladderExhausted.lab_health), true, "the untimestamped exhausted-ladder fixture must still suppress relaunch");

  // RED: an externally cancelled packer build. The blocker is NEWER than every
  // implementation file and every rung was attempted, so neither existing
  // warrant fires -- yet the build never got to fail on its own. Suppressing it
  // parks the whole SIP-on ladder behind host contention forever.
  setImplMtime(blockerUnix - 60);
  const interrupted = JSON.parse(JSON.stringify(staleLadder));
  interrupted.lab_health.refresh_blocker.class = "sipon-ipsw-packer-interrupted";
  interrupted.lab_health.refresh_blocker.next_action = "retry this packer rung; the build was cancelled by an external terminate/interrupt";
  assert.equal(ctx.stale(interrupted.lab_health.refresh_blocker), "", "the interrupted fixture must not be stale, so only the transient warrant can save it");
  assert.equal(ctx.rung(interrupted.lab_health, interrupted.lab_health.refresh_blocker), "", "the interrupted fixture must have no untried rung");
  assert.match(
    ctx.warrant(interrupted.lab_health, interrupted.lab_health.refresh_blocker),
    /externally cancelled build/,
    "an interrupted build must warrant a relaunch",
  );
  assert.equal(suppresses(interrupted.lab_health), false, "an externally cancelled build must not suppress relaunch");
  assert.equal(note(interrupted), "", "an interrupted build must not emit the blocked note");
  assert.match(reason(interrupted), /exact restore IPSW ready at/, "an interrupted build must hand maybeLaunchTartBaseRefresh a launch reason");

  // A host-side VNC frame stall (`*-vnc-stall`) is the same class of warrant: the Setup flow never failed.
  const vncStall = JSON.parse(JSON.stringify(interrupted));
  vncStall.lab_health.refresh_blocker.class = "sipon-ipsw-vnc-stall";
  assert.match(ctx.warrant(vncStall.lab_health, vncStall.lab_health.refresh_blocker), /host-side VNC frame stall/, "a VNC stall must warrant a relaunch");
  assert.equal(suppresses(vncStall.lab_health), false, "a VNC stall must not suppress relaunch");

  // Opposite edge: same fixture, same timestamps, real failure class. Must keep
  // suppressing -- the transient warrant may not become a blanket retry.
  const notInterrupted = JSON.parse(JSON.stringify(interrupted));
  notInterrupted.lab_health.refresh_blocker.class = "sipon-ipsw-packer-failed";
  assert.equal(ctx.warrant(notInterrupted.lab_health, notInterrupted.lab_health.refresh_blocker), "");
  assert.equal(suppresses(notInterrupted.lab_health), true, "a real packer failure must still suppress relaunch");
  assert.match(note(notInterrupted), /blocked by sipon-ipsw-packer-failed/);
  assert.equal(reason(notInterrupted), "");
  // Opposite edge: a class merely containing "interrupt" is not the typed
  // suffix and must not unlock a retry.
  assert.equal(ctx.warrant(notInterrupted.lab_health, { class: "interrupted-source-verify-failed", unix: blockerUnix, rungs_attempted: "registry,softwareupdate,ipsw-packer" }), "");
  setImplMtime(blockerUnix + 277);

  // Opposite edge 4: staleness must not resurrect a blocker that never suppressed
  // for a different reason, and must not fire when refresh is not needed.
  assert.equal(note({ lab_health: { refresh_needed: false, refresh_blocked: true, refresh_blocker: { class: "x", unix: 1 } } }), "");

  fs.rmSync(fakeRoot, { recursive: true, force: true });
}
assert.match(source, /function tartRefreshRelaunchWarrant\(lab = \{\}, blocker = \{\}, sourceMtimeUnix\)/, "overseer must decide Tart relaunch from one shared warrant predicate");
{
  // The staleness rule must be keyed off the structured blocker timestamp, and
  // every relaunch gate must route through the shared warrant, not re-derive it.
  const staleBody = source.match(/function tartRefreshBlockerSourceStale\(blocker = \{\}, sourceMtimeUnix\) \{[\s\S]*?\n\}/)[0];
  assert.match(staleBody, /blocker\.unix/, "refresh blocker staleness must read the structured unix field");
  const untriedRefs = (source.match(/tartUntriedLocalProvisioningRung\(/g) || []).length;
  assert.equal(untriedRefs, 2, "tartUntriedLocalProvisioningRung() must be declared once and consumed only by tartRefreshRelaunchWarrant()");
  const staleRefs = (source.match(/tartRefreshBlockerSourceStale\(/g) || []).length;
  assert.equal(staleRefs, 2, "tartRefreshBlockerSourceStale() must be declared once and consumed only by tartRefreshRelaunchWarrant()");
  const launcherBody = source.match(/function maybeLaunchTartBaseRefresh\(metrics\) \{[\s\S]*?\n\}/)[0];
  assert.match(
    launcherBody,
    /tartRefreshRelaunchWarrant\(metrics\?\.lab_health/,
    "the upstream-unchanged launcher branch must consult the shared warrant, or a stale blocker still parks the local rung",
  );
}
assert.match(source, /tartBaseRefresh \? `tart base refresh/, "overseer work memory must record Tart base refresh launches");
assert.match(tartBaseRefresh, /REGISTRY_SOURCE="\$\{APPLEWORM_TART_BASE_REFRESH_REGISTRY_SOURCE:-\}"/, "Tart base refresh must not default to a mutable registry source");
assert.match(tartBaseRefresh, /ALLOW_SOFTWAREUPDATE="\$\{APPLEWORM_TART_BASE_REFRESH_ALLOW_SOFTWAREUPDATE:-1\}"/, "Tart base refresh must default to cloned guest-agent softwareupdate fallback");
assert.match(tartBaseRefresh, /resolve_sipon_registry_source\(\)/, "Tart base refresh must resolve explicit or host-exact registry sources before cloning");
assert.match(tartBaseRefresh, /blocked_registry_source_matches\(\)/, "Tart base refresh must skip a registry source already recorded failed for the host build");
assert.match(tartBaseRefresh, /softwareupdate --fetch-full-installer --full-installer-version "\$version" --user "\$SOFTWAREUPDATE_OWNER_USER" --stdinpass/, "Tart base refresh must fetch the host installer non-interactively inside the cloned guest-agent base");
assert.match(tartBaseRefresh, /startosinstall\\" --agreetolicense --nointeraction --stdinpass --user \\"\$SOFTWAREUPDATE_OWNER_USER\\"/, "Tart base refresh must run the fetched host installer non-interactively inside the cloned guest-agent base");
assert.match(tartBaseRefresh, /PreflightPersonalizeFailed\|Failed to find SFR recovery volume/, "Tart base refresh must detect softwareupdate personalize/SFR recovery-volume walls");
assert.match(tartBaseRefresh, /softwareupdate-host-refresh-failed/, "Tart base refresh must publish structured blockers for failed softwareupdate fallback");
assert.match(tartBaseRefresh, /SKIP_REGISTRY_SOURCE: \$source uses mutable :latest/, "Tart base refresh must reject mutable :latest registry sources unless explicitly allowed");
assert.match(tartBaseRefresh, /tart-base-refresh\.blocker\.json/, "Tart base refresh must publish structured blockers for deterministic routing");
assert.match(tartBaseRefresh, /host-exact-guest-agent-source-verify-failed/, "Tart base refresh must distinguish bad configured guest-agent sources from missing sources");
assert.match(tartBaseRefresh, /ipsw-created-guest-agent-verify-failed/, "Tart base refresh must distinguish failed IPSW-created candidates from missing guest-agent sources");
assert.match(tartBaseRefresh, /registry_source/, "Tart base refresh blockers must preserve attempted immutable registry source");
assert.match(tartBaseRefresh, /create_sipon_candidate\(\)/, "Tart base refresh must create SIP-on through a candidate path");
assert.match(tartBaseRefresh, /run_tart_locked clone "\$source" "\$tmp"/, "Tart base refresh must create a new SIP-on candidate from the resolved guest-agent source");
assert.match(tartBaseRefresh, /verify_base "\$tmp" on "\$version" "\$build"/, "Tart base refresh must verify SIP-on candidate before promotion");
assert.match(tartBaseRefresh, /run_tart_locked rename "\$tmp" "\$target"/, "Tart base refresh must promote verified SIP-on candidate atomically");
assert.match(tartBaseRefresh, /verify_base "\$tmp" off "\$version" "\$build"/, "Tart base refresh must prove the SIP-off candidate before promotion");
assert.match(tartBaseRefresh, /-refresh-tart-bases -macos-version "\$version" -build "\$build"/, "Tart base refresh must switch lab resources through the YAML-aware updater");
assert.match(tartBaseRefresh, /git commit -m "Refresh Tart lab bases for \$build"/, "Tart base refresh must commit the verified config switch");
assert.match(tartBaseRefresh, /delete_stale_selected_base "\$old_sipon"/, "Tart base refresh must delete stale previously selected SIP-on bases after host-exact bases verify");
assert.match(tartBaseRefresh, /delete_stale_selected_base "\$old_sipoff"/, "Tart base refresh must delete stale previously selected SIP-off bases after host-exact bases verify");
// The "do not relaunch while blocked" rule is asserted BEHAVIOURALLY above via
// tartRefreshBlockerSuppresses()/tartBaseRefreshReason() on an exhausted ladder.
// It must not be pinned to a literal source line: the previous literal pinned
// `lab.refresh_blocked && lab.refresh_blocker?.class` as the whole rule, which
// encoded the bug (any blocker class parks every rung forever) as the spec.
assert.match(source, /function tartRefreshBlockerSuppresses\(lab = \{\}\)/, "overseer must decide Tart refresh suppression from one shared predicate, not three duplicated blocker checks");
{
  const suppressBody = source.match(/function tartRefreshBlockerSuppresses\(lab = \{\}\) \{[\s\S]*?\n\}/)[0];
  const allRefs = (source.match(/refresh_blocked/g) || []).length;
  const ownRefs = (suppressBody.match(/refresh_blocked/g) || []).length;
  assert.ok(ownRefs >= 1, "tartRefreshBlockerSuppresses() must own the refresh_blocked check");
  assert.equal(
    allRefs,
    ownRefs,
    "no other overseer gate may re-derive refresh_blocked; duplicating it is how the staged-IPSW rung stayed unreachable after the ladder landed",
  );
}
assert.match(fs.readFileSync(path.join(root, "runner", "pipeline-metrics.mjs"), "utf8"), /refresh_blocker: refreshBlocker/, "pipeline metrics must expose Tart refresh blocker context");
assert.match(fs.readFileSync(path.join(root, "runner", "adaptive-control.mjs"), "utf8"), /create a host-exact guest-agent base by updating a cloned existing guest-agent VM/, "capability queue must route Tart blocker remediation, not blind refresh retry");
assert.match(tartBaseRefresh, /VERIFY_VM_SMOKE_TIMEOUT_SEC="\$\{APPLEWORM_TART_BASE_REFRESH_VERIFY_VM_SMOKE_TIMEOUT_SEC:-1200\}"/, "Tart base refresh verify-vm smoke must be bounded");
assert.match(tartBaseRefresh, /VERIFY_VM_ENV_PROOF_TIMEOUT="\$\{APPLEWORM_TART_BASE_REFRESH_VERIFY_VM_ENV_PROOF_TIMEOUT:-\$\{APPLEWORM_VERIFY_VM_ENV_PROOF_TIMEOUT:-4m\}\}"/, "Tart base refresh verify-vm smoke must grant a bounded Guest Agent proof window");
assert.match(tartBaseRefresh, /verify_vm_smoke\(\) \{[\s\S]*"\$MEM" verify-vm -lab-config "\$LAB_CONFIG" "\$flag" -smoke/, "Tart base refresh must run feedback-backed verify-vm smoke after selecting refreshed bases");
{
  const finalRefresh = tartBaseRefresh.slice(tartBaseRefresh.indexOf('log "UPDATE_CONFIG:'));
  assert.ok(finalRefresh.includes("verify_vm_smoke on"), "Tart base refresh must run SIP-on verify-vm smoke before final doctor");
  assert.ok(finalRefresh.includes("verify_vm_smoke off"), "Tart base refresh must run SIP-off verify-vm smoke before final doctor");
  const sipOnSmoke = finalRefresh.indexOf("verify_vm_smoke on");
  const sipOffSmoke = finalRefresh.indexOf("verify_vm_smoke off");
  const clearBlocker = finalRefresh.indexOf("clear_blocker");
  const doctor = finalRefresh.indexOf('"$MEM" doctor');
  assert.ok(sipOnSmoke >= 0 && sipOnSmoke < doctor, "SIP-on verify-vm smoke must run before final doctor");
  assert.ok(sipOffSmoke >= 0 && sipOffSmoke < doctor, "SIP-off verify-vm smoke must run before final doctor");
  assert.ok(clearBlocker >= 0 && clearBlocker > sipOffSmoke && clearBlocker < doctor, "successful Tart refresh must clear stale blocker before final doctor");
}
assert.match(source, /PIPELINE_LATEST_FILE = path\.join\(ROOT, "data", "learning", "pipeline_latest\.json"\)/, "overseer must persist the full latest pipeline snapshot");
assert.match(source, /OVERSEER_MEMORY_FILE = path\.join\(ROOT, "data", "learning", "overseer-memory\.jsonl"\)/, "overseer must keep cross-pass work memory");
assert.match(source, /writePipelineLatestSnapshot\(pipelineMetrics\)/, "overseer must write the full metrics snapshot each pass");
assert.match(source, /renderOverseerWorkMemory\(\)/, "overseer prompt must include cross-pass work memory");
assert.match(source, /MEMORY-ONLY CHANGE REJECTION/, "overseer prompt must explicitly reject memory-only fixes");
assert.match(source, /memory\/intervention\/learn\/feedback rows are telemetry, not implementation/, "overseer must teach model that memory rows measure fixes, not implement them");
assert.match(source, /function memoryOnlyChangeRejection\(/, "overseer must have a deterministic post-pass memory-only rejection guard");
assert.match(source, /memory_only_change: memoryOnlyChange/, "overseer work memory must preserve memory-only rejected change state");
assert.match(source, /changed: implementedChange/, "overseer work memory changed=yes must require implementation evidence");
assert.match(source, /memoryOnlyChangeRejection\(result\)/, "overseer cycle must reject memory-only claimed changes before recording work memory");
assert.match(source, /finalClaimsSelfChange\(result\) && durableImplementationEvidence\(result\)/, "overseer Slack change detection must require implementation evidence, not just intervene prose");
assert.match(source, /variant_needs_diff_actionability/, "overseer snapshot context must expose variant actionability buckets");
assert.match(source, /topQueueRows\(\{ \.\.\.m, yield_queue: visibleQueue \}, 15\)/, "overseer snapshot context must show enough visible queue rows to include synthesis and capability work");
assert.match(source, /topHuntQueueRows\(\{ \.\.\.m, yield_queue: visibleQueue \}, 10\)/, "overseer snapshot context must expose concrete visible hunt rows separately from capability rows");
assert.match(source, /qk\.PACKAGE_READY/, "overseer hunt queue must explicitly filter human-only package-ready rows");
assert.match(source, /required_artifact: compactPromptText\(r\.required_artifact \|\| ""/, "overseer top queue rows must preserve required artifact contracts under field compaction");
assert.match(source, /reject_if: compactPromptText\(r\.reject_if \|\| ""/, "overseer top queue rows must preserve reject conditions under field compaction");
assert.match(source, /HUNT QUEUE CONTRACT/, "overseer prompt must treat concrete hunt queue rows as first-class steering data");
assert.match(source, /feedback_ledger \|\| m\.feedback/, "overseer snapshot context must expose the feedback ledger, not an empty legacy field");
assert.match(source, /capability_backlog=\$\{capabilityBacklog\}/, "overseer snapshot context must expose capability backlog count");
assert.match(source, /capability_opportunities=\$\{JSON\.stringify\(capabilityOpportunities\)\}/, "overseer snapshot context must expose ranked capability opportunities");
assert.match(source, /capability_queue=\$\{JSON\.stringify\(capabilityQueue\)\}/, "overseer snapshot context must expose capability queue rows with oracle contracts");
assert.match(source, /capabilityQueue\.length \+ \(Array\.isArray\(m\.capability_opportunities\) \? m\.capability_opportunities\.length : 0\)/, "overseer snapshot backlog count must include active capability opportunities, not only yield_queue capability rows");
assert.match(source, /const capabilityQueue = visibleQueue/, "overseer snapshot must derive capability queue context from local-disabled visible queue rows");
assert.match(source, /oracle_contract: compactPromptContract\(r\.oracle_contract \|\| null\)/, "overseer top queue snapshot must preserve row oracle contracts under field compaction");
assert.match(source, /conversion_contract: compactPromptContract\(r\.conversion_contract \|\| null\)/, "overseer top queue snapshot must preserve variant-diff conversion contracts under field compaction");
assert.match(source, /failure_class: r\.failure_class \|\| ""/, "overseer top queue snapshot must preserve typed failure classes");
assert.match(source, /blocker_class: r\.blocker_class \|\| ""/, "overseer top queue snapshot must preserve blocker classes");
const promptQueueStart = source.indexOf("function topQueueRows");
const promptQueueEnd = source.indexOf("function writePipelineLatestSnapshot", promptQueueStart);
assert.ok(promptQueueStart > 0 && promptQueueEnd > promptQueueStart, "overseer prompt queue helpers must be extractable");
const promptQueueSandbox = {
  __APPLEWORM_TEST_QUEUE_KINDS: globalThis.__APPLEWORM_TEST_QUEUE_KINDS,
  OVERSEER_SNAPSHOT_LONG_TEXT_CHARS: 1000,
  OVERSEER_SNAPSHOT_TEXT_FIELD_CHARS: 1000,
	compactPromptContract: (v) => v,
	compactPromptText: (v) => String(v || ""),
	compactPromptValue: (v) => v,
	actionabilityOrderedYieldRows,
	overseerVisibleQueueRows: (metrics) => Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [],
  normalizedQueueStatusToken: (raw = "") => String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-"),
  canonicalPackageStatus: (raw = "") => {
    const status = String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
    if (status === "duplicate-submitted") return "duplicate-sent";
    if (status === "follow-up" || status === "followup") return "follow-up-evidence";
    if (status === "quarantine") return "quarantined";
    if (["submit", "submission-ready", "ready-to-submit"].includes(status)) return "submit-ready";
    return status;
  },
  packageStatusIsTerminal: (raw = "") => ["sent", "suppressed", "duplicate-sent", "duplicate-suppressed"].includes(String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-")),
  submitReadyHumanPackageHandoffForStatus: (row = {}, rawStatus = "") => {
    const status = String(rawStatus || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
    const owner = String(row.owner || "").trim().toLowerCase();
    if (status === "hold" || status === "gated-review") return owner === "operator" || owner === "external";
    if (status !== "submit-ready") return false;
    if (owner === "operator" || owner === "external") return true;
    return !["target-flag-upgrade", "impact-upgrade"].includes(String(row.kind || "").trim().toLowerCase());
  },
  submitReadyHumanPackageHandoffRow: (row = {}) => {
    return promptQueueSandbox.submitReadyHumanPackageHandoffForStatus(row, row.status)
      || promptQueueSandbox.submitReadyHumanPackageHandoffForStatus(row, row.status_substatus);
  },
  huntActionabilityStatusDeferred: (raw = "", opts = {}) => {
    const status = String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
    if (!status) return false;
    if (["sent", "suppressed", "duplicate-sent", "duplicate-submitted", "duplicate-suppressed"].includes(status)) return true;
    if (/^(?:blocked|cooled|routed|suppressed|quarantined|known-wall)/.test(status)) return true;
    if (["missing-version-cache", "precondition-missing", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required"].includes(status)) return true;
    return Boolean(opts.substatus) && ["hold", "quarantined", "follow-up-evidence", "addendum-ready"].includes(status);
  },
};
vm.runInNewContext(`${source.slice(promptQueueStart, promptQueueEnd)}
globalThis.topQueueRows = topQueueRows;
globalThis.topHuntQueueRows = topHuntQueueRows;`, promptQueueSandbox);
assert.equal(
  promptQueueSandbox.topQueueRows({ yield_queue: [{ lead_key: "needs-diff", status: "needs-diff", status_substatus: "queued-diff" }] })[0]?.status_substatus,
  "queued-diff",
  "overseer prompt top_queue rows must preserve status_substatus beside status",
);
assert.deepEqual(
  promptQueueSandbox.topHuntQueueRows({
    yield_queue: [
      { kind: "high-reward-lead", lead_key: "precondition-status-row", status: "precondition-missing", next: "wait for producer" },
      { kind: "variant-needs-diff", lead_key: "missing-cache-substatus-row", status: "needs-diff", status_substatus: "missing-version-cache", next: "stage missing version cache" },
      { kind: "chain-upgrade", lead_key: "duplicate-substatus-row", status: "open", status_substatus: "duplicate-submitted", next: "canonical package owns it" },
      { kind: "chain-synthesis", lead_key: "routed-substatus-row", status: "active", status_substatus: "routed-lane-cluster", next: "cluster parent owns it" },
      { kind: "high-reward-lead", lead_key: "human-submit-row", status: "submit-ready", next: "pending portal upload" },
      { kind: "high-reward-lead", lead_key: "human-submit-substatus-row", status: "open", status_substatus: "submit-ready", next: "pending portal upload" },
      { kind: "high-reward-lead", lead_key: "runnable-overseer-work", status: "open", next: "run verifier" },
    ],
  }).map((row) => row.lead),
  ["runnable-overseer-work"],
  "overseer prompt top_hunt_queue must hide deferred/terminal handoff rows before steering a model pass",
);
assert.deepEqual(
	promptQueueSandbox.topHuntQueueRows({
		yield_queue: [
			{ kind: "blocker-unlock", lead_key: "producer-admin-first", status: "unlock-task", next: "unlock producer" },
			{ kind: "variant-diff", lead_key: "leaf-attribution-before-conversion", status: "changed-leaf-required", priority: 202, reward_ceiling_usd: 50000, next: "derive changed leaf" },
			{ kind: "conversion-pressure", lead_key: "gate0-conversion", status: "active", priority: 165, reward_ceiling_usd: 1000000, next: "drive one Gate-0 conversion", required_artifact: "SIP-on victim-side Gate-0 artifact" },
		],
	}).map((row) => [row.lead, row.raw_queue_rank]),
	[["gate0-conversion", 3], ["leaf-attribution-before-conversion", 2]],
	"overseer prompt top_hunt_queue must use hunter actionability ordering, not raw admin/front queue order",
);
assert.match(source, /hardware_synthesis=\$\{JSON\.stringify\(hardwareSynthesis\)\}/, "overseer snapshot context must expose hardware synthesis plans");
assert.match(source, /function capabilityBacklogInstruction\(\)/, "overseer must have explicit capability backlog prompt policy");
assert.match(source, /function actionableHuntRowsAvailable\(metrics = \{\}\)/, "overseer must detect executable hunt rows before spending another improvement pass");
assert.match(source, /DEFERRED_HUNT_ACTIONABILITY_STATUSES[\s\S]*external-admission-blocked/, "overseer hunt actionability must defer external-admission-blocked rows");
assert.match(source, /DEFERRED_HUNT_ACTIONABILITY_STATUSES[\s\S]*missing-version-cache/, "overseer hunt actionability must defer missing-version-cache rows");
assert.ok(HUNTABLE_QUEUE_KINDS.has("high-reward-retackle"), "overseer must treat artifact-gap high-reward retackle rows as hunt work");
assert.match(source, /function capabilityBacklogModelSignal\(metrics = \{\}\)/, "overseer must distinguish interrupt-grade capability backlog from advisory backlog");
assert.match(source, /function overseerVisibleQueueRows\(metrics = \{\}\)/, "overseer must filter local-disabled runtime-only queue rows before model routing");
assert.match(source, /function capabilityBacklogDeferredReason\(metrics = \{\}\)/, "overseer must log when advisory backlog defers to active hunting");
assert.match(source, /function autoWorkModelSignal\(autoWork = "", metrics = \{\}\)/, "overseer must classify benign auto-work before spending another improvement pass");
assert.match(source, /advisory auto-repair deferred to keep hunting active/, "overseer must log when benign auto-work defers active hunting");
assert.match(source, /capabilityBacklogModelSignal\(pipelineMetrics\)/, "overseer model-pass gate must use capability fairness classifier");
assert.match(source, /autoWorkModelSignal\(autoWork, pipelineMetrics\)/, "overseer model-pass gate must use auto-work fairness classifier");
assert.doesNotMatch(source, /Number\(pipelineMetrics\?\.capability_backlog \|\| 0\) > 0\) overseerSignals\.push\("capability-backlog"\)/, "overseer must not trigger model pass on raw capability backlog alone");
assert.match(source, /do not monopolize model passes while top_hunt_queue has executable work/, "overseer prompt must keep self-improvement from starving hunting");
assert.match(source, /const capProbe = capHealth\(resourcePreflight\)/, "overseer must keep observed capability probe output separate from health prompt instructions");
assert.match(source, /function selfAuditProblemFindings\(findings = \[\]\)/, "overseer must classify every structured self-audit WARN/CRIT/FAIL row");
assert.match(source, /function selfAuditActionableWarnModelSignal\(findings = \[\]\)/, "overseer must route structured self-audit problems to repair");
assert.match(source, /recordOverseerVisibleIssues\(\{[\s\S]*selfAuditProblemFindings\(selfAuditFindings\)/, "overseer issue ingestion must consume every structured self-audit problem row");
assert.doesNotMatch(source, /selfAuditProblemFindings\(selfAuditFindings\)[\s\S]{0,120}\.slice\(0,\s*8\)/, "overseer must not silently truncate structured self-audit issue ingestion");
assert.match(source, /selfAuditActionableWarnModelSignal\(selfAuditFindings\)/, "overseer model-pass gate must use the same structured self-audit snapshot it ingested");
assert.ok(source.indexOf("recordOverseerVisibleIssues({") < source.indexOf("postStatusDigest();"), "overseer must ingest all self-audit/capability/pipeline issues before any Slack/status digest");
assert.match(source, /const healthSignal = healthFailureModelSignal\(audit, capProbe\)/, "overseer health-fail signal must scan observed health through restart-aware classifier");
assert.match(source, /function healthFailureModelSignal\(audit = "", capProbe = "", restartActive = maintenanceRestartActive\(\)\)/, "overseer must suppress deploy-restart-only liveness failures");
assert.doesNotMatch(source, /const healthText = \[audit\]\.concat\(Array\.isArray\(caps\)/, "overseer health-fail signal must not scan instructional prompt prose");
const fairnessStart = source.indexOf("const HUNTABLE_QUEUE_KINDS");
const fairnessEnd = source.indexOf("function capabilityBacklogInstruction()");
assert.ok(fairnessStart > 0 && fairnessEnd > fairnessStart, "overseer fairness helpers must be extractable");
const packageStatusHelperEnd = source.indexOf("function safePackageQueueTarget", packageFinalizeStart);
assert.ok(packageStatusHelperEnd > packageFinalizeStart, "overseer package status helpers must be extractable for fairness tests");
for (const kind of ["webkit-pattern-seed", "static-lead", "zero-click-scout", "memunsafe-radar-refresh", "cve-miss-review", "variant-needs-diff", "variant-miss-review", "variant-mutation", "parser-audit-backlog", "finding-audit", "webkit-sanitizer-lead"]) {
  assert.ok(HUNTABLE_QUEUE_KINDS.has(kind), `queue taxonomy must make ${kind} overseer-huntable`);
}
const fairnessSandbox = { __APPLEWORM_TEST_QUEUE_KINDS: globalThis.__APPLEWORM_TEST_QUEUE_KINDS };
vm.runInNewContext(`${source.slice(packageFinalizeStart, packageStatusHelperEnd)}
${source.slice(fairnessStart, fairnessEnd)}
globalThis.actionableHuntRowsAvailable = actionableHuntRowsAvailable;
globalThis.capabilityBacklogModelSignal = capabilityBacklogModelSignal;
globalThis.capabilityBacklogDeferredReason = capabilityBacklogDeferredReason;
globalThis.autoWorkModelSignal = autoWorkModelSignal;
globalThis.autoWorkDeferredReason = autoWorkDeferredReason;
globalThis.selfAuditActionableWarnModelSignal = selfAuditActionableWarnModelSignal;
globalThis.healthFailureModelSignal = healthFailureModelSignal;`, fairnessSandbox);
const restartOnlyHealthLine = "HEALTH CRIT | cyc 3 || CRIT:runner hunt-orchestrator.mjs DEAD | WARN:live hunter singleton — 0 pid(s); deploy maintenance restart marker age=27s";
assert.equal(fairnessSandbox.healthFailureModelSignal(restartOnlyHealthLine, "", true), "", "deploy restart-only liveness failures must not spend overseer model pass");
assert.equal(fairnessSandbox.healthFailureModelSignal(restartOnlyHealthLine, "", false), "health-fail", "same liveness failure must interrupt outside deploy restart window");
const restartOnlyOverseerHealthLine = "HEALTH CRIT | cyc 32\nCRIT:overseer overseer DEAD\nWARN:live overseer singleton — 0 runner pid(s); deploy maintenance restart marker age=3m46s";
assert.equal(fairnessSandbox.healthFailureModelSignal(restartOnlyOverseerHealthLine, "", true), "", "deploy restart-only overseer liveness failures must not spend an overseer model pass");
assert.equal(fairnessSandbox.healthFailureModelSignal(restartOnlyOverseerHealthLine, "", false), "health-fail", "same overseer liveness failure must interrupt outside deploy restart window");
assert.equal(fairnessSandbox.healthFailureModelSignal("CRIT:overseer feedback ledger corrupt", "", true), "health-fail", "non-liveness overseer failures must still interrupt during deploy restart window");
assert.equal(fairnessSandbox.healthFailureModelSignal("HEALTH CRIT || CRIT:appleworm-mem doctor FAIL: disk-critical", "", true), "health-fail", "real health failures must still interrupt during deploy restart window");
assert.equal(fairnessSandbox.selfAuditActionableWarnModelSignal([{ level: "WARN", key: "parser-audit-backlog" }]), "self-audit:parser-audit-backlog", "parser backlog WARN must trigger overseer repair");
assert.equal(fairnessSandbox.selfAuditActionableWarnModelSignal([{ level: "WARN", key: "focus" }]), "self-audit:focus", "every structured self-audit WARN must be overseer-visible");
assert.equal(fairnessSandbox.selfAuditActionableWarnModelSignal([{ level: "WARN", key: "variant-stage-blocked" }]), "self-audit:variant-stage-blocked", "variant stage resource blockers must trigger overseer repair");
assert.equal(fairnessSandbox.selfAuditActionableWarnModelSignal([{ level: "WARN", key: "apple-cve-miss-review" }]), "self-audit:apple-cve-miss-review", "Apple CVE miss-review debt must trigger overseer repair");
assert.equal(fairnessSandbox.selfAuditActionableWarnModelSignal([{ level: "CRIT", key: "push" }, { level: "WARN", key: "focus" }]), "self-audit:push", "CRIT self-audit rows must outrank ordinary WARN rows");
assert.equal(fairnessSandbox.selfAuditActionableWarnModelSignal([{ level: "OK", key: "parser-audit-backlog" }]), "", "resolved parser backlog must not trigger repair");
const variantStageStart = source.indexOf("function variantAutoStageReasons");
const variantStageEnd = source.indexOf("function variantStageProcessRunning", variantStageStart);
assert.ok(variantStageStart > 0 && variantStageEnd > variantStageStart, "variant autostage helpers must be extractable");
const variantStageSandbox = {};
vm.runInNewContext(`${source.slice(variantStageStart, variantStageEnd)}
globalThis.variantAutoStageReasons = variantAutoStageReasons;`, variantStageSandbox);
const completeVariantCoverage = {
  target_count: 5,
  usable_inputs: 5,
  ready_pairs: 4,
  cached_pairs: 4,
  kernel_inputs: 5,
  kernel_ready_pairs: 4,
  expected_pairs: 4,
};
const mobileVariantAutostageReasons = Array.from(variantStageSandbox.variantAutoStageReasons({
    variants: {
      macos_coverage: completeVariantCoverage,
      ios_coverage: { ...completeVariantCoverage, kernel_inputs: 0, kernel_ready_pairs: 0 },
      ipados_coverage: completeVariantCoverage,
    },
  }));
assert.deepEqual(
  mobileVariantAutostageReasons,
  ["ios kernel_inputs 0/5", "ios kernel_pairs 0/4"],
  "mobile artifact deficits must launch variant autostage even when macOS coverage is complete",
);
assert.deepEqual(
  Array.from(variantStageSandbox.variantAutoStageReasons({
    variants: {
      macos_coverage: completeVariantCoverage,
      ios_coverage: completeVariantCoverage,
      ipados_coverage: completeVariantCoverage,
      variant_demand: { missing_builds: [{ version: "26.6.2", build: "25G83", rows: 99, max_priority: 135 }] },
    },
  })),
  ["variant demand missing 1 restore-IPSW build(s): 26.6.2/25G83 rows=99 p=135"],
  "typed CVE variant demand must launch autostage even when latest coverage is complete",
);
assert.deepEqual(
  Array.from(variantStageSandbox.variantAutoStageReasons({
    variants: {
      macos_coverage: completeVariantCoverage,
      ios_coverage: completeVariantCoverage,
      ipados_coverage: completeVariantCoverage,
      variant_demand: { missing_builds: [{ version: "26.7", build: "25G229", rows: 4, max_priority: 118, source_kind: "full-installer" }] },
    },
  })),
  ["variant demand missing 1 full-installer build(s): 26.7/25G229 rows=4 p=118"],
  "full-installer-only demand must launch the InstallAssistant materializer without routing through restore-IPSW staging",
);
const variantProcessStart = source.indexOf("function parsePsElapsedSeconds");
const variantProcessEnd = source.indexOf("function queueKindFromEvalOpportunity", variantProcessStart);
const variantProcessSource = source.slice(variantProcessStart, variantProcessEnd);
assert.match(variantProcessSource, /ps ax -o pid=,etime=,command=/, "variant process guard must inspect real commands and elapsed runtime");
assert.doesNotMatch(variantProcessSource, /pgrep -fl 'variant-autostage\|macos-variant-stage\|macos-kernel-stage\|variant-refresh\|ipsw download'/, "variant process guard must not false-match payload text with a broad pgrep alternation");
const variantProcessSandbox = {};
vm.runInNewContext(`${variantProcessSource}
globalThis.parsePsElapsedSeconds = parsePsElapsedSeconds;
globalThis.variantStageRunningProcessesFromPs = variantStageRunningProcessesFromPs;`, variantProcessSandbox);
assert.equal(variantProcessSandbox.parsePsElapsedSeconds("1-02:03:04"), 93784, "variant process elapsed parser must handle day-prefixed ps etime");
const variantOwnerRows = variantProcessSandbox.variantStageRunningProcessesFromPs(" 111 01:31:00 bash scripts/variant-autostage.sh --force\n 222 00:02:00 grep variant-autostage");
assert.equal(variantOwnerRows.length, 1, "variant process guard must not match grep payload text");
assert.equal(variantOwnerRows[0].pid, 111, "variant process guard must parse owner pid");
assert.equal(variantOwnerRows[0].elapsed_sec, 5460, "variant process guard must return structured owner age");
assert.equal(variantOwnerRows[0].command, "bash scripts/variant-autostage.sh --force", "variant process guard must preserve command");
assert.match(source, /function variantAutostageSupervision\(metrics = \{\}, runningRows = variantStageRunningProcesses\(\)/, "overseer must supervise variant autostage progress, not just detect a running process");
assert.match(source, /variant-autostage:no-demand-progress/, "stale variant autostage must route a durable feedback issue keyed by progress oracle");
const variantSupervisionStart = source.indexOf("function variantAutostageSupervision");
const variantSupervisionEnd = source.indexOf("function queueKindFromEvalOpportunity", variantSupervisionStart);
assert.ok(variantSupervisionStart > 0 && variantSupervisionEnd > variantSupervisionStart, "variant supervision must be extractable for behavior tests");
const priorDemand = {
  first_seen_unix: 1000,
  last_demand_progress_unix: 1000,
  best_missing_count: 1,
  best_rows_blocked: 3,
  best_max_priority: 120,
  snapshot: { missing_count: 10, rows_blocked: 602, max_priority: 145 },
};
const variantSupervisionSandbox = {
  VARIANT_AUTOSTAGE_SUPERVISION_FILE: "fixture.json",
  VARIANT_AUTOSTAGE_STALE_RUNNING_SEC: 5400,
  VARIANT_AUTOSTAGE_NO_DEMAND_PROGRESS_SEC: 7200,
  readJsonFileOr: () => priorDemand,
  writeJsonLockedAtomicSync: () => {},
  recordFeedbackIssue: () => {},
  variantAutoStageReasons: (metrics) => metrics.reasons,
  variantAutoStageDemandSnapshot: (metrics) => metrics.snapshot,
};
vm.runInNewContext(`${source.slice(variantSupervisionStart, variantSupervisionEnd)}\nglobalThis.variantAutostageSupervision = variantAutostageSupervision;`, variantSupervisionSandbox);
const oldVariantWorker = [{ elapsed_sec: 6000 }];
const partialDrain = variantSupervisionSandbox.variantAutostageSupervision({ reasons: ["missing builds"], snapshot: { missing_count: 9, rows_blocked: 500, max_priority: 145 } }, oldVariantWorker, 10000);
assert.equal(partialDrain.state.last_demand_progress_unix, 10000, "partial demand drain after new demand must count as progress despite an older all-time minimum");
assert.equal(partialDrain.stale, false, "an old worker with fresh demand progress must not be called stalled");
const unchangedDemand = variantSupervisionSandbox.variantAutostageSupervision({ reasons: ["missing builds"], snapshot: { missing_count: 10, rows_blocked: 602, max_priority: 145 } }, oldVariantWorker, 10000);
assert.equal(unchangedDemand.state.last_demand_progress_unix, 1000, "unchanged demand must preserve the last progress timestamp");
assert.equal(unchangedDemand.stale, true, "an old worker without demand progress must stay visible as stale");
const freshVariantWorker = variantSupervisionSandbox.variantAutostageSupervision({ reasons: ["missing builds"], snapshot: { missing_count: 10, rows_blocked: 602, max_priority: 145 } }, [{ elapsed_sec: 10 }], 10000);
assert.equal(freshVariantWorker.state.last_demand_progress_unix, 1000, "launching a worker is not demand progress");
assert.equal(freshVariantWorker.stale, false, "a newly launched worker must get a bounded progress window after prior idle time");
assert.match(source, /SELF-AUDIT STALE-PROGRESS CONTRACT/, "overseer prompt must forbid NO-CHANGE for stale self-audit lifecycle rows");
assert.match(source, /staleSelfAuditNoChangeRejection\(result, staleSelfAuditIssues\)/, "overseer must reject model NO-CHANGE while self-audit warnings are stale");
const advisoryBacklogWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithReadyHunt), true, "ready hunt rows must be detected");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithReadyHunt), "", "advisory backlog must not interrupt ready hunting");
assert.ok(fairnessSandbox.capabilityBacklogDeferredReason(advisoryBacklogWithReadyHunt).includes("hunting active"), "deferred advisory backlog must be logged");
assert.equal(fairnessSandbox.autoWorkModelSignal("inventory refresh refreshed data/reachable_parsers.tsv", advisoryBacklogWithReadyHunt), "", "advisory auto-work must not interrupt ready hunting");
assert.ok(fairnessSandbox.autoWorkDeferredReason("inventory refresh refreshed data/reachable_parsers.tsv", advisoryBacklogWithReadyHunt).includes("hunting active"), "deferred auto-work must be logged");
assert.equal(fairnessSandbox.autoWorkModelSignal("package status triage [{\"package\":\"bad\"}]", advisoryBacklogWithReadyHunt), "", "completed package status triage must not interrupt ready hunting");
const advisoryBacklogWithOnlyCVEMissReviewRows = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [{
    kind: "cve-miss-review",
    status: "required",
    lead_key: "apple-cve-cve-2026-43757-macos-26-6-kernel",
    next_command: "./bin/appleworm-mem apple-cves miss-reviews -status required -n 20 && ./bin/appleworm-mem apple-cves mark-miss-review -lead apple-cve-cve-2026-43757-macos-26-6-kernel -status complete -root-cause <typed-root-cause> -appleworm-change <typed-change> -evidence <source-commit-skill-intel-requeue-or-no-change-note>",
    required_artifact: "source/skill/rulebook/intel patch, coverage requeue, lab-resource escalation, or explicit no-change justification",
  }],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithOnlyCVEMissReviewRows), true, "M2 Apple CVE miss-review rows with a concrete command must count as executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithOnlyCVEMissReviewRows), "", "advisory backlog must not interrupt runnable Apple CVE miss-review work");
const advisoryBacklogWithRunnableVariantNeedsDiff = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [{
    kind: "variant-needs-diff",
    status: "needs-diff",
    status_substatus: "queued-diff",
    lead_key: "apple-cve-cve-2026-84561-macos-27-kernel",
    next_command: "./bin/appleworm-mem diff -json -old ... -new ...",
    required_artifact: "exact N-1/N semantic diff",
  }],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithRunnableVariantNeedsDiff), true, "queued-diff variant-needs-diff rows must count as executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithRunnableVariantNeedsDiff), "", "advisory backlog must not interrupt runnable variant-needs-diff work");
const advisoryBacklogWithOnlyTerminalHuntRows = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [
    { kind: "chain-upgrade", status: "sent", next: "already submitted" },
    { kind: "chain-lane-cluster", status: "duplicate-submitted", next: "canonical package owns it" },
    { kind: "high-reward-lead", status: "submit-ready", next: "pending human portal upload" },
  ],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithOnlyTerminalHuntRows), false, "terminal package-like hunt rows must not be treated as executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithOnlyTerminalHuntRows), "capability-backlog:no-hunt-ready", "terminal-only hunt rows must not defer capability/self-improvement work");
assert.equal(fairnessSandbox.autoWorkDeferredReason("inventory refresh refreshed data/reachable_parsers.tsv", advisoryBacklogWithOnlyTerminalHuntRows), "", "terminal-only hunt rows must not log advisory auto-work as deferred hunting");
const advisoryBacklogWithOnlyDeferredSubstatusRows = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [
    { kind: "high-reward-lead", status: "open", status_substatus: "precondition-missing", next: "wait for producer" },
    { kind: "variant-needs-diff", status: "needs-diff", status_substatus: "missing-version-cache", next: "stage missing version cache" },
    { kind: "chain-upgrade", status: "open", status_substatus: "duplicate-submitted", next: "canonical package owns it" },
    { kind: "high-reward-recovery", status: "active", status_substatus: "follow-up-evidence", next: "operator follow-up evidence" },
    { kind: "memunsafe-radar-refresh", status: "open", status_substatus: "quarantined", next: "quarantined package owns it" },
    { kind: "chain-synthesis", status: "active", status_substatus: "routed-lane-cluster", next: "cluster parent owns it" },
  ],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithOnlyDeferredSubstatusRows), false, "deferred status_substatus rows must not be treated as executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithOnlyDeferredSubstatusRows), "capability-backlog:no-hunt-ready", "deferred-substatus-only hunt rows must not suppress capability/self-improvement work");
const advisoryBacklogWithOnlyDeferredStatusRows = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [
    { kind: "high-reward-lead", status: "precondition-missing", next: "wait for producer" },
    { kind: "variant-needs-diff", status: "missing-version-cache", next: "stage missing version cache" },
  ],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithOnlyDeferredStatusRows), false, "exact deferred status rows must not be treated as executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithOnlyDeferredStatusRows), "capability-backlog:no-hunt-ready", "deferred-status-only hunt rows must not suppress capability/self-improvement work");
const advisoryBacklogWithOnlyOperatorReviewRows = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [
    { kind: "target-flag-upgrade", status: "submit-ready", owner: "operator", next: "pending human Target Flag provenance audit" },
    { kind: "high-reward-lead", status: "gated-review", owner: "operator", next: "pending human red-team review" },
    { kind: "impact-upgrade", status: "hold", owner: "external", next: "waiting on external decision" },
    { kind: "high-reward-lead", status: "open", status_substatus: "submit-ready", next: "pending portal upload" },
    { kind: "high-reward-lead", status: "open", status_substatus: "gated-review", owner: "external", next: "pending external review" },
  ],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithOnlyOperatorReviewRows), false, "operator/external review rows must not be treated as executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithOnlyOperatorReviewRows), "capability-backlog:no-hunt-ready", "operator-only hunt rows must not defer capability/self-improvement work");
const advisoryBacklogWithSubmitReadyTargetFlagSubstatus = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [{
    kind: "target-flag-upgrade",
    status: "open",
    status_substatus: "submit-ready",
    owner: "autonomous",
    blocker_class: "target-flag",
    next: "capture real Target Flag",
    required_artifact: "real Target Flag capture",
  }],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithSubmitReadyTargetFlagSubstatus), true, "submit-ready Target Flag upgrade substatus rows must remain executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithSubmitReadyTargetFlagSubstatus), "", "active submit-ready Target Flag upgrade substatus rows must defer advisory capability work");
const advisoryBacklogWithSubmitReadyTargetFlagUpgrade = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [{
    kind: "target-flag-upgrade",
    status: "submit-ready",
    owner: "autonomous",
    blocker_class: "target-flag",
    next: "capture real Target Flag",
    required_artifact: "real Target Flag capture",
  }],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithSubmitReadyTargetFlagUpgrade), true, "submit-ready Target Flag upgrade rows must remain executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithSubmitReadyTargetFlagUpgrade), "", "active submit-ready Target Flag upgrades must defer advisory capability work");
const advisoryBacklogWithSubmitReadyImpactUpgrade = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [{
    kind: "impact-upgrade",
    status: "submission-ready",
    next: "capture protected bytes",
    required_artifact: "protected bytes or protected-state mutation",
  }],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithSubmitReadyImpactUpgrade), true, "submit-ready impact upgrade rows must remain executable hunt work");
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithSubmitReadyImpactUpgrade), "", "active submit-ready impact upgrades must defer advisory capability work");
const advisoryBacklogWithReadyZeroClick = {
  capability_backlog: 1,
  capability_queue: [{ id: "queue-kind-eval-seed:queue-kind:zero-click-scout", priority: 96, why: "advisory measurement" }],
  yield_queue: [{ kind: "zero-click-scout", status: "contextual-scout", next: "materialize concrete candidates", required_artifact: "zero-click scout artifact" }],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithReadyZeroClick), true, "ready zero-click scout rows must be treated as concrete hunting work");
assert.equal(
  fairnessSandbox.autoWorkModelSignal("queue-kind eval capability-opportunity:zero-click-scout []", advisoryBacklogWithReadyZeroClick),
  "",
  "advisory queue-kind eval must not interrupt a ready zero-click scout lane",
);
const advisoryBacklogWithReadyMemunsafeRadar = {
  capability_backlog: 1,
  capability_queue: [{ id: "queue-kind-eval-seed:queue-kind:memunsafe-radar-refresh", priority: 96, why: "advisory measurement" }],
  yield_queue: [{
    kind: "memunsafe-radar-refresh",
    status: "open",
    next: "./bin/appleworm-mem memunsafe-radar scan -out data/intel/memunsafe_radar_latest.json -import-static -limit 80 -json",
    required_artifact: "fresh memunsafe radar JSON artifact plus imported static leads with boundary, trusted_field, and sink",
    oracle_contract: { kind: "deterministic-scan" },
  }],
};
assert.equal(fairnessSandbox.actionableHuntRowsAvailable(advisoryBacklogWithReadyMemunsafeRadar), true, "ready memunsafe radar refresh rows must be treated as concrete APPLEWORM work");
assert.equal(
  fairnessSandbox.autoWorkModelSignal("queue-kind eval capability-opportunity:memunsafe-radar-refresh []", advisoryBacklogWithReadyMemunsafeRadar),
  "",
  "advisory queue-kind eval must not interrupt a ready memunsafe radar refresh",
);
assert.equal(
  fairnessSandbox.autoWorkModelSignal(
    "package status triage [{\"package\":\"bad\"}]; queue-kind eval capability-opportunity:x []",
    advisoryBacklogWithReadyHunt,
  ),
  "",
  "combined advisory package triage and queue-kind eval must not interrupt ready hunting",
);
assert.ok(
  fairnessSandbox.autoWorkDeferredReason("package status triage [{\"package\":\"bad\"}]; queue-kind eval capability-opportunity:x []", advisoryBacklogWithReadyHunt).includes("hunting active"),
  "deferred package triage auto-work must be logged",
);
assert.equal(fairnessSandbox.autoWorkModelSignal("package zip-only [{\"package\":\"bad\"}]", advisoryBacklogWithReadyHunt), "auto-repair-ran", "package artifact repair must still trigger overseer work");
const highPriorityCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 215, why: "advisory reviewer coverage" }],
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(highPriorityCapabilityWithReadyHunt), "", "priority alone must not interrupt ready high-reward hunting");
const proseOnlyCapabilityTriggerWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{
    id: "model-polish",
    priority: 215,
    why: "do not treat this advisory as a recurring-feedback-error or deploy blocker",
    required_artifact: "notes mention artifact-to-impact-upgrade as a non-goal",
    reject_if: "prose-only capability wording wakes the overseer",
  }],
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.equal(
  fairnessSandbox.capabilityBacklogModelSignal(proseOnlyCapabilityTriggerWithReadyHunt),
  "",
  "capability backlog interrupts must key off structured capability identity, not why/required_artifact/reject_if prose",
);
const throttledResourceCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{
    id: "heavy-job-coexistence-profile",
    kind: "heavy-job-coexistence-profile",
    priority: 82,
    why: "heavy jobs active fuzzing=0 verify_vm=1",
  }],
  resource_posture: {
    mode: "vm-heavy",
    pause: false,
    worker_cap: 1,
    counts: { fuzzing: 0, verify_vm: 1, mlx: 0 },
    reasons: ["heavy=1"],
  },
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.equal(
  fairnessSandbox.capabilityBacklogModelSignal(throttledResourceCapabilityWithReadyHunt),
  "capability-backlog:heavy-job-coexistence-profile",
  "active resource throttling must interrupt once so overseer learns VM-heavy coexistence policy instead of leaving it advisory forever",
);
const recentlyServicedResourceCapabilityWithReadyHunt = {
  ...throttledResourceCapabilityWithReadyHunt,
  queue_service: {
    starvation_cycles: 6,
    by_target: {
      "capability-opportunity:heavy-job-coexistence-profile": {
        cycles_since: 0,
        latest: "CHANGE: capability-opportunity:heavy-job-coexistence-profile recorded VM-heavy lane policy.",
      },
    },
  },
};
assert.equal(
  fairnessSandbox.capabilityBacklogModelSignal(recentlyServicedResourceCapabilityWithReadyHunt),
  "",
  "recent resource capability service must cool down repeat VM-heavy model-pass interrupts",
);
const idleResourceCapabilityWithReadyHunt = {
  ...throttledResourceCapabilityWithReadyHunt,
  resource_posture: { mode: "frontier", pause: false, worker_cap: 3, counts: { fuzzing: 0, verify_vm: 0, mlx: 0 }, reasons: [] },
};
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(idleResourceCapabilityWithReadyHunt), "", "resource capability rows stay advisory when no active throttle is reducing workers");
const invalidCommandCapabilityWithReadyHunt = {
  alerts: [],
  capability_backlog: 0,
  yield_queue: [
    {
      kind: "capability-opportunity",
      priority: 215,
      lead_key: "capability-opportunity:harness-invalid-command-repair:quicklooksecuritypkcs12previewparser25f84",
      target: "capability-opportunity:harness-invalid-command-repair:quicklooksecuritypkcs12previewparser25f84",
      next: "./bin/appleworm-mem feedback action -lead capability-opportunity:harness-invalid-command-repair:quicklooksecuritypkcs12previewparser25f84 -action-type harness-build",
    },
    { kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" },
  ],
};
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(invalidCommandCapabilityWithReadyHunt), "", "invalid-command repair rows must defer while green pipeline high-reward hunting is executable");
assert.ok(fairnessSandbox.capabilityBacklogDeferredReason(invalidCommandCapabilityWithReadyHunt).includes("hunting active"), "deferred invalid-command repair must be logged");
const invalidCommandCapabilityWithAlert = { ...invalidCommandCapabilityWithReadyHunt, alerts: ["current pipeline invalid-command alert"] };
assert.match(fairnessSandbox.capabilityBacklogModelSignal(invalidCommandCapabilityWithAlert), /^capability-backlog:/, "invalid-command repair rows still interrupt when pipeline alerts are active");
const urgentCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{ id: "recurring-feedback-error:bad-ledger", priority: 40, why: "feedback-ledger unpaired observations" }],
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.match(fairnessSandbox.capabilityBacklogModelSignal(urgentCapabilityWithReadyHunt), /^capability-backlog:/, "interrupt-grade capability rows must still trigger overseer work");
const blockerUnlockCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{
    kind: "blocker-unlock",
    id: "blocker-unlock:method-rotation",
    lead: "blocker-unlock:method-rotation",
    priority: 277,
    status: "unlock-task",
    blocker_class: "method-rotation",
    required_artifact: "one artifact or typed terminal observation that clears/updates blocker_class=method-rotation for at least one related lead",
    next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:method-rotation",
  }],
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.match(fairnessSandbox.capabilityBacklogModelSignal(blockerUnlockCapabilityWithReadyHunt), /^capability-backlog:/, "blocker-unlock rows must be interrupt-grade capability work");
const localDisabledRuntimeBlockersWithReadyHunt = {
  local_disabled: true,
  capability_backlog: 2,
  capability_queue: [
    {
      kind: "blocker-unlock",
      id: "blocker-unlock:verification-lab",
      lead: "blocker-unlock:verification-lab",
      priority: 277,
      status: "unlock-task",
      blocker_class: "verification-lab",
      next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:verification-lab",
    },
    {
      kind: "blocker-unlock",
      id: "blocker-unlock:external-admission",
      lead: "blocker-unlock:external-admission",
      priority: 245,
      status: "unlock-task",
      blocker_class: "external-admission",
      next_command: "./bin/appleworm-mem feedback action -lead blocker-unlock:external-admission",
    },
  ],
  yield_queue: [
    { kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" },
    { kind: "zero-click-scout", status: "contextual-scout", next: "materialize concrete candidates", required_artifact: "zero-click scout artifact" },
  ],
};
assert.equal(
  fairnessSandbox.capabilityBacklogModelSignal(localDisabledRuntimeBlockersWithReadyHunt),
  "",
  "local-disabled runtime-host verification/admission blocker rows must not interrupt ready hunting",
);
assert.ok(
  fairnessSandbox.capabilityBacklogDeferredReason(localDisabledRuntimeBlockersWithReadyHunt).includes("hunting active"),
  "filtered local-disabled runtime blockers must be logged as deferred while hunting remains executable",
);
assert.match(
  fairnessSandbox.capabilityBacklogModelSignal({ ...localDisabledRuntimeBlockersWithReadyHunt, local_disabled: false }),
  /^capability-backlog:/,
  "runtime-host verification/admission blocker rows must still interrupt when APPLEWORM is enabled on the host",
);
assert.match(
  fairnessSandbox.capabilityBacklogModelSignal({
    ...localDisabledRuntimeBlockersWithReadyHunt,
    capability_queue: [{
      kind: "blocker-unlock",
      id: "blocker-unlock:method-rotation",
      lead: "blocker-unlock:method-rotation",
      priority: 225,
      status: "unlock-task",
      blocker_class: "method-rotation",
      next_command: "./scripts/method-rotate.py --lead x",
    }],
  }),
  /^capability-backlog:/,
  "local source/method blocker-unlock rows remain interrupt-grade under local-disabled mode",
);
const artifactToImpactCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{
    kind: "artifact-to-impact-upgrade",
    id: "artifact-to-impact-upgrade",
    priority: 79,
    why: "artifact exists but zero converted outcomes",
  }],
  conversion: { artifacts: 3, converted: 0, window: 24, positive_rate: 0.04 },
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.match(fairnessSandbox.capabilityBacklogModelSignal(artifactToImpactCapabilityWithReadyHunt), /^capability-backlog:/, "artifact-to-impact gaps must interrupt when artifacts exist but no conversion lands");
const unverifiedUsefulCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{
    kind: "unverified-usefulness-oracle",
    id: "unverified-usefulness-oracle",
    priority: 78,
    why: "useful model/task combos lack oracle backing",
  }],
  model_capability: { useful_unverified: 2, groups: [] },
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.match(fairnessSandbox.capabilityBacklogModelSignal(unverifiedUsefulCapabilityWithReadyHunt), /^capability-backlog:/, "unverified usefulness rows must interrupt when the missing oracle signal is large enough");
const usefulComboGapCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{
    kind: "useful-combo-oracle-gap",
    id: "useful-combo-oracle-gap",
    priority: 77,
    why: "useful combo lacks oracle backing",
  }],
  model_capability: { useful_unverified: 1, groups: [{ trust: "useful-unverified", combo: "mlx-fast+known-finding-backtest" }] },
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.match(fairnessSandbox.capabilityBacklogModelSignal(usefulComboGapCapabilityWithReadyHunt), /^capability-backlog:/, "useful-combo oracle gaps must interrupt when a useful-unverified group exists");
const topLogClassifierCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{
    kind: "top-log-signature-classifier",
    id: "top-log-signature-classifier",
    priority: 76,
    why: "top log signature appears repeatedly",
  }],
  log_telemetry: { counts: { errors: 12, stalls: 0 }, signatures: { "error-x": 4 } },
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.match(fairnessSandbox.capabilityBacklogModelSignal(topLogClassifierCapabilityWithReadyHunt), /^capability-backlog:/, "top-log signature classification must interrupt when the dominant signature repeats");
const feedbackFailureCapabilityWithReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{
    kind: "feedback-failure-class-remediation",
    id: "feedback-failure-class-remediation",
    priority: 76,
    why: "top feedback observation failure class repeats",
  }],
  history: { feedback_7d: { by_failure_class: { "transient-infra": 4 } } },
  yield_queue: [{ kind: "high-reward-lead", status: "active", next: "run SIP-on victim smoke" }],
};
assert.match(fairnessSandbox.capabilityBacklogModelSignal(feedbackFailureCapabilityWithReadyHunt), /^capability-backlog:/, "feedback failure class remediation must interrupt once a failure class repeats");
const advisoryBacklogWithoutReadyHunt = {
  capability_backlog: 1,
  capability_queue: [{ id: "model-polish", priority: 10, why: "advisory reviewer coverage" }],
  yield_queue: [{ kind: "high-reward-lead", status: "blocked", next: "wait for external state" }],
};
assert.equal(fairnessSandbox.capabilityBacklogModelSignal(advisoryBacklogWithoutReadyHunt), "capability-backlog:no-hunt-ready", "capability backlog should run when no concrete hunt row is executable");
assert.equal(fairnessSandbox.autoWorkModelSignal("queue-kind eval capability-opportunity:x []", advisoryBacklogWithoutReadyHunt), "auto-repair-ran", "advisory auto-work can trigger when no concrete hunt row is executable");
assert.match(source, /capability_queue rows remain/, "overseer prompt must forbid no-change while capability backlog rows remain unresolved");
assert.match(source, /Queue-row oracle contract/, "overseer prompt must forbid prose-only handling of typed row contracts");
assert.match(source, /oracle_contract\.required_artifact/, "overseer prompt must name required artifact contract fields");
assert.match(source, /\$\{capabilityBacklogInstruction\(\)\}/, "overseer prompt must include capability backlog policy in the live model prompt");
assert.match(source, /HARDWARE-GATE SYNTHESIS AUDIT/, "overseer prompt must require synthesis audit before parking hardware-gated rows");
assert.match(source, /disk-image plumbing first/, "overseer prompt must mention software synthesis for removable-volume blockers");
assert.match(source, /CoreBluetooth\/BLE replay/, "overseer prompt must mention Bluetooth synthesis routes");
assert.match(source, /last_\$\{rows\.length\}_completed_passes/, "overseer work memory must prioritize completed pass results");
assert.match(source, /latest_in_progress=/, "overseer work memory may include a short latest in-progress marker");
assert.match(source, /PASS-START: full snapshot captured; model pass in progress/, "overseer must record an in-progress memory row before the model pass");
assert.match(source, /appendOverseerWorkMemory\(pipelineMetrics, result\)/, "overseer must append pass results to work memory");
assert.match(source, /buildPrompt\(intel, stale, caps, dups, cli, audit, pipeline, pipelineSnapshot, overseerMemory, overseerGoalContext, resourcePreflight, passContext\)/, "audit health pipeline metrics, full snapshot, work memory, and resource preflight must pass through prompt construction");
assert.match(source, /Use the full snapshot flexibly/, "prompt must tell overseer to choose improvements across all APPLEWORM subsystems");
assert.match(source, /id: r\.id \|\| ""/, "overseer full snapshot must preserve capability opportunity ids");
assert.match(source, /CAPABILITY OUTPUT CONTRACT/, "overseer prompt must require exact capability-opportunity target ids in CHANGE/NO-CHANGE lines");
assert.match(source, /capability-opportunity:<id>/, "overseer prompt must spell out exact capability target token form");
assert.match(source, /Queue-kind eval contract/, "overseer prompt must spell out queue-kind eval requirements");
assert.match(source, /function queueKindEvalAutoMeasure\(metrics = \{\}\)/, "overseer must deterministically service queue-kind eval rows");
assert.match(source, /capabilityOpportunityKind/, "overseer queue-kind auto-measure must consume capability rows injected into yield_queue");
assert.match(source, /queueKindEvalAutoMeasure\(pipelineMetrics\)/, "overseer cycle must run queue-kind eval auto-measure before snapshot persistence");
assert.match(source, /queue-kind eval \$\{queueKindEvalMeasure\.results\.map/, "overseer work memory must record exact queue-kind eval capability ids");
assert.match(source, /node runner\/test-overseer-queue-kind-eval\.mjs/, "overseer self-change validation must run queue-kind eval behavior regression");
assert.match(source, /node runner\/leadgen-eval\.test\.mjs/, "overseer self-change validation must run leadgen eval model-task regression");
assert.match(source, /node runner\/exploit-pattern-eval\.test\.mjs/, "overseer self-change validation must run historical exploit-pattern regression");
assert.match(source, /node runner\/test-overseer-research-intel-admission\.mjs/, "overseer self-change validation must run research-intel admission regression");
assert.match(source, /node runner\/test-pipeline-metrics-capability-queue\.mjs/, "overseer self-change validation must cover capability queue alert routing");
assert.match(source, /node runner\/test-pipeline-metrics-appleworm-mem\.mjs/, "overseer self-change validation must cover appleworm-mem binary/source parity metrics");
assert.match(source, /node runner\/test-pipeline-metrics-local-disabled\.mjs/, "overseer self-change validation must cover local-disabled runtime alert suppression");
assertDeployDiscoversHarness("runner/test-overseer-queue-kind-eval.mjs", "M2 deploy gate must run queue-kind eval behavior regression");
assertDeployDiscoversHarness("runner/leadgen-eval.test.mjs", "M2 deploy gate must run leadgen eval model-task regression");
assertDeployDiscoversHarness("runner/exploit-pattern-eval.test.mjs", "M2 deploy gate must run historical exploit-pattern regression");
assertDeployDiscoversHarness("runner/test-overseer-research-intel-admission.mjs", "M2 deploy gate must run research-intel admission regression");
assertDeployDiscoversHarness("runner/test-pipeline-metrics-capability-queue.mjs", "M2 deploy gate must cover capability queue alert routing");
assertDeployDiscoversHarness("runner/test-pipeline-metrics-appleworm-mem.mjs", "M2 deploy gate must cover appleworm-mem binary/source parity metrics");
assertDeployDiscoversHarness("runner/test-pipeline-metrics-local-disabled.mjs", "M2 deploy gate must cover local-disabled runtime alert suppression");
assert.match(source, /function recordOverseerMemoryOnlySourceFix\(result, preHead\)/, "overseer must detect source-fix claims that ended as memory-only notes");
assert.match(source, /MEMORY-ONLY-SOURCE-FIX-BLOCKED/, "overseer must emit an implementation blocker when a source fix has no commit");
assert.match(source, /memory-source\|memory_source/, "memory-source implementation rows must interrupt advisory backlog");
assert.match(source, /node runner\/test-pipeline-metrics-memory-source\.mjs/, "overseer self-change validation must cover memory-only source proposals");
assertDeployDiscoversHarness("runner/test-pipeline-metrics-memory-source.mjs", "M2 deploy gate must cover memory-only source proposal regression");
assert.match(source, /capability-opportunity:\$\{r\.id\}/, "queue-kind eval auto-measurement must include service telemetry target tokens");
assert.match(source, /work\/overseer_<queue_kind>_queue_eval_<date>\.md/, "queue-kind evals must require a durable artifact");
assert.match(source, /task_class=\\"queue-kind:<kind>\\"/, "queue-kind evals must append typed model_task_outcomes rows");
assert.match(source, /combo=\\"deterministic-reviewer\+queue-contract-audit\\"/, "queue-kind evals must not masquerade as known-finding backtests");
assert.match(source, /model_capability has measured combo covering exact kind/, "queue-kind evals must verify the metric clears");
assert.match(source, /PIPELINE CONTRADICTION AUDIT/, "prompt must force green dashboard claims to reconcile against deterministic evidence");
assert.match(source, /kernelcache architecture validity/, "prompt must specifically cover variant kernelcache arch-validity");
assert.match(source, /DIRTY SELF-CHANGE FINALIZATION/, "prompt must forbid leaving allowed self-edits dirty while strict health is red");
assert.match(source, /NO-CHANGE is forbidden while those edits remain dirty/, "prompt must prevent dirty allowed self-edit no-change loops");
assert.match(source, /VERIFICATION-ONLY SOURCE-REQUEST CLOSURE/, "prompt must provide a structural no-code route for fully fixed multi-commit source requests");
assert.match(source, /git commit --allow-empty[\s\S]*Closes-source-request:/, "verified no-code closure must create a declared trailer commit instead of mutating unrelated source");
assert.match(source, /You may improve APPLEWORM source, skills, and docs/, "Codex fallback prompt must allow verified APPLEWORM self-improvement");
assert.match(source, /source\/control-plane edits must be verified and leave git clean via a commit/, "Codex fallback prompt must require clean committed source self-improvement");
assert.match(source, /Unattributed shared-checkout edits must be preserved/, "fallback prompts must preserve source without assuming ownership");
assert.doesNotMatch(source, /Dirty runtime source is reverted by the guard/, "Codex fallback prompt must not teach the model that verified source edits are generically reverted");
assert.match(source, /UNATTRIBUTED-PROTECTED-SOURCE-PRESERVED/, "blast-radius checks must preserve unattributed protected source");
assert.match(source, /function isDisposableRuntimeGeneratedPath\(p\)/, "overseer blast-radius guard must classify disposable generated runtime projections");
assert.match(source, /data\/learning\/coverage\.json/, "overseer blast-radius guard must know hunter learning projections are generated runtime state");
assert.match(source, /isDisposableRuntimeGeneratedPath\(p\)\) return;/, "overseer blast-radius guard must skip generated runtime projections instead of paging every cycle");
assert.match(source, /function isDurableResearchIntelPath\(p\)/, "overseer blast-radius guard must classify durable research-intel files separately from disposable runtime artifacts");
assert.match(source, /isDurableResearchIntelPath\(p\)\) return;/, "overseer blast-radius guard must preserve durable research-intel files instead of cleaning them");
assert.match(source, /\["research-intel", "verify"\]/, "durable research-intel changes must be validated before overseer auto-commit");
assert.match(source, /function isDurableVersionedDataPath\(p\)/, "overseer must classify tracked durable generated data as commit-worthy source/control state");
assert.match(source, /data\/skill_index\.json/, "overseer must commit generated skill index drift instead of alerting only");
assert.match(source, /tracked data\/intel\/\*\.json/, "overseer prompt must allow tracked intel data commits after validation");
assert.match(source, /function affectsResearchIntel\(files\)/, "tracked data/intel changes must get research-intel validation before auto-commit");
assert.match(deploy, /data\/intel\/apple_research_intel\\\.json\$/, "M2 deploy must not overwrite live generated research intel from a stale local checkout");
assert.match(deploy, /data\/intel\/apple_research_refresh_ledger\\\.json\$/, "M2 deploy must not overwrite live research refresh ledger from a stale local checkout");
assert.match(relay, /data\/skill_index\.json/, "M2 source relay must commit generated skill index drift");
assert.match(relay, /data\/intel\//, "M2 source relay must commit tracked generated intel files");
assert.match(relay, /\.\/bin\/appleworm-mem skill-index/, "M2 source relay must validate skill index before commit");
assert.match(relay, /\.\/bin\/appleworm-mem research-intel verify/, "M2 source relay must validate research intel before commit");
assert.match(source, /VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK/, "failed dirty allowed source edits must use explicit validation-failed rollback token");
assert.match(source, /function doctorNewFailLinesSince\(baseline\)/, "doctor rollback gate must compare against a baseline helper");
assert.match(source, /!baseKeys\.has\(doctorFailCheckKey\(line\)\)/, "pre-existing doctor FAIL must exclude only its own check (by name) from self-change rollback, not disable the gate");
assert.match(source, /function doctorRollbackBlockingNewFailLinesSince\(baseline, files = \[\]\)/, "doctor rollback gate must filter new FAILs through source-attribution helper");
assert.match(source, /function doctorFailRelevantToSelfChange\(line, files = \[\]\)/, "doctor rollback gate must decide whether a FAIL can be caused by changed files");
assert.match(source, /\^\s*\\\[FAIL\\\]\\s\+bare-metal SIP state\\b/, "bare-metal SIP doctor FAIL must be classified explicitly");
assert.match(source, /UNATTRIBUTED-SOURCE-PRESERVED/, "dirty shared source must remain preserved without proven ownership");
assert.match(source, /doctorRollbackBlockingNewFailLinesSince\(base, changed\)/, "committed self-change validation must ignore non-attributable external doctor FAILs");
assert.match(source, /doctorOutputCache = null;\s*return \{ doctorFails: doctorFailLines\(\), selfAuditOk: selfAuditStrictOk\(\) \};/, "doctor baseline must be sampled fresh, not from a stale cache");
assert.doesNotMatch(source, /`\$\{preHead\}\.\.HEAD`/, "blast-radius guard must not revert committed self-improvement");
assert.match(source, /function pathExistsAtRef\(ref, p\)/, "blast-radius guard must handle protected files added after preHead");
assert.match(source, /status\.startsWith\("\?\?"\).*consider\(p\s*,\s*true\)/, "blast-radius guard must include untracked protected files");
assert.match(source, /"clean", "-fd", "--", f/, "blast-radius guard must remove untracked protected files");
assert.match(source, /data\/learning\/suppress\.json/, "overseer may edit curated suppression ledger when it commits the verified change");
assert.match(source, /data\/submitted_surfaces\.json/, "overseer may edit curated submitted-surface ledger when it commits the verified change");
assert.match(source, /scripts\/campaign-hygiene\.py/, "overseer may edit exact managed campaign hygiene tooling");
assert.match(source, /p\.startsWith\("config\/"\)/, "overseer may edit managed config specs");
assert.match(source, /Managed-campaign files are editable verified committed/, "overseer prompt must describe managed campaign edit authority");
assert.match(source, /p\.startsWith\("cmd\/"\)/, "overseer may edit cmd/ when it commits verified appleworm-mem fixes");
assert.match(source, /p\.startsWith\("internal\/"\)/, "overseer may edit internal/ when it commits verified appleworm-mem fixes");
assert.match(source, /p\.startsWith\("runner\/"\)/, "overseer may edit runner/ when it commits verified source fixes");
assert.match(source, /p\.startsWith\("scripts\/"\)/, "overseer may edit scripts/ when it commits verified source fixes");
assert.match(source, /APPLEWORM SOURCE AUTHORITY/, "overseer prompt must explicitly tell fixer source authority changed");
assert.match(source, /runner\/, scripts\/, cmd\/, internal\//, "overseer prompt must allow broad APPLEWORM source fixes");
assert.match(source, /go test \.\/cmd\/appleworm-mem \.\/internal\/huntstrategy\/learning -count=1/, "cmd/internal fixes must require focused Go regression tests");
assert.match(source, /bash scripts\/test-control-plane-glue\.sh/, "source/control-plane fixes must run the cross-seam glue regression bundle");
const postChangeChecksStart = source.indexOf("function overseerPostChangeChecks(files, opts = {})");
const postChangeChecksEnd = source.indexOf("function rollbackCommittedSelfChange", postChangeChecksStart);
assert.ok(postChangeChecksStart >= 0 && postChangeChecksEnd > postChangeChecksStart, "overseer post-change check planner must be extractable");
const postChangeCheckContext = {
  SH_TIMEOUT_MS: 11111,
  MEM: "bin/appleworm-mem",
  scriptSyntaxCheck: () => null,
  needsApplewormMemRebuild: (files) => files.some((f) => f.startsWith("cmd/") || f.startsWith("internal/")),
  affectsSkillIndex: () => false,
  isDurableResearchIntelPath: () => false,
  affectsResearchIntel: () => false,
};
vm.runInNewContext(`${source.slice(postChangeChecksStart, postChangeChecksEnd)}
globalThis.overseerPostChangeChecks = overseerPostChangeChecks;`, postChangeCheckContext);
const postChangeCheckLabels = (files) => postChangeCheckContext.overseerPostChangeChecks(files).map((check) => check.label);
for (const file of [
  "cmd/appleworm-mem/yield_next.go",
  "internal/huntstrategy/learning/feedback.go",
  "runner/overseer.mjs",
  "scripts/test-control-plane-glue.sh",
]) {
  assert.ok(
    postChangeCheckLabels([file]).includes("bash scripts/test-control-plane-glue.sh"),
    `${file} source self-change checks must include glue`,
  );
}
assert.ok(
  !postChangeCheckLabels(["docs/architecture.md"]).includes("bash scripts/test-control-plane-glue.sh"),
  "docs-only source self-change checks should not run glue",
);
// Validation must never turn a stale local PACKAGE_STATUS into a curated submitted
// surface. The real launchd audit still auto-records; only overseer checks are dry.
const ledgerProbeDir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-overseer-ledger-probe-"));
try {
  const ledgerProbe = path.join(ledgerProbeDir, "submitted_surfaces.json");
  fs.writeFileSync(ledgerProbe, "curated\n");
  const calls = [];
  const probeExec = (cmd, args, opts) => {
    calls.push({ cmd, args, opts });
    if (opts.env?.APPLEWORM_SUBMITTED_SURFACE_AUTORECORD !== "0") fs.appendFileSync(ledgerProbe, "unexpected auto-record\n");
    return "";
  };
  const runCheckStart = source.indexOf("function runPostChangeCheck(");
  const runCheckEnd = source.indexOf("// Post-change checks share", runCheckStart);
  const strictStart = source.indexOf("function selfAuditStrictOk()");
  const strictEnd = source.indexOf("function overseerHealthBaseline()", strictStart);
  assert.ok(runCheckStart >= 0 && runCheckEnd > runCheckStart && strictStart >= 0 && strictEnd > strictStart);
  const probeContext = { execFileSync: probeExec, ROOT: root, SH_TIMEOUT_MS: 1000,
    process: { env: { PATH: process.env.PATH } }, clip: (s) => s };
  vm.runInNewContext(`${source.slice(runCheckStart, runCheckEnd)}\n${source.slice(strictStart, strictEnd)}\n` +
    "globalThis.runPostChangeCheck = runPostChangeCheck; globalThis.selfAuditStrictOk = selfAuditStrictOk;", probeContext);
  assert.equal(probeContext.runPostChangeCheck("test", "python3", ["scripts/test_self_audit.py"]).ok, true);
  assert.equal(probeContext.selfAuditStrictOk(), true);
  assert.equal(fs.readFileSync(ledgerProbe, "utf8"), "curated\n", "post-change checks must not mutate curated ledgers");
  assert.equal(calls.length, 2);
  assert.ok(calls.every((call) => call.opts.env.APPLEWORM_SUBMITTED_SURFACE_AUTORECORD === "0"));
} finally {
  fs.rmSync(ledgerProbeDir, { recursive: true, force: true });
}
assert.match(source, /go build -o bin\/appleworm-mem \.\/cmd\/appleworm-mem/, "cmd/internal fixes must rebuild appleworm-mem");
assert.match(source, /function needsApplewormMemRebuild\(files\)/, "overseer must classify appleworm-mem-affecting source edits");
assert.match(source, /skill-index/, "overseer must validate generated skill index drift after skill or appleworm-mem edits");
assert.match(source, /\.gocache-overseer\/appleworm-mem\.precommit-check/, "dirty source validation must build a scratch appleworm-mem binary");
assert.match(source, /function rebuildApplewormMemFromCleanCommit\(expectedHead\)/, "auto-committed cmd/internal fixes must rebuild live appleworm-mem after commit");
assert.match(source, /function reconcileApplewormMemBinaryParity\(\)/, "overseer must repair stale appleworm-mem binaries even when the source commit arrived outside the current model pass");
assert.match(source, /gitChangedPathsSince\(info\.rev\)/, "binary parity repair must inspect committed source delta instead of rebuilding for docs-only HEAD churn");
assert.match(source, /needsApplewormMemRebuild\(changed\)/, "binary parity repair must reuse the cmd/internal/go source classifier");
assert.match(source, /const applewormMemParityRepair = reconcileApplewormMemBinaryParity\(\);[\s\S]*const resourcePreflight = resourceThrottledPromptPreflight\(\);/, "binary parity must be reconciled before health and pipeline probes use appleworm-mem");
assert.ok(
  source.indexOf("const applewormMemParityRepair = reconcileApplewormMemBinaryParity();") < source.indexOf("const interruptedSourceRecovery = reconcileInterruptedOverseerSourceCandidates();"),
  "binary parity must be repaired before interrupted-source doctor baselines are captured",
);
assert.match(source, /git["], \["clone", "--shared", "--no-checkout"/, "committed appleworm-mem rebuild must use an isolated clean checkout so unrelated runtime ledger dirt cannot block deployment");
assert.match(source, /git["], \["checkout", "--detach"/, "isolated appleworm-mem rebuild must pin the requested committed revision");
assert.match(source, /const builtBinary = path\.join\(buildRoot, "appleworm-mem\.clean-new"\)/, "isolated rebuild output must stay outside the tracked worktree so it is stamped vcs.modified=false");
assert.match(source, /fs\.rmSync\(buildRoot, \{ recursive: true, force: true \}\)/, "isolated appleworm-mem rebuild must always remove its temporary checkout");
assert.doesNotMatch(source, /git tree dirty before clean rebuild/, "unrelated tracked runtime ledger dirt must not block a clean committed appleworm-mem rebuild");
assert.match(source, /\bvcs\.modified=true\b/, "clean rebuild verification must reject dirty-stamped appleworm-mem binaries");
assert.match(source, /enforceCommittedOverseerEdits\(preStatusPaths, overseerBaseline, preHead, result\)/, "auto-commit finalization must retain the pre-pass head and independent model result");
assert.match(source, /function declaredSourceRequestTrailers\(raw\)/, "auto-commit must extract only explicitly declared source-request closure trailers");
assert.match(source, /UNATTRIBUTED-SOURCE-PRESERVED/, "unknown source changes must not be auto-committed with inferred closure trailers");
const trailerFunctionSource = source.match(/function declaredSourceRequestTrailers\(raw\) \{[\s\S]*?\n\}/)?.[0];
assert.ok(trailerFunctionSource, "source-request trailer parser must be extractable for behavioral regression tests");
const declaredSourceRequestTrailers = Function(`${trailerFunctionSource}; return declaredSourceRequestTrailers;`)();
assert.equal(
  declaredSourceRequestTrailers("CHANGE: fixed\nCloses-source-request: one.md, two-file.md"),
  "Closes-source-request: one.md, two-file.md",
  "fallback commit must preserve the exact bounded closure trailer emitted by the source-request drain",
);
assert.equal(
  declaredSourceRequestTrailers("Closes-source-request: one.md\nCloses-source-request: one.md"),
  "Closes-source-request: one.md",
  "duplicate model trailers must not create duplicate commit trailers",
);
for (const malformed of [
  "prose Closes-source-request: one.md",
  "Closes-source-request: ../one.md",
  "Closes-source-request: one.md; touch pwned",
  "Closes-source-request: one.txt",
]) {
  assert.equal(declaredSourceRequestTrailers(malformed), "", `malformed closure trailer must be rejected: ${malformed}`);
}
assert.match(source, /do not overwrite live bin\/appleworm-mem from a dirty tree/, "overseer prompt must forbid dirty-tree live appleworm-mem rebuilds");
assert.match(source, /function validateCommittedOverseerSourceChange\(preHead, baseline\)/, "overseer must post-validate committed source self-changes");
assert.match(source, /function overseerHealthBaseline\(\)/, "overseer must baseline pre-existing health failures before delta-validation");
assert.match(source, /POST-CHANGE-ROLLBACK/, "overseer must rollback committed self-changes that fail validation");
assert.match(source, /POST-CHANGE-VALIDATED/, "overseer must record accepted committed source self-changes");
assert.match(source, /function enforceCommittedOverseerEdits\(preStatusPaths, baseline, preHead = "", modelResult = ""\)/, "overseer must account for uncommitted source without assuming ownership");
assert.match(source, /const preexisting = leftovers\.filter\(\(file\) => preStatusPaths\.has\(file\)\)/, "overseer must distinguish preexisting from newly observed unattributed edits");
assert.match(source, /function dirtyOverseerSourceCandidatePaths\(\)[\s\S]*isOverseerEditablePath\(row\.file\)/, "overseer must identify dirty editable source candidates before cleanup decisions");
assert.match(source, /function reconcileInterruptedOverseerSourceCandidates\(\)[\s\S]*INTERRUPTED-SOURCE-CANDIDATES[\s\S]*ownership unproven/, "overseer must preserve interrupted source without adopting unknown edits");
assert.match(source, /preserve shared-checkout bytes, staging, and HEAD/, "validation failures must not authorize destructive shared-tree rollback");
assert.doesNotMatch(source, /Other operator-only dirty files \(runner\/, scripts\/, cmd\/, internal\//, "prompt must not still say cmd/internal are operator-only");
assert.doesNotMatch(source, /operator-owned blast-radius guard/, "prompt must not still say runner/scripts are operator-owned");
assert.doesNotMatch(source, /Do NOT edit unrelated runner\/, scripts\/, cmd\/, internal\//, "prompt must not forbid cmd/internal loop fixes");
assert.match(source, /enforceOverseerBlastRadius\(gitHeadSha\(\)\); \/\/ clean protected runtime\/non-source leftovers from an interrupted prior pass/, "overseer cycle must clean protected leftovers before health probes");
assert.match(source, /const interruptedSourceRecovery = reconcileInterruptedOverseerSourceCandidates\(\); \/\/ preserve\/evaluate dirty editable source from an interrupted prior pass/, "overseer cycle must evaluate interrupted dirty source before ordinary health probes");
assert.match(source, /interruptedSourceRecovery \? `interrupted source recovery \$\{interruptedSourceRecovery\}`/, "overseer work memory must record interrupted source recovery decisions");

const modelStart = source.indexOf("const preHead = gitHeadSha();");
assert.ok(modelStart >= 0, "overseer cycle must capture preHead before the model pass");
const finallyStart = source.slice(modelStart).search(/\}\s*finally\s*\{\s*enforceOverseerBlastRadius\(preHead\)/);
assert.ok(finallyStart >= 0, "overseer model/fallback pass must enforce blast radius from a finally block");

// Structural NO-CHANGE gate for the source-request backlog (2026-10-22): the overseer returned NO-CHANGE
// every pass while 30+ actionable repo-anchored source requests sat undrained — the autonomous loop
// stalling at the model-decision level. NO-CHANGE must be structurally rejected (typed FAIL) while an
// actionable request is open, mirroring the stale-self-audit gate. Keyed on the typed actionable_open field.
assert.match(source, /function sourceRequestBacklogNoChangeRejection\(raw, metrics/, "overseer must define the source-request backlog NO-CHANGE gate");
assert.match(source, /sourceRequestBacklogNoChangeRejection[\s\S]*finalDeclaresNoChange\(raw\)[\s\S]*actionable_open/, "the gate must fire only on a NO-CHANGE pass with actionable_open > 0 (typed field, not prose)");
assert.match(source, /const srBacklogNote = sourceRequestBacklogNoChangeRejection\(result, pipelineMetrics\)/, "the gate must be applied in the model-pass finally block against live pipeline metrics");
assert.match(source, /fingerprint: "overseer:source-request-backlog-no-change"/, "a rejected NO-CHANGE-with-backlog must record a typed FAIL feedback issue");
assert.match(source, /no actionable \(repo-anchored\) source request is open[\s\S]*NO-CHANGE is structurally REJECTED/, "the prompt NO-CHANGE criteria must forbid NO-CHANGE while an actionable source request is open");

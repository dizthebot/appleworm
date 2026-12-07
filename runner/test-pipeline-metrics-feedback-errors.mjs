#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { capabilityOpportunities, compactPipelineSnapshot, recurringFeedbackRoutedByYieldQueue } from "./adaptive-control.mjs";
import { broadHistory, exactSipOnRuntimeRecoveryUnix, pipelineAlertFeedbackFingerprint, pipelineAlerts, recurringFeedbackErrors, renderPipelinePrompt } from "./pipeline-metrics.mjs";

const pipelineMetricsSource = fs.readFileSync(new URL("./pipeline-metrics.mjs", import.meta.url), "utf8");
assert.match(pipelineMetricsSource, /const feedbackIssuesClean = feedbackIssuesCurrentlyClean/, "pipeline metrics must compute active feedback issue state once");
assert.match(pipelineMetricsSource, /issues_clean: feedbackIssuesClean/, "pipeline feedback metrics must expose current issue cleanliness");
assert.match(pipelineMetricsSource, /feedback_issues_clean: feedbackIssuesClean/, "recurring feedback analysis must reuse the same current issue cleanliness signal");

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-errors-"));
fs.mkdirSync(path.join(root, "data", "learning"), { recursive: true });
const rows = [
  { unix: 100, kind: "observation", lead: "a", outcome: "invalid", failure_class: "transient-infra", oracle_result: "clone failed after 3 retries: utimes(/tmp/abc123) failed: Operation not permitted pid 42" },
  { unix: 101, kind: "observation", lead: "b", outcome: "invalid", failure_class: "transient-infra", oracle_result: "clone failed after 7 retries: utimes(/private/tmp/def456) failed: Operation not permitted pid 99" },
  { unix: 102, kind: "observation", lead: "c", outcome: "invalid", failure_class: "transient-infra", oracle_result: "clone failed after 11 retries: utimes(/var/tmp/feedface) failed: Operation not permitted pid 123" },
  { unix: 103, kind: "observation", lead: "d", outcome: "parsed", failure_class: "reachability-wall", oracle_result: "not infra" },
].map((r) => JSON.stringify(r)).join("\n") + "\n";
fs.writeFileSync(path.join(root, "data", "learning", "feedback.jsonl"), rows);

const recurring = recurringFeedbackErrors(root);
assert.equal(recurring.observations, 3);
assert.equal(recurring.signatures[0].count, 3);
assert.equal(recurring.signatures[0].lead_count, 3);
assert.equal(recurring.signatures[0].signature, "method-blocker:verify-vm-clone-utimes-eperm");

// Feedback observations may omit action_type/target because those fields live on
// the paired action row. The Python operator ranker merges that context before
// signing. The pipeline detector must do the same or unrelated producer
// preflights on one lead collapse into a false recurring-error capability row.
const pairedActionRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-paired-actions-"));
fs.mkdirSync(path.join(pairedActionRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(pairedActionRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 120, id: "attempt-a", kind: "action", lead: "apple-cve-tv", action_type: "verify", target: "TVCacheExtension:absolute-path" },
  { unix: 121, id: "attempt-a", kind: "observation", lead: "apple-cve-tv", outcome: "hold", failure_class: "transient-infra", failure_subtype: "producer-absent" },
  { unix: 122, id: "attempt-b", kind: "action", lead: "apple-cve-tv", action_type: "diff", target: "TVCacheExtension:build-pair" },
  { unix: 123, id: "attempt-b", kind: "observation", lead: "apple-cve-tv", outcome: "hold", failure_class: "transient-infra", failure_subtype: "producer-absent" },
  { unix: 124, id: "attempt-c", kind: "action", lead: "apple-cve-tv", action_type: "diff", target: "TVStorageExtension:build-pair" },
  { unix: 125, id: "attempt-c", kind: "observation", lead: "apple-cve-tv", outcome: "hold", failure_class: "transient-infra", failure_subtype: "producer-absent" },
  { unix: 126, id: "attempt-d", kind: "action", lead: "real-repeat", action_type: "verify", target: "same-producer" },
  { unix: 127, id: "attempt-d", kind: "observation", lead: "real-repeat", outcome: "hold", failure_class: "transient-infra", failure_subtype: "producer-absent" },
  { unix: 128, id: "attempt-e", kind: "action", lead: "real-repeat", action_type: "verify", target: "same-producer" },
  { unix: 129, id: "attempt-e", kind: "observation", lead: "real-repeat", outcome: "hold", failure_class: "transient-infra", failure_subtype: "producer-absent" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const pairedActionRecurring = recurringFeedbackErrors(pairedActionRoot);
assert.equal(
  pairedActionRecurring.signatures.some((s) => s.count === 3 && /lead=apple-cve-tv/.test(s.signature)),
  false,
  JSON.stringify(pairedActionRecurring.signatures),
);
assert.ok(
  pairedActionRecurring.signatures.some((s) => s.count === 2 && /lead=real-repeat/.test(s.signature) && /action=verify/.test(s.signature) && /target=same-producer/.test(s.signature)),
  JSON.stringify(pairedActionRecurring.signatures),
);

const fullWidthRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-full-width-recovery-"));
fs.mkdirSync(path.join(fullWidthRoot, "data", "learning"), { recursive: true });
const fullWidthSignature = "feedback-text:lead=verify-vm:macos-26.5.2-25f84-sipoff:failure=transient-infra:outcome=error:action=verify:target=printf-verify-vm-smoke-completed-n-sw_vers-csrutil-status:message=verify-vm status=error vm=appleworm-vm-n evidence=guest sw_vers mismatch: guest=unknown/unknown#8f159549";
fs.writeFileSync(path.join(fullWidthRoot, "data", "learning", "feedback.jsonl"), [
  {
    unix: 100,
    kind: "observation",
    lead: "verify-vm:macos-26.5.2-25f84-sipoff",
    action_type: "verify",
    target: "printf 'verify-vm smoke completed\\n'; sw_vers; csrutil status",
    outcome: "error",
    failure_class: "transient-infra",
    oracle_result: "verify-vm status=error vm=appleworm-vm-12452 evidence=guest sw_vers mismatch: guest=unknown/unknown expected=26.5.2/25F84",
  },
  {
    unix: 200,
    kind: "observation",
    lead: "capability-opportunity:recurring-feedback-error:verify-vm",
    outcome: "runnable",
    failure_class: "none",
    resolution_key: `recurring-feedback:${fullWidthSignature}`,
    resolved_by: "atomic guest environment proof regression",
  },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
assert.equal(recurringFeedbackErrors(fullWidthRoot).signatures.length, 0);

const tartPhraseRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-tart-clone-phrase-"));
fs.mkdirSync(path.join(tartPhraseRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(tartPhraseRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 105, kind: "observation", lead: "sip-on-run", outcome: "invalid", failure_class: "transient-infra", oracle_result: "SIP-on VM target not reached: Tart clone macos-26.5-25f71-sipon failed after 3 retries with utimes(2) Operation not permitted" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const tartPhrase = recurringFeedbackErrors(tartPhraseRoot);
assert.equal(tartPhrase.signatures[0].signature, "method-blocker:verify-vm-clone-utimes-eperm");

const companionRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-companion-hardware-"));
fs.mkdirSync(path.join(companionRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(companionRoot, "data", "learning", "feedback.jsonl"), [
{ unix: 110, kind: "observation", lead: "hardware-synthesis-companion-25f84", outcome: "rejected", failure_class: "transient-infra", oracle_result: "25F84: no USB iPhone/iPad; CoreDevice invalidated then timed out; idevice_id unable to retrieve list; managed control not reachable" },
{ unix: 111, kind: "observation", lead: "hardware-synthesis-companion-25f84", outcome: "parsed", failure_class: "transient-infra", oracle_result: "25F84: Facedancer/Cynthion only; idevice_id unavailable; AutoFill not running runs=N; RTI/CompanionLink ports rti-autofill port=N" },
{ unix: 112, kind: "observation", lead: "yield:iOS-kernel-IOGPU:gate0-conversion", outcome: "parsed", failure_class: "transient-infra", oracle_result: "runtime-host-N.local: no USB entries; idevice_id unable to retrieve list; ideviceinfo no device; CoreDeviceService invalidated" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const companion = recurringFeedbackErrors(companionRoot);
assert.equal(companion.signatures[0].signature, "hardware-blocker:companion-device-unavailable:lead=hardware-synthesis-companion-25f84");
assert.equal(companion.signatures[0].count, 2);
assert.equal(companion.signatures[1].signature, "hardware-blocker:companion-device-unavailable:lead=yield:ios-kernel-iogpu:gate0-conversion");

// Regression: a static cross-version diff whose prose mentions CoreDevice/iPhone
// but carries a structured non-companion failure_subtype (consumer-absent /
// device-absent) must NOT be misclassified as a companion-hardware blocker.
// Only genuine companion-absent (or untyped/legacy) rows may. Guards CLAUDE.md
// "Structured signals, not substring matching".
const subtypeGateRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-subtype-gate-"));
fs.mkdirSync(path.join(subtypeGateRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(subtypeGateRoot, "data", "learning", "feedback.jsonl"), [
{ unix: 120, kind: "observation", lead: "ipsw-cross-version-diff:ipswxd-deadbeef", outcome: "rejected", failure_class: "reachability-wall", failure_subtype: "consumer-absent", oracle_result: "No available iOS/iPadOS consumer: zero simulators, no attached device, all mobile CoreDevice peers unavailable, Tart macOS-only; trigger not sent" },
{ unix: 121, kind: "observation", lead: "ipsw-cross-version-diff:ipswxd-deadbeef", outcome: "rejected", failure_class: "transient-infra", failure_subtype: "device-absent", oracle_result: "simctl devices empty; CoreDevice Code=1002 with iPhone/iPad unavailable; Tart macOS-only; trigger not sent" },
{ unix: 122, kind: "observation", lead: "hardware-synthesis-companion-25f84", outcome: "rejected", failure_class: "transient-infra", failure_subtype: "companion-absent", oracle_result: "25F84: no USB iPhone/iPad; CoreDevice invalidated then timed out; idevice_id unable to retrieve list" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const subtypeGate = recurringFeedbackErrors(subtypeGateRoot);
assert.ok(
  !subtypeGate.signatures.some((s) => /companion-device-unavailable:lead=ipsw-cross-version-diff/.test(s.signature)),
  "non-companion subtype (consumer/device-absent) must not classify as companion-device-unavailable",
);
assert.ok(
  subtypeGate.signatures.some((s) => s.signature === "hardware-blocker:companion-device-unavailable:lead=hardware-synthesis-companion-25f84"),
  "genuine companion-absent subtype must still classify as companion-device-unavailable",
);

const historyRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-history-"));
fs.mkdirSync(path.join(historyRoot, "data", "learning"), { recursive: true });
const fakeMem = path.join(historyRoot, "fake-appleworm-mem");
fs.writeFileSync(fakeMem, "#!/bin/sh\nexit 0\n");
fs.chmodSync(fakeMem, 0o755);
const unixNow = Math.floor(Date.now() / 1000);
fs.writeFileSync(path.join(historyRoot, "data", "learning", "feedback.jsonl"), [
  { unix: unixNow - 20, kind: "action", lead: "a1", action_type: "verify" },
  { unix: unixNow - 19, kind: "action", lead: "a2", action_type: "meta-evolve" },
  { unix: unixNow - 18, kind: "observation", lead: "o1", outcome: "invalid", failure_class: "transient-infra" },
  { unix: unixNow - 17, kind: "observation", lead: "o2", outcome: "invalid" },
  { unix: unixNow - 16, kind: "observation", lead: "appleworm-issue:package-lint-submission_package_lint:submissions_draft", outcome: "parsed", failure_class: "loop-health" },
  { unix: unixNow - 15, kind: "observation", lead: "appleworm-issue:doctor-live_hunter_singleton", outcome: "parsed", failure_class: "loop-health" },
  { unix: unixNow - 14, kind: "observation", lead: "plain-loop", outcome: "parsed", failure_class: "loop-health" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const history = broadHistory(historyRoot, fakeMem);
assert.equal(history.feedback_7d.actions_without_failure_class, 2);
assert.equal(history.feedback_7d.observations_missing_failure_class, 1);
assert.equal(history.feedback_7d.by_failure_class["transient-infra"], 1);
assert.equal(history.feedback_7d.by_failure_class.unknown, 1);
assert.equal(history.feedback_7d.by_failure_class["package-lint"], 1);
assert.equal(history.feedback_7d.by_failure_class["doctor-health"], 1);
assert.equal(history.feedback_7d.by_failure_class["loop-health"], 1);
const actionOnlyOpps = capabilityOpportunities({ history: { feedback_7d: { by_failure_class: {}, actions_without_failure_class: 99 } } });
assert.equal(actionOnlyOpps.some((o) => o.kind === "feedback-failure-class-remediation"), false);

const watchdogRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-watchdog-errors-"));
fs.mkdirSync(path.join(watchdogRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(watchdogRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 200, kind: "observation", lead: "w1", action_type: "verify", outcome: "invalid", failure_class: "transient-infra", oracle_result: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 45m without matching observation; original oracle=appleworm-mem verify-gate wrapping sandboxed app runtime log" },
  { unix: 201, kind: "observation", lead: "w2", action_type: "verify", outcome: "invalid", failure_class: "transient-infra", oracle_result: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 47m without matching observation; original oracle=appleworm-mem verify-gate wrapping sandboxed app runtime log" },
  { unix: 202, kind: "observation", lead: "w3", action_type: "verify", outcome: "invalid", failure_class: "transient-infra", oracle_result: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 90m without matching observation; original oracle=yield_ops regression make verify rows 5" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const watchdog = recurringFeedbackErrors(watchdogRoot);
assert.equal(watchdog.observations, 3);
assert.equal(watchdog.signatures.length, 2);
assert.ok(watchdog.signatures.some((s) => s.count === 2 && /^feedback-watchdog:action=verify:/.test(s.signature) && /oracle=appleworm-mem-verify-gate/.test(s.signature)), JSON.stringify(watchdog.signatures));
assert.ok(watchdog.signatures.some((s) => s.count === 1 && /^feedback-watchdog:action=verify:/.test(s.signature) && /oracle=yield_ops-regression/.test(s.signature)), JSON.stringify(watchdog.signatures));

const cleanWatchdogRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-watchdog-clean-"));
fs.mkdirSync(path.join(cleanWatchdogRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(cleanWatchdogRoot, "data", "learning", "feedback.jsonl"), [
 { unix: 250, kind: "observation", lead: "stale-watchdog", action_type: "meta-evolve", target: "cmd/appleworm-mem/resolver", outcome: "invalid", failure_class: "transient-infra", oracle_result: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 45m; original oracle=focused regression" },
 { unix: 251, kind: "observation", lead: "current-real-infra", action_type: "verify", target: "verify-vm", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-vm clone failed before guest execution: utimes(2) Operation not permitted" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const cleanWatchdog = recurringFeedbackErrors(cleanWatchdogRoot, { feedback_issues_clean: true });
assert.equal(cleanWatchdog.observations, 1);
assert.equal(cleanWatchdog.resolved_observations, 1);
assert.equal(cleanWatchdog.signatures.some((s) => /^feedback-watchdog:/.test(s.signature)), false);
assert.equal(cleanWatchdog.signatures[0].signature, "method-blocker:verify-vm-clone-utimes-eperm");
const dirtyWatchdog = recurringFeedbackErrors(cleanWatchdogRoot, { feedback_issues_clean: false });
assert.equal(dirtyWatchdog.signatures.some((s) => /^feedback-watchdog:/.test(s.signature)), true);

const structuredWatchdogRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-watchdog-structured-recovery-"));
fs.mkdirSync(path.join(structuredWatchdogRoot, "data", "learning"), { recursive: true });
const structuredWatchdogSignature = "feedback-watchdog:action=verify:target=verify-vm:oracle=guest-run-crash-triage";
fs.writeFileSync(path.join(structuredWatchdogRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 200, kind: "observation", lead: "old-watchdog", action_type: "verify", target: "verify-vm", outcome: "invalid", failure_class: "transient-infra", oracle_result: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 45m; original oracle=guest run crash triage" },
  { unix: 201, kind: "observation", lead: "structured-recovery", outcome: "runnable", failure_class: "none", resolution_key: `recurring-feedback:${structuredWatchdogSignature}`, resolved_by: "verify-vm structured deadline regression", oracle_result: "structured deadline test passed" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const structuredWatchdogRecovered = recurringFeedbackErrors(structuredWatchdogRoot, { feedback_issues_clean: false });
assert.equal(structuredWatchdogRecovered.signatures.length, 0, JSON.stringify(structuredWatchdogRecovered.signatures));
fs.appendFileSync(path.join(structuredWatchdogRoot, "data", "learning", "feedback.jsonl"),
  JSON.stringify({ unix: 202, kind: "observation", lead: "new-watchdog", action_type: "verify", target: "verify-vm", outcome: "invalid", failure_class: "transient-infra", oracle_result: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 45m; original oracle=guest run crash triage" }) + "\n");
const structuredWatchdogRecurred = recurringFeedbackErrors(structuredWatchdogRoot, { feedback_issues_clean: false });
assert.equal(structuredWatchdogRecurred.signatures.length, 1, JSON.stringify(structuredWatchdogRecurred.signatures));
assert.equal(structuredWatchdogRecurred.signatures[0].signature, structuredWatchdogSignature);

const cleanVerifyVmRunErrorRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-verifyvm-clean-"));
fs.mkdirSync(path.join(cleanVerifyVmRunErrorRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(cleanVerifyVmRunErrorRoot, "data", "learning", "feedback.jsonl"), [
 { unix: 260, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipoff", action_type: "verify", target: "throwaway Tart VM", outcome: "run_error", failure_class: "transient-infra", oracle_result: "verify-vm status=run_error vm=appleworm-vm-123 evidence=<nil>", artifact: "<nil>" },
 { unix: 261, kind: "observation", lead: "current-real-infra", action_type: "verify", target: "verify-gate", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate shell rc=255; wrapped stdout/stderr empty; result file absent before observable user-code launch" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const cleanVerifyVmRunError = recurringFeedbackErrors(cleanVerifyVmRunErrorRoot, { feedback_issues_clean: true });
assert.equal(cleanVerifyVmRunError.observations, 1);
assert.equal(cleanVerifyVmRunError.resolved_observations, 1);
assert.equal(cleanVerifyVmRunError.signatures.some((s) => /verify-vm:macos-26\.5\.2-25f84-sipoff/.test(s.signature)), false);
assert.equal(cleanVerifyVmRunError.signatures[0].signature, "method-blocker:verify-gate-empty-output-before-target:lead=current-real-infra");
const dirtyVerifyVmRunError = recurringFeedbackErrors(cleanVerifyVmRunErrorRoot, { feedback_issues_clean: false });
assert.equal(dirtyVerifyVmRunError.signatures.some((s) => /verify-vm:macos-26\.5\.2-25f84-sipoff/.test(s.signature)), true);

const semanticRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-semantic-errors-"));
fs.mkdirSync(path.join(semanticRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(semanticRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 300, kind: "observation", lead: "s1", outcome: "invalid", failure_class: "transient-infra", oracle_result: "feedback parser failed on arm64e pccvre2 path=/tmp/abc123 pid 42" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const semantic = recurringFeedbackErrors(semanticRoot);
assert.match(semantic.signatures[0].signature, /feedback parser failed/);
assert.match(semantic.signatures[0].signature, /arm64e pccvre2/);
assert.doesNotMatch(semantic.signatures[0].signature, /H parser|armNe|pccvreN/);

const opaqueRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-opaque-errors-"));
fs.mkdirSync(path.join(opaqueRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(opaqueRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 320, kind: "observation", lead: "opaque-a", outcome: "invalid", failure_class: "transient-infra", oracle_result: "opaque infra wall with identical prose" },
  { unix: 321, kind: "observation", lead: "opaque-b", outcome: "invalid", failure_class: "transient-infra", oracle_result: "opaque infra wall with identical prose" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const opaque = recurringFeedbackErrors(opaqueRoot);
assert.equal(opaque.signatures.length, 2);
assert.ok(opaque.signatures.some((s) => /feedback-text:lead=opaque-a:/.test(s.signature)), JSON.stringify(opaque.signatures));
assert.ok(opaque.signatures.some((s) => /feedback-text:lead=opaque-b:/.test(s.signature)), JSON.stringify(opaque.signatures));

const qlRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-qlmanage-errors-"));
fs.mkdirSync(path.join(qlRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(qlRoot, "data", "learning", "feedback.jsonl"), [
 { unix: 350, kind: "observation", lead: "q1", outcome: "invalid", failure_class: "transient-infra", oracle_result: "qlmanage -t returned 255: sandbox initialization failed invalid data type of path filter" },
 { unix: 351, kind: "observation", lead: "q2", outcome: "invalid", failure_class: "transient-infra", oracle_result: "QuickLook control and payload both failed before rendering: qlmanage stderr sandbox initialization failed invalid data type path filter; no thumbnails" },
 { unix: 352, kind: "observation", lead: "q3", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate stock QLThumbnailGenerator failed before file ingest: sandbox initialization failed: invalid data type of path filter; expected pattern, got boolean" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const ql = recurringFeedbackErrors(qlRoot);
assert.equal(ql.signatures[0].signature, "method-blocker:quicklook-qlmanage-sandbox-init-path-filter");

const qlRecoveryRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-qlmanage-recovery-"));
fs.mkdirSync(path.join(qlRecoveryRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(qlRecoveryRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 350, kind: "observation", lead: "q1", outcome: "invalid", failure_class: "transient-infra", oracle_result: "qlmanage -t returned 255: sandbox initialization failed invalid data type of path filter" },
  { unix: 400, kind: "observation", lead: "overseer-ql-recovery", outcome: "runnable", failure_class: "none", oracle_result: "RECOVERED method-blocker:quicklook-qlmanage-sandbox-init-path-filter: direct and verify-gate controls emitted thumbnails" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const qlRecoveredWithProseColon = recurringFeedbackErrors(qlRecoveryRoot);
assert.equal(qlRecoveredWithProseColon.signatures.length, 0, JSON.stringify(qlRecoveredWithProseColon.signatures));
assert.equal(ql.signatures[0].count, 3);
assert.equal(ql.signatures[0].lead_count, 3);

const qlManagedRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-qlmanage-managed-host-blocked-"));
fs.mkdirSync(path.join(qlManagedRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(qlManagedRoot, "data", "learning", "feedback.jsonl"), [
 { unix: 353, kind: "observation", lead: "q-managed", outcome: "invalid", failure_class: "transient-infra", oracle_result: "APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED: use verify-vm -sip-on or signed GUI lane" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const qlManaged = recurringFeedbackErrors(qlManagedRoot);
assert.equal(qlManaged.signatures[0].signature, "method-blocker:quicklook-managed-host-victim-launch-blocked");
assert.equal(qlManaged.signatures[0].count, 1);

const methodRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-method-errors-"));
fs.mkdirSync(path.join(methodRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(methodRoot, "data", "learning", "feedback.jsonl"), [
 { unix: 360, kind: "observation", lead: "m1", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate sandbox initialization failed: invalid data type of path filter; expected pattern, got boolean (control and payload failed)" },
 { unix: 361, kind: "observation", lead: "m2", outcome: "invalid", failure_class: "transient-infra", oracle_result: "sandbox initialization failed invalid data type path filter while wrapping stock consumer" },
 { unix: 362, kind: "observation", lead: "m3", outcome: "invalid", failure_class: "invalid-command", oracle_result: "verify-gate failed: fork/exec work/cve-43676-webkit-runtime/run_safari_boundary.sh: no such file or directory; repository seed missing" },
 { unix: 363, kind: "observation", lead: "m4", outcome: "invalid", failure_class: "invalid-command", oracle_result: "verify-gate failed: fork/exec work/cve-43704-webkit-runtime/run_safari_boundary.sh: no such file or directory" },
 { unix: 364, kind: "observation", lead: "m5", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate rc=255; wrapped stdout/stderr empty; /tmp/icon-result.txt absent before observable app launch" },
 { unix: 365, kind: "observation", lead: "m5", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate shell rc=255; wrapped stdout/stderr empty; result file absent before observable user-code launch" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const method = recurringFeedbackErrors(methodRoot);
assert.ok(method.signatures.some((s) => s.signature === "method-blocker:verify-gate-sandbox-init-path-filter" && s.count === 2), JSON.stringify(method.signatures));
assert.ok(method.signatures.some((s) => /^method-blocker:verify-gate-missing-work-artifact:lead=m3:artifact=work\/cve-43676-webkit-runtime\/run_safari_boundary.sh$/.test(s.signature) && s.count === 1), JSON.stringify(method.signatures));
assert.ok(method.signatures.some((s) => /^method-blocker:verify-gate-missing-work-artifact:lead=m4:artifact=work\/cve-43704-webkit-runtime\/run_safari_boundary.sh$/.test(s.signature) && s.count === 1), JSON.stringify(method.signatures));
assert.ok(method.signatures.some((s) => s.signature === "method-blocker:verify-gate-empty-output-before-target:lead=m5" && s.count === 2), JSON.stringify(method.signatures));

const shellHarnessRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-shell-harness-errors-"));
fs.mkdirSync(path.join(shellHarnessRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(shellHarnessRoot, "data", "learning", "feedback.jsonl"), [
 { unix: 370, kind: "observation", lead: "hardware-synthesis-companion", outcome: "invalid", failure_class: "invalid-command", oracle_result: "25F84 peer checks ran; zsh print separator parsed option and awk $2 expanded under set -u" },
 { unix: 371, kind: "observation", lead: "hardware-synthesis-companion", outcome: "invalid", failure_class: "invalid-command", oracle_result: "zsh expanded awk $2 under set -u; audit aborted before process/log gates" },
 { unix: 372, kind: "observation", lead: "useractivityd-nsuseractivity-handoff-typeconf", outcome: "invalid", failure_class: "invalid-command", oracle_result: "Bluetooth controller On; log query did not execute because zsh resolved log as builtin: too many arguments" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const shellHarness = recurringFeedbackErrors(shellHarnessRoot);
assert.ok(shellHarness.signatures.some((s) => s.signature === "method-blocker:shell-harness-quoting:awk-field-expanded-under-shell" && s.count === 2), JSON.stringify(shellHarness.signatures));
assert.ok(shellHarness.signatures.some((s) => s.signature === "method-blocker:shell-harness-observer-path:bare-log-builtin" && s.count === 1), JSON.stringify(shellHarness.signatures));

const recoveredRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-recovered-errors-"));
fs.mkdirSync(path.join(recoveredRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(recoveredRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 400, kind: "observation", lead: "verify-vm:macos-26.5-25f71-sipon", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-vm status=error vm=appleworm-vm-1 evidence=clone failed after 3 retries: utimes(/tmp/a) failed: Operation not permitted" },
  { unix: 401, kind: "observation", lead: "verify-vm:macos-26.5-25f71-sipon", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-vm status=error vm=appleworm-vm-2 evidence=clone failed after 3 retries: utimes(/tmp/b) failed: Operation not permitted" },
  { unix: 402, kind: "observation", lead: "verify-vm:macos-26.5-25f71-sipoff", outcome: "invalid", failure_class: "transient-infra", oracle_result: "still active failure" },
  { unix: 500, kind: "observation", lead: "verify-vm:macos-26.5-25f71-sipon", outcome: "completed_no_crash", failure_class: "none", oracle_result: "verify-vm status=completed_no_crash" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const recovered = recurringFeedbackErrors(recoveredRoot);
assert.equal(recovered.resolved_observations, 2);
assert.equal(recovered.observations, 1);
assert.match(recovered.signatures[0].signature, /feedback-text:lead=verify-vm:macos-26.5-25f71-sipoff:/);

const recoveredCloneRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-clone-recovered-by-smoke-"));
fs.mkdirSync(path.join(recoveredCloneRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(recoveredCloneRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 600, kind: "observation", lead: "lead-a", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-vm status=error evidence=clone failed after 6 retries: utimes(2) failed: Operation not permitted" },
  { unix: 601, kind: "observation", lead: "lead-b", outcome: "invalid", failure_class: "transient-infra", oracle_result: "Tart clone failed before guest execution: utimes(/tmp/b) failed: Operation not permitted" },
  { unix: 700, kind: "observation", lead: "verify-vm:macos-26.5-25f71-sipon", outcome: "completed_no_crash", failure_class: "none", oracle_result: "verify-vm status=completed_no_crash vm=appleworm-vm-test evidence=<nil> SIP enabled control base=macos-26.5-25f71-sipon csrutil=enabled" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const recoveredClone = recurringFeedbackErrors(recoveredCloneRoot);
assert.equal(recoveredClone.resolved_observations, 2);
assert.equal(recoveredClone.observations, 0);
assert.equal(recoveredClone.signatures.length, 0);
assert.match(recovered.signatures[0].signature, /message=still active failure/);

const signatureRecoveredRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-signature-recovered-"));
fs.mkdirSync(path.join(signatureRecoveredRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(signatureRecoveredRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 600, kind: "observation", lead: "lead-a", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-vm status=error evidence=clone failed after 3 retries: utimes(2) failed: Operation not permitted" },
  { unix: 601, kind: "observation", lead: "lead-b", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-vm clone failed before guest execution: utimes(2) Operation not permitted" },
  { unix: 700, kind: "observation", lead: "overseer-verifyvm-utimes-rootcause", outcome: "runnable", failure_class: "none", oracle_result: "GREEN after commit removes unlocked Tart clone cleanup; verify-vm utimes EPERM regression control passed" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const signatureRecovered = recurringFeedbackErrors(signatureRecoveredRoot);
assert.equal(signatureRecovered.resolved_observations, 2);
assert.equal(signatureRecovered.observations, 0);
assert.equal(signatureRecovered.signatures.length, 0);
fs.writeFileSync(path.join(signatureRecoveredRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 600, kind: "observation", lead: "lead-a", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-vm status=error evidence=clone failed after 3 retries: utimes(2) failed: Operation not permitted" },
  { unix: 700, kind: "observation", lead: "overseer-verifyvm-utimes-rootcause", outcome: "runnable", failure_class: "none", oracle_result: "method-blocker:verify-vm-clone-utimes-eperm fixed by Tart lifecycle serialization" },
  { unix: 800, kind: "observation", lead: "lead-c", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-vm status=error evidence=clone failed after 3 retries: utimes(2) failed: Operation not permitted" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const signatureRegression = recurringFeedbackErrors(signatureRecoveredRoot);
assert.equal(signatureRegression.resolved_observations, 1);
assert.equal(signatureRegression.observations, 1);
assert.equal(signatureRegression.signatures[0].signature, "method-blocker:verify-vm-clone-utimes-eperm");

const verifyVmNilEvidenceRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-verifyvm-nil-evidence-"));
fs.mkdirSync(path.join(verifyVmNilEvidenceRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(verifyVmNilEvidenceRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 1000, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipon", action_type: "verify", target: "/bin/zsh /tmp/a.sh", outcome: "run_error", failure_class: "transient-infra", oracle_result: "verify-vm status=run_error vm=appleworm-vm-1 evidence=<nil>", artifact: "<nil>" },
  { unix: 1001, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipon", action_type: "verify", target: "/bin/zsh /tmp/b.sh", outcome: "run_error", failure_class: "transient-infra", oracle_result: "verify-vm status=run_error vm=appleworm-vm-2 evidence=<nil>", artifact: "<nil>" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const verifyVmNilEvidence = recurringFeedbackErrors(verifyVmNilEvidenceRoot);
assert.match(verifyVmNilEvidence.signatures[0].signature, /^feedback-text:lead=verify-vm:macos-26\.5\.2-25f84-sipon:/);
assert.match(verifyVmNilEvidence.signatures[0].signature, /evidence=<nil>/i);
assert.equal(verifyVmNilEvidence.signatures[0].count, 2);
fs.writeFileSync(path.join(verifyVmNilEvidenceRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 1000, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipon", action_type: "verify", target: "/bin/zsh /tmp/a.sh", outcome: "run_error", failure_class: "transient-infra", oracle_result: "verify-vm status=run_error vm=appleworm-vm-1 evidence=<nil>", artifact: "<nil>" },
  { unix: 1001, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipon", action_type: "verify", target: "/bin/zsh /tmp/b.sh", outcome: "run_error", failure_class: "transient-infra", oracle_result: "verify-vm status=run_error vm=appleworm-vm-2 evidence=<nil>", artifact: "<nil>" },
  { unix: 1100, kind: "observation", lead: "overseer-self-improvement-live-health-runerror", outcome: "runnable", failure_class: "none", oracle_result: "RED reproduced evidence=<nil>; GREEN falls back to PRETARGET_BLOCKER guest output, preserves explicit evidence/IPS; verify-vm feedback evidence contract structurally repaired" },
  { unix: 1110, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipon", action_type: "verify", target: "/bin/zsh /tmp/c.sh", outcome: "run_error", failure_class: "transient-infra", oracle_result: "verify-vm status=run_error vm=appleworm-vm-3 evidence=GUI_PREFLIGHT_BEGIN ProductName: macOS" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const verifyVmNilRecovered = recurringFeedbackErrors(verifyVmNilEvidenceRoot);
assert.equal(verifyVmNilRecovered.resolved_observations, 2);
assert.equal(verifyVmNilRecovered.observations, 1);
assert.equal(verifyVmNilRecovered.signatures.some((s) => s.signature === "method-blocker:verify-vm-feedback-nil-evidence"), false);
assert.ok(verifyVmNilRecovered.signatures.some((s) => /evidence=gui_preflight_begin/i.test(s.signature)), JSON.stringify(verifyVmNilRecovered.signatures));

const launchServicesRecoveredRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-launchservices-recovered-"));
fs.mkdirSync(path.join(launchServicesRecoveredRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(launchServicesRecoveredRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 900, kind: "observation", lead: "backupd-messageid2000-symlink-protected-image-read-25f84", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate hit kLSNoExecutableErr before app main" },
  { unix: 901, kind: "observation", lead: "backupd-messageid2000-symlink-protected-image-read-25f84", outcome: "invalid", failure_class: "transient-infra", oracle_result: "LaunchServices returned kLSNoExecutableErr before app main again" },
  { unix: 950, kind: "observation", lead: "capability-opportunity:recurring-feedback-error:recurring-feedback-error:method-blocker:launchservices-no-executable-before-app-main:lead", outcome: "runnable", failure_class: "none", oracle_result: "current verify-gate launched new Notes instances and previously nonresident Chess on 25F84; historical -10827 did not reproduce" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const launchServicesRecovered = recurringFeedbackErrors(launchServicesRecoveredRoot);
assert.equal(launchServicesRecovered.resolved_observations, 2);
assert.equal(launchServicesRecovered.observations, 0);
assert.equal(launchServicesRecovered.signatures.length, 0);

fs.writeFileSync(path.join(launchServicesRecoveredRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 900, kind: "observation", lead: "backupd-messageid2000-symlink-protected-image-read-25f84", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate hit kLSNoExecutableErr before app main" },
  { unix: 950, kind: "observation", lead: "capability-opportunity:recurring-feedback-error:recurring-feedback-error:method-blocker:launchservices-no-executable-before-app-main:lead", outcome: "runnable", failure_class: "none", oracle_result: "current verify-gate launched new Notes instances and previously nonresident Chess on 25F84; historical -10827 did not reproduce" },
  { unix: 980, kind: "observation", lead: "backupd-messageid2000-symlink-protected-image-read-25f84", outcome: "invalid", failure_class: "transient-infra", oracle_result: "fresh kLSNoExecutableErr before app main regression" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const launchServicesRegression = recurringFeedbackErrors(launchServicesRecoveredRoot);
assert.equal(launchServicesRegression.resolved_observations, 1);
assert.equal(launchServicesRegression.observations, 1);
assert.equal(launchServicesRegression.signatures[0].signature, "method-blocker:launchservices-no-executable-before-app-main:lead=backupd-messageid2000-symlink-protected-image-read-25f84");

const exactTruncatedRecoveryRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-exact-truncated-recovery-"));
fs.mkdirSync(path.join(exactTruncatedRecoveryRoot, "data", "learning"), { recursive: true });
const exactTruncatedSignature = "feedback-text:lead=verify-vm:iogpu-uaf-25f71:failure=transient-infra:outcome=error:action=verify:target=p:message=verify-vm status=error vm=appleworm-vm-n evidence=iogpu-uaf-25f71 latest verify-vm smoke outcome=boot_timeout id=ver#b741990c";
const exactTruncatedError = {
  kind: "observation",
  lead: "verify-vm:iogpu-uaf-25f71",
  action_type: "verify",
  target: "/tmp/iogpu_uaf",
  input: "work/leads/research-intel-xnu-uaf-primitive-conversion/tmp/cycle8-iogpu-uaf-attach-detach-use.c",
  outcome: "error",
  failure_class: "transient-infra",
  oracle_result: "verify-vm status=error vm=appleworm-vm-15792 evidence=iogpu-uaf-25f71 latest verify-vm smoke outcome=boot_timeout id=verify-vm_iogpu-uaf-25f71-dk72hah28wqg evidence=verify-vm status=boot_timeout vm=appleworm-vm-69465 evidence=no IP address found, is your VM running?",
  memory_write: "verify-vm error",
};
const exactTruncatedRecovery = {
  unix: 200,
  kind: "observation",
  lead: "capability-opportunity:recurring-feedback-error:iogpu",
  outcome: "runnable",
  failure_class: "none",
  resolution_key: `recurring-feedback:${exactTruncatedSignature}`,
  resolved_by: "commit b2570ac7 plus focused regression",
};
fs.writeFileSync(path.join(exactTruncatedRecoveryRoot, "data", "learning", "feedback.jsonl"), [
  { ...exactTruncatedError, unix: 100 },
  exactTruncatedRecovery,
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const exactTruncatedRecovered = recurringFeedbackErrors(exactTruncatedRecoveryRoot);
assert.equal(exactTruncatedRecovered.observations, 0);
assert.equal(exactTruncatedRecovered.resolved_observations, 1);
fs.appendFileSync(path.join(exactTruncatedRecoveryRoot, "data", "learning", "feedback.jsonl"),
  JSON.stringify({ ...exactTruncatedError, unix: 300 }) + "\n");
const exactTruncatedRegression = recurringFeedbackErrors(exactTruncatedRecoveryRoot);
assert.equal(exactTruncatedRegression.observations, 1);
assert.equal(exactTruncatedRegression.resolved_observations, 1);
assert.equal(exactTruncatedRegression.signatures[0].signature, exactTruncatedSignature);

const sipOnLaneRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-sipon-lane-"));
fs.mkdirSync(path.join(sipOnLaneRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(sipOnLaneRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 900, kind: "observation", lead: "yield:combined-vicinity:quicklook:quicklook-thumbnail", outcome: "parsed", failure_class: "transient-infra", oracle_result: "25F84 SIP disabled; TART_ROOT_WRITABLE=0; macos-26.5-25f71-sipon exists but stopped; producer=0 delivery=0 victims=0 crashes=0 writes=0" },
  { unix: 901, kind: "observation", lead: "yield:combined-vicinity:quicklook:quicklook-thumbnail", outcome: "parsed", failure_class: "transient-infra", oracle_result: "25F84 verify-gate: SIP disabled; SIP-on base stopped; no runnable clean clone; zero target execution" },
  { unix: 950, kind: "observation", lead: "capability-opportunity:recurring-feedback-error:method-blocker:verify-gate-sip-disabled", outcome: "runnable", oracle_result: "six rows share one pre-target condition: 25F84 host SIP disabled; representative artifact records producer=0 delivery=0 victim=0; configured SIP-on 25F71 control separately completed_no_crash, so verifier works but no SIP-on GUI producer lane exists" },
  { unix: 960, kind: "observation", lead: "capability-opportunity:recurring-feedback-error:method-blocker:verify-gate-sip-disabled", outcome: "parsed", failure_class: "transient-infra", oracle_result: "cycles 48-53 repeat identical managed-lane pre-delivery state: host 25F84 SIP disabled, clean SIP-on GUI target not runnable, producer=0 delivery=0 victims=0; configured SIP-on 25F71 control completed_no_crash; no QuickLook target verdict" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const sipOnLane = recurringFeedbackErrors(sipOnLaneRoot);
assert.equal(sipOnLane.resolved_observations, 2);
assert.equal(sipOnLane.observations, 0);
assert.equal(sipOnLane.signatures.length, 0);

const liveSipOnLaneRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-live-sipon-lane-"));
fs.mkdirSync(path.join(liveSipOnLaneRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(liveSipOnLaneRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 970, kind: "observation", lead: "yield:combined-vicinity:quicklook:quicklook-thumbnail", outcome: "parsed", failure_class: "transient-infra", oracle_result: "25F84 verify-gate prerequisite: SIP disabled; TART_ROOT_WRITABLE_RC=1; both Tart bases stopped; blocked before sandbox app main and child divergence" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const liveSipOnLane = recurringFeedbackErrors(liveSipOnLaneRoot);
assert.equal(liveSipOnLane.signatures[0].signature, "lane-precondition:sip-on-gui-producer-unavailable:build=25f84");

const exactSipOnRecoveredRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-exact-sipon-recovered-"));
fs.mkdirSync(path.join(exactSipOnRecoveredRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(exactSipOnRecoveredRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 910, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipoff", outcome: "completed_no_crash", failure_class: "none", oracle_result: "verify-vm status=completed_no_crash base=macos-26.5.2-25f84-sipoff SIP disabled" },
  { unix: 920, kind: "observation", lead: "verify-vm:macos-26.5-25f71-sipon", outcome: "completed_no_crash", failure_class: "none", oracle_result: "verify-vm status=completed_no_crash base=macos-26.5-25f71-sipon SIP enabled csrutil=enabled" },
  { unix: 930, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipon", outcome: "run_error", failure_class: "transient-infra", oracle_result: "verify-vm status=run_error base=macos-26.5.2-25f84-sipon" },
  { unix: 940, kind: "observation", lead: "verify-vm:macos-26.5.2-25f84-sipon", outcome: "completed_no_crash", failure_class: "none", oracle_result: "verify-vm status=completed_no_crash base=macos-26.5.2-25f84-sipon SIP enabled control csrutil=enabled" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
assert.equal(exactSipOnRuntimeRecoveryUnix(exactSipOnRecoveredRoot, "macos-26.5.2-25f84-sipon", "25F84"), 940);
assert.equal(exactSipOnRuntimeRecoveryUnix(exactSipOnRecoveredRoot, "macos-26.5-25f71-sipon", "25F71"), 920);
fs.writeFileSync(path.join(exactSipOnRecoveredRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 900, kind: "observation", lead: "research-intel-thumbnail-zero-click-victim-artifact-template", outcome: "invalid", failure_class: "transient-infra", oracle_result: "Cycle 142 verify-gate exit78: SIP disabled and no retained JXL candidate on 25F84; zero deliveries/IPS/writes" },
  { unix: 901, kind: "observation", lead: "research-intel-thumbnail-zero-click-victim-artifact-template", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate exit 78 on macOS 26.5.2 25F84: System Integrity Protection status: disabled; delivery=0 IPS=0 writes=0" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const exactSipOnLab = {
  exact_sip_on_recovery_unix: 950,
  configured_bases: [{ role: "sip-on", present: true, protected: true, sip: "on", build: "25F84", reasons: [] }],
};
const exactSipOnRecovered = recurringFeedbackErrors(exactSipOnRecoveredRoot, { lab_health: exactSipOnLab });
assert.equal(exactSipOnRecovered.resolved_observations, 2);
assert.equal(exactSipOnRecovered.observations, 0);
assert.equal(exactSipOnRecovered.signatures.length, 0);
fs.writeFileSync(path.join(exactSipOnRecoveredRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 900, kind: "observation", lead: "research-intel-thumbnail-zero-click-victim-artifact-template", outcome: "invalid", failure_class: "transient-infra", oracle_result: "verify-gate exit78: SIP disabled and no retained JXL candidate on 25F84; zero deliveries/IPS/writes" },
  { unix: 960, kind: "observation", lead: "research-intel-thumbnail-zero-click-victim-artifact-template", outcome: "invalid", failure_class: "transient-infra", oracle_result: "fresh verify-gate exit78: SIP disabled and no retained JXL candidate on 25F84 after lab repair; zero deliveries/IPS/writes" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const exactSipOnRegression = recurringFeedbackErrors(exactSipOnRecoveredRoot, { lab_health: exactSipOnLab });
assert.equal(exactSipOnRegression.resolved_observations, 1);
assert.equal(exactSipOnRegression.observations, 1);
assert.equal(exactSipOnRegression.signatures[0].signature, "method-blocker:verify-gate-sip-disabled:lead=research-intel-thumbnail-zero-click-victim-artifact-template:build=25f84");

// Reclassifying an exact historical base as a protected CVE victim repairs the
// old host-exact admission failure, but does not prove runtime readiness. The
// metadata admission timestamp must retire only older admission errors while a
// later identical rejection remains visible as a regression.
const cveVictimAdmissionRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-cve-victim-admission-"));
fs.mkdirSync(path.join(cveVictimAdmissionRoot, "data", "learning"), { recursive: true });
const cveVictimAdmissionError = (unix) => ({
  unix,
  kind: "observation",
  lead: "verify-vm:macos-26.5.2-25f84-sipon",
  action_type: "verify",
  target: "printf 'verify-vm smoke completed\\n'; sw_vers; csrutil status",
  outcome: "error",
  failure_class: "transient-infra",
  oracle_result: "verify-vm status=error vm=appleworm-vm-123 evidence=macos-26.5.2-25f84-sipon metadata macOS=26.5.2 build=25F84 != host 26.6/25G72",
});
fs.writeFileSync(
  path.join(cveVictimAdmissionRoot, "data", "learning", "feedback.jsonl"),
  JSON.stringify(cveVictimAdmissionError(100)) + "\n",
);
const cveVictimLab = {
  config_mtime_unix: 200,
  configured_bases: [{
    name: "macos-26.5.2-25f84-sipon",
    meta_role: "cve-victim",
    present: true,
    protected: true,
    sip: "on",
    build: "25F84",
  }],
};
const cveVictimAdmissionRecovered = recurringFeedbackErrors(cveVictimAdmissionRoot, { lab_health: cveVictimLab });
assert.equal(cveVictimAdmissionRecovered.resolved_observations, 1);
assert.equal(cveVictimAdmissionRecovered.signatures.length, 0);
fs.appendFileSync(
  path.join(cveVictimAdmissionRoot, "data", "learning", "feedback.jsonl"),
  JSON.stringify(cveVictimAdmissionError(300)) + "\n",
);
const cveVictimAdmissionRegression = recurringFeedbackErrors(cveVictimAdmissionRoot, { lab_health: cveVictimLab });
assert.equal(cveVictimAdmissionRegression.resolved_observations, 1);
assert.equal(cveVictimAdmissionRegression.observations, 1);
assert.match(cveVictimAdmissionRegression.signatures[0].signature, /verify-vm:macos-26\.5\.2-25f84-sipon/);

// Synthetic smoke / CLI-exercise rows (lead=mylead/testlead/L, target=foo:bar, oracle tokens) must be
// dropped by the machine-facing producer exactly as scripts/top-recurring-errors.py drops them, so the
// overseer never reads a phantom `unknown-target` recurring error it cannot root-cause; a co-resident
// genuine transient-infra row must still surface (no over-filtering).
const smokeRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-smoke-rows-"));
fs.mkdirSync(path.join(smokeRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(smokeRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 1000, kind: "observation", lead: "mylead", action_type: "meta-evolve", outcome: "invalid", failure_class: "transient-infra", oracle: "t" },
  { unix: 1001, kind: "observation", lead: "L", action_type: "meta-evolve", outcome: "invalid", failure_class: "transient-infra" },
  { unix: 1002, kind: "observation", lead: "testlead", action_type: "meta-evolve", outcome: "invalid", failure_class: "transient-infra" },
  { unix: 1003, kind: "observation", lead: "realsurface", target: "foo:bar", action_type: "poc-attempt", outcome: "invalid", failure_class: "transient-infra" },
  { unix: 1004, kind: "observation", lead: "genuine-infra", outcome: "invalid", failure_class: "transient-infra", oracle_result: "provider quota exceeded; attempt not delivered" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const smoke = recurringFeedbackErrors(smokeRoot);
assert.equal(smoke.signatures.some((s) => /action=meta-evolve/.test(s.signature)), false, JSON.stringify(smoke.signatures));
assert.equal(smoke.signatures.some((s) => /target=foo:bar|target=foo-bar/.test(s.signature)), false, JSON.stringify(smoke.signatures));
assert.ok(smoke.signatures.some((s) => /lead=genuine-infra/.test(s.signature)), JSON.stringify(smoke.signatures));

assert.equal(
  pipelineAlertFeedbackFingerprint("capability gate sip-on-tart: 9 blocker(s); latest smoke stalled sample=Apache/httpd"),
  pipelineAlertFeedbackFingerprint("capability gate sip-on-tart: 7 blocker(s); latest smoke stalled sample=CUPS"),
);
assert.equal(
  pipelineAlertFeedbackFingerprint("recurring feedback error 23x/16 leads: feedback-watchdog:action=verify:target=unknown-target:oracle=appleworm-mem-verify-gate-wrapping-sandboxed-app-runtime-log"),
  pipelineAlertFeedbackFingerprint("recurring feedback error 24x/17 leads: feedback-watchdog:action=verify:target=unknown-target:oracle=appleworm-mem-verify-gate-wrapping-sandboxed-app-runtime-log"),
);
assert.notEqual(
  pipelineAlertFeedbackFingerprint("recurring feedback error 23x/16 leads: feedback-watchdog:action=verify:target=unknown-target:oracle=appleworm-mem-verify-gate-wrapping-sandboxed-app-runtime-log"),
  pipelineAlertFeedbackFingerprint("recurring feedback error 23x/16 leads: feedback-watchdog:action=verify:target=unknown-target:oracle=yield_ops-regression-make-verify-rows-5"),
);

const metrics = {
  alerts: [],
  variants: { rows: 0, statuses: {}, products: {}, macos_coverage: {}, evidence: {}, needs_diff_actionability: {}, top: [], needs_diff_leads: [], diffed_leads: [], running: [] },
  yield_queue: [],
  queue_metrics: { by_kind: {}, package_blocker_reasons: {}, expected_artifacts: [] },
  queue_consistency: {},
  queue_service: { cycles_observed: 0, by_kind: {} },
  capability_gates: { blocked: [] },
  submissions: { package_blockers: [], hardware_gated: [] },
  escalations: [],
  feedback: { recurring_errors: recurring },
  hunter: { cycles_window: 1, active: 1, window_min: 10 },
  hunter_time_health: {},
  mlx: {},
  model_capability: {},
  research_intel: { sources: 1 },
  history: {},
  pipeline_trend: { rows: 0, window_sec: 0, deltas: {} },
  token_usage: { total_tokens: 0, top_workflows: {} },
  log_telemetry: { counts: {} },
  capability_opportunities: [],
  conversion: { window: 0, positive_rate: 0 },
  recent_moved_items: { symptoms: [] },
};

assert.equal(pipelineAlerts(metrics).some((a) => a.includes("recurring feedback error")), false);
metrics.feedback.recurring_errors.signatures[0].count = 5;
metrics.feedback.recurring_errors.top_count = 5;
assert.ok(pipelineAlerts(metrics).some((a) => a.includes("recurring feedback error 5x/3 leads")));

// Yield wrappers may add the routing prefix more than once while the canonical
// queue row carries it once. Both identities name the same lead and must share
// the external-resource parking decision. A neighboring lead must not match.
const nestedYieldRecurrence = {
  signature: "feedback-text:lead=yield:yield:apple-cve-cve-2026-28969-macos-26-5-iokit:failure=transient-infra:outcome=hold:subtype=tart-vm",
  sample_leads: ["yield:yield:apple-cve-cve-2026-28969-macos-26-5-iokit"],
};
assert.ok(recurringFeedbackRoutedByYieldQueue(nestedYieldRecurrence, [{
  lead_key: "yield:apple-cve-cve-2026-28969-macos-26-5-iokit",
  status: "routed-no-progress",
  kind: "chain-upgrade",
}]));
assert.equal(recurringFeedbackRoutedByYieldQueue(nestedYieldRecurrence, [{
  lead_key: "yield:apple-cve-cve-2026-28970-macos-26-5-iokit",
  status: "routed-no-progress",
  kind: "chain-upgrade",
}]), null);
const companionRecurringMetrics = {
  ...metrics,
  feedback: {
    ...metrics.feedback,
    recurring_errors: {
      signatures: [{
        signature: "hardware-blocker:companion-device-unavailable:lead=hardware-synthesis-companion-25f84",
        count: 10,
        lead_count: 1,
      }],
      top_count: 10,
      top_signature: "hardware-blocker:companion-device-unavailable:lead=hardware-synthesis-companion-25f84",
    },
  },
  capability_opportunity_cooldowns: [{
    kind: "recurring-feedback-error",
    id: "recurring-feedback-error:companion-device-unavailable:hardware-synthesis-companion-25f84",
    suppressed_reason: "recent shared-lane blocker service 0/6 cycles ago",
    suppressed_cycles_since: 0,
    suppressed_latest: "NO-CHANGE: `capability-opportunity:recurring-feedback-error:companion-device-unavailable:hardware-synthesis-companion-25f84` remains externally blocked. no CoreDevice peer, no active session, no faithful substitute",
  }],
};
assert.equal(pipelineAlerts(companionRecurringMetrics).some((a) => a.includes("recurring feedback error")), false);
companionRecurringMetrics.capability_opportunity_cooldowns[0].suppressed_cycles_since = 7;
assert.ok(pipelineAlerts(companionRecurringMetrics).some((a) => a.includes("recurring feedback error 10x/1 leads")));

const resourceAbsenceAlertMetrics = {
  ...metrics,
  feedback: {
    ...metrics.feedback,
    recurring_errors: {
      signatures: [{
        signature: "feedback-text:lead=bluetooth-producer:failure=transient-infra:outcome=hold:action=static-audit:target=bluetooth-backend:subtype=producer-absent",
        count: 6,
        lead_count: 1,
      }],
      top_count: 6,
      top_signature: "feedback-text:lead=bluetooth-producer:failure=transient-infra:outcome=hold:action=static-audit:target=bluetooth-backend:subtype=producer-absent",
    },
  },
  capability_opportunity_cooldowns: [{
    kind: "recurring-feedback-error",
    id: "recurring-feedback-error:resource-absence:producer-absent:bluetooth-producer",
    suppressed_reason: "recent resource-absence blocker service 0/6 cycles ago",
    suppressed_cycles_since: 0,
    suppressed_latest: "NO-CHANGE: `capability-opportunity:recurring-feedback-error:resource-absence:producer-absent:bluetooth-producer` remains externally blocked. missing required standalone /usr/libexec/cups/backend/bluetooth sha256=045f; next_action=stage exact producer-materialize input",
  }],
};
assert.equal(pipelineAlerts(resourceAbsenceAlertMetrics).some((a) => a.includes("recurring feedback error")), false);
resourceAbsenceAlertMetrics.capability_opportunity_cooldowns[0].suppressed_latest = "NO-CHANGE: recurring feedback reviewed recently";
assert.ok(
  pipelineAlerts(resourceAbsenceAlertMetrics).some((a) => a.includes("recurring feedback error 6x/1 leads")),
  "vague NO-CHANGE service must not hide typed producer-absent recurrence",
);
resourceAbsenceAlertMetrics.capability_opportunity_cooldowns[0].suppressed_latest = "NO-CHANGE: `capability-opportunity:recurring-feedback-error:resource-absence:producer-absent:bluetooth-producer` remains externally blocked. missing required standalone /usr/libexec/cups/backend/bluetooth sha256=045f; next_action=stage exact producer-materialize input";
resourceAbsenceAlertMetrics.capability_opportunity_cooldowns[0].suppressed_cycles_since = 7;
assert.ok(pipelineAlerts(resourceAbsenceAlertMetrics).some((a) => a.includes("recurring feedback error 6x/1 leads")));

const cooledWorkspaceRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-cooled-workspace-"));
const cooledWorkspaceDir = path.join(cooledWorkspaceRoot, "work", "leads", "yield_necp-stats-arena-defunct");
fs.mkdirSync(cooledWorkspaceDir, { recursive: true });
const necpRecurringSignature = "feedback-text:lead=yield:necp-stats-arena-defunct:failure=transient-infra:outcome=hold:action=harness-build:target=necp-stats-arena-defunct:subtype=prerequisite-missing";
const cooledWorkspaceMetrics = () => ({
  ...metrics,
  runtime_root: cooledWorkspaceRoot,
  feedback: {
    ...metrics.feedback,
    recurring_errors: {
      signatures: [{
        signature: necpRecurringSignature,
        count: 5,
        lead_count: 1,
        sample_leads: ["yield:necp-stats-arena-defunct"],
      }],
      top_count: 5,
      top_signature: necpRecurringSignature,
    },
  },
});
fs.writeFileSync(path.join(cooledWorkspaceDir, "manifest.json"), JSON.stringify({
  lead_key: "yield:necp-stats-arena-defunct",
  status: "cooled-no-progress",
  consecutive_no_progress_holds: 15,
  attempt_count: 15,
  outcome_counts: { hold: 15 },
  cool_reason: "15 consecutive pre-target-blocked holds; re-opens on an attempt that reaches the target",
  next_mutation: "retry only after consumer evidence delta",
}, null, 2));
const cooledMetrics = cooledWorkspaceMetrics();
assert.equal(pipelineAlerts(cooledMetrics).some((a) => a.includes("recurring feedback error")), false);
const cooledOpps = capabilityOpportunities(cooledMetrics, { includeSuppressed: true });
assert.equal(cooledOpps.active.some((o) => o.kind === "recurring-feedback-error"), false);
assert.ok(cooledOpps.suppressed.some((o) => o.kind === "recurring-feedback-error" && /cooled-no-progress/.test(o.suppressed_reason || "")));
fs.writeFileSync(path.join(cooledWorkspaceDir, "manifest.json"), JSON.stringify({
  lead_key: "yield:necp-stats-arena-defunct",
  status: "open",
}, null, 2));
const reopenedMetrics = cooledWorkspaceMetrics();
assert.ok(pipelineAlerts(reopenedMetrics).some((a) => a.includes("recurring feedback error 5x/1 leads")));

const sipDisabledRoutedMetrics = {
  ...metrics,
  feedback: {
    ...metrics.feedback,
    recurring_errors: {
      signatures: [{
        signature: "method-blocker:verify-gate-sip-disabled:lead=bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conversio:build=25f84",
        count: 10,
        lead_count: 1,
      }],
      observations: 10,
      resolved_observations: 0,
      top_count: 10,
      top_signature: "method-blocker:verify-gate-sip-disabled",
    },
  },
  yield_queue: [{
    kind: "chain-bridge",
    status: "routed-no-progress",
    lead_key: "bridge-quicklook-hydrarenderingservice-fda-file-read-shared-boundary-conversion-quicklook-hydrarenderingservice-fda-file-read-shared-sandbox",
    why: "recent bridge-level no-progress; require fresh SIP-on external-state delta",
  }],
};
assert.equal(pipelineAlerts(sipDisabledRoutedMetrics).some((a) => a.includes("recurring feedback error")), false);
sipDisabledRoutedMetrics.yield_queue[0].status = "";
assert.ok(pipelineAlerts(sipDisabledRoutedMetrics).some((a) => a.includes("recurring feedback error 10x/1 leads")));

const tartVmRoutedMetrics = {
  ...metrics,
  feedback: {
    ...metrics.feedback,
    recurring_errors: {
      signatures: [{
        signature: "feedback-text:lead=quicklook-conversion:failure=transient-infra:outcome=hold:action=verify:target=security.qlgenerator:createpreview:subtype=tart-vm",
        count: 7,
        lead_count: 1,
      }],
      top_count: 7,
    },
  },
  lab_health: {
    host: { build: "26A5421a" },
    refresh_needed: true,
    refresh_blocked: true,
    refresh_blocker: {
      class: "host-exact-guest-agent-source-verify-failed",
      reason: "configured source is not host-exact",
    },
  },
};
assert.equal(
  pipelineAlerts(tartVmRoutedMetrics).some((a) => a.includes("recurring feedback error")),
  false,
  "typed tart-vm recurrence must route through the active durable Tart refresh blocker",
);
tartVmRoutedMetrics.lab_health.refresh_blocker.class = "tart-clone-contention";
assert.ok(
  pipelineAlerts(tartVmRoutedMetrics).some((a) => a.includes("recurring feedback error 7x/1 leads")),
  "a non-durable Tart failure must remain alertable",
);
tartVmRoutedMetrics.lab_health.refresh_blocker.class = "host-exact-guest-agent-source-verify-failed";
tartVmRoutedMetrics.feedback.recurring_errors.signatures[0].signature = "feedback-text:lead=quicklook-conversion:failure=invalid-command:outcome=invalid:action=verify:target=security.qlgenerator:createpreview";
assert.ok(
  pipelineAlerts(tartVmRoutedMetrics).some((a) => a.includes("recurring feedback error 7x/1 leads")),
  "a non-Tart recurrence must not be hidden by the Tart refresh blocker",
);

assert.equal(pipelineAlerts(metrics).some((a) => a.startsWith("exploration coverage-flat:")), false);
const coverageFlatMetrics = {
  ...metrics,
  yield_queue: [{
    kind: "exploration-recovery",
    lead_key: "self-audit:coverage-flat",
    priority: 78,
    why: "coverage cells flat at 5246 for 6 ticks; target reopened high-payout coverage cell",
    required_artifact: "one fresh current-build experiment reopened high-payout coverage cell",
  }],
};
const coverageFlatAlerts = pipelineAlerts(coverageFlatMetrics);
assert.equal(coverageFlatAlerts.some((a) => a.startsWith("exploration coverage-flat:")), false);
coverageFlatMetrics.yield_queue[0].priority = 185;
coverageFlatMetrics.yield_queue[0].status = "interrupt";
const coverageFlatInterruptAlerts = pipelineAlerts(coverageFlatMetrics);
assert.ok(coverageFlatInterruptAlerts.some((a) => a.includes("exploration coverage-flat: self-audit recovery queued priority=185")), coverageFlatInterruptAlerts.join("\n"));
assert.equal(pipelineAlertFeedbackFingerprint(coverageFlatInterruptAlerts.find((a) => a.startsWith("exploration coverage-flat:"))), "exploration:coverage-flat");

const opps = capabilityOpportunities(metrics);
assert.ok(opps.some((o) => o.kind === "recurring-feedback-error" && o.why.includes("5x across 3 lead")));
metrics.queue_service = {
  cycles_observed: 10,
  starvation_cycles: 6,
  by_target: {
    "capability-opportunity:recurring-feedback-error:recurring-feedback-error:method-blocker:verify-vm-clone-utimes-eperm": {
      cycles_since: 0,
      source: "overseer",
      latest: "NO-CHANGE: capability-opportunity:recurring-feedback-error did not reproduce on current runtime",
    },
  },
};
const cooldownOpps = capabilityOpportunities(metrics, { includeSuppressed: true });
assert.ok(cooldownOpps.active.some((o) => o.kind === "recurring-feedback-error"), "unresolved recurring feedback errors must stay visible despite recent service");
assert.equal(cooldownOpps.suppressed.some((o) => o.kind === "recurring-feedback-error"), false, "recent NO-CHANGE cannot hide an unresolved recurring feedback error");

const compact = compactPipelineSnapshot(metrics);
assert.equal(compact.feedback.recurring_errors.top_count, 5);
assert.equal(compact.feedback.recurring_errors.resolved_observations, 0);
assert.equal(compact.feedback.recurring_errors.top_signature, "method-blocker:verify-vm-clone-utimes-eperm");
assert.match(renderPipelinePrompt(metrics), /Feedback ledger: .*recurring_errors=3 resolved_errors=0 top=5x\/3 method-blocker:verify-vm-clone-utimes-eperm/s);

// Typed failure_subtype dedup, in parity with scripts/top-recurring-errors.py:
// reworded prose for the same typed blocker collapses into one signature, while
// distinct typed subtypes stay separate and untyped rows keep splitting on the
// normalized message.
const subtypeRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-typed-subtype-"));
fs.mkdirSync(path.join(subtypeRoot, "data", "learning"), { recursive: true });
const producerRow = (unix, oracle_result) => ({
  unix,
  kind: "observation",
  lead: "apple-cve-cve-2026-64731-macos-26-6-printing",
  action_type: "variant-diff",
  target: "cupsd",
  outcome: "error",
  failure_class: "transient-infra",
  failure_subtype: "producer-absent",
  oracle_result,
});
fs.writeFileSync(path.join(subtypeRoot, "data", "learning", "feedback.jsonl"), [
  producerRow(100, "25F84/25G72 arm64e caches hash-pinned; paired filesystem cupsd absent; TARGET_TRIGGER_SENT=0"),
  producerRow(101, "25F84/25G72 caches hash-pinned; paired standalone cupsd/Printing executables absent; requeued"),
  producerRow(102, "CORRECTED PROVENANCE: standalone cupsd pair absent from staged inventory; no binary named by advisory"),
  { ...producerRow(103, "staged consumer base absent"), failure_subtype: "consumer-absent" },
  { unix: 104, kind: "observation", lead: "legacy-lead", action_type: "verify", target: "t", outcome: "error", failure_class: "transient-infra", oracle_result: "guest sw_vers mismatch expected 25G72" },
  { unix: 105, kind: "observation", lead: "legacy-lead", action_type: "verify", target: "t", outcome: "error", failure_class: "transient-infra", oracle_result: "boot watchdog expired before login window" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const subtypeMetrics = recurringFeedbackErrors(subtypeRoot);
const topTyped = subtypeMetrics.signatures[0];
assert.equal(topTyped.count, 3, "reworded producer-absent rows must collapse into one typed signature");
assert.ok(topTyped.signature.endsWith(":subtype=producer-absent"), topTyped.signature);
assert.equal(/message=/.test(topTyped.signature), false, topTyped.signature);
assert.equal(
  subtypeMetrics.signatures.filter((s) => s.signature.endsWith(":subtype=consumer-absent")).length,
  1,
  "distinct typed subtypes must stay separate",
);
assert.equal(
  subtypeMetrics.signatures.filter((s) => s.signature.includes("lead=legacy-lead") && s.signature.includes(":message=")).length,
  2,
  "untyped rows must keep splitting on the normalized message",
);

const correctedObservationRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-corrected-observation-"));
fs.mkdirSync(path.join(correctedObservationRoot, "data", "learning"), { recursive: true });
const correctedBase = {
  kind: "observation",
  id: "attempt-1",
  lead: "corrected-provenance-lead",
  action_type: "static-audit",
  target: "historical carrier pair",
  outcome: "hold",
  failure_class: "transient-infra",
  failure_subtype: "producer-absent",
};
fs.writeFileSync(path.join(correctedObservationRoot, "data", "learning", "feedback.jsonl"), [
  { ...correctedBase, unix: 600, oracle_result: "historical pair absent; provisional hash" },
  { ...correctedBase, unix: 601, oracle_result: "CORRECTED PROVENANCE: historical pair absent; verified hash" },
  { ...correctedBase, id: "attempt-2", unix: 602, oracle_result: "separate retry still lacks historical pair" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const correctedObservationMetrics = recurringFeedbackErrors(correctedObservationRoot);
assert.equal(
  correctedObservationMetrics.signatures.find((s) => s.signature.includes("lead=corrected-provenance-lead"))?.count,
  2,
  "corrected provenance rows sharing an action id must count as one attempt; a distinct id remains a separate recurrence",
);

// A later parsed artifact under a different typed blocker proves that the lead
// advanced beyond its older infra failure. Artifactless progress and same-blocker
// evidence must not erase a still-live recurrence.
const transitionRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-blocker-transition-"));
fs.mkdirSync(path.join(transitionRoot, "data", "learning"), { recursive: true });
fs.mkdirSync(path.join(transitionRoot, "work"), { recursive: true });
fs.writeFileSync(path.join(transitionRoot, "work", "progress.txt"), "ORACLE_REACHED=1\n");
fs.writeFileSync(path.join(transitionRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 100, kind: "observation", lead: "advanced-lead", outcome: "invalid", failure_class: "transient-infra", failure_subtype: "tart-vm", oracle_result: "verify-vm run-slot contention" },
  { unix: 200, kind: "observation", lead: "advanced-lead", outcome: "parsed", failure_class: "transient-infra", failure_subtype: "device-absent", artifact: "work/progress.txt", oracle_result: "runtime parser reached; distinct device absent" },
  { unix: 100, kind: "observation", lead: "artifactless-lead", outcome: "invalid", failure_class: "transient-infra", failure_subtype: "tart-vm", oracle_result: "verify-vm run-slot contention" },
  { unix: 200, kind: "observation", lead: "artifactless-lead", outcome: "parsed", failure_class: "transient-infra", failure_subtype: "device-absent", artifact: "NONE", oracle_result: "placeholder progress" },
  { unix: 100, kind: "observation", lead: "same-blocker-lead", outcome: "invalid", failure_class: "transient-infra", failure_subtype: "tart-vm", oracle_result: "verify-vm run-slot contention" },
  { unix: 200, kind: "observation", lead: "same-blocker-lead", outcome: "parsed", failure_class: "transient-infra", failure_subtype: "tart-vm", artifact: "work/progress.txt", oracle_result: "still Tart contended" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const transitionMetrics = recurringFeedbackErrors(transitionRoot);
assert.equal(transitionMetrics.signatures.some((s) => s.signature.includes("lead=advanced-lead")), false, "a durable blocker transition must retire older same-lead infra");
assert.equal(transitionMetrics.signatures.some((s) => s.signature.includes("lead=artifactless-lead") && s.signature.endsWith(":subtype=tart-vm")), true, "artifactless progress must preserve the old recurrence");
assert.equal(transitionMetrics.signatures.some((s) => s.signature.includes("lead=same-blocker-lead") && s.signature.endsWith(":subtype=tart-vm")), true, "same-blocker evidence must preserve the recurrence");

// Blocker-unlock admission gates record terminal NO_CHANGE observations when the
// host build and admitted stock mediators are unchanged (TARGET_TRIGGER_SENT=0).
// These are expected playbook outputs, not recurring infra errors.
const blockerUnlockRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-feedback-blocker-unlock-build-frozen-"));
fs.mkdirSync(path.join(blockerUnlockRoot, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(blockerUnlockRoot, "data", "learning", "feedback.jsonl"), [
  { unix: 100, kind: "observation", lead: "blocker-unlock:build-bump-or-new-mediator", action_type: "meta-evolve", target: "yield blocker build-bump-or-new-mediator", outcome: "hold", failure_class: "transient-infra", failure_subtype: "producer-absent", oracle_result: "NO_CHANGE: host and typed SIP-on/off bases remain 25G72; no concrete different stock mediator admitted; TARGET_TRIGGER_SENT=0" },
  { unix: 101, kind: "observation", lead: "blocker-unlock:build-bump-or-new-mediator", action_type: "meta-evolve", target: "yield blocker build-bump-or-new-mediator", outcome: "hold", failure_class: "transient-infra", failure_subtype: "producer-absent", oracle_result: "NO_CHANGE: build frozen at 25G72 and no mediator artifact; TARGET_TRIGGER_SENT=0; retry-later" },
  { unix: 102, kind: "observation", lead: "regular-lead", action_type: "verify", target: "t", outcome: "error", failure_class: "transient-infra", oracle_result: "guest sw_vers mismatch expected 25G72" },
].map((r) => JSON.stringify(r)).join("\n") + "\n");
const blockerUnlock = recurringFeedbackErrors(blockerUnlockRoot);
assert.equal(
  blockerUnlock.signatures.some((s) => s.signature.includes("blocker-unlock:build-bump-or-new-mediator")),
  false,
  "build-bump-or-new-mediator terminal NO_CHANGE admissions must not rank as recurring errors",
);
assert.equal(
  blockerUnlock.signatures.filter((s) => s.signature.includes("lead=regular-lead")).length,
  1,
  "ordinary transient-infra rows must still rank",
);

console.log("ok: pipeline feedback recurring errors");

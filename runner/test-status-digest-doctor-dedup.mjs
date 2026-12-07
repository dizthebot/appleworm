#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");

assert.match(source, /DOCTOR_ACTIVE_NOTIFIED_FILE/, "doctor alerts must have a persistent state file");
assert.match(source, /function doctorActiveAlertFingerprint\(data = \{\}\)/, "doctor alerts must use a stable state fingerprint");
assert.match(source, /stableWarnings\.join\("\\n"\)/, "doctor warning fingerprints must include the active warning set");
assert.match(source, /function readDoctorActiveNotificationState\(\)/, "doctor alert state must be readable");
assert.match(source, /function clearDoctorActiveNotificationState\(\)/, "healthy doctor state must clear the active alert marker");
assert.match(source, /PIPELINE_ALERT_NOTIFIED_FILE/, "pipeline alerts must have separate persistent Slack dedupe state");
assert.match(source, /patch-bypass=\$\{patchBypass\.active \? "on" : "off"\}/, "status digest must expose patch-bypass/CVE learning health directly");
assert.match(source, /patchBypassHealth\(m\)/, "status digest must derive patch-bypass health for compacted or stale snapshots");
assert.match(source, /function pipelineAlertNotificationFingerprint\(data = \{\}\)/, "pipeline alerts must use stable structured fingerprints");
assert.match(source, /pipelineAlertFeedbackFingerprint/, "pipeline alert Slack dedupe must reuse pipeline alert feedback fingerprints");
assert.match(source, /priorDoctor\?\.fingerprint !== doctorFingerprint/, "unchanged doctor alerts must be deduplicated");
assert.match(source, /priorPipeline\?\.fingerprint !== pipelineFingerprint/, "unchanged pipeline alerts must be deduplicated");
assert.match(source, /slack-skipped-duplicate-health/, "duplicate doctor/pipeline alerts must be observable as skipped");
assert.match(source, /result === "slack-ok" && !force/, "doctor state must only advance after a successful non-forced post");
assert.match(source, /console\.error\(await postDoctorDigest\(text, data, args\)\)/, "main Slack delivery must use doctor deduplication");
assert.match(source, /SELF_AUDIT_FINDINGS_FILE/, "status digest must consume the typed self-audit findings artifact");
assert.match(source, /function selfAuditDoctorState\(/, "status digest must derive cached doctor state from self-audit findings");
assert.match(source, /resolveDoctorState\(\{ git: gitSample \}\)/, "status digest must pass current filtered git state before deciding whether slow live doctor is needed");
assert.match(source, /git && Number\(git\.dirty_count \|\| 0\) === 0/, "clean current git must suppress stale self-audit source-dirty warnings without invoking slow live doctor");
assert.match(source, /reconcileDoctorWithGit\(/, "status digest must reconcile cached doctor warnings against current git state");
assert.match(source, /findings stale \$\{ageSec\}s > \$\{maxAgeSec\}s/, "stale self-audit findings must remain a status-digest issue instead of silently falling back to doctor");
assert.match(source, /self-audit findings missing appleworm-mem doctor row/, "malformed self-audit findings must not hide audit warnings from status digest");
assert.match(source, /return level === "WARN" \|\| level === "CRIT" \|\| level === "FAIL";/, "status digest must surface every self-audit WARN/CRIT/FAIL row");
assert.match(source, /healthy: String\(applewormMem\.level \|\| ""\)\.toUpperCase\(\) === "OK" && warn\.length === 0/, "any cached self-audit problem row must make the status digest actionable");
assert.match(source, /Issues \(\$\{issueLines\.length\} overseer-visible\):\\n/, "status digest must label mixed WARN/CRIT/FAIL rows as overseer-visible issues");
assert.match(source, /source: "self-audit"/, "cached doctor state must expose its oracle source");

{
  const linesStart = source.indexOf("function lines(");
  const linesEnd = source.indexOf("\nfunction read(", linesStart);
  const doctorStart = source.indexOf("function doctorState()");
  const doctorEnd = source.indexOf("\nfunction doctorRuntimeSourceClean", doctorStart);
  const actionableStart = source.indexOf("function statusDigestActionable");
  const actionableEnd = source.indexOf("\nfunction doctorActiveAlertFingerprint", actionableStart);
  assert.ok(linesStart >= 0 && linesEnd > linesStart && doctorStart >= 0 && doctorEnd > doctorStart && actionableStart >= 0 && actionableEnd > actionableStart, "doctor status helpers must be extractable");
  const skip = "[SKIP] doctor lock held by process 9769; skipping overlapping run";
const sandbox = {
  MEM: "appleworm-mem",
  sh: () => `${skip}\n`,
  pipelineAlertFeedbackFingerprint: (line) => `fp:${String(line || "").trim()}`,
};
  vm.runInNewContext(`${source.slice(linesStart, linesEnd)}
${source.slice(doctorStart, doctorEnd)}
${source.slice(actionableStart, actionableEnd)}
globalThis.doctorState = doctorState;
globalThis.statusDigestActionable = statusDigestActionable;`, sandbox);
  const doctor = sandbox.doctorState();
assert.equal(doctor.active, true, "doctor lock skip must be represented as an active/busy doctor, not empty degraded health");
assert.equal(doctor.key.join("\n"), skip, "doctor lock skip must be visible in status JSON key lines");
assert.equal(sandbox.statusDigestActionable({ doctor }), false, "doctor lock skip must not trigger duplicate degraded Slack status");
assert.equal(
  sandbox.statusDigestActionable({ doctor, pipeline: { alerts: ["self-audit WARN [apple-cve-miss-review]: required=5077"] } }),
  true,
  "pipeline alerts must page Slack even when doctor is only busy/locked",
);
}

console.log("ok - test-status-digest-doctor-dedup");

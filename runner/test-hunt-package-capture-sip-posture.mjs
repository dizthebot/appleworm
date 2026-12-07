#!/usr/bin/env node
// Regression: the packaged SIP posture must describe the CAPTURE RUN, not the packaging host.
// The runtime host packages with SIP off while verify-vm guests capture with SIP on; stamping
// csrutil(host) made every VM-captured report claim "SIP DISABLED" against its own evidence.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");
const start = source.indexOf("const CAPTURE_SIP_EVIDENCE_MARKERS");
const end = source.indexOf("// file the note references.");
assert.ok(start > 0 && end > start, "capture-SIP helper source must be discoverable");

const { captureRunSIPPosture, captureRunSIPReportText } = new Function(
  "fs",
  "path",
  "packagePayloadDir",
  `${source.slice(start, end)}\nreturn { captureRunSIPPosture, captureRunSIPReportText };`,
)(fs, path, (dir) => path.join(dir, "apple"));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-sip-posture-"));
function pkg(name, files) {
  const dir = path.join(tmp, name);
  const evidenceDir = path.join(dir, "apple", "evidence");
  fs.mkdirSync(evidenceDir, { recursive: true });
  for (const [file, body] of Object.entries(files)) fs.writeFileSync(path.join(evidenceDir, file), body);
  return dir;
}

// FAILS BEFORE FIX: a SIP-on verify-vm/target-flag capture must not be reported as SIP-off.
const sipOn = pkg("sip-on", {
  "adaptive_commpage_capture.txt": "ETC_TARGET_FLAG_AUDIT=v1\nCHECK sip-enabled=PASS\nFLAG_CAPTURED=commpage-user:arbitrary-read\n",
});
assert.equal(captureRunSIPPosture(sipOn).mode, "sip-on");
assert.match(captureRunSIPPosture(sipOn).marker, /CHECK sip-enabled=PASS/);
assert.equal(captureRunSIPReportText("sip-on"), "SIP enabled");

// OPPOSITE EDGE: a genuinely SIP-off capture must still be disclosed as SIP DISABLED.
const sipOff = pkg("sip-off", { "verify_vm_result.json": '{"status":"crashed","sip_enabled": false}\n' });
assert.equal(captureRunSIPPosture(sipOff).mode, "sip-off");
assert.equal(captureRunSIPReportText("sip-off"), "SIP DISABLED");

const sipOnJson = pkg("sip-on-json", { "verify_vm_result.json": '{"status":"crashed","sip_enabled": true}\n' });
assert.equal(captureRunSIPPosture(sipOnJson).mode, "sip-on");

// MISSING-ARTIFACT EDGE: no typed capture marker must NOT silently inherit the host posture,
// and must never be worded as a SIP-disabled test.
const unknown = pkg("unknown", { "notes.txt": "no typed sip marker here\n" });
assert.equal(captureRunSIPPosture(unknown).mode, "unknown");
assert.equal(captureRunSIPPosture(path.join(tmp, "absent")).mode, "unknown");
assert.equal(captureRunSIPReportText("unknown"), "SIP state as recorded in the attached runtime evidence");
assert.doesNotMatch(captureRunSIPReportText("unknown"), /SIP DISABLED/);

// CONFLICT EDGE: disagreeing evidence is never resolved into a confident claim.
const conflicted = pkg("conflicted", {
  "a_audit.txt": "CHECK sip-enabled=PASS\n",
  "b_result.json": '{"sip_enabled": false}\n',
});
assert.equal(captureRunSIPPosture(conflicted).mode, "conflicted");
assert.equal(captureRunSIPReportText("conflicted"), "SIP state as recorded in the attached runtime evidence");

// Producer contract: report + QA status must consume the capture posture, not the host stamp.
assert.match(source, /Tested: \$\{new Date\(\)\.toISOString\(\)\.slice\(0, 10\)\}, \$\{captureSipShort\}/);
assert.match(source, /capture_sip_mode: capture\.mode/);
assert.match(source, /sip_mode: captureKnown \? capture\.mode : hostSipMode/);
assert.match(source, /packaging_host_sip_mode: hostSipMode/);

fs.rmSync(tmp, { recursive: true, force: true });
console.log("ok - test-hunt-package-capture-sip-posture");

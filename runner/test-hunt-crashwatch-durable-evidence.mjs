#!/usr/bin/env node
// Regression: crashwatch must snapshot a crash .ips into a durable store AT INGEST so packaging can
// still copy the runtime artifact after DiagnosticReports rotates the original out. A volatile
// DiagnosticReports path recorded as -evidence rots to nothing days later -> "No evidence files were
// packaged" -> a Gate-0-dead crash package (observed 2026-08-24: two empty crashwatch:ImageIOXPCService
// packages, quarantined bijective-evidence-mapping).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");

// --- wiring lock: scanCrashes must feed packaging the durable path, not the volatile DiagnosticReports p.
assert.match(
  source,
  /const evidencePath = durableCrashEvidence\(p, base\);/,
  "scanCrashes must snapshot the crash report before recording evidence",
);
assert.match(
  source,
  /"-outcome", "crashed", "-note", note, "-evidence", evidencePath\]/,
  "crashwatch observe must record the durable evidencePath, never the volatile DiagnosticReports path",
);
assert.doesNotMatch(
  source,
  /"-outcome", "crashed", "-note", note, "-evidence", p\]/,
  "crashwatch observe must not regress to the volatile path p",
);

// --- exercise the extracted pure helper against a real rotation.
const fnStart = source.indexOf("function durableCrashEvidence(");
assert.ok(fnStart >= 0, "durableCrashEvidence must exist");
const fnEnd = source.indexOf("\n}", fnStart) + 2;
const fnText = source.slice(fnStart, fnEnd);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-crashev-"));
const CRASH_EVIDENCE_DIR = path.join(tmp, "crash-evidence");
const durableCrashEvidence = new Function(
  "fs", "path", "CRASH_EVIDENCE_DIR",
  fnText + "\nreturn durableCrashEvidence;",
)(fs, path, CRASH_EVIDENCE_DIR);

// exact-failure repro (must-still-pass after fix): report survives rotation of the DiagnosticReports copy.
const base = "ImageIOXPCService-2026-08-24-142548.000.ips";
const volatilePath = path.join(tmp, base);
fs.writeFileSync(volatilePath, "IPS-BYTES");
const durable = durableCrashEvidence(volatilePath, base);
assert.equal(durable, path.join(CRASH_EVIDENCE_DIR, base), "must return the durable snapshot path");
fs.rmSync(volatilePath); // DiagnosticReports rotates the original away
assert.ok(fs.existsSync(durable), "durable snapshot must survive rotation of the original");
assert.equal(fs.readFileSync(durable, "utf8"), "IPS-BYTES", "durable snapshot must carry the report bytes");

// opposite-edge (neighboring valid behavior preserved): a failed snapshot never breaks ingest.
const missing = path.join(tmp, "gone.ips");
assert.equal(
  durableCrashEvidence(missing, "gone.ips"),
  missing,
  "when the volatile source is unreadable, ingest must fall back to the given path, not throw",
);

fs.rmSync(tmp, { recursive: true, force: true });
console.log("ok - test-hunt-crashwatch-durable-evidence");

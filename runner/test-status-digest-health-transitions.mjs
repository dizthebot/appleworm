#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { pipelineAlertFeedbackFingerprint } from "./pipeline-metrics.mjs";
import { writeJsonLockedAtomicSync } from "./locked-file.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner/status-digest.mjs"), "utf8");
const start = source.indexOf("function pipelineAlertFingerprints(");
const end = source.indexOf("\nasync function postSlack(", start);
assert.ok(start >= 0 && end > start);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "status-health-transitions-"));
const doctorFile = path.join(dir, "doctor.json");
const pipelineFile = path.join(dir, "pipeline.json");
let deliveryResult = "slack-ok";
let deliveries = 0;
const sandbox = {
  fs,
  process: { env: {} },
  now: 1000,
  DOCTOR_ACTIVE_NOTIFIED_FILE: doctorFile,
  PIPELINE_ALERT_NOTIFIED_FILE: pipelineFile,
  pipelineAlertFeedbackFingerprint,
  writeJsonLockedAtomicSync,
  postSlack: async () => { deliveries++; return deliveryResult; },
};
vm.runInNewContext(`${source.slice(start, end)}
globalThis.postDoctorDigest = postDoctorDigest;`, sandbox);
const data = (warn = [], alerts = []) => ({
  doctor: { healthy: warn.length === 0, active: false, source: "self-audit", warn, key: [] },
  pipeline: { alerts },
});
const post = (d, args = new Set()) => sandbox.postDoctorDigest("test digest", d, args);
const clear = () => {
  fs.rmSync(doctorFile, { force: true });
  fs.rmSync(pipelineFile, { force: true });
};

try {
  assert.equal(await post(data(["[WARN] disk — 12 files pending; oldest 23d"])), "slack-ok");
  assert.equal(
    await post(data(["[WARN] disk — 24 files pending; oldest 24d"])),
    "slack-skipped-duplicate-health",
    "changing details of the same typed audit warning must not resend the digest",
  );
  assert.equal(deliveries, 1);
  const busy = data();
  busy.doctor = { healthy: false, active: true, warn: [], key: [] };
  await post(busy);
  assert.equal(fs.existsSync(doctorFile), true, "a busy doctor is not evidence that an issue recovered");
  assert.equal(await post(data(["[WARN] disk — pending"])), "slack-skipped-duplicate-health",
    "an overlapping doctor run must not reset deduplication and re-page the same issue");

  clear();
  assert.equal(await post(data(["[WARN] disk — pending", "[WARN] network — pending"])), "slack-ok");
  assert.equal(await post(data(["[WARN] disk — pending"])), "slack-skipped-duplicate-health",
    "resolving one warning must not resend all remaining warnings");
  assert.equal(await post(data(["[FAIL] disk — pending"])), "slack-ok",
    "a severity increase must still notify");
  assert.equal(await post(data(["[WARN] disk — pending"])), "slack-skipped-duplicate-health",
    "a severity decrease must not resend the digest");
  assert.equal(await post(data(["[WARN] disk — pending", "[WARN] permissions — pending"])), "slack-ok",
    "a previously unseen issue must still notify");

  clear();
  assert.equal(await post(data([], ["self-audit WARN [disk]: old", "self-audit WARN [network]: old"])), "slack-ok");
  assert.equal(await post(data([], ["self-audit WARN [disk]: changed"])), "slack-skipped-duplicate-health",
    "pipeline-only resolution must not resend remaining alerts");
  assert.equal(await post(data([], ["self-audit CRIT [disk]: changed"])), "slack-ok",
    "pipeline severity increases must not disappear behind the key-only feedback fingerprint");

  for (const survivor of ["low positive reward 0.0%/60", "self-audit summary stale: 30m old, budget 15m"]) {
    clear();
    assert.equal(await post(data([], [survivor, "self-audit WARN [disk]: pending"])), "slack-ok");
    assert.equal(await post(data([], [survivor])), "slack-skipped-duplicate-health",
      "persisted pipeline fingerprints must retain their identity when another issue resolves");
  }
  clear();
  assert.equal(await post(data(["[FAIL] disk-2 — pending"])), "slack-ok");
  assert.equal(await post(data(["[WARN] disk-2 — pending"])), "slack-skipped-duplicate-health",
    "digits in typed issue keys must not change persisted identity or turn a downgrade into a new alert");

  clear();
  assert.equal(await post(data(["[WARN] disk — pending"])), "slack-ok");
  await post(data());
  assert.equal(fs.existsSync(doctorFile), false, "healthy state must clear the active notification marker");
  assert.equal(await post(data(["[WARN] disk — returned"])), "slack-ok", "a regression after recovery must notify");

  clear();
  deliveryResult = "slack-http-503";
  assert.equal(await post(data(["[WARN] disk — pending"])), "slack-http-503");
  assert.equal(fs.existsSync(doctorFile), false, "failed delivery must remain retryable");
  deliveryResult = "slack-ok";
  assert.equal(await post(data(["[WARN] disk — pending"])), "slack-ok");

  clear();
  assert.equal(await post(data(["[WARN] disk — pending"]), new Set(["--force-slack"])), "slack-ok");
  assert.equal(fs.existsSync(doctorFile), false, "forced delivery must not consume the normal notification");
  assert.equal(await post(data(["[WARN] disk — pending"])), "slack-ok");

  clear();
  writeJsonLockedAtomicSync(doctorFile, {
    version: 1,
    fingerprint: "[warn] disk — N files pending; oldest 23d",
    last_notified_unix: 999,
  });
  assert.equal(await post(data(["[WARN] disk — 24 files pending; oldest 24d"])), "slack-skipped-duplicate-health",
    "existing notification state must migrate without re-paging the same warning");
  console.log("ok - test-status-digest-health-transitions");
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}

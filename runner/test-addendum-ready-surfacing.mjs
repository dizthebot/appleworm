#!/usr/bin/env node
// addendum-ready packages (a NEW package extending an already-sent ticket, PACKAGE_STATUS base_package)
// must reach the operator exactly like submit-ready: the status digest derives a package-ready row and the
// hunter readiness presenter treats it as a silent, digest-owned status.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { OPERATOR_READY_PACKAGE_STATUSES, PACKAGE_CONVERSION_REPAIR_KINDS, PACKAGE_READY_BLOCKING_KINDS, QUEUE_KIND } from "./queue-kinds.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");
const hunter = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");
globalThis.__APPLEWORM_TEST_QUEUE_KINDS = { PACKAGE_CONVERSION_REPAIR_KINDS, PACKAGE_READY_BLOCKING_KINDS, QUEUE_KIND };

assert.ok(OPERATOR_READY_PACKAGE_STATUSES.has("submit-ready"));
assert.ok(OPERATOR_READY_PACKAGE_STATUSES.has("addendum-ready"), "addendum-ready must be an operator-ready status");
assert.ok(!OPERATOR_READY_PACKAGE_STATUSES.has("sent"));

const helpersStart = source.indexOf("const PACKAGE_STATUS_FILE");
const helpersEnd = source.indexOf("function variantStatus(", helpersStart);
assert.ok(helpersStart >= 0 && helpersEnd > helpersStart, "could not locate package status + submissionInbox helpers");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-addendum-ready-"));
try {
  const subs = path.join(tmp, "submissions");
  const mk = (name, rec) => {
    fs.mkdirSync(path.join(subs, name), { recursive: true });
    fs.writeFileSync(path.join(subs, name, "PACKAGE_STATUS.json"), JSON.stringify(rec) + "\n");
  };
  mk("1000000001-base-sent", { status: "sent" });
  mk("1000000002-base-addendum", { status: "addendum-ready", base_package: "submissions/1000000001-base-sent" });
  mk("1000000003-plain-hold", { status: "hold", note: "operator blocker" });
  const { submissionInbox } = new Function(
    "path", "ROOT", "fs", "sh", "MEM", "clip", "OPERATOR_READY_PACKAGE_STATUSES",
    `${source.slice(helpersStart, helpersEnd)}\nreturn { submissionInbox };`,
  )(path, tmp, fs, () => "package-lint: OK\n", "mem", (s) => String(s || ""), OPERATOR_READY_PACKAGE_STATUSES);
  const inbox = submissionInbox([], { handoffComplete: true });
  const ready = inbox.package_ready.map((r) => path.basename(r.target));
  assert.deepEqual(ready, ["1000000002-base-addendum"], "only the addendum-ready package surfaces as package-ready");
  assert.equal(inbox.package_ready[0].status, "addendum-ready");
  assert.equal(inbox.package_ready[0].base_package, "submissions/1000000001-base-sent");
  const hidden = submissionInbox([], { handoffComplete: false });
  assert.deepEqual(hidden.package_ready_hidden.map((r) => path.basename(r.target)), ["1000000002-base-addendum"], "queue-unavailable path surfaces it too");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

assert.ok(hunter.includes('case "addendum-ready":\n      // Same handling as submit-ready'), "hunter readiness presenter must handle addendum-ready like submit-ready");
assert.ok(hunter.includes('["submit-ready", "addendum-ready", "triage-ready", "gated-review", "sent"]'), "readiness summary must count addendum-ready");
console.log("ok - test-addendum-ready-surfacing");

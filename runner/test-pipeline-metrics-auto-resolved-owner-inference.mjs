#!/usr/bin/env node
// Regression: JS telemetry must mirror cmd/appleworm-mem/package_status.go
// inferPackageStatusOwner. A Gate-4-complete gated-review handoff (reason
// package-lint-auto-resolved) is written with owner="" on disk; the Go read
// path infers owner=operator. Before the fix, pipeline-metrics read the file
// raw, left owner="", and re-emitted the operator handoff as an active
// autonomous package-upgrade blocker every pass (OVERSEER ACTION STATE
// INVARIANT limbo). After the fix it is recognized as an operator handoff and
// suppressed, while a genuinely autonomous repackage package still routes.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { injectNeedsAuditPackageUpgradeRows } from "./pipeline-metrics.mjs";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-owner-infer-"));
const dataDir = path.join(tmpDir, "data", "learning");
const submissionsDir = path.join(tmpDir, "submissions");
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(submissionsDir, { recursive: true });

// (1) Gate-4-complete operator handoff: gated-review, reason
// package-lint-auto-resolved, owner intentionally absent on disk (exactly how
// packageAutoResolveCleanStatus writes it).
const handoffDir = path.join(submissionsDir, "1790000001-udf-gate4-handoff");
fs.mkdirSync(path.join(handoffDir, "apple"), { recursive: true });
fs.writeFileSync(path.join(handoffDir, "apple", "REPORT.md"), "# Gate-4 complete kernel panic package\n");
fs.writeFileSync(
	path.join(handoffDir, "PACKAGE_STATUS.json"),
	JSON.stringify({
		status: "gated-review",
		reason: "package-lint-auto-resolved",
		note: "AUTO: Gate-4 content complete: package-lint clean after prior package-lint QA hold; human red-team/portal review required before submit-ready",
	}) + "\n"
);

// (2) Opposite edge: a genuinely autonomous repackage package. owner absent,
// reason package-lint-auto-blocked -> inferred owner=autonomous. It is NOT an
// operator handoff and MUST still route as package-upgrade work.
const repairDir = path.join(submissionsDir, "1790000002-webkit-repackage");
fs.mkdirSync(path.join(repairDir, "apple"), { recursive: true });
fs.writeFileSync(path.join(repairDir, "apple", "REPORT.md"), "# Needs repackage\n");
fs.writeFileSync(
	path.join(repairDir, "PACKAGE_STATUS.json"),
	JSON.stringify({
		status: "not-ready",
		reason: "package-lint-auto-blocked",
		blocker_class: "repackage-needed",
	}) + "\n"
);

fs.writeFileSync(
	path.join(dataDir, "needs_audit.jsonl"),
	[
		JSON.stringify({ path: path.relative(tmpDir, handoffDir), surface: "udf", strategy: "race-toctou", reward: 5 }),
		JSON.stringify({ path: path.relative(tmpDir, repairDir), surface: "webkit", strategy: "repackage", reward: 5 }),
	].join("\n") + "\n"
);

const rows = injectNeedsAuditPackageUpgradeRows([], tmpDir).filter((r) => r.kind === "package-upgrade");

const handoffRow = rows.find((r) => String(r.target).endsWith(path.basename(handoffDir)));
assert.ok(
	!handoffRow,
	"a Gate-4-complete gated-review handoff (reason package-lint-auto-resolved, owner inferred operator) must NOT be emitted as an autonomous package-upgrade blocker"
);

const repairRow = rows.find((r) => String(r.target).endsWith(path.basename(repairDir)));
assert.ok(
	repairRow,
	"a genuinely autonomous repackage-needed package must still route as package-upgrade work"
);
assert.equal(repairRow.owner, "autonomous", "autonomous repackage row must carry the inferred owner=autonomous");

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log("ok - pipeline-metrics mirrors Go inferPackageStatusOwner for needs_audit routing");

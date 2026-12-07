#!/usr/bin/env node
// Regression: JS telemetry must mirror cmd/appleworm-mem/package_status.go inferPackageStatusOwner
// for the autonomous-set reason. 2026-11-05: hunter cycles suppressed duplicate KTX packages
// with `package-status -status suppressed` and no -reason; the CLI now records reason
// autonomous-set (not the operator-set default) so the loop's own decisions are not shown as
// operator decisions. pipeline-metrics must infer owner=autonomous for that reason.
import assert from "node:assert/strict";
import { inferPackageStatusOwner } from "./pipeline-metrics.mjs";

assert.equal(
	inferPackageStatusOwner({ reason: "autonomous-set" }),
	"autonomous",
	"a hunter-set autonomous-set reason must infer owner=autonomous, not operator or unknown"
);
assert.equal(
	inferPackageStatusOwner({ reason: "operator-set" }),
	"operator",
	"operator-set must still infer owner=operator"
);
assert.equal(
	inferPackageStatusOwner({ reason: "package-lint-auto-resolved" }),
	"operator",
	"Gate-4 handoff reason still infers owner=operator"
);

console.log("ok - pipeline-metrics infers owner=autonomous for reason autonomous-set");

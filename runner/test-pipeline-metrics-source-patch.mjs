import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { patchPathsFromLine, sourcePatchPendingCount } from "./pipeline-metrics.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-patch-"));
fs.mkdirSync(path.join(root, "cmd"), { recursive: true });
fs.mkdirSync(path.join(root, "work"), { recursive: true });

const patch = [
  "--- a/cmd/example.go",
  "+++ b/cmd/example.go",
  "@@ custom hunk @@",
  "-\toldCall()",
  "+\tnewCall()",
  "",
].join("\n");
fs.writeFileSync(path.join(root, "work", "fix-PROVEN.patch"), patch);

assert.deepEqual(patchPathsFromLine("artifact=work/fix-PROVEN.patch; operator commit required"), ["work/fix-PROVEN.patch"]);

fs.writeFileSync(path.join(root, "cmd", "example.go"), "package main\n\nfunc f() {\n\tnewCall()\n}\n");
assert.equal(sourcePatchPendingCount(root, ["artifact=work/fix-PROVEN.patch; operator commit required"]), 0);

fs.writeFileSync(path.join(root, "cmd", "example.go"), "package main\n\nfunc f() {\n\toldCall()\n}\n");
assert.equal(sourcePatchPendingCount(root, ["artifact=work/fix-PROVEN.patch; operator commit required"]), 1);

assert.equal(sourcePatchPendingCount(root, ["artifact=work/missing-PROVEN.patch; operator commit required"]), 0);
assert.equal(sourcePatchPendingCount(root, ["Lead stays OPEN retry-later - it is FIXED-PENDING-COMMIT"]), 0);

const annotated = [
  "--- a/cmd/example.go",
  "+++ b/cmd/example.go",
  "@@ custom hunk @@",
  "-\toldCall()",
  "+\t// final source may word comments differently",
  "+\tnewCall()",
  "+\thelperCall(arg)",
  "",
].join("\n");
fs.writeFileSync(path.join(root, "work", "annotated-PROVEN.patch"), annotated);
fs.writeFileSync(path.join(root, "cmd", "example.go"), "package main\n\nfunc f() {\n\tnewCall()\n\thelperCall(arg)\n}\n");
assert.equal(sourcePatchPendingCount(root, ["Durable patch: `work/annotated-PROVEN.patch`."]), 0);

fs.writeFileSync(path.join(root, "cmd", "example.go"), "package main\n\nfunc f() {\n\toldCall()\n}\n");
assert.equal(sourcePatchPendingCount(root, ["Durable patch: `work/annotated-PROVEN.patch`."]), 1);
assert.equal(sourcePatchPendingCount(root, ["capability opportunity proven-patch-source-landing p93"]), 0);

fs.rmSync(root, { recursive: true, force: true });

console.log("ok — test-pipeline-metrics-source-patch");

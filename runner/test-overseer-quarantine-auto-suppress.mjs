#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function packageQuarantineAutoSuppress");
const end = source.indexOf("function verifyVMUtimesRecoveryNeeded", start);
assert.ok(start >= 0 && end > start, "could not extract packageQuarantineAutoSuppress helper");

const calls = [];
const sandbox = {
  console: { log() {} },
  MEM: "/repo/bin/appleworm-mem",
  ROOT: "/repo",
  MEM_TIMEOUT_MS: 1000,
  clip(value, max) {
    return String(value || "").slice(0, max);
  },
  fs: {
    existsSync(p) { return p === "/repo/submissions/quarantine"; },
    readdirSync(p, opts) {
      if (p === "/repo/submissions/quarantine") {
        return [
          { isDirectory: () => true, name: "1785474564-kernel-kctl-reg-list-variant-reverify" },
          { isDirectory: () => true, name: "1789999999-repairable-package" },
        ];
      }
      return [];
    },
  },
  path: {
    join(...parts) { return parts.join("/"); },
    relative(from, to) { return to.replace(/^\/+/, ""); },
    basename(p) { return p.split("/").pop(); },
  },
  packageStatusFromFile(pkgPath) {
    if (pkgPath.includes("1785474564")) return "draft";
    if (pkgPath.includes("1789999999")) return "draft";
    return "";
  },
  packageStatusIsTerminal(status) {
    return ["sent", "suppressed", "duplicate-sent", "duplicate-suppressed"].includes(String(status || "").trim());
  },
  packageLintIssueRecordsJson(pkgPath) {
    calls.push({ fn: "packageLintIssueRecordsJson", pkgPath });
    if (pkgPath.includes("1785474564")) {
      return [
        { code: "edit-placeholder" },
        { code: "missing-root-zip" },
        { code: "analyst-reject-before-triage" },
      ];
    }
    if (pkgPath.includes("1789999999")) {
      return [
        { code: "edit-placeholder" },
        { code: "analyst-blocker" },
      ];
    }
    return [];
  },
  execFileSync(cmd, args) {
    calls.push({ cmd, args: [...args] });
    return "";
  },
};

vm.runInNewContext(`${source.slice(start, end)}
globalThis.packageQuarantineAutoSuppress = packageQuarantineAutoSuppress;`, sandbox);

const result = sandbox.packageQuarantineAutoSuppress({});
assert.equal(result.changed, true, "must suppress the reject-before-triage quarantine package");
assert.equal(result.results.length, 2);
const suppressed = result.results.find((r) => r.target.includes("1785474564"));
const skipped = result.results.find((r) => r.target.includes("1789999999"));
assert.ok(suppressed?.ok, "reject-before-triage + unrepairable gaps must be suppressed");
assert.ok(!skipped?.ok, "hold-upgrade must not be auto-suppressed");

const statusCall = calls.find((c) => c.args?.includes("package-status") && c.args?.some((a) => String(a).includes("1785474564")));
assert.ok(statusCall, "must call package-status for suppressed package");
assert.ok(statusCall.args.includes("suppressed"), "must set status to suppressed");

const auditCall = calls.find((c) => c.args?.includes("ignored-audit") && c.args?.includes("record"));
assert.ok(auditCall, "must record ignored-audit for suppressed package");
assert.ok(auditCall.args.includes("invalid-gate0"), "ignored-audit disposition must be invalid-gate0");

console.log("ok - overseer quarantine auto-suppress");

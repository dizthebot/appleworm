// Regression test for needsConversionPush.
//
// A PC/flag/PAC conversion push only applies when a finding has a corruption or
// control-flow primitive. Authorization / sandbox-policy / TCC logic bugs have
// no conversion lane, so stale package sidecars must not page the operator.
// The gate reads structured claims first and suppresses explicit
// target_flag=not_applicable finding notes before falling back to text.
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import assert from "node:assert/strict";
import { test } from "node:test";

const src = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
const a = src.indexOf("function conversionSuppressedByClaims");
const b = src.indexOf("\n// reChallengeFinding", a);
assert.ok(a > 0 && b > a, "could not slice needsConversionPush out hunt-orchestrator.mjs");

const modPath = path.join(os.tmpdir(), `conv_mod_${process.pid}.mjs`);
fs.writeFileSync(modPath, `import fs from "node:fs";\nimport path from "node:path";\n${src.slice(a, b)}\nexport {needsConversionPush};\n`);
const { needsConversionPush } = await import(modPath);

const pkg = (obj, name = "APPLEWORM_PACKAGE.json") => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "pk"));
  fs.writeFileSync(path.join(d, name), JSON.stringify(obj));
  return d;
};

test("a TCC logic bug declaring target_flag not_applicable does not get conversion push", () => {
  const dir = pkg({ schema_version: 1, claims: { target_flag: "not_applicable" }, impact: { logic_bug: true } }, "QA_STATUS.json");
  assert.equal(needsConversionPush({
    surface: "sideeffect:tcc",
    strategy: "documentrevisions-appsandbox-protected-content",
    note: "Target Flag: not_applicable",
  }, dir), false);
});

test("a package that declares impact_ceiling_reached does not get conversion push", () => {
  const dir = pkg({ schema_version: 1, impact: { impact_ceiling_reached: true, logic_bug: true } });
  assert.equal(needsConversionPush({ surface: "xpc:foo", note: "target flag not applicable" }, dir), false);
});

test("finding-level target_flag not_applicable suppresses stale package sidecar", () => {
  const dir = pkg({ schema_version: 1, claims: { target_flag: "not_captured" } }, "QA_STATUS.json");
  assert.equal(needsConversionPush({
    surface: "ios 23F84 ASOctaneSupport",
    strategy: "trust-boundary-audit",
    note: "TargetFlag=not_applicable (logic/authz, no corruption, no TCC.db write); register text in report is unrelated",
  }, dir), false);
});

test("terminal package status suppresses stale conversion cards", () => {
  const dir = pkg({ status: "suppressed", blocker_class: "analyst-reject" }, "PACKAGE_STATUS.json");
  assert.equal(needsConversionPush({
    surface: "ios 23F84 ASOctaneSupport",
    strategy: "trust-boundary-audit",
    note: "FLAG_NOT_CAPTURED target flag pending from stale scaffold",
  }, dir), false);
});

test("a real corruption finding still gets pushed up the ladder", () => {
  const dir = pkg({ schema_version: 1, impact: { memory_corruption: true } });
  assert.equal(needsConversionPush({
    surface: "kext:AppleFoo",
    strategy: "oob-write",
    note: "register control achieved, FLAG_NOT_CAPTURED",
  }, dir), true);
});

test("with no structured metadata text heuristic still fires on corruption wording", () => {
  assert.equal(needsConversionPush({ surface: "kext:AppleBar", note: "arbitrary write primitive, pac_hard_wall" }, undefined), true);
});

test("incidental two-letter prose no longer fires lane", () => {
  assert.equal(needsConversionPush({ surface: "sideeffect:tcc", note: "the pc was rebooted and pac-man was mentioned" }, undefined), false);
});

test("an already-flagged finding never gets conversion push", () => {
  assert.equal(needsConversionPush({ kind: "flagged", note: "target flag" }, undefined), false);
});

#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");
const start = source.indexOf("function selectedVerifyVMSmokeBases()");
const end = source.indexOf("function variantAutoStageReasons", start);
assert.ok(start >= 0 && end > start, "could not extract Tart smoke recovery helper block");

let doctorOutput = "";
let calls = [];
const sandbox = {
  console: { log() {} },
  process: { env: {} },
  path,
  MEM: "/repo/bin/appleworm-mem",
  tartMaxConcurrent: () => 1, // shared helper (runner/lib/tart-cap.mjs) is normally imported by overseer.mjs
  ROOT: "/repo",
  MEM_TIMEOUT_MS: 1000,
  doctorOutputCache: "cached",
  clip(s, n) {
    s = String(s || "");
    return s.length > n ? s.slice(0, n) + "\n...(truncated)..." : s;
  },
  currentDoctorOutput() {
    return doctorOutput;
  },
  parseTartRunningVMs(out = "") {
    const parsed = JSON.parse(out || "[]");
    return parsed
      .filter((row) => String(row?.state || row?.State || "").toLowerCase() === "running")
      .map((row) => String(row?.name || row?.Name || ""));
  },
  sh(command) {
    return command.includes("tart list") ? "[]" : "";
  },
  execFileSync(cmd, args) {
    calls.push({ cmd, args: [...args] });
    if (cmd === "/repo/bin/appleworm-mem" && args[0] === "lab-resources") {
      return JSON.stringify({
        tart: {
          sip_on_base: "macos-26.5.2-25f84-sipon",
          sip_off_base: "macos-26.5.2-25f84-sipoff",
        },
      });
    }
    if (cmd === "/repo/bin/appleworm-mem" && args[0] === "verify-vm") {
      return JSON.stringify({
        status: "completed_no_crash",
        sip_enabled: args.includes("-sip-on"),
      });
    }
    throw new Error(`unexpected exec ${cmd} ${args.join(" ")}`);
  },
};

vm.runInNewContext(`${source.slice(start, end)}
globalThis.selectedVerifyVMSmokeBases = selectedVerifyVMSmokeBases;
globalThis.tartSmokeContentionRecoveryTargets = tartSmokeContentionRecoveryTargets;
globalThis.tartSmokeRecoveryFleetCapacity = tartSmokeRecoveryFleetCapacity;
globalThis.tartSmokeContentionAutoRecovery = tartSmokeContentionAutoRecovery;`, sandbox);

const plain = (value) => JSON.parse(JSON.stringify(value));
const selected = plain([...sandbox.selectedVerifyVMSmokeBases().entries()]);
assert.deepEqual(selected, [
  ["macos-26.5.2-25f84-sipon", "sip-on"],
  ["macos-26.5.2-25f84-sipoff", "sip-off"],
]);

doctorOutput = "[WARN] Tart VM health -- host=26.5.2/25F84 | warnings=macos-26.5.2-25f84-sipoff latest verify-vm smoke resource contention failure_subtype=tart-vm outcome=error id=verify-vm evidence=verify-vm status=error vm=appleworm-vm evidence=verify-vm run-slot contention: tart fleet full: running_vms=2 cap=2 | optional_unready=iogpu-uaf-25f71 latest verify-vm smoke resource contention failure_subtype=tart-vm outcome=error";
assert.deepEqual(plain(sandbox.tartSmokeContentionRecoveryTargets()), [
  { base: "macos-26.5.2-25f84-sipoff", mode: "sip-off" },
]);

doctorOutput = "[WARN] Tart VM health -- warnings=macos-26.5.2-25f84-sipoff latest verify-vm smoke outcome=boot_timeout id=verify-vm evidence=no IP address";
assert.deepEqual(plain(sandbox.tartSmokeContentionRecoveryTargets()), [], "non-contention smoke failures must stay blocked");

doctorOutput = "[FAIL] Tart VM health -- blockers=macos-26.5.2-25f84-sipon latest verify-vm smoke outcome=error id=verify-vm evidence=verify-vm status=error vm=appleworm-vm-1 evidence=verify-vm terminated by interrupt before writing its own observation;";
assert.deepEqual(plain(sandbox.tartSmokeContentionRecoveryTargets()), [
  { base: "macos-26.5.2-25f84-sipon", mode: "sip-on" },
], "interrupted selected-base smoke should be rerun by bounded auto-recovery");

doctorOutput = "[WARN] Tart VM health -- warnings=macos-26.5.2-25f84-sipoff latest verify-vm smoke resource contention failure_subtype=tart-vm outcome=error id=verify-vm evidence=verify-vm run-slot contention";
calls = [];
let result = sandbox.tartSmokeContentionAutoRecovery();
assert.equal(result.changed, true);
assert.equal(result.results[0].ok, true);
const verifyCall = calls.find((call) => call.args[0] === "verify-vm");
assert.ok(verifyCall, "auto-recovery should run verify-vm");
assert.deepEqual(verifyCall.args.slice(0, 4), ["verify-vm", "-lab-config", path.join("config", "lab-resources.yaml"), "-sip-off"]);
assert.ok(verifyCall.args.includes("-smoke"), "auto-recovery must rerun smoke");
assert.equal(sandbox.doctorOutputCache, null, "auto-recovery should invalidate cached doctor output");

doctorOutput = "[WARN] Tart VM health -- warnings=macos-26.5.2-25f84-sipoff latest verify-vm smoke resource contention failure_subtype=tart-vm outcome=error id=verify-vm evidence=verify-vm run-slot contention";
sandbox.sh = (command) => command.includes("tart list")
  ? JSON.stringify([{ name: "active-victim", state: "running" }])
  : "";
calls = [];
result = sandbox.tartSmokeContentionAutoRecovery();
assert.equal(result.changed, false);
assert.equal(result.results[0].status, "deferred");
assert.match(result.results[0].output, /Tart fleet full: running_vms=1 cap=1 running=active-victim/);
assert.equal(calls.some((call) => call.args[0] === "verify-vm"), false, "recovery must not create guaranteed fleet-contention feedback");

doctorOutput = "[WARN] Tart VM health -- warnings=macos-26.5.2-25f84-sipoff latest verify-vm smoke resource contention failure_subtype=tart-vm outcome=error id=verify-vm evidence=verify-vm run-slot contention";
sandbox.sh = () => "123 /repo/bin/appleworm-mem verify-vm -sip-on -smoke";
calls = [];
result = sandbox.tartSmokeContentionAutoRecovery();
assert.equal(result.changed, false);
assert.equal(result.results[0].status, "deferred");
assert.equal(calls.some((call) => call.args[0] === "verify-vm"), false, "recovery must not start while verify-vm is already active");

console.log("ok: overseer Tart smoke contention recovery");

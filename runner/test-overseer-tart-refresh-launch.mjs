#!/usr/bin/env node
// Regression: maybeLaunchTartBaseRefresh must not hard-bail when `tart-base-resolve`
// times out while the host-exact restore IPSW is already staged (local rung runnable).
// Observed defect: every overseer pass on host 27.2/26B118 hit `spawnSync tart-base-resolve
// ETIMEDOUT`, returned before the kickstart, so the com.appleworm.tart-base-refresh one-shot
// never ran and doctor stayed RED with zero host-exact Tart bases.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");

// The timeout path must consult the staged-IPSW fact and kick when it is present.
assert.match(
  source,
  /catch \(e\) \{[\s\S]{0,600}?if \(metrics\?\.lab_health\?\.exact_ipsw_present\) \{[\s\S]{0,400}?return maybeKickTartBaseRefresh\(reason,/,
  "resolve timeout with staged host-exact IPSW must still kick the local refresh rung",
);

// The kick itself must live behind one shared gate function so future call sites
// (blocked-note, resolve timeout, upstream-unchanged warrant) share the
// process-check + one-shot kickstart instead of diverging copies.
assert.match(source, /function maybeKickTartBaseRefresh\(reason, launchNote = ""\) \{/,
  "expected shared maybeKickTartBaseRefresh(reason, launchNote) gate");
assert.match(source, /launchctl", "kickstart", `system\/\$\{label\}`/,
  "refresh kick must go through the com.appleworm.tart-base-refresh one-shot");
assert.ok(source.includes("return maybeKickTartBaseRefresh(reason, launchNote);"),
  "normal resolve success path must funnel through maybeKickTartBaseRefresh");

// Regression: the CLI health probe's proof-note cue must exist in the manifest.
// `-id heap-grooming-mach-iosurface-ool-escalation` was a removed cue; every pass
// reported FAIL[invalid-command] research-proof-note on a probe that could never pass.
const probes = source.match(/\["research-proof-note", \[[^\]]+\]\]/) || [];
assert.strictEqual(probes.length, 1, "expected exactly one research-proof-note CLI probe");
const intel = JSON.parse(fs.readFileSync(path.join(root, "data", "intel", "apple_research_intel.json"), "utf8"));
const cues = Array.isArray(intel.cues) ? intel.cues : [];
let cls;
const flag = probes[0].match(/"-class", "([a-z-]+)"/);
const id = probes[0].match(/"-id", "([a-z0-9-]+)"/);
assert.ok(flag || id, "research-proof-note probe needs -class or -id");
if (flag) {
  cls = flag[1];
  assert.ok(
    cues.some((c) => String(c.bug_class || "").includes(cls) || String(c.tags || "").includes(cls)),
    `probe class "${cls}" matches zero cues in the live manifest`,
  );
} else {
  assert.ok(cues.some((c) => c.id === id[1]), `probe cue id "${id[1]}" absent from live manifest`);
}

console.log("ok - test-overseer-tart-refresh-launch");

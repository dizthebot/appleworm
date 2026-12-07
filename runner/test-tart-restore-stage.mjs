#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";

const overseer = fs.readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");
const script = fs.readFileSync(new URL("../scripts/tart-restore-stage.sh", import.meta.url), "utf8");

assert.match(overseer, /function maybeLaunchTartRestoreStage\(metrics\)/, "overseer must expose Tart restore staging launcher");
assert.match(overseer, /scripts\/tart-restore-stage\.sh/, "overseer must launch the bounded Tart restore staging script");
assert.match(overseer, /maybeLaunchTartRestoreStage\(pipelineMetrics\)/, "overseer cycle must evaluate Tart restore staging from pipeline metrics");
assert.match(overseer, /lab\.refresh_needed[\s\S]*lab\.exact_ipsw_present/, "launcher must key off structured lab health instead of string grep");

assert.match(script, /UniversalMac_\$\{version\}_\$\{build\}_Restore\.ipsw/, "script must stage exact host restore IPSW");
assert.match(script, /APPLEWORM_TART_RESTORE_STAGE_MIN_FREE_GB/, "script must enforce a disk floor");
assert.match(script, /tart-restore-stage\.lock/, "script must serialize staging with a lock");
// The ipsw.me-backed `ipsw download ipsw --macos --version` path this replaced 404s for
// every seed build, so no beta host build could ever stage (26A5388g, 26A5416b, 26A5421a
// each froze the Tart lane). The stager now resolves the exact restore URL from AppleDB
// when the curated manifest lacks the host row, persists it, and fetches that URL directly.
assert.doesNotMatch(script, /ipsw download ipsw --macos --version/, "script must not route the download through the ipsw.me version API, which 404s on seed builds");
assert.match(script, /scripts\/appledb-resolve-ipsw\.py/, "script must resolve the exact restore URL through the shared AppleDB producer");
assert.doesNotMatch(script, /ipsw download appledb --os macOS/, "script must not re-inline AppleDB resolution and drift from the shared producer");
assert.match(script, /curl -fL[^\n]*-C -/, "script must fetch the resolved URL with a resumable transfer");
assert.match(script, /shasum -a 256/, "script must verify the published sha2-256 before promoting the partial");
assert.match(script, /\.partial/, "script must download to a partial and promote only after verification");
assert.match(script, /persisted to \$TARGETS/, "script must persist the resolved row back into the curated manifest");

console.log("ok - test-tart-restore-stage");

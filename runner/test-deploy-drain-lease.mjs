import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { deployDrainLeaseActive } from "./deploy-drain-lease.mjs";

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-deploy-drain-lease-"));
const marker = path.join(tempDir, "APPLEWORM_DEPLOY_DRAIN");

try {
  fs.writeFileSync(marker, "deploy drain\n");
  const nowMs = Date.now();

  assert.equal(
    deployDrainLeaseActive(marker, { nowMs, staleAfterMs: 120_000 }),
    true,
    "a freshly refreshed deploy drain lease must hold new hunter cycles",
  );

  const staleTime = new Date(nowMs - 121_000);
  fs.utimesSync(marker, staleTime, staleTime);
  assert.equal(
    deployDrainLeaseActive(marker, { nowMs, staleAfterMs: 120_000 }),
    false,
    "an orphaned deploy drain lease must not pause hunting for the full deploy timeout",
  );

  assert.equal(
    deployDrainLeaseActive(path.join(tempDir, "missing"), { nowMs, staleAfterMs: 120_000 }),
    false,
    "a missing deploy drain lease must keep hunting runnable",
  );
} finally {
  fs.rmSync(tempDir, { recursive: true, force: true });
}

const deploySource = fs.readFileSync(new URL("../scripts/deploy-m2.sh", import.meta.url), "utf8");
assert.match(
  deploySource,
  /touch [^\n]*\$REMOTE_ROOT\/data\/APPLEWORM_DEPLOY_DRAIN/,
  "the deploy owner must refresh its drain lease while waiting for hunter children",
);
assert.match(
  deploySource,
  /remote_interrupt_active_hunter_children/,
  "explicit active-hunter deploys must interrupt hunter-owned model children before source sync",
);
const requestDrainFunction = deploySource.match(/^remote_request_deploy_drain\(\) \{[\s\S]*?^\}/m)?.[0] || "";
assert.ok(requestDrainFunction, "deploy must define remote_request_deploy_drain");
assert.match(
  requestDrainFunction,
  /APPLEWORM_DEPLOY_DRAIN:-0.*APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER:-0/,
  "explicit active-hunter deploys must hold a drain lease before interrupting children so the supervisor cannot respawn source writers",
);
assert.match(
  deploySource,
  /DRAIN_DEPLOY=0[\s\S]*if \[\[ "\$\{APPLEWORM_DEPLOY_DRAIN:-0\}" == "1" \|\| "\$\{APPLEWORM_DEPLOY_ALLOW_ACTIVE_HUNTER:-0\}" == "1" \]\][\s\S]*DRAIN_DEPLOY=1/,
  "the remote verification phase must know that an active-hunter override owns the drain lease",
);
const verificationCleanupFunction = deploySource.match(/^runtime_verification_cleanup\(\) \{[\s\S]*?^\}/m)?.[0] || "";
assert.ok(verificationCleanupFunction, "deploy must define runtime_verification_cleanup");
assert.match(
  verificationCleanupFunction,
  /DEPLOY_DRAIN_HEARTBEAT_PID[\s\S]*rm -f [^\n]*APPLEWORM_DEPLOY_DRAIN/,
  "remote verification cleanup must stop its heartbeat and release the drain lease on every exit",
);
assert.match(
  deploySource,
  /^remote_verify_rc="\$\?"[\s\S]*^remote_clear_deploy_drain[\s\S]*^if \[\[ "\$remote_verify_rc" != "0" \]\]/m,
  "the deploy owner must explicitly release the remote drain before propagating a failed verification status",
);
assert.match(
  deploySource,
  /while kill -0 \"\$owner_pid\"[\s\S]*touch [^\n]*APPLEWORM_DEPLOY_DRAIN[\s\S]*sleep/,
  "long verification runs must refresh the drain lease while their owner remains alive",
);
assert.match(
  deploySource,
  /pid_args=\("\$\{\(@f\)pids\}"\)[\s\S]*runtime_zsh "\$\{pid_args\[@\]\}"/,
  "active-hunter interrupt must pass newline-delimited PIDs to the runtime shell as array arguments",
);
assert.match(
  deploySource,
  /kill -TERM -- "-\$pid"[\s\S]*kill -KILL -- "-\$pid"/,
  "active-hunter interrupt must target detached model process groups, not just the parent shell",
);

const hunterSource = fs.readFileSync(new URL("./hunt-orchestrator.mjs", import.meta.url), "utf8");
assert.match(
  hunterSource,
  /deploy drain active at cycle \$\{i\} \$\{phase\}; releasing worker without model spawn/,
  "hunter cycles that started before a deploy drain must re-check the marker before model spawn",
);
// Tolerate additional loop conditions (46dac94e added `launchedThisPass < want` to bound the refill
// so the outer loop keeps re-evaluating the provider circuit breaker). What this test actually pins
// is that the drain check is the FIRST statement in the loop body, so a drain marker still stops
// launching immediately — not the exact shape of the loop header.
assert.match(
  hunterSource,
  /while \(active\.size < want && launched < n[^)]*\) \{\s*if \(deployDrainActive\(\)\) break;/,
  "hunter launch refill loop must stop immediately when a drain marker appears",
);

console.log("deploy drain lease tests passed");

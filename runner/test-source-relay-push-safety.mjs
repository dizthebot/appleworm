#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const relay = fs.readFileSync(path.join(root, "scripts", "appleworm-source-relay.sh"), "utf8");
const pushRelay = fs.readFileSync(path.join(root, "scripts", "appleworm-git-push-relay.sh"), "utf8");
const installer = fs.readFileSync(path.join(root, "scripts", "install-autopush-hook.sh"), "utf8");

for (const [name, source] of [
  ["source relay", relay],
  ["auto-push hook installer", installer],
]) {
  assert.match(
    source,
    /APPLEWORM_GIT_RELAY_LOCK/,
    `${name} must use shared git relay lock so post-commit and data relay pushes cannot race`,
  );
  assert.match(
    source,
    /worktree_dirty_for_merge/,
    `${name} must check dirty protected edits before merge fallback`,
  );
  assert.match(
    source,
    /runtime-dirty-filter/,
    `${name} dirty merge fallback must use the canonical runtime dirty filter`,
  );
  assert.match(
    source,
    /clear_stale_git_relay_lock/,
    `${name} must clear orphaned shared git relay lock directories before waiting`,
  );
  assert.match(
    source,
    /owner\.pid/,
    `${name} must stamp shared git relay lock ownership so active relays are not reaped`,
  );
  if (name === "source relay") {
    assert.match(
      source,
      /appleworm-git-push-relay\.sh/,
      "source relay must delegate non-fast-forward push repair to the shared bounded relay",
    );
    assert.doesNotMatch(
      source,
      /git merge --no-edit|for attempt in 1 2 3/,
      "source relay must not keep a second inline merge fallback beside the shared relay",
    );
  } else {
    assert.match(
      source,
      /dirty worktree; leaving .* for manual reconcile/s,
      `${name} must skip merge fallback instead of merging over protected runtime edits`,
    );
    assert.match(
      source,
      /for attempt in 1 2 3/,
      `${name} must retry fetch/merge/push after remote ref races`,
    );
  }
}

assert.doesNotMatch(
  installer,
  /lockf[\s\S]*sh -c '/,
  "auto-push hook must keep its relay body in the generated hook, not in an opaque quoted sh -c payload",
);
assert.match(
  installer,
  /auto-push start/,
  "auto-push hook must log an entry after acquiring the relay lock so silent exits are observable",
);
assert.doesNotMatch(
  installer,
  /\) >> "\$top\/logs\/auto-push\.log" 2>&1[ \t]*&/,
  "auto-push hook must not background the relay before git push has a chance to finish",
);
assert.match(
  installer,
  /\) >> "\$top\/logs\/auto-push\.log" 2>&1\nexit 0/,
  "auto-push hook must wait for the relay body to finish before the hook exits",
);

function run(cmd, args, opts = {}) {
  return execFileSync(cmd, args, {
    cwd: opts.cwd,
    encoding: "utf8",
    stdio: opts.stdio || ["ignore", "pipe", "pipe"],
    timeout: opts.timeout,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "APPLEWORM Test",
      GIT_AUTHOR_EMAIL: "appleworm@example.invalid",
      GIT_COMMITTER_NAME: "APPLEWORM Test",
      GIT_COMMITTER_EMAIL: "appleworm@example.invalid",
      ...(opts.env || {}),
    },
  });
}

function writeExecutable(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, { mode: 0o755 });
}

function sleepMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function waitForRemoteHead(remote, expected, label) {
  const deadline = Date.now() + 5000;
  let last = "";
  while (Date.now() < deadline) {
    try {
      last = run("git", ["--git-dir", remote, "rev-parse", "refs/heads/main"]).trim();
    } catch {
      last = "";
    }
    if (last === expected) return;
    sleepMs(100);
  }
  assert.equal(last, expected, label);
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-relay-runtime-dirty-"));
const remote = path.join(tmp, "remote.git");
const work = path.join(tmp, "work");
const advancer = path.join(tmp, "advancer");
const hookRemote = path.join(tmp, "hook-remote.git");
const hookWork = path.join(tmp, "hook-work");

run("git", ["init", "--bare", remote]);
run("git", ["clone", remote, work]);
fs.mkdirSync(path.join(work, "scripts"), { recursive: true });
fs.mkdirSync(path.join(work, "data", "intel"), { recursive: true });
fs.mkdirSync(path.join(work, "data", "learning"), { recursive: true });
fs.mkdirSync(path.join(work, "bin"), { recursive: true });
fs.writeFileSync(path.join(work, "scripts", "appleworm-source-relay.sh"), relay, { mode: 0o755 });
fs.writeFileSync(path.join(work, "scripts", "appleworm-git-push-relay.sh"), pushRelay, { mode: 0o755 });
writeExecutable(path.join(work, "bin", "appleworm-mem"), `#!/bin/bash
set -euo pipefail
if [[ "\${1:-}" == "skill-index" ]]; then exit 0; fi
if [[ "\${1:-}" == "research-intel" && "\${2:-}" == "verify" ]]; then exit 0; fi
if [[ "\${1:-}" == "runtime-dirty-filter" ]]; then
  while IFS= read -r line; do
    case "$line" in
      *"data/learning/strategy.json"*) ;;
      *) printf '%s\\n' "$line" ;;
    esac
  done
  exit 0
fi
if [[ "\${1:-}" == "checkpoint-merge" ]]; then
  shift
  for file in "$@"; do
    cat > "$file" <<'JSON'
{"base":{"last_unix":1},"local":{"last_unix":3},"remote":{"last_unix":2}}
JSON
  done
  echo "checkpoint-merge: merged $# file(s)"
  exit 0
fi
exit 0
`);
fs.writeFileSync(path.join(work, "data", "intel", "relay.json"), '{"rev":1}\n');
fs.writeFileSync(path.join(work, "data", "learning", "strategy.json"), '{"base":{"last_unix":1}}\n');
fs.writeFileSync(path.join(work, "README.md"), "base\n");
run("git", ["add", "."], { cwd: work });
run("git", ["commit", "-m", "initial"], { cwd: work });
run("git", ["push", "origin", "HEAD"], { cwd: work });

run("git", ["clone", remote, advancer]);
fs.writeFileSync(path.join(advancer, "remote.txt"), "remote advance\n");
fs.writeFileSync(path.join(advancer, "data", "learning", "strategy.json"), '{"base":{"last_unix":1},"remote":{"last_unix":2}}\n');
run("git", ["add", "remote.txt"], { cwd: advancer });
run("git", ["add", "data/learning/strategy.json"], { cwd: advancer });
run("git", ["commit", "-m", "remote advance"], { cwd: advancer });
run("git", ["push", "origin", "HEAD"], { cwd: advancer });

fs.writeFileSync(path.join(work, "data", "intel", "relay.json"), '{"rev":2}\n');
fs.writeFileSync(path.join(work, "data", "learning", "strategy.json"), '{"base":{"last_unix":1},"local":{"last_unix":3}}\n');

const staleGitRelayLock = path.join(tmp, "git-relay.lock");
fs.mkdirSync(staleGitRelayLock);
const oldLockTime = new Date(Date.now() - 60 * 60 * 1000);
fs.utimesSync(staleGitRelayLock, oldLockTime, oldLockTime);

run("bash", ["scripts/appleworm-source-relay.sh"], {
  cwd: work,
  env: { APPLEWORM_GIT_RELAY_LOCK: staleGitRelayLock },
  timeout: 5000,
});

const relayLog = fs.readFileSync(path.join(work, "logs", "appleworm-source-relay.log"), "utf8");
assert.match(relayLog, /push OK after safe merge/, "source relay should hand remote races to the shared safe merge relay when only runtime state is dirty");
assert.match(relayLog, /checkpoint-merge via appleworm-mem: data\/learning\/strategy\.json/, "source relay should reconcile runtime checkpoints through appleworm-mem");
assert.doesNotMatch(relayLog, /dirty worktree; leaving .* manual reconcile/, "runtime-only dirt must not block merge fallback");
assert.match(
  run("git", ["status", "--short", "--untracked-files=no"], { cwd: work }),
  /data\/learning\/strategy\.json/,
  "runtime dirt should remain unstaged after relay",
);
assert.deepEqual(JSON.parse(fs.readFileSync(path.join(work, "data", "learning", "strategy.json"), "utf8")),
  { base: { last_unix: 1 }, remote: { last_unix: 2 }, local: { last_unix: 3 } },
  "runtime checkpoint and remote checkpoint must both survive a relay merge");
assert.doesNotMatch(run("git", ["status", "--short", "--untracked-files=no"], { cwd: work }), /^UU /m,
  "relay must not leave checkpoint paths unmerged");

run("git", ["init", "--bare", "--initial-branch=main", hookRemote]);
run("git", ["clone", hookRemote, hookWork]);
run("git", ["checkout", "-B", "main"], { cwd: hookWork });
fs.mkdirSync(path.join(hookWork, "scripts"), { recursive: true });
fs.mkdirSync(path.join(hookWork, "bin"), { recursive: true });
fs.mkdirSync(path.join(hookWork, "logs"), { recursive: true });
fs.writeFileSync(path.join(hookWork, "scripts", "install-autopush-hook.sh"), installer, { mode: 0o755 });
writeExecutable(path.join(hookWork, "bin", "appleworm-mem"), `#!/bin/sh
if [ "\${1:-}" = "runtime-dirty-filter" ]; then
  cat
  exit 0
fi
exit 0
`);
fs.writeFileSync(path.join(hookWork, "README.md"), "base\n");
run("git", ["add", "."], { cwd: hookWork });
run("git", ["commit", "-m", "initial"], { cwd: hookWork });
run("git", ["push", "origin", "HEAD:main"], { cwd: hookWork });

run("sh", ["scripts/install-autopush-hook.sh", hookWork], { cwd: hookWork });
fs.writeFileSync(path.join(hookWork, "README.md"), "hook push\n");
const hookRelayLock = path.join(tmp, "hook-git-relay.lock");
run("git", ["add", "README.md"], { cwd: hookWork });
run("git", ["commit", "-m", "hook push"], {
  cwd: hookWork,
  env: { APPLEWORM_GIT_RELAY_LOCK: hookRelayLock },
});
const expectedHookHead = run("git", ["rev-parse", "HEAD"], { cwd: hookWork }).trim();
waitForRemoteHead(hookRemote, expectedHookHead, "installed post-commit hook should relay the new main commit");
assert.equal(fs.existsSync(hookRelayLock), false, "installed post-commit hook should clean its relay lock after push");
assert.match(
  fs.readFileSync(path.join(hookWork, "logs", "auto-push.log"), "utf8"),
  /auto-push start[\s\S]*HEAD -> main/,
  "installed post-commit hook should log the push attempt and result",
);

// Staged index from a concurrent committer must not block a fast-forward push,
// but must still block the merge fallback when the remote has advanced.
const stagedRemote = path.join(tmp, "staged-remote.git");
const stagedWork = path.join(tmp, "staged-work");
const stagedAdvancer = path.join(tmp, "staged-advancer");
run("git", ["init", "--bare", "--initial-branch=main", stagedRemote]);
run("git", ["clone", stagedRemote, stagedWork]);
run("git", ["checkout", "-B", "main"], { cwd: stagedWork });
fs.mkdirSync(path.join(stagedWork, "scripts"), { recursive: true });
fs.writeFileSync(path.join(stagedWork, "scripts", "appleworm-git-push-relay.sh"), pushRelay, { mode: 0o755 });
fs.writeFileSync(path.join(stagedWork, "README.md"), "base\n");
fs.writeFileSync(path.join(stagedWork, "other.txt"), "base\n");
run("git", ["add", "."], { cwd: stagedWork });
run("git", ["commit", "-m", "initial"], { cwd: stagedWork });
run("git", ["push", "origin", "HEAD:main"], { cwd: stagedWork });
fs.writeFileSync(path.join(stagedWork, "README.md"), "local commit\n");
run("git", ["commit", "-am", "local commit"], { cwd: stagedWork });
fs.writeFileSync(path.join(stagedWork, "other.txt"), "concurrent staged work\n");
run("git", ["add", "other.txt"], { cwd: stagedWork });
const stagedRelayEnv = { APPLEWORM_GIT_RELAY_LOCK: path.join(tmp, "staged-relay.lock") };
run("bash", ["scripts/appleworm-git-push-relay.sh"], { cwd: stagedWork, env: stagedRelayEnv, timeout: 5000 });
assert.equal(
  run("git", ["--git-dir", stagedRemote, "rev-parse", "refs/heads/main"]).trim(),
  run("git", ["rev-parse", "HEAD"], { cwd: stagedWork }).trim(),
  "staged index must not block a fast-forward push of HEAD",
);
assert.match(run("git", ["diff", "--cached", "--name-only"], { cwd: stagedWork }), /other\.txt/,
  "fast-forward relay must leave a concurrent committer's staged index untouched");

run("git", ["clone", stagedRemote, stagedAdvancer]);
fs.writeFileSync(path.join(stagedAdvancer, "remote.txt"), "remote advance\n");
run("git", ["add", "remote.txt"], { cwd: stagedAdvancer });
run("git", ["commit", "-m", "remote advance"], { cwd: stagedAdvancer });
run("git", ["push", "origin", "HEAD:main"], { cwd: stagedAdvancer });
fs.writeFileSync(path.join(stagedWork, "README.md"), "second local commit\n");
run("git", ["commit", "-m", "second local commit", "--", "README.md"], { cwd: stagedWork });
const localHeadBefore = run("git", ["rev-parse", "HEAD"], { cwd: stagedWork }).trim();
let mergeRefused = false;
try {
  run("bash", ["scripts/appleworm-git-push-relay.sh"], { cwd: stagedWork, env: stagedRelayEnv, timeout: 5000 });
} catch {
  mergeRefused = true;
}
assert.equal(mergeRefused, true, "relay must exit non-zero when push is rejected and the index is staged");
assert.equal(run("git", ["rev-parse", "HEAD"], { cwd: stagedWork }).trim(), localHeadBefore,
  "relay must not merge while staged changes are present");
assert.match(fs.readFileSync(path.join(stagedWork, "logs", "appleworm-git-push-relay.log"), "utf8"),
  /push rejected and staged changes present; refusing merge/,
  "relay must log the staged-index merge refusal");
assert.match(run("git", ["diff", "--cached", "--name-only"], { cwd: stagedWork }), /other\.txt/,
  "merge refusal must leave staged work intact");
console.log("ok staged-index relay safety");

// Paired edge: when ONLY generated learning checkpoints are staged, the relay
// must stash them, merge the remote advance, push, and restore the checkpoint
// bytes (this exact state wedged the live relay for 32h on 2026-10-08).
const ckRemote = path.join(tmp, "ck-staged-remote.git");
const ckWork = path.join(tmp, "ck-staged-work");
const ckAdvancer = path.join(tmp, "ck-staged-advancer");
run("git", ["init", "--bare", "--initial-branch=main", ckRemote]);
run("git", ["clone", ckRemote, ckWork]);
run("git", ["checkout", "-B", "main"], { cwd: ckWork });
fs.mkdirSync(path.join(ckWork, "scripts"), { recursive: true });
fs.mkdirSync(path.join(ckWork, "data", "learning"), { recursive: true });
fs.writeFileSync(path.join(ckWork, "scripts", "appleworm-git-push-relay.sh"), pushRelay, { mode: 0o755 });
fs.writeFileSync(path.join(ckWork, "README.md"), "base\n");
fs.writeFileSync(path.join(ckWork, "data", "learning", "coverage.json"), "{\"base\":1}\n");
run("git", ["add", "."], { cwd: ckWork });
run("git", ["commit", "-m", "initial"], { cwd: ckWork });
run("git", ["push", "origin", "HEAD:main"], { cwd: ckWork });
run("git", ["clone", ckRemote, ckAdvancer]);
fs.writeFileSync(path.join(ckAdvancer, "remote.txt"), "remote advance\n");
run("git", ["add", "remote.txt"], { cwd: ckAdvancer });
run("git", ["commit", "-m", "remote advance"], { cwd: ckAdvancer });
run("git", ["push", "origin", "HEAD:main"], { cwd: ckAdvancer });
fs.writeFileSync(path.join(ckWork, "README.md"), "local commit\n");
run("git", ["commit", "-am", "local commit"], { cwd: ckWork });
fs.writeFileSync(path.join(ckWork, "data", "learning", "coverage.json"), "{\"runtime\":2}\n");
run("git", ["add", "data/learning/coverage.json"], { cwd: ckWork });
run("bash", ["scripts/appleworm-git-push-relay.sh"], { cwd: ckWork, env: { APPLEWORM_GIT_RELAY_LOCK: path.join(tmp, "ck-relay.lock") }, timeout: 5000 });
assert.equal(
  run("git", ["--git-dir", ckRemote, "rev-parse", "refs/heads/main"]).trim(),
  run("git", ["rev-parse", "HEAD"], { cwd: ckWork }).trim(),
  "checkpoint-only staged index must not block the safe merge + push",
);
assert.ok(fs.existsSync(path.join(ckWork, "remote.txt")), "remote advance must be merged");
assert.equal(fs.readFileSync(path.join(ckWork, "data", "learning", "coverage.json"), "utf8"), "{\"runtime\":2}\n",
  "staged runtime checkpoint bytes must survive the relay");
console.log("ok checkpoint-only staged relay merge");

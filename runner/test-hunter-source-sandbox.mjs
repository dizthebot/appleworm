import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  enforceSubagentPolicy,
  HUNTER_SOURCE_SANDBOX_ENFORCED,
  HUNTER_SOURCE_SANDBOX_ENV,
  hunterSandboxCommand,
  hunterSourceSandboxProfile,
  hunterSourceWriteGate,
  isHunterProtectedPath,
  isHunterRootStrayCreate,
  subagentPolicyArgs,
} from "./hunter-source-sandbox.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunter-source-sandbox-"));
fs.mkdirSync(path.join(root, "internal"), { recursive: true });
fs.mkdirSync(path.join(root, "work"), { recursive: true });
fs.writeFileSync(path.join(root, "internal", "guard.go"), "protected\n");
fs.symlinkSync(path.join(root, "internal"), path.join(root, "work", "source-link"));

const sourceGate = hunterSourceWriteGate(root);
for (const candidate of [
  "internal/guard.go",
  "work/../internal/new.go",
  "work/source-link/new.go",
  path.join(root, "CLAUDE.md"),
]) {
  assert.equal(isHunterProtectedPath(root, candidate), true, `${candidate} must resolve to protected source`);
  const decision = sourceGate({ tool_name: "Edit", tool_input: { file_path: candidate } });
  assert.equal(decision.hookSpecificOutput?.permissionDecision, "deny", `${candidate} must be denied before tool execution`);
}
assert.equal(isHunterProtectedPath(root, "work/result.txt"), false);
assert.deepEqual(sourceGate({ tool_name: "Write", tool_input: { file_path: "work/result.txt" } }), {});
assert.deepEqual(sourceGate({ tool_name: "Read", tool_input: { file_path: "internal/guard.go" } }), {});

// Root-stray boundary: a NEW direct child of the root is refused, existing entries and subdirs stay writable.
fs.writeFileSync(path.join(root, "existing.log"), "x\n");
assert.equal(isHunterRootStrayCreate(root, "poc.pict"), true);
assert.equal(isHunterRootStrayCreate(root, path.join(root, "poc.pict")), true);
assert.equal(isHunterRootStrayCreate(root, "existing.log"), false, "existing root entry stays writable");
assert.equal(isHunterRootStrayCreate(root, "work/poc.pict"), false, "subdir artifacts stay allowed");
assert.equal(isHunterRootStrayCreate(root, "work/../poc.pict"), true, "traversal back to root is still a root create");
assert.equal(sourceGate({ tool_name: "Write", tool_input: { file_path: "poc.pict" } }).hookSpecificOutput?.permissionDecision, "deny");
assert.deepEqual(sourceGate({ tool_name: "Write", tool_input: { file_path: "existing.log" } }), {});

const profile = hunterSourceSandboxProfile(root);
assert.match(profile, /deny file-write\*/);
assert.match(profile, /internal/);
assert.doesNotMatch(profile, /subpath .*work/);

if (process.platform === "darwin" && fs.existsSync("/usr/bin/sandbox-exec")) {
  const protectedWrite = hunterSandboxCommand(root, "/bin/sh", ["-c", "set -e; printf mutated > internal/guard.go"]);
  const denied = spawnSync(protectedWrite.command, protectedWrite.args, { cwd: root, encoding: "utf8" });
  assert.equal(fs.readFileSync(path.join(root, "internal", "guard.go"), "utf8"), "protected\n");
  assert.notEqual(denied.status, 0, "protected source mutation must report failure inside the hunt child");

  const runtimeWrite = hunterSandboxCommand(root, "/bin/sh", ["-c", "printf artifact > work/result.txt"]);
  const allowed = spawnSync(runtimeWrite.command, runtimeWrite.args, { cwd: root, encoding: "utf8" });
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.equal(fs.readFileSync(path.join(root, "work", "result.txt"), "utf8"), "artifact");

  const strayCreate = hunterSandboxCommand(root, "/bin/sh", ["-c", "printf x > poc.pict"]);
  const strayRun = spawnSync(strayCreate.command, strayCreate.args, { cwd: root, encoding: "utf8" });
  assert.notEqual(strayRun.status, 0, "new root-level file must be refused inside the hunt child");
  assert.equal(fs.existsSync(path.join(root, "poc.pict")), false);
  const strayDir = spawnSync(...(() => { const w = hunterSandboxCommand(root, "/bin/mkdir", ["newdir"]); return [w.command, w.args]; })(), { cwd: root, encoding: "utf8" });
  assert.notEqual(strayDir.status, 0, "new root-level directory must be refused");
  const existingAppend = hunterSandboxCommand(root, "/bin/sh", ["-c", "printf y >> existing.log && mkdir -p work/leads/x && printf z > work/leads/x/poc.pict"]);
  const existingRun = spawnSync(existingAppend.command, existingAppend.args, { cwd: root, encoding: "utf8" });
  assert.equal(existingRun.status, 0, existingRun.stderr);
  assert.equal(fs.readFileSync(path.join(root, "existing.log"), "utf8"), "x\ny");
  assert.equal(fs.readFileSync(path.join(root, "work", "leads", "x", "poc.pict"), "utf8"), "z");

  // The wrapped child must see the structured posture field, and the posture must be true:
  // a nested sandbox-exec inside the wrapper is refused, while the same command unwrapped runs.
  const nestedProfile = "(version 1)(deny default)(allow process-exec)(allow file-read*)";
  const posture = hunterSandboxCommand(root, "/bin/sh", ["-c", `printf "$${HUNTER_SOURCE_SANDBOX_ENV}"; /usr/bin/sandbox-exec -p '${nestedProfile}' /usr/bin/true; printf " nested_rc=$?"`]);
  const postureRun = spawnSync(posture.command, posture.args, { cwd: root, encoding: "utf8" });
  assert.equal(postureRun.status, 0, postureRun.stderr);
  assert.match(postureRun.stdout, new RegExp(`^${HUNTER_SOURCE_SANDBOX_ENFORCED} nested_rc=71$`), "wrapped child must export the posture and nested sandbox-exec must fail with 71");

  // 2026-10-27 regression: hunt children switched the runtime checkout to junk branches and
  // committed, so overseer landing rejected wrong-branch all day. The runtime repo's .git must be
  // read-only inside the hunt child while read-only git still works.
  const gitRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-hunter-git-"));
  const git = (args) => spawnSync("git", ["-C", gitRoot, ...args], { encoding: "utf8" });
  assert.equal(git(["init", "-q", "-b", "main"]).status, 0);
  fs.writeFileSync(path.join(gitRoot, "tracked.txt"), "v1\n");
  assert.equal(git(["add", "tracked.txt"]).status, 0);
  assert.equal(git(["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"]).status, 0);
  const headBefore = git(["rev-parse", "HEAD"]).stdout.trim();
  assert.match(hunterSourceSandboxProfile(gitRoot), /\(subpath "[^"]*\/\.git"\)/);
  assert.equal(isHunterProtectedPath(gitRoot, ".git/HEAD"), true);
  const inHunt = (script) => {
    const w = hunterSandboxCommand(gitRoot, "/bin/sh", ["-c", script]);
    return spawnSync(w.command, w.args, { cwd: gitRoot, encoding: "utf8" });
  };
  assert.notEqual(inHunt("git checkout -q -b evil-sudo").status, 0, "hunt child must not create a branch in the runtime repo");
  assert.notEqual(inHunt("printf v2 > tracked.txt && git -c user.name=t -c user.email=t@t commit -q -am junk").status, 0, "hunt child must not commit in the runtime repo");
  assert.equal(git(["branch", "--show-current"]).stdout.trim(), "main");
  assert.equal(git(["rev-parse", "HEAD"]).stdout.trim(), headBefore);
  assert.equal(git(["show-ref", "--verify", "--quiet", "refs/heads/evil-sudo"]).status, 1);
  const reads = inHunt("git log --oneline -1 && git status --porcelain && git diff --stat");
  assert.equal(reads.status, 0, `read-only git must keep working inside the hunt child: ${reads.stderr}`);
  assert.match(reads.stdout, /init/);
  const direct = spawnSync("/usr/bin/sandbox-exec", ["-p", nestedProfile, "/usr/bin/true"], { encoding: "utf8", env: { ...process.env, [HUNTER_SOURCE_SANDBOX_ENV]: "" } });
  assert.equal(direct.status, 0, "unwrapped sandbox-exec must still apply (opposite edge)");
}

assert.deepEqual(
  subagentPolicyArgs({ role: "mutator", category: "runtime-exec", active: 1, maxConcurrent: 4 }),
  ["subagent-policy", "check", "-role", "mutator", "-category", "runtime-exec", "-active", "1", "-max-concurrent", "4"],
);

const fakeMem = path.join(root, "fake-appleworm-mem");
fs.writeFileSync(fakeMem, "#!/bin/sh\ncase \"$*\" in *deny-me*) echo denied >&2; exit 1;; *) echo allow: allowed; exit 0;; esac\n", { mode: 0o755 });
const policyEnv = { ...process.env, APPLEWORM_MEM_BIN: fakeMem, APPLEWORM_DISABLE_HUNTER_SOURCE_SANDBOX: "1" };
assert.equal(enforceSubagentPolicy(root, policyEnv, { role: "mutator", category: "runtime-exec" }).allowed, true);
assert.throws(
  () => enforceSubagentPolicy(root, policyEnv, { role: "readonly", category: "deny-me" }),
  /SUBAGENT POLICY DENIED/,
);

const disabled = hunterSandboxCommand(root, "tool", ["arg"], policyEnv, { role: "mutator", category: "runtime-exec" });
assert.deepEqual(disabled, {
  command: "tool",
  args: ["arg"],
  enforced: false,
  policy: { enforced: true, allowed: true, detail: "allow: allowed" },
});
console.log("hunter-source-sandbox: OK");

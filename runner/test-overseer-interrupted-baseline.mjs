#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { isLinkedWorktreeDir } from "./overseer-landing.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "overseer.mjs"), "utf8");

function sliceFn(name) {
  const start = source.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `missing function ${name}`);
  const next = source.indexOf("\nfunction ", start + 1);
  return source.slice(start, next < 0 ? undefined : next);
}

function preservationFixture({ protectedSource = false } = {}) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-interrupted-baseline-"));
  const git = (...args) => execFileSync("git", args, {
    cwd: repo,
    encoding: "utf8",
    env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" },
  });
  git("init", "-q");
  git("config", "user.email", "t@example.invalid");
  git("config", "user.name", "t");
  fs.mkdirSync(path.join(repo, "config"));
  const write = (file, content) => fs.writeFileSync(path.join(repo, file), content);
  const tracked = ["config/baseline.yaml", "config/arriving.yaml", "config/shared.yaml"];
  if (protectedSource) tracked.push(".gitignore");
  for (const file of tracked) write(file, "committed\n");
  git("add", "-A");
  git("commit", "-qm", "fixture baseline");
  write("config/baseline.yaml", "operator baseline patch\n");
  write("config/shared.yaml", "operator staged patch\n");
  git("add", "--", "config/shared.yaml");
  const preStatusPaths = new Set(["config/baseline.yaml", "config/shared.yaml"]);
  write("config/shared.yaml", "operator staged patch\noperator unstaged patch\n");
  write("config/arriving.yaml", "foreign patch arriving after baseline\n");
  write("config/untracked.yaml", "foreign untracked artifact\n");
  const files = [...tracked, "config/untracked.yaml"];
  if (protectedSource) {
    write(".gitignore", "operator-staged-ignore-pattern\n");
    git("add", "--", ".gitignore");
    write(".gitignore", "operator-staged-ignore-pattern\noperator-unstaged-ignore-pattern\n");
    write(".operator-local", "foreign untracked root source\n");
    files.push(".operator-local");
  }
  const snapshot = () => ({
    head: git("rev-parse", "HEAD"),
    index: fs.readFileSync(path.join(repo, ".git", "index")),
    staged: git("ls-files", "--stage", "-z"),
    worktree: files.map((file) => [file, fs.readFileSync(path.join(repo, file))]),
    status: git("status", "--porcelain", "--untracked-files=all"),
  });
  return { repo, files, preStatusPaths, snapshot };
}

function preservationContext(repo) {
  const logs = [];
  const forbiddenCalls = [];
  const forbid = (name) => () => {
    forbiddenCalls.push(name);
    throw new Error(`unattributed source must not invoke ${name}`);
  };
  const context = {
    ROOT: repo,
    path,
    console: { log: (...args) => logs.push(args.join(" ")) },
    slack: (message) => logs.push(String(message)),
    maintenanceRestartActive: () => false,
    isOverseerEditablePath: (file) => file.startsWith("config/"),
    isDisposableRuntimeGeneratedPath: () => false,
    isDurableResearchIntelPath: () => false,
    isRuntimeArtifactPath: () => false,
    // Read-only: inspects worktree pointers, never writes. The real function, so the classification under test is the shipped one.
    isLinkedWorktreeDir,
    pathExistsAtRef: () => true,
    execFileSync: (command, args, options) => {
      if (command !== "git" || !["status", "diff", "log", "rev-parse", "ls-files", "show", "cat-file", "diff-tree"].includes(args[0])) {
        return forbid(`${command} ${args.join(" ")}`)();
      }
      return execFileSync(command, args, {
        ...options,
        env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" },
      });
    },
    fs: new Proxy(fs, {
      get: (target, name) => /^(?:write|append|rm|unlink|rename|mkdir|rmdir|truncate|chmod|chown|copy|link|symlink)/.test(String(name))
        ? forbid(`fs.${String(name)}`) : target[name],
    }),
  };
  for (const name of [
    "withPathsAtHead", "restorePathsFromRef", "rollbackCommittedSelfChange",
    "enforceCommittedOverseerEdits", "overseerHealthBaseline", "gitHeadSha",
    "needsApplewormMemRebuild", "applewormMemPrecommitBuildOutput", "overseerPostChangeChecks",
    "runPostChangeCheck", "doctorRollbackBlockingNewFailLinesSince", "selfAuditStrictOk",
    "repairSkillIndexDriftCheck", "rebuildApplewormMemFromCleanCommit",
    "quarantineUntrackedArtifact",
  ]) context[name] = forbid(name);
  return { context: vm.createContext(context), logs, forbiddenCalls };
}

for (const [name, prefix] of [
  ["enforceCommittedOverseerEdits", "UNATTRIBUTED-SOURCE-PRESERVED:"],
  ["reconcileInterruptedOverseerSourceCandidates", "INTERRUPTED-SOURCE-CANDIDATES:"],
]) {
  test(`${name} preserves baseline and concurrently arriving foreign source`, () => {
    const fixture = preservationFixture();
    const before = fixture.snapshot();
    const { context, logs, forbiddenCalls } = preservationContext(fixture.repo);
    try {
      vm.runInContext(`${sliceFn("gitStatusEntries")}\n${sliceFn("dirtyOverseerSourceCandidatePaths")}\n${sliceFn(name)}\nglobalThis.run = ${name};`, context);
      const result = context.run(fixture.preStatusPaths, { doctorFails: [], selfAuditOk: true }, before.head.trim(), "verified source improvements");
      assert.deepEqual(forbiddenCalls, [], "preservation must not invoke validation, finalization, or mutation helpers");
      const report = [...logs, String(result || "")].join("\n");
      assert.ok(report.includes(prefix), `must report ${prefix}`);
      for (const file of fixture.files) assert.ok(report.includes(file), `must report preserved path ${file}`);
    } finally {
      try {
        assert.deepEqual(fixture.snapshot(), before, "HEAD, exact index bytes, staged entries, and worktree bytes must remain unchanged");
      } finally {
        fs.rmSync(fixture.repo, { recursive: true, force: true });
      }
    }
  });
}

for (const [name, prefix] of [
  ["enforceOverseerBlastRadius", "UNATTRIBUTED-PROTECTED-SOURCE-PRESERVED"],
  ["rollbackCommittedSelfChange", "POST-CHANGE-FAILED-NO-ROLLBACK"],
]) {
  test(`${name} preserves dirty shared source without ownership`, () => {
    const fixture = preservationFixture({ protectedSource: true });
    const before = fixture.snapshot();
    const { context, logs, forbiddenCalls } = preservationContext(fixture.repo);
    try {
      vm.runInContext(`${sliceFn("gitStatusEntries")}\n${sliceFn("protectedChangedPaths")}\n${sliceFn(name)}\nglobalThis.run = ${name};`, context);
      const result = context.run(before.head.trim(), fixture.files, "failed validation without ownership");
      assert.deepEqual(forbiddenCalls, [], "unknown source must never be restored, quarantined, staged, or committed");
      assert.equal(typeof result, "string", "preservation must return a diagnostic");
      assert.ok(result.startsWith(prefix), `must return ${prefix}`);
      const report = [...logs, result].join("\n");
      const reportedFiles = name === "enforceOverseerBlastRadius" ? [".gitignore", ".operator-local"] : fixture.files;
      for (const file of reportedFiles) assert.ok(report.includes(file), `must report preserved path ${file}`);
    } finally {
      try {
        assert.deepEqual(fixture.snapshot(), before, "HEAD, exact index bytes, staged entries, and worktree bytes must remain unchanged");
      } finally {
        fs.rmSync(fixture.repo, { recursive: true, force: true });
      }
    }
  });
}

// An overseer-owned linked worktree parked inside the runtime root (.overseer-owned-chain/, work/overseer-*/) is a workspace, not
// unattributed protected source: reporting it every pass was pure noise, and quarantining it would sever the worktree's admin link.
// The classification is git's own two-way worktree pointer, so a look-alike (a copied .git file, a plain directory) is still reported.
test("enforceOverseerBlastRadius skips a real linked worktree in the root but reports forged and plain look-alikes", () => {
  const fixture = preservationFixture({ protectedSource: true });
  const env = { ...process.env, GIT_OPTIONAL_LOCKS: "0" };
  const git = (...args) => execFileSync("git", ["-C", fixture.repo, ...args], { encoding: "utf8", env });
  const owned = path.join(fixture.repo, ".overseer-owned-chain");
  git("worktree", "add", "-q", "--detach", owned);
  fs.mkdirSync(path.join(fixture.repo, ".forged"));
  fs.copyFileSync(path.join(owned, ".git"), path.join(fixture.repo, ".forged", ".git"));
  fs.mkdirSync(path.join(fixture.repo, ".plain"));
  fs.writeFileSync(path.join(fixture.repo, ".plain", "x"), "untracked scratch\n");
  const before = fixture.snapshot();
  const beforeOwned = fs.readFileSync(path.join(owned, ".git"), "utf8");
  const { context, logs, forbiddenCalls } = preservationContext(fixture.repo);
  try {
    vm.runInContext(`${sliceFn("gitStatusEntries")}\n${sliceFn("protectedChangedPaths")}\n${sliceFn("enforceOverseerBlastRadius")}\nglobalThis.run = enforceOverseerBlastRadius;`, context);
    const result = context.run(before.head.trim());
    assert.deepEqual(forbiddenCalls, [], "the worktree check must stay read-only");
    const report = [...logs, String(result || "")].join("\n");
    assert.ok(!report.includes(".overseer-owned-chain"), "a real linked worktree is a workspace, not protected source");
    assert.ok(report.includes(".forged"), "a copied .git pointer has no back-pointer and must still be reported");
    assert.ok(report.includes(".plain"), "a plain untracked directory must still be reported");
    assert.ok(report.includes(".operator-local"), "the scan must reach later entries (no early abort)");
    assert.equal(fs.readFileSync(path.join(owned, ".git"), "utf8"), beforeOwned, "the worktree link is left byte-identical");
    assert.deepEqual(fixture.snapshot(), before, "HEAD, index and worktree bytes remain unchanged");
  } finally {
    fs.rmSync(fixture.repo, { recursive: true, force: true });
  }
});

const ctx = vm.createContext({});
vm.runInContext(`${sliceFn("doctorFailCheckKey")}
${sliceFn("doctorNewFailLinesSince")}
var currentFails = [];
function doctorFailLines() { return currentFails; }
globalThis.newFails = doctorNewFailLinesSince;
globalThis.setFails = (f) => { currentFails = f; };`, ctx);

// 4. Per-check delta: a different check turning red is new even when another check was red.
const base = { doctorFails: ["[FAIL] variant cache — 3 builds missing"] };
ctx.setFails([
  "[FAIL] variant cache — 4 builds missing (wording drift)",
  "[FAIL] Tart VM health — macos-x is an unselected/stale APPLEWORM-managed macOS SIP base",
]);
const fresh = ctx.newFails(base);
assert.equal(fresh.length, 1, "only the newly failing check must count");
assert.match(fresh[0], /Tart VM health/);

// 5. Opposite edge: pre-existing check with drifted wording alone never blocks.
ctx.setFails(["[FAIL] variant cache — 9 builds missing"]);
assert.deepEqual([...ctx.newFails(base)], []);

// 6. Clean baseline still reports every current FAIL.
ctx.setFails(["[FAIL] Tart VM health — x"]);
assert.equal(ctx.newFails({ doctorFails: [] }).length, 1);

console.log("test-overseer-interrupted-baseline: ok");

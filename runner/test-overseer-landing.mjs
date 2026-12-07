#!/usr/bin/env node
// Paired adversarial coverage for runner/overseer-landing.mjs: the guarded fast-forward of the runtime checkout onto verified
// overseer work. Every case runs on real git repositories (an origin, a runtime clone, linked worktrees), because the guarantees
// that matter are byte-level: a landing must never change a byte the overseer does not own, and a refusal must change nothing.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  LANDING_REJECT_CODES, OVERSEER_PASS_TRAILER, classifyOverseerTip, defaultEditablePath, ensureCommitHooks, goVerificationPackages,
  isLinkedWorktreeDir, landOverseerWork, newOverseerPassId, overseerGitEnv, pruneOverseerWorktrees, readLandingCooldowns, relatedTests,
  renderLandingContext, selfHostDeploy, verifyBudgetMs,
  verifyLandedCommit,
} from "./overseer-landing.mjs";

const fixtures = [];
process.on("exit", () => { for (const d of fixtures) fs.rmSync(d, { recursive: true, force: true }); });

const OP = { GIT_AUTHOR_NAME: "Op", GIT_AUTHOR_EMAIL: "op@example.test", GIT_COMMITTER_NAME: "Op", GIT_COMMITTER_EMAIL: "op@example.test" };
const OVERSEER_ENV = { APPLEWORM_OVERSEER_GIT_EMAIL: "overseer@appleworm.invalid", APPLEWORM_OVERSEER_GIT_NAME: "APPLEWORM Overseer" };
const PASS = newOverseerPassId("test", new Date("2026-10-17T10:00:00Z"), 4242);
const OV = overseerGitEnv(OVERSEER_ENV, PASS);

// Hermetic base env: deploy-m2 runs this harness from inside a live overseer
// pass, whose APPLEWORM_OVERSEER_PASS_ID / identity vars would otherwise leak into
// simulated operator commits and make the hook stamp a trailer on them.
const BASE_ENV = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(APPLEWORM_OVERSEER_|GIT_AUTHOR_|GIT_COMMITTER_)/.test(k)));

function git(cwd, args, env = OP) {
  return execFileSync("git", args, { cwd, encoding: "utf8", env: { ...BASE_ENV, GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", ...env } });
}
const write = (root, rel, text) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), text); };
const read = (root, rel) => fs.readFileSync(path.join(root, rel), "utf8");

// Overseer-style commit: overseer identity + the pass trailer the prepare-commit-msg hook would stamp.
function ovCommit(cwd, message, { trailer = true, env = OV } = {}) {
  git(cwd, ["add", "-A"], env);
  git(cwd, ["commit", "-q", "-m", message, ...(trailer ? ["--trailer", `${OVERSEER_PASS_TRAILER}: ${PASS}`] : [])], env);
  return git(cwd, ["rev-parse", "HEAD"], env).trim();
}

// origin (bare) <- runtime clone on main, with tracked source plus a tracked runtime-state file.
function makeWorld() {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-landing-")));
  fixtures.push(dir);
  const origin = path.join(dir, "origin.git");
  const runtime = path.join(dir, "runtime");
  git(dir, ["init", "-q", "--bare", "-b", "main", origin]);
  git(dir, ["clone", "-q", origin, runtime]);
  write(runtime, "runner/a.mjs", "export const a = 1;\n");
  write(runtime, "runner/b.mjs", "export const b = 1;\n");
  write(runtime, "cmd/tool/main.go", "package main\n\nfunc main() {}\n");
  write(runtime, "data/learning/state.json", "{\"n\":0}\n");
  write(runtime, "config/lab.yaml", "lab: 1\n");
  git(runtime, ["add", "-A"]);
  git(runtime, ["commit", "-q", "-m", "base"]);
  git(runtime, ["push", "-q", "origin", "main"]);
  const world = { dir, origin, runtime };
  world.worktree = (name, rel = `.worktrees/${name}`, extra = []) => {
    const wt = path.join(runtime, rel);
    git(runtime, ["worktree", "add", "-q", ...extra, wt]);
    return wt;
  };
  world.opts = (extra = {}) => ({
    root: runtime, env: OVERSEER_ENV, passId: PASS, fetch: false, verify: () => ({ ok: true }), ignoreMaintenance: true, ...extra,
  });
  return world;
}

// Snapshot of every byte a landing must not touch: HEAD aside, the worktree, the index and the staged diff.
function snapshot(root, files) {
  return {
    index: fs.readFileSync(path.join(root, ".git", "index")),
    ...semanticSnapshot(root, files),
  };
}

// What survives a fast-forward + `reset --keep` round trip: every staged entry (mode + blob id), the staged diff, the worktree
// bytes and the status. The raw index FILE is rewritten by any HEAD move (stat-cache fields), so it is only compared in the
// reject cases, where git must not move HEAD at all.
function semanticSnapshot(root, files) {
  return {
    stage: git(root, ["ls-files", "--stage"], OP),
    staged: git(root, ["diff", "--cached"], OP),
    bytes: files.map((f) => [f, fs.existsSync(path.join(root, f)) ? fs.readFileSync(path.join(root, f), "utf8") : null]),
    status: git(root, ["status", "--porcelain", "--untracked-files=all"], OP),
  };
}

const codes = (report) => report.rejected.map((r) => r.code);
let passed = 0;
const check = (name, fn) => { fn(); passed += 1; console.log(`ok - ${name}`); };

// 1. The ae75a978 shape: a pushed-from-a-worktree overseer commit that the runtime checkout never fast-forwarded. Unrelated
//    dirty tracked bytes (staged AND unstaged) and an untracked file must stay byte-identical, and the commit's tip is the HEAD.
check("lands an origin/main overseer commit while unrelated dirty bytes stay byte-identical", () => {
  const w = makeWorld();
  const wt = w.worktree("chain", ".overseer-owned-chain", ["--detach"]);
  write(wt, "cmd/tool/main.go", "package main\n\nfunc main() { _ = 1 }\n");
  write(wt, "cmd/tool/main_test.go", "package main\n");
  git(wt, ["add", "-A"], OV);
  git(wt, ["commit", "-q", "-m", "overseer: exclude meta nodes from chain synthesis", "--trailer", "Closes-source-request: 2026-10-16-chain-synth.md", "--trailer", `${OVERSEER_PASS_TRAILER}: ${PASS}`], OV);
  const tip = git(wt, ["rev-parse", "HEAD"], OV).trim();
  git(wt, ["push", "-q", "origin", "HEAD:main"], OV);
  git(w.runtime, ["fetch", "-q", "origin"]);
  // Runtime-state churn and an operator's in-flight edit, partly staged, plus an untracked scratch file and the worktree itself.
  write(w.runtime, "data/learning/state.json", "{\"n\":1}\n");
  git(w.runtime, ["add", "data/learning/state.json"]);
  write(w.runtime, "data/learning/state.json", "{\"n\":2}\n");
  write(w.runtime, "runner/b.mjs", "export const b = 99; // operator wip\n");
  write(w.runtime, "run_tmp/scratch.txt", "scratch\n");
  const files = ["data/learning/state.json", "runner/b.mjs", "run_tmp/scratch.txt"];
  const before = snapshot(w.runtime, files);

  const report = landOverseerWork(w.opts());
  assert.deepEqual(codes(report), [], JSON.stringify(report.rejected));
  assert.equal(git(w.runtime, ["rev-parse", "HEAD"]).trim(), tip, "HEAD must be exactly the landed tip");
  assert.equal(report.landed.length, 1);
  assert.deepEqual(report.landed[0].closes, ["2026-10-16-chain-synth.md"]);
  assert.ok(report.landed[0].paths.includes("cmd/tool/main.go"));
  const after = snapshot(w.runtime, files);
  assert.deepEqual(after.bytes, before.bytes, "dirty worktree bytes must be unchanged");
  assert.equal(after.staged, before.staged, "staged diff must be unchanged");
  assert.equal(after.status.replace(/^\?\? \.overseer-owned-chain\/\n?/m, ""), before.status.replace(/^\?\? \.overseer-owned-chain\/\n?/m, ""));
  assert.equal(read(w.runtime, "cmd/tool/main.go"), "package main\n\nfunc main() { _ = 1 }\n", "the landed bytes are now in the tree");
  assert.equal(report.reload_required, false, "a cmd/ change does not require an overseer reload");
});

// 2. Each typed reject code, one fixture per code, each asserting the checkout is untouched.
function rejectCase(code, setup, expectDetail) {
  check(`rejects with ${code} and changes nothing`, () => {
    const w = makeWorld();
    const { tip, opts = {}, mutate } = setup(w);
    if (mutate) mutate(w);
    const files = ["runner/a.mjs", "runner/b.mjs", "data/learning/state.json", "config/lab.yaml"];
    const headBefore = git(w.runtime, ["rev-parse", "HEAD"]).trim();
    const before = snapshot(w.runtime, files);
    const report = landOverseerWork(w.opts({ tips: [tip], ...opts }));
    assert.ok(LANDING_REJECT_CODES.includes(code));
    assert.deepEqual(codes(report), [code], JSON.stringify(report.rejected));
    if (expectDetail) assert.match(report.rejected[0].detail, expectDetail);
    assert.equal(git(w.runtime, ["rev-parse", "HEAD"]).trim(), headBefore, "HEAD must not move on a reject");
    assert.deepEqual(snapshot(w.runtime, files), before, "a reject must not change one byte");
  });
}

const branchWith = (w, name, edits, { trailer = true, env = OV } = {}) => {
  git(w.runtime, ["branch", name, "main"]);
  const wt = path.join(w.dir, `wt-${name.replace(/\W/g, "_")}`);
  git(w.runtime, ["worktree", "add", "-q", wt, name]);
  for (const [rel, text] of Object.entries(edits)) write(wt, rel, text);
  ovCommit(wt, `overseer: ${name}`, { trailer, env });
  git(w.runtime, ["worktree", "remove", "--force", wt]);
  return name;
};

rejectCase("maintenance", (w) => ({
  tip: branchWith(w, "overseer/m", { "runner/a.mjs": "export const a = 2;\n" }),
  opts: { ignoreMaintenance: false },
  mutate: (world) => { write(world.runtime, "data/APPLEWORM_MAINTENANCE_RESTART", "deploy\n"); },
}), /maintenance/i);

// A wrong-branch reject now only fires when self-repair CANNOT run: the checkout sits on a FOREIGN
// branch whose commit does not descend from main (a fork), so blindly fast-forwarding main to it would
// drop main's side of history. The recoverable shape (HEAD descends from main) is covered below.
rejectCase("wrong-branch", (w) => ({
  tip: branchWith(w, "overseer/w", { "runner/a.mjs": "export const a = 2;\n" }),
  mutate: (world) => {
    // A true fork: an orphan root that does NOT descend from main, so repair cannot blindly move
    // main onto it without dropping main's history.
    git(world.runtime, ["checkout", "-q", "--orphan", "side"]);
    write(world.runtime, "runner/side.mjs", "export const side = 1;\n");
    git(world.runtime, ["add", "-A"]);
    git(world.runtime, ["commit", "-q", "-m", "side forks off main"]);
  },
}), /side/);

// 2b. The 2026-10-27 incident: a hunt child `git checkout -b` left the SHARED runtime checkout on a
// foreign branch. hunter-source-sandbox restores tracked FILES but never the working BRANCH, so
// landing rejected wrong-branch and no overseer fix could reach the runtime tree (12 passes).
// When HEAD still descends from main, landing repairs the branch with byte-safe plumbing
// (update-ref + symbolic-ref) and then lands — and the repair must not touch one worktree byte.
check("self-repairs a hijacked non-main checkout (HEAD descends from main) and lands", () => {
  const w = makeWorld();
  const tip = branchWith(w, "overseer/hj", { "runner/a.mjs": "export const a = 2;\n" });
  // Hijack exactly as a hunt `git checkout -b` does, and dirty an UNRELATED file to prove byte preservation.
  git(w.runtime, ["checkout", "-q", "-b", "retrospective/CVE-2026-00000"]);
  write(w.runtime, "data/learning/state.json", "{\"n\":42}");
  const before = snapshot(w.runtime, ["data/learning/state.json", "config/lab.yaml"]);
  const report = landOverseerWork(w.opts({ tips: [tip] }));
  assert.equal(report.skipped, "", JSON.stringify(report.rejected));
  assert.deepEqual(codes(report), []);
  assert.equal(report.landed.length, 1, "the tip lands after the branch is repaired");
  assert.equal(git(w.runtime, ["symbolic-ref", "-q", "HEAD"]).trim(), "refs/heads/main", "the checkout is back on main");
  assert.equal(git(w.runtime, ["rev-parse", "HEAD"]).trim(), git(w.runtime, ["rev-parse", tip]).trim(), "HEAD advanced to the tip");
  assert.equal(read(w.runtime, "runner/a.mjs"), "export const a = 2;\n", "the tip's bytes are live");
  assert.deepEqual(snapshot(w.runtime, ["data/learning/state.json", "config/lab.yaml"]).bytes, before.bytes, "unrelated dirty bytes stay byte-identical");
});

rejectCase("diverged", (w) => {
  const tip = branchWith(w, "overseer/d", { "runner/a.mjs": "export const a = 2;\n" });
  return { tip, mutate: (world) => { write(world.runtime, "runner/b.mjs", "export const b = 2;\n"); git(world.runtime, ["commit", "-qam", "operator moves main"]); } };
}, /diverged/);

rejectCase("foreign-author", (w) => ({
  tip: branchWith(w, "overseer/f", { "runner/a.mjs": "export const a = 2;\n" }, { env: OP }),
}), /bad=.*identity/);

rejectCase("foreign-author", (w) => ({
  tip: branchWith(w, "overseer/nt", { "runner/a.mjs": "export const a = 2;\n" }, { trailer: false }),
}), /no-pass-trailer/);

rejectCase("out-of-scope", (w) => ({
  tip: branchWith(w, "overseer/o", { "runner/a.mjs": "export const a = 2;\n", "submissions/pkg/PACKAGE_STATUS.json": "{}\n" }),
}), /submissions\/pkg/);

rejectCase("dirty-overlap", (w) => ({
  tip: branchWith(w, "overseer/x", { "runner/a.mjs": "export const a = 2;\n" }),
  mutate: (world) => { write(world.runtime, "runner/a.mjs", "export const a = 1; // operator wip\n"); },
}), /runner\/a\.mjs/);

rejectCase("dirty-overlap", (w) => ({
  tip: branchWith(w, "overseer/u", { "runner/new.mjs": "export const n = 1;\n" }),
  mutate: (world) => { write(world.runtime, "runner/new.mjs", "untracked operator file in the way\n"); },
}), /runner\/new\.mjs/);

check("a staged-only overlap is dirty-overlap too (index bytes protected)", () => {
  const w = makeWorld();
  const tip = branchWith(w, "overseer/s", { "config/lab.yaml": "lab: 2\n" });
  write(w.runtime, "config/lab.yaml", "lab: staged\n");
  git(w.runtime, ["add", "config/lab.yaml"]);
  write(w.runtime, "config/lab.yaml", "lab: 1\n"); // worktree back to HEAD bytes, index still differs
  const before = snapshot(w.runtime, ["config/lab.yaml"]);
  assert.deepEqual(codes(landOverseerWork(w.opts({ tips: [tip] }))), ["dirty-overlap"]);
  assert.deepEqual(snapshot(w.runtime, ["config/lab.yaml"]), before);
});

// verify-failed: the fast-forward happened, the gate failed, and `reset --keep` returns HEAD while leaving unrelated dirt alone.
check("rejects with verify-failed, rolls back with reset --keep, unrelated dirt untouched", () => {
  const w = makeWorld();
  const tip = branchWith(w, "overseer/v", { "runner/a.mjs": "export const a = 2;\n" });
  write(w.runtime, "runner/b.mjs", "export const b = 7; // operator wip\n");
  const headBefore = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  const before = semanticSnapshot(w.runtime, ["runner/b.mjs", "runner/a.mjs"]);
  const report = landOverseerWork(w.opts({ tips: [tip], verify: () => ({ ok: false, label: "node --check runner/a.mjs", output: "SyntaxError: boom" }) }));
  assert.deepEqual(codes(report), ["verify-failed"]);
  assert.match(report.rejected[0].detail, /rolled back to/);
  assert.equal(git(w.runtime, ["rev-parse", "HEAD"]).trim(), headBefore, "HEAD must be restored");
  assert.deepEqual(semanticSnapshot(w.runtime, ["runner/b.mjs", "runner/a.mjs"]), before);
  assert.equal(report.landed.length, 0);
});

check("verify-failed does not roll back over a commit that landed on top during verification", () => {
  const w = makeWorld();
  const tip = branchWith(w, "overseer/race", { "runner/a.mjs": "export const a = 2;\n" });
  const report = landOverseerWork(w.opts({
    tips: [tip],
    verify: ({ root }) => { write(root, "runner/b.mjs", "export const b = 5;\n"); git(root, ["commit", "-qam", "concurrent commit"]); return { ok: false, label: "x", output: "y" }; },
  }));
  assert.deepEqual(codes(report), ["verify-failed"]);
  assert.match(report.rejected[0].detail, /rollback skipped/);
  assert.equal(read(w.runtime, "runner/b.mjs"), "export const b = 5;\n", "the concurrent commit survives");
});

// 3. Patch-id / content equivalence: the ae75a978-vs-255afe11 divergence. Origin has the fix under one sha, HEAD has the same
//    patch under another; reconcile with a tree-neutral merge instead of rejecting, and never touch the index or worktree.
check("reconciles a patch-equivalent diverged origin/main without touching index or worktree", () => {
  const w = makeWorld();
  const edit = { "cmd/tool/main.go": "package main\n\nfunc main() { _ = 1 }\n" };
  const originTip = branchWith(w, "overseer/o1", edit);
  git(w.runtime, ["push", "-q", "origin", `${originTip}:refs/heads/main`]);
  git(w.runtime, ["update-ref", "refs/remotes/origin/main", originTip]);
  // The runtime lands the same patch independently (a model hand-landed it), then keeps going.
  write(w.runtime, "cmd/tool/main.go", edit["cmd/tool/main.go"]);
  git(w.runtime, ["commit", "-qam", "overseer: land stranded fix (hand-landed)"], OV);
  write(w.runtime, "runner/b.mjs", "export const b = 3;\n");
  git(w.runtime, ["commit", "-qam", "later edit"]);
  write(w.runtime, "data/learning/state.json", "{\"n\":9}\n");
  git(w.runtime, ["add", "data/learning/state.json"]);
  write(w.runtime, "data/learning/state.json", "{\"n\":10}\n");
  const headBefore = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  const treeBefore = git(w.runtime, ["rev-parse", "HEAD^{tree}"]).trim();
  const before = snapshot(w.runtime, ["data/learning/state.json"]);
  assert.equal(classifyOverseerTip(w.runtime, headBefore, originTip).state, "patch-equivalent");

  const report = landOverseerWork(w.opts({ tips: [originTip] }));
  assert.deepEqual(codes(report), [], JSON.stringify(report.rejected));
  assert.equal(report.reconciled.length, 1);
  assert.equal(report.reconciled[0].equivalence, "patch-equivalent");
  assert.equal(git(w.runtime, ["rev-parse", "HEAD^{tree}"]).trim(), treeBefore, "reconcile must not change HEAD's tree");
  assert.notEqual(git(w.runtime, ["rev-parse", "HEAD"]).trim(), headBefore);
  git(w.runtime, ["merge-base", "--is-ancestor", originTip, "HEAD"]);
  git(w.runtime, ["merge-base", "--is-ancestor", headBefore, "HEAD"]);
  assert.deepEqual(snapshot(w.runtime, ["data/learning/state.json"]), before, "index and worktree must be byte-identical after a reconcile");
  // origin is now an ancestor, so the push relay can fast-forward (no force, no rebase).
  git(w.runtime, ["push", "origin", "HEAD:main"]);
  assert.equal(git(w.origin, ["rev-parse", "main"]).trim(), git(w.runtime, ["rev-parse", "HEAD"]).trim());
});

check("a local branch whose patch HEAD already carries is left alone: no history-only merge, no rejection, only the push target reconciles", () => {
  const w = makeWorld();
  const edit = { "cmd/tool/main.go": "package main\n\nfunc main() { _ = 8 }\n" };
  const dup = branchWith(w, "overseer/already", edit);
  write(w.runtime, "cmd/tool/main.go", edit["cmd/tool/main.go"]);
  git(w.runtime, ["commit", "-qam", "overseer: hand-landed"], OV);
  write(w.runtime, "runner/b.mjs", "export const b = 6;\n");
  git(w.runtime, ["commit", "-qam", "later edit"]);
  const head = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  assert.equal(classifyOverseerTip(w.runtime, head, git(w.runtime, ["rev-parse", dup]).trim()).state, "patch-equivalent");
  const sweep = landOverseerWork(w.opts({ fetch: false }));
  assert.deepEqual([codes(sweep), sweep.landed.length, sweep.reconciled.length], [[], 0, 0], JSON.stringify(sweep));
  assert.equal(git(w.runtime, ["rev-parse", "HEAD"]).trim(), head, "no merge commit is created for a local branch");
  assert.ok(sweep.already >= 1);
  // The same equivalent commit AS THE PUSH TARGET is reconciled, so HEAD can descend from origin/main.
  git(w.runtime, ["update-ref", "refs/remotes/origin/main", git(w.runtime, ["rev-parse", dup]).trim()]);
  const target = landOverseerWork(w.opts({ fetch: false }));
  assert.equal(target.reconciled.length, 1, JSON.stringify(target));
  assert.equal(target.reconciled[0].equivalence, "patch-equivalent");
  assert.notEqual(git(w.runtime, ["rev-parse", "HEAD"]).trim(), head);
});

check("a diverged tip with different content is still rejected, never merged", () => {
  const w = makeWorld();
  const tip = branchWith(w, "overseer/real", { "runner/a.mjs": "export const a = 2;\n" });
  write(w.runtime, "runner/b.mjs", "export const b = 3;\n");
  git(w.runtime, ["commit", "-qam", "operator commit"]);
  const report = landOverseerWork(w.opts({ tips: [tip] }));
  assert.deepEqual(codes(report), ["diverged"]);
  assert.equal(report.reconciled.length, 0);
  assert.equal(classifyOverseerTip(w.runtime, git(w.runtime, ["rev-parse", "HEAD"]).trim(), tip).state, "unique-clean");
});

// 4. Prune: patch-equivalent branches and clean worktrees go (archived first); unique diverged work stays and is reported.
check("prunes patch-equivalent branches+worktrees, archives them, and leaves unique diverged work", () => {
  const w = makeWorld();
  const edit = { "cmd/tool/main.go": "package main\n\nfunc main() { _ = 2 }\n" };
  const dupA = branchWith(w, "overseer/dup-a", edit);
  const dupB = branchWith(w, "overseer/dup-b", edit);
  const wtDup = w.worktree("dup-a", ".worktrees/overseer-dup-a", []);
  git(wtDup, ["checkout", "-q", dupA]);
  const unique = branchWith(w, "overseer/unique", { "runner/a.mjs": "export const a = 5;\n" });
  const detachedWt = w.worktree("det", ".overseer-det", ["--detach"]);
  // main lands the dup patch itself, then moves on so unique no longer fast-forwards.
  write(w.runtime, "cmd/tool/main.go", edit["cmd/tool/main.go"]);
  git(w.runtime, ["commit", "-qam", "overseer: hand-landed"], OV);
  write(w.runtime, "runner/a.mjs", "export const a = 4;\n");
  git(w.runtime, ["commit", "-qam", "main moves"]);
  const head = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  assert.equal(classifyOverseerTip(w.runtime, head, git(w.runtime, ["rev-parse", dupA]).trim()).state, "patch-equivalent");

  const dupShas = [dupA, dupB].map((name) => git(w.runtime, ["rev-parse", name]).trim());
  const res = pruneOverseerWorktrees({ root: w.runtime });
  const names = res.pruned.map((r) => r.tip).sort();
  assert.deepEqual(names, ["detached:.overseer-det", "overseer/dup-a", "overseer/dup-b"], JSON.stringify(res));
  assert.deepEqual(res.stranded.map((r) => r.tip), ["overseer/unique"]);
  assert.equal(res.stranded[0].state, "unique-conflict");
  assert.equal(git(w.runtime, ["branch", "--list", "overseer/dup-a"]).trim(), "");
  assert.equal(git(w.runtime, ["branch", "--list", "overseer/unique"]).trim().replace("* ", ""), "overseer/unique");
  assert.equal(fs.existsSync(wtDup), false, "the clean worktree is removed");
  assert.equal(fs.existsSync(detachedWt), false);
  // Archive refs keep the pruned commits reachable, so a wrong prune is undoable.
  for (const sha of dupShas) {
    const refs = git(w.runtime, ["for-each-ref", "--points-at", sha, "--format=%(refname)", "refs/overseer-archive/"]).trim();
    assert.match(refs, /^refs\/overseer-archive\//, `${sha} must be archived`);
  }
});

check("prune keeps a dirty worktree and a locked worktree even when their work is landed", () => {
  const w = makeWorld();
  const edit = { "cmd/tool/main.go": "package main\n\nfunc main() { _ = 3 }\n" };
  branchWith(w, "overseer/dirty", edit);
  branchWith(w, "overseer/locked", edit);
  const dirtyWt = w.worktree("dirty", ".worktrees/overseer-dirty", []);
  git(dirtyWt, ["checkout", "-q", "overseer/dirty"]);
  write(dirtyWt, "scratch.txt", "uncommitted bytes\n");
  const lockedWt = w.worktree("locked", ".worktrees/overseer-locked", []);
  git(lockedWt, ["checkout", "-q", "overseer/locked"]);
  git(w.runtime, ["worktree", "lock", lockedWt]);
  write(w.runtime, "cmd/tool/main.go", edit["cmd/tool/main.go"]);
  git(w.runtime, ["commit", "-qam", "landed"]);
  const res = pruneOverseerWorktrees({ root: w.runtime });
  assert.deepEqual(res.pruned, []);
  assert.deepEqual(res.kept.map((r) => r.why).sort(), ["worktree-dirty", "worktree-locked"]);
  assert.equal(read(dirtyWt, "scratch.txt"), "uncommitted bytes\n");
});

check("prune never touches a worktree it does not own", () => {
  const w = makeWorld();
  const edit = { "cmd/tool/main.go": "package main\n\nfunc main() { _ = 4 }\n" };
  branchWith(w, "overseer/elsewhere", edit);
  const other = path.join(w.dir, "someone-elses-worktree");
  git(w.runtime, ["worktree", "add", "-q", other, "overseer/elsewhere"]);
  write(w.runtime, "cmd/tool/main.go", edit["cmd/tool/main.go"]);
  git(w.runtime, ["commit", "-qam", "landed"]);
  const res = pruneOverseerWorktrees({ root: w.runtime });
  assert.deepEqual(res.pruned, []);
  assert.equal(res.kept[0].why, "worktree-not-overseer-owned");
  assert.ok(fs.existsSync(other));
});

// 5. Declared closure: a tip whose Closes-source-request files are already declared by commits in HEAD that touched every path
//    it touches is superseded, so the pile of duplicate branches collapses even when the patches differ.
check("a tip superseded by declared closures already in HEAD is prunable", () => {
  const w = makeWorld();
  const tip = (() => {
    git(w.runtime, ["branch", "overseer/c1", "main"]);
    const wt = path.join(w.dir, "wt-c1");
    git(w.runtime, ["worktree", "add", "-q", wt, "overseer/c1"]);
    write(wt, "cmd/tool/main.go", "package main\n\nfunc main() { _ = \"variant one\" }\n");
    git(wt, ["add", "-A"], OV);
    git(wt, ["commit", "-q", "-m", "overseer: variant one", "--trailer", "Closes-source-request: req-1.md", "--trailer", `${OVERSEER_PASS_TRAILER}: ${PASS}`], OV);
    git(w.runtime, ["worktree", "remove", "--force", wt]);
    return "overseer/c1";
  })();
  write(w.runtime, "cmd/tool/main.go", "package main\n\nfunc main() { _ = \"a different shape of the same fix\" }\n");
  git(w.runtime, ["commit", "-qam", "overseer: land fix", "-m", "Closes-source-request: req-1.md"], OV);
  const head = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  const info = classifyOverseerTip(w.runtime, head, git(w.runtime, ["rev-parse", tip]).trim());
  assert.equal(info.state, "superseded-closure", JSON.stringify(info));
  // Work HEAD already carries is neither landed nor rejected, and is NOT merged: a superseded tip's content differs from HEAD's, so
  // a tree-neutral merge would silently discard it. The prune step archives and removes it instead.
  const sweep = landOverseerWork(w.opts({ fetch: false }));
  assert.deepEqual([codes(sweep), sweep.landed.length, sweep.reconciled.length], [[], 0, 0], JSON.stringify(sweep));
  assert.equal(git(w.runtime, ["rev-parse", "HEAD"]).trim(), head, "HEAD must not move for work it already carries");
  assert.deepEqual(pruneOverseerWorktrees({ root: w.runtime }).pruned.map((r) => r.tip), ["overseer/c1"]);
  // Opposite edge: closure declared for a DIFFERENT request does not supersede it.
  const w2 = makeWorld();
  git(w2.runtime, ["branch", "overseer/c2", "main"]);
  const wt2 = path.join(w2.dir, "wt-c2");
  git(w2.runtime, ["worktree", "add", "-q", wt2, "overseer/c2"]);
  write(wt2, "cmd/tool/main.go", "package main\n\nfunc main() { _ = 77 }\n");
  git(wt2, ["add", "-A"], OV);
  git(wt2, ["commit", "-q", "-m", "overseer: other", "--trailer", "Closes-source-request: req-2.md", "--trailer", `${OVERSEER_PASS_TRAILER}: ${PASS}`], OV);
  git(w2.runtime, ["worktree", "remove", "--force", wt2]);
  write(w2.runtime, "cmd/tool/main.go", "package main\n\nfunc main() { _ = 78 }\n");
  git(w2.runtime, ["commit", "-qam", "land", "-m", "Closes-source-request: req-1.md"], OV);
  const res = pruneOverseerWorktrees({ root: w2.runtime });
  assert.deepEqual(res.pruned, []);
  assert.deepEqual(res.stranded.map((r) => r.tip), ["overseer/c2"]);
});

// 6. Operator-invoked trust (deploy from a worktree): identity/scope are waived, but dirty-overlap and the rest still apply.
check("operator-invoked trust lands an operator-authored commit but still refuses dirty overlap", () => {
  const w = makeWorld();
  const tip = branchWith(w, "overseer/op", { "runner/a.mjs": "export const a = 2;\n" }, { env: OP, trailer: false });
  assert.deepEqual(codes(landOverseerWork(w.opts({ tips: [tip], trust: "operator-invoked" }))), []);
  const w2 = makeWorld();
  const tip2 = branchWith(w2, "overseer/op2", { "runner/a.mjs": "export const a = 2;\n" }, { env: OP, trailer: false });
  write(w2.runtime, "runner/a.mjs", "wip\n");
  assert.deepEqual(codes(landOverseerWork(w2.opts({ tips: [tip2], trust: "operator-invoked" }))), ["dirty-overlap"]);
});

check("an overseer reload is required exactly when code the overseer loads landed", () => {
  const cases = [
    ["runner/a.mjs", "export const a = 2;\n", true],
    ["scripts/run-overseer.sh", "#!/bin/zsh\n# launcher\n", true],
    ["scripts/deploy-m2.sh", "#!/bin/zsh\n# deploy\n", false],
    ["config/lab.yaml", "lab: 2\n", false],
    ["cmd/tool/main.go", "package main\n\nfunc main() { _ = 2 }\n", false],
  ];
  for (const [file, body, expected] of cases) {
    const w = makeWorld();
    const tip = branchWith(w, `overseer/reload-${file.replace(/\W/g, "_")}`, { [file]: body });
    const report = landOverseerWork(w.opts({ tips: [tip] }));
    assert.deepEqual(codes(report), [], JSON.stringify(report.rejected));
    assert.equal(report.reload_required, expected, `${file}: reload_required`);
  }
});

check("landing sweeps origin/main, overseer branches and detached worktrees; foreign tips never land", () => {
  const w = makeWorld();
  const a = branchWith(w, "overseer/a", { "config/lab.yaml": "lab: 3\n" });
  const wt = w.worktree("d", ".worktrees/overseer-d", ["--detach"]);
  // detached worktree is stacked on branch a
  git(wt, ["checkout", "-q", "--detach", a], OV);
  write(wt, "runner/b.mjs", "export const b = 4;\n");
  ovCommit(wt, "overseer: stacked on a");
  const foreign = branchWith(w, "overseer/foreign", { "runner/a.mjs": "export const a = 9;\n" }, { env: OP, trailer: false });
  const report = landOverseerWork(w.opts({ tips: undefined, fetch: false }));
  assert.equal(report.landed.length >= 1, true, JSON.stringify(report));
  assert.equal(read(w.runtime, "config/lab.yaml"), "lab: 3\n");
  assert.equal(read(w.runtime, "runner/b.mjs"), "export const b = 4;\n", "the stacked detached tip lands on top of a");
  // The foreign tip was cut from the old main; once a and the stacked tip landed it stopped being a descendant, and the check
  // order is structural first (diverged), identity second. Its identity rejection is pinned by the dedicated foreign-author cases.
  assert.ok(report.rejected.some((r) => r.tip === "overseer/foreign" && r.code === "diverged"), JSON.stringify(report.rejected));
  assert.equal(read(w.runtime, "runner/a.mjs"), "export const a = 1;\n", `foreign work must not land (${foreign})`);
  assert.equal(git(w.runtime, ["branch", "--contains", git(w.runtime, ["rev-parse", foreign]).trim(), "--list", "main"]).trim(), "", "main must not contain the foreign commit");
});

// 7. selfHostDeploy: typed results, atomic CLI rebuild, no SSH, no hunter interaction.
check("selfHostDeploy: refuses dirty-overlap, rebuilds the CLI atomically, schedules reload for runner changes", () => {
  const w = makeWorld();
  const binPath = path.join(w.runtime, "bin", "appleworm-mem");
  const built = [];
  const rebuild = ({ head, binPath: p }) => { built.push(head); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(`${p}.tmp`, "bin"); fs.renameSync(`${p}.tmp`, p); return { ok: true, output: "" }; };
  const cli = branchWith(w, "overseer/cli", { "cmd/tool/main.go": "package main\n\nfunc main() { _ = 5 }\n" });
  const base = { ...w.opts({ trust: "operator-invoked" }), binPath, rebuild };
  const first = selfHostDeploy({ ...base, tip: cli });
  assert.equal(first.code, "cli-rebuilt", JSON.stringify(first));
  assert.equal(built.length, 1);
  assert.equal(fs.readFileSync(binPath, "utf8"), "bin");
  assert.equal(fs.existsSync(`${binPath}.tmp`), false, "no temp file is left behind");
  const stateFile = path.join(w.runtime, "data", "APPLEWORM_SELF_HOST_DEPLOYED_HEAD");
  const head1 = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  assert.equal(fs.readFileSync(stateFile, "utf8").trim(), head1, "a completed cli-rebuilt deploy records its head");
  const run = branchWith(w, "overseer/runner", { "runner/a.mjs": "export const a = 6;\n" });
  const second = selfHostDeploy({ ...base, tip: run });
  assert.equal(second.code, "reload-scheduled", JSON.stringify(second));
  assert.deepEqual(second.reload_paths, ["runner/a.mjs"]);
  assert.equal(fs.readFileSync(stateFile, "utf8").trim(), head1, "reload-scheduled must NOT record: the verify/restart flow that follows can still fail");
  // The deploy script records after the full flow succeeds; until then a repeat call keeps answering reload-scheduled.
  assert.equal(selfHostDeploy({ ...base, tip: run }).code, "reload-scheduled");
  execFileSync("node", [new URL("./overseer-landing.mjs", import.meta.url).pathname, "--record-deployed-head", "--root", w.runtime], { encoding: "utf8" });
  assert.equal(fs.readFileSync(stateFile, "utf8").trim(), git(w.runtime, ["rev-parse", "HEAD"]).trim());
  const headNow = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  assert.equal(selfHostDeploy({ ...base, tip: run, binInfo: () => ({ rev: headNow, modified: false }) }).code, "current", "after the recorded flow, with a binary built from HEAD, nothing is pending");
  assert.equal(selfHostDeploy({ ...base, tip: run, binInfo: () => ({ rev: headNow, modified: true }) }).code, "cli-rebuilt", "a binary stamped vcs.modified is rebuilt");
  // dirty overlap -> typed refusal, nothing moves
  const clash = branchWith(w, "overseer/clash", { "runner/b.mjs": "export const b = 8;\n" });
  write(w.runtime, "runner/b.mjs", "operator wip\n");
  const headBefore = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  const third = selfHostDeploy({ ...base, tip: clash });
  assert.equal(third.code, "refused-dirty-overlap", JSON.stringify(third));
  assert.equal(git(w.runtime, ["rev-parse", "HEAD"]).trim(), headBefore);
  assert.equal(read(w.runtime, "runner/b.mjs"), "operator wip\n");
  // a failing CLI build is a typed refusal, not a silent success
  const w2 = makeWorld();
  const cli2 = branchWith(w2, "overseer/cli2", { "cmd/tool/main.go": "package main\n\nfunc main() { _ = 6 }\n" });
  const bad = selfHostDeploy({ ...w2.opts({ trust: "operator-invoked" }), binPath: path.join(w2.runtime, "bin", "appleworm-mem"), tip: cli2, rebuild: () => ({ ok: false, output: "boom" }) });
  assert.equal(bad.code, "refused-build-failed");
  assert.equal(selfHostDeploy({ ...base, tip: "no-such-ref" }).code, "refused-bad-tip");
});

check("selfHostDeploy refuses a deploying worktree with uncommitted tracked changes", () => {
  const w = makeWorld();
  const wt = w.worktree("deploying", ".worktrees/overseer-deploying", ["--detach"]);
  write(wt, "runner/a.mjs", "export const a = 3; // uncommitted\n");
  const res = selfHostDeploy({ ...w.opts({ trust: "operator-invoked" }), sourceRoot: wt, tip: "HEAD", rebuild: () => ({ ok: true }) });
  assert.equal(res.code, "refused-dirty-worktree");
});

// 8. Trust-rule and helper unit checks.
check("pass ids, identity env and editable-path parity", () => {
  assert.match(PASS, /^overseer-20261017T100000Z-p4242-ntest$/);
  const env = overseerGitEnv({ APPLEWORM_OVERSEER_GIT_EMAIL: "x@y.z" }, PASS);
  assert.equal(env.GIT_AUTHOR_EMAIL, "x@y.z");
  assert.equal(env.GIT_COMMITTER_EMAIL, "x@y.z");
  assert.equal(env.APPLEWORM_OVERSEER_PASS_ID, PASS);
  for (const p of ["cmd/appleworm-mem/main.go", "internal/x/y.go", "runner/overseer.mjs", "scripts/deploy-m2.sh", "skills/a/SKILL.md", "docs/a.md", "README.md", "go.mod"]) assert.equal(defaultEditablePath(p), true, p);
  for (const p of ["submissions/x/PACKAGE_STATUS.json", "data/learning/state.json", "bin/appleworm-mem", "logs/a.log", ".env"]) assert.equal(defaultEditablePath(p), false, p);
  const src = fs.readFileSync(new URL("./overseer.mjs", import.meta.url), "utf8");
  for (const prefix of ["config/", "campaigns/", "cmd/", "internal/", "runner/", "scripts/", "skills/", "docs/", "memory-snapshot/"]) {
    assert.ok(src.includes(`p.startsWith("${prefix}")`), `overseer.mjs isOverseerEditablePath must still cover ${prefix} (parity with overseer-landing.mjs)`);
  }
});

check("isLinkedWorktreeDir recognizes only real linked worktrees of this repo", () => {
  const w = makeWorld();
  const wt = w.worktree("real", ".overseer-owned-chain", ["--detach"]);
  assert.equal(isLinkedWorktreeDir(w.runtime, ".overseer-owned-chain"), true);
  assert.equal(isLinkedWorktreeDir(w.runtime, ".overseer-owned-chain/"), true);
  fs.mkdirSync(path.join(w.runtime, "forged"));
  fs.copyFileSync(path.join(wt, ".git"), path.join(w.runtime, "forged", ".git"));
  assert.equal(isLinkedWorktreeDir(w.runtime, "forged"), false, "a copied .git pointer has no back-pointer to it");
  fs.mkdirSync(path.join(w.runtime, "plain"));
  assert.equal(isLinkedWorktreeDir(w.runtime, "plain"), false);
  assert.equal(isLinkedWorktreeDir(w.runtime, "missing"), false);
  assert.equal(isLinkedWorktreeDir(w.runtime, "."), false);
});

check("renderLandingContext lists what the model must act on and stays bounded", () => {
  const text = renderLandingContext(
    { landed: [{ tip: "overseer/a", short: "abc", commits: 1, paths: ["runner/a.mjs"], closes: ["r.md"] }], reconciled: [], rejected: [{ tip: "overseer/b", short: "def", code: "dirty-overlap", detail: "x", actionable: true }, { tip: "origin/main", short: "123", code: "diverged", detail: "y", actionable: false }] },
    { pruned: [{ tip: "overseer/c", short: "999", state: "patch-equivalent", archived: "refs/overseer-archive/c" }], stranded: [{ tip: "overseer/d", short: "777", state: "unique-conflict", ahead: 1, behind: 3, closes: [], worktree: "" }] },
    { receipts: [{ file: "r.md" }] },
  );
  assert.match(text, /landed: overseer\/a@abc/);
  assert.match(text, /rejected: overseer\/b@def code=dirty-overlap/);
  assert.doesNotMatch(text, /origin\/main@123/, "non-actionable origin rejects stay out of the prompt");
  assert.match(text, /stranded: overseer\/d@777 state=unique-conflict/);
  assert.match(text, /drained: r\.md/);
  assert.ok(renderLandingContext({ landed: Array.from({ length: 80 }, (_, i) => ({ tip: `overseer/${i}`, short: "x", paths: [], closes: [] })) }, {}, {}, 300).length <= 300);
  assert.equal(renderLandingContext({}, {}, {}), "");
});

check("hooks: ensureCommitHooks installs the pass-trailer hook and the hook stamps the trailer", () => {
  const w = makeWorld();
  fs.mkdirSync(path.join(w.runtime, "scripts"), { recursive: true });
  fs.copyFileSync(new URL("../scripts/install-autopush-hook.sh", import.meta.url), path.join(w.runtime, "scripts", "install-autopush-hook.sh"));
  assert.equal(ensureCommitHooks(w.runtime), "installed");
  assert.equal(ensureCommitHooks(w.runtime), "present");
  write(w.runtime, "runner/a.mjs", "export const a = 11;\n");
  git(w.runtime, ["add", "-A"], { ...OV, APPLEWORM_OVERSEER_PASS_ID: PASS });
  git(w.runtime, ["commit", "-q", "-m", "hooked"], { ...OV, APPLEWORM_OVERSEER_PASS_ID: PASS });
  assert.equal(git(w.runtime, ["log", "-1", `--format=%(trailers:key=${OVERSEER_PASS_TRAILER},valueonly)`]).trim(), PASS);
  write(w.runtime, "runner/a.mjs", "export const a = 12;\n");
  git(w.runtime, ["commit", "-qam", "operator commit, no pass id"], OP);
  assert.equal(git(w.runtime, ["log", "-1", `--format=%(trailers:key=${OVERSEER_PASS_TRAILER},valueonly)`]).trim(), "", "operator commits get no trailer");
});

check("verifyLandedCommit runs the commit's own tests in a clean snapshot and fails on a broken file", () => {
  const w = makeWorld();
  write(w.runtime, "runner/test-x.mjs", "import assert from 'node:assert/strict'; assert.equal(1, 1);\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "good"]);
  const good = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  write(w.runtime, "runner/test-x.mjs", "import assert from 'node:assert/strict'; assert.equal(1, 2);\n");
  write(w.runtime, "runner/broken.mjs", "export const = ;\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "bad"]);
  const bad = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  write(w.runtime, "runner/a.mjs", "export const a = 'dirty live bytes that must not matter';\n");
  assert.equal(verifyLandedCommit({ root: w.runtime, newHead: good, changed: ["runner/test-x.mjs"] }).ok, true);
  const fail = verifyLandedCommit({ root: w.runtime, newHead: bad, changed: ["runner/broken.mjs"] });
  assert.equal(fail.ok, false);
  assert.match(fail.label, /node --check runner\/broken\.mjs/);
  const failTest = verifyLandedCommit({ root: w.runtime, newHead: bad, changed: ["runner/test-x.mjs"] });
  assert.equal(failTest.ok, false);
  assert.match(failTest.label, /node runner\/test-x\.mjs/);
  assert.equal(read(w.runtime, "runner/a.mjs"), "export const a = 'dirty live bytes that must not matter';\n", "verification never touches the live tree");
});

// 9. Change-scoped, budgeted verification. The self-host gate used to be the full suite; it stalled and the fix never shipped.
check("relatedTests: exact name, family, mention and self-changed tests, in priority order, capped", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-related-")); fixtures.push(dir);
  for (const [rel, body] of Object.entries({
    "runner/foo.mjs": "export {};\n", "runner/test-foo.mjs": "", "runner/test-foo-extra.mjs": "", "runner/foo.test.mjs": "",
    "runner/test-mentions.mjs": "import './foo.mjs';\n", "runner/test-unrelated.mjs": "// nothing\n",
    "scripts/bar.py": "", "scripts/test_bar.py": "", "scripts/test-bar-more.sh": "#!/bin/bash\n", "scripts/test-other.sh": "#!/bin/bash\n",
  })) write(dir, rel, body);
  const touchFoo = relatedTests(dir, ["runner/foo.mjs"]);
  assert.deepEqual(touchFoo.run, ["runner/foo.test.mjs", "runner/test-foo.mjs", "runner/test-foo-extra.mjs", "runner/test-mentions.mjs"]);
  assert.equal(touchFoo.skipped, 0);
  assert.deepEqual(relatedTests(dir, ["scripts/bar.py"]).run, ["scripts/test_bar.py", "scripts/test-bar-more.sh"], "exact name first, then the shell family member; test-other.sh is unrelated");
  assert.deepEqual(relatedTests(dir, ["runner/test-unrelated.mjs"]).run, ["runner/test-unrelated.mjs"], "a test the commit changed always runs");
  assert.deepEqual(relatedTests(dir, ["docs/readme.md", "cmd/x/main.go"]).run, [], "files with no test mapping select nothing");
  for (let i = 0; i < 30; i += 1) write(dir, `runner/test-foo-fam${String(i).padStart(2, "0")}.mjs`, "");
  const capped = relatedTests(dir, ["runner/foo.mjs"]);
  assert.equal(capped.run.length, 24, "the run list is capped");
  assert.equal(capped.skipped, 10, "the overflow is reported, not silently dropped");
  assert.equal(capped.run[0], "runner/foo.test.mjs", "best matches survive the cap");
});

const GO_MOD = "module example.test/m\n\ngo 1.21\n";
function makeGoWorld() {
  const w = makeWorld();
  write(w.runtime, "go.mod", GO_MOD);
  write(w.runtime, "internal/a/a.go", "package a\n\nfunc A() int { return 1 }\n");
  write(w.runtime, "internal/a/a_test.go", "package a\n\nimport \"testing\"\n\nfunc TestCompiles(t *testing.T) { _ = A() }\n");
  write(w.runtime, "internal/b/b.go", "package b\n\nimport \"example.test/m/internal/a\"\n\nfunc B() int { return a.A() + 1 }\n");
  write(w.runtime, "internal/b/b_test.go", "package b\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {\n\tif B() != 2 {\n\t\tt.Fatalf(\"B()=%d\", B())\n\t}\n}\n");
  write(w.runtime, "internal/d/d.go", "package d\n\nfunc D() int { return 4 }\n");
  write(w.runtime, "internal/d/d_test.go", "package d\n\nimport \"testing\"\n\nfunc TestD(t *testing.T) {\n\tt.Fatal(\"unrelated package must not run\")\n}\n");
  write(w.runtime, "cmd/c/main.go", "package main\n\nimport \"example.test/m/internal/a\"\n\nfunc main() { _ = a.A() }\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "go fixture"]);
  return w;
}

check("goVerificationPackages: touched packages plus their direct importers only", () => {
  const w = makeGoWorld();
  const res = goVerificationPackages(w.runtime, ["internal/a/a.go", "runner/a.mjs"], Date.now() + 120000);
  assert.deepEqual(res.touched, ["internal/a"]);
  assert.deepEqual(res.importers, ["cmd/c", "internal/b"], "direct importers, no unrelated package");
  assert.deepEqual(goVerificationPackages(w.runtime, ["runner/a.mjs"], Date.now() + 1000), { touched: [], importers: [] });
});

check("verifyLandedCommit runs go test for the touched package and its importers, never an unrelated package", () => {
  const w = makeGoWorld();
  // a_test.go only compiles A(); the break shows up solely in the IMPORTER's test.
  write(w.runtime, "internal/a/a.go", "package a\n\nfunc A() int { return 7 }\n");
  git(w.runtime, ["commit", "-qam", "break the importer"]);
  const bad = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  const fail = verifyLandedCommit({ root: w.runtime, newHead: bad, changed: ["internal/a/a.go"], budgetMs: 300000 });
  assert.equal(fail.ok, false, JSON.stringify(fail));
  assert.match(fail.label, /go test/);
  assert.match(fail.output, /internal\/b|TestB|B\(\)=/, "the importer's failure is what surfaced");
  assert.doesNotMatch(fail.output, /unrelated package must not run/, "d is neither touched nor an importer");
  write(w.runtime, "internal/a/a.go", "package a\n\nfunc A() int { return 1 }\n");
  write(w.runtime, "internal/a/a_extra.go", "package a\n\nfunc extra() {}\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "good change"]);
  const good = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  const ok = verifyLandedCommit({ root: w.runtime, newHead: good, changed: ["internal/a/a.go", "internal/a/a_extra.go"], budgetMs: 300000 });
  assert.equal(ok.ok, true, JSON.stringify(ok));
  // vet is part of the gate: a printf-verb misuse compiles but must not land
  write(w.runtime, "internal/a/vetme.go", "package a\n\nimport \"fmt\"\n\nfunc vetme() { _ = fmt.Sprintf(\"%d\", \"not an int\") }\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "vet failure"]);
  const vet = verifyLandedCommit({ root: w.runtime, newHead: git(w.runtime, ["rev-parse", "HEAD"]).trim(), changed: ["internal/a/vetme.go"], budgetMs: 300000 });
  assert.equal(vet.ok, false);
  assert.match(vet.label, /go vet/);
});

check("a verification that overruns its budget is a typed verify-timeout, promptly, and never hangs", () => {
  const w = makeWorld();
  write(w.runtime, "runner/test-slow.mjs", "setTimeout(() => {}, 60000);\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "slow test"]);
  const head = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  const started = Date.now();
  const res = verifyLandedCommit({ root: w.runtime, newHead: head, changed: ["runner/test-slow.mjs"], budgetMs: 3000 });
  assert.equal(res.ok, false);
  assert.equal(res.code, "verify-timeout", JSON.stringify(res));
  assert.ok(Date.now() - started < 20000, "the verifier returned long before the 60s test would have");
  // Budget already spent before any check -> same typed code, without running anything.
  const spent = verifyLandedCommit({ root: w.runtime, newHead: head, changed: ["runner/test-slow.mjs"], budgetMs: 1 });
  assert.equal(spent.code, "verify-timeout");
  // Opposite edge: a genuine failure is verify-failed (no timeout code), and a passing test within budget passes.
  write(w.runtime, "runner/test-fails.mjs", "process.exit(3);\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "failing test"]);
  const failing = verifyLandedCommit({ root: w.runtime, newHead: git(w.runtime, ["rev-parse", "HEAD"]).trim(), changed: ["runner/test-fails.mjs"], budgetMs: 60000 });
  assert.equal(failing.ok, false);
  assert.equal(failing.code, undefined, "a real failure carries no timeout code");
  assert.equal(verifyBudgetMs({ APPLEWORM_OVERSEER_LANDING_VERIFY_BUDGET_SEC: "90" }), 90000);
  assert.equal(verifyBudgetMs({ APPLEWORM_OVERSEER_LANDING_VERIFY_BUDGET_SEC: "garbage" }), 600000);
  assert.equal(verifyBudgetMs({}), 600000);
});

check("shell bundles retain the global deadline and genuine failure classification", () => {
  const w = makeWorld();
  write(w.runtime, "scripts/test-bundle.sh", "#!/bin/bash\nexit 7\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "shell failure"]);
  const failed = verifyLandedCommit({ root: w.runtime, newHead: git(w.runtime, ["rev-parse", "HEAD"]).trim(), changed: ["scripts/test-bundle.sh"], budgetMs: 3000 });
  assert.equal(failed.ok, false);
  assert.equal(failed.code, undefined, "a real shell failure is never relabeled a timeout");
  write(w.runtime, "scripts/test-bundle.sh", "#!/bin/bash\nwhile :; do :; done\n");
  git(w.runtime, ["add", "-A"]);
  git(w.runtime, ["commit", "-qm", "hung shell"]);
  const started = Date.now();
  const timedOut = verifyLandedCommit({ root: w.runtime, newHead: git(w.runtime, ["rev-parse", "HEAD"]).trim(), changed: ["scripts/test-bundle.sh"], budgetMs: 3000 });
  assert.equal(timedOut.ok, false);
  assert.equal(timedOut.code, "verify-timeout");
  assert.ok(Date.now() - started < 20000, "aggregate shell budget is capped by the remaining global deadline");
});

check("landing maps verify-timeout to its own reject code, rolls back, and keeps unrelated dirt", () => {
  const w = makeWorld();
  const tip = branchWith(w, "overseer/slowtip", { "runner/a.mjs": "export const a = 2;\n" });
  write(w.runtime, "runner/b.mjs", "export const b = 7; // operator wip\n");
  const headBefore = git(w.runtime, ["rev-parse", "HEAD"]).trim();
  const before = semanticSnapshot(w.runtime, ["runner/a.mjs", "runner/b.mjs"]);
  const report = landOverseerWork(w.opts({ tips: [tip], verify: () => ({ ok: false, code: "verify-timeout", label: "go test ./cmd/x", output: "overran" }) }));
  assert.deepEqual(codes(report), ["verify-timeout"], JSON.stringify(report.rejected));
  assert.ok(LANDING_REJECT_CODES.includes("verify-timeout"));
  assert.equal(git(w.runtime, ["rev-parse", "HEAD"]).trim(), headBefore);
  assert.deepEqual(semanticSnapshot(w.runtime, ["runner/a.mjs", "runner/b.mjs"]), before);
});

check("a tip whose exact sha already failed verification is on cooldown: rejected without re-verifying", () => {
  const w = makeWorld();
  const tip = branchWith(w, "overseer/cool", { "runner/a.mjs": "export const a = 2;\n" });
  const sha = git(w.runtime, ["rev-parse", tip]).trim();
  let verifyCalls = 0;
  const verify = () => { verifyCalls += 1; return { ok: true }; };
  const now = Math.floor(Date.now() / 1000);
  const cooled = landOverseerWork(w.opts({ tips: [tip], verify, cooldowns: new Map([[sha.slice(0, 12), { code: "verify-failed", ts: now - 60, until: now + 3600 }]]) }));
  assert.deepEqual(codes(cooled), ["verify-failed"], JSON.stringify(cooled.rejected));
  assert.equal(cooled.rejected[0].cooldown, true);
  assert.match(cooled.rejected[0].detail, /cooldown/);
  assert.equal(verifyCalls, 0, "no verification is spent on a cooled-down commit");
  // A NEW commit (the model's repair) has a new sha and is evaluated immediately.
  const wt = path.join(w.dir, "wt-cool-fix");
  git(w.runtime, ["worktree", "add", "-q", wt, tip]);
  write(wt, "runner/a.mjs", "export const a = 3;\n");
  ovCommit(wt, "overseer: repaired");
  git(w.runtime, ["worktree", "remove", "--force", wt]);
  const fixed = landOverseerWork(w.opts({ tips: [tip], verify, cooldowns: new Map([[sha.slice(0, 12), { code: "verify-failed", ts: now - 60, until: now + 3600 }]]) }));
  assert.deepEqual(codes(fixed), []);
  assert.equal(verifyCalls, 1);
  assert.equal(fixed.landed.length, 1);
});

check("readLandingCooldowns reads only recent verify-* rejections from the ledger tail", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-cooldown-")); fixtures.push(dir);
  const ledger = path.join(dir, "overseer_landing.jsonl");
  const now = 1_000_000;
  fs.writeFileSync(ledger, [
    { ts: now - 100, rejected: [{ sha: "aaaaaaaaaaaa", code: "verify-failed" }, { sha: "bbbbbbbbbbbb", code: "dirty-overlap" }] },
    { ts: now - 200, rejected: [{ sha: "cccccccccccc", code: "verify-timeout" }] },
    { ts: now - 7 * 3600, rejected: [{ sha: "dddddddddddd", code: "verify-failed" }] },
  ].map((r) => JSON.stringify(r)).join("\n") + "\nnot json\n");
  const map = readLandingCooldowns(ledger, now);
  assert.deepEqual([...map.keys()].sort(), ["aaaaaaaaaaaa", "cccccccccccc"]);
  assert.equal(map.get("cccccccccccc").code, "verify-timeout");
  assert.equal(readLandingCooldowns(path.join(dir, "absent.jsonl"), now).size, 0);
});

check("a pass-level verification budget stops later tips with verify-timeout, to be retried next pass", () => {
  const w = makeWorld();
  const a = branchWith(w, "overseer/pa", { "config/lab.yaml": "lab: 5\n" });
  const wt = path.join(w.dir, "wt-pb");
  git(w.runtime, ["worktree", "add", "-q", "-b", "overseer/pb", wt, a]);
  write(wt, "runner/b.mjs", "export const b = 5;\n");
  ovCommit(wt, "overseer: second");
  git(w.runtime, ["worktree", "remove", "--force", wt]);
  const slowVerify = () => { const end = Date.now() + 25; while (Date.now() < end) { /* spend measurable time */ } return { ok: true }; };
  const report = landOverseerWork(w.opts({ tips: ["overseer/pa", "overseer/pb"], verify: slowVerify, passVerifyBudgetMs: 5 }));
  assert.equal(report.landed.length, 1, JSON.stringify(report.landed));
  assert.deepEqual(codes(report), ["verify-timeout"]);
  assert.match(report.rejected[0].detail, /pass-level verification budget/);
  assert.equal(read(w.runtime, "runner/b.mjs"), "export const b = 1;\n", "the second tip did not land");
});

console.log(`test-overseer-landing: ${passed} checks passed`);

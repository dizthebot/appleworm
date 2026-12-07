// Overseer landing: the missing "land my own fixes" half of the overseer's source-repair loop.
//
// The overseer commits fixes in owned worktrees and branches (overseer/*, detached .overseer-* worktrees) and
// pushes them to origin, but nothing moved the RUNTIME checkout's HEAD onto them. Measured 2026-10-17:
// `HEAD...origin/main` was `0 1` (ae75a978 pushed from a worktree, never fast-forwarded), 16 overseer/* branches
// each carried one unmerged commit (8 re-implemented one chain.go filter), 25 worktrees existed, and the
// source-request oracle reads runtime HEAD, so every unlanded fix kept its request `unfixed`.
//
// Everything below keys on git objects and typed trailers, never on message prose:
//
//   landOverseerWork        fast-forward HEAD onto verified overseer work (origin/main, overseer/*, detached overseer
//                           worktrees), or reconcile a diverged tip whose content HEAD already has with a tree-neutral
//                           merge commit so the push relay can fast-forward origin.
//   pruneOverseerWorktrees  archive + delete overseer/* branches (and remove clean overseer worktrees) whose work is
//                           already in HEAD; report the rest as stranded rows for the model.
//   selfHostDeploy          the deploy-m2.sh path for callers already on the runtime host: land, rebuild bin/appleworm-mem
//                           atomically, report a typed result. Never SSH, never a file copy, never touches a hunter child.
//
// TRUST RULE. A commit in HEAD..tip is landable only if
//   author email == committer email == APPLEWORM_OVERSEER_GIT_EMAIL     (injected into every git child of an overseer pass
//                                                                   as GIT_AUTHOR_*/GIT_COMMITTER_*)
//   AND it carries an `Appleworm-Pass-Id: overseer-<ts>-p<pid>-n<n>` trailer   (stamped by the prepare-commit-msg hook from
//                                                                   APPLEWORM_OVERSEER_PASS_ID, so the model cannot forget it)
// Operator, relay and hunter commits use the operator identity and carry no trailer, so an operator push to origin/main
// never becomes an un-gated deploy: operator work reaches the runtime through scripts/deploy-m2.sh, which has the full
// health gates and the rewind guard. A tip that adds NOTHING HEAD lacks (patch-equivalent, or merge-tree no-op) needs no
// provenance at all: reconciling it changes history, not content. This is an accident/provenance guard, not a boundary
// against a same-uid process that forges both fields; scope (editable paths), disjointness from dirty tracked paths and
// the maintenance marker are enforced independently. Operator-invoked deploys (`trust: "operator-invoked"`) skip the
// identity and scope checks because the operator's explicit deploy is the authorization.
//
// Each rejection carries exactly one typed code, checked in this order: maintenance, wrong-branch, diverged,
// foreign-author, out-of-scope, dirty-overlap, merge-failed, then (after the fast-forward) verify-failed.
//
// NEVER MUTATE FOREIGN BYTES. Landing is `git merge --ff-only <sha>` over paths proven disjoint from every dirty tracked
// path (staged or not) and from untracked files in the way; the reconcile merge uses plumbing (commit-tree + a
// compare-and-swap update-ref on an identical tree), so it touches neither index nor worktree. A failed verification
// rolls back with `git reset --keep`, which refuses rather than clobbers.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { declaredClosuresFromMessage } from "./pipeline-metrics.mjs";

export const OVERSEER_PASS_TRAILER = "Appleworm-Pass-Id";
export const OVERSEER_GIT_EMAIL_DEFAULT = "overseer@appleworm.invalid";
export const OVERSEER_GIT_NAME_DEFAULT = "APPLEWORM Overseer";
export const OVERSEER_ARCHIVE_REF_PREFIX = "refs/overseer-archive/";
export const LANDING_REJECT_CODES = Object.freeze([
  "maintenance", "wrong-branch", "diverged", "foreign-author", "out-of-scope", "dirty-overlap", "merge-failed", "verify-failed", "verify-timeout",
]);
// The tip's work is already part of HEAD, so its branch/worktree is only clutter.
export const LANDED_TIP_STATES = Object.freeze(["ancestor", "patch-equivalent", "content-equivalent", "superseded-closure"]);
export const SELF_HOST_DEPLOYED_HEAD_FILE = path.join("data", "APPLEWORM_SELF_HOST_DEPLOYED_HEAD");

const FS = "\x1f";
const RS = "\x1e";
const PASS_ID_RE = /^overseer-\d{8}T\d{6}Z-p\d+-n[A-Za-z0-9._-]+$/;
const MAX_TIP_COMMITS = 100;
const MAX_SWEEPS = 8;
// `git cherry` hashes every HEAD-only commit since the merge base; a branch cut thousands of commits ago
// (variant-map-canonical: 4366) is classified by content instead of paying that on every pass.
const CHERRY_BEHIND_LIMIT = 400;
// Linked worktrees the overseer owns: candidates for landing, removable once landed. Anchored at the repo root.
const OVERSEER_WORKTREE_PATTERNS = [/^\.overseer[^/]*$/, /^\.worktrees\/overseer[^/]*$/, /^work\/overseer-[^/]+$/, /^tmp\/overseer-[^/]+$/];
// Source authority for callers without the overseer's own predicate (the deploy CLI). The in-process caller injects
// isOverseerEditablePath; a parity test pins the two together.
const EDITABLE_PREFIXES = ["cmd/", "internal/", "runner/", "scripts/", "skills/", "docs/", "config/", "campaigns/", "memory-snapshot/"];
const EDITABLE_ROOT_FILES = new Set(["AGENTS.md", "CLAUDE.md", "Makefile", "go.mod", "go.sum", "package.json", "package-lock.json"]);
const CLI_PATH_RE = /^(?:cmd\/|internal\/|go\.mod$|go\.sum$)/;
// Source the hunters execute: a change here is picked up by each loop at its own cycle boundary and needs deploy-m2.sh's verify flow.
const HUNTER_EXEC_PATH_RE = /^(?:runner\/|scripts\/|prompts\/)/;
// Source the OVERSEER process itself loads (its modules and its launcher). Narrower than the above: a landed deploy-m2.sh or hunter
// prompt changes nothing the running overseer has loaded, so it must not cost a restart.
const OVERSEER_RELOAD_PATH_RE = /^(?:runner\/|scripts\/run-overseer\.sh$)/;

export function defaultEditablePath(p) {
  p = String(p || "").trim();
  return EDITABLE_ROOT_FILES.has(p) || EDITABLE_PREFIXES.some((prefix) => p.startsWith(prefix)) || p.endsWith(".md");
}

// ---- identity ------------------------------------------------------------------------------------------------

export function overseerGitIdentity(env = process.env) {
  const email = String(env.APPLEWORM_OVERSEER_GIT_EMAIL || "").trim() || OVERSEER_GIT_EMAIL_DEFAULT;
  const name = String(env.APPLEWORM_OVERSEER_GIT_NAME || "").trim() || OVERSEER_GIT_NAME_DEFAULT;
  return { name, email };
}

// Env every git child of an overseer pass inherits. GIT_* beats repo/global user.* config, so the model's own
// `git commit` and the deterministic committers carry the overseer identity without cooperating.
export function overseerGitEnv(env = process.env, passId = "") {
  const { name, email } = overseerGitIdentity(env);
  const out = { GIT_AUTHOR_NAME: name, GIT_AUTHOR_EMAIL: email, GIT_COMMITTER_NAME: name, GIT_COMMITTER_EMAIL: email };
  if (passId) out.APPLEWORM_OVERSEER_PASS_ID = passId;
  return out;
}

export function newOverseerPassId(label, now = new Date(), pid = process.pid) {
  const stamp = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  return `overseer-${stamp}-p${pid}-n${String(label).replace(/[^A-Za-z0-9._-]/g, "_")}`;
}

// ---- git plumbing ----------------------------------------------------------------------------------------------

function git(root, args, { env, timeout = 30000 } = {}) {
  try {
    const out = execFileSync("git", args, {
      cwd: root, encoding: "utf8", timeout, maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...(env || {}) },
    });
    return { ok: true, out: String(out), err: "" };
  } catch (e) {
    return { ok: false, out: String(e.stdout || ""), err: String(e.stderr || e.message || "") };
  }
}

// Read-only queries must not refresh the index: a lock taken here would race the actors being protected.
const RO = { env: { GIT_OPTIONAL_LOCKS: "0" } };

const lines = (text) => String(text || "").split("\n").map((s) => s.trim()).filter(Boolean);

function clip(text, n = 240) {
  const s = String(text || "").replace(/\s+/g, " ").trim();
  return s.length > n ? `${s.slice(0, n)}...` : s;
}

function rev(root, ref) {
  const r = git(root, ["rev-parse", "--verify", "-q", `${ref}^{commit}`], RO);
  return r.ok ? r.out.trim() : "";
}

const isAncestor = (root, a, b) => git(root, ["merge-base", "--is-ancestor", a, b], RO).ok;

function countRange(root, range) {
  const r = git(root, ["rev-list", "--count", range], RO);
  return r.ok ? Number(r.out.trim()) || 0 : 0;
}

function pathsBetween(root, from, to, filter = "") {
  return git(root, ["diff", "--name-only", "--no-renames", "-z", ...(filter ? [`--diff-filter=${filter}`] : []), from, to], RO)
    .out.split("\0").filter(Boolean);
}

// Every tracked path with staged or unstaged changes (rename sources included).
function dirtyTrackedPaths(root) {
  const parts = git(root, ["status", "--porcelain", "-z", "--untracked-files=no"], RO).out.split("\0");
  const out = new Set();
  for (let i = 0; i < parts.length; i += 1) {
    const entry = parts[i];
    if (entry.length < 4) continue;
    out.add(entry.slice(3));
    if (/[RC]/.test(entry.slice(0, 2)) && parts[i + 1]) { out.add(parts[i + 1]); i += 1; }
  }
  return out;
}

function logRecords(root, args, format) {
  const r = git(root, ["log", `--format=${format}${RS}`, ...args], RO);
  return r.out.split(RS).map((rec) => rec.replace(/^\n+/, "")).filter(Boolean).map((rec) => rec.split(FS));
}

function closesIn(records) {
  const out = [];
  for (const [, body] of records) for (const name of declaredClosuresFromMessage(body)) if (!out.includes(name)) out.push(name);
  return out;
}

// ---- worktrees ---------------------------------------------------------------------------------------------------

export function listWorktrees(root) {
  const out = [];
  let cur = null;
  for (const line of String(git(root, ["worktree", "list", "--porcelain"], RO).out).split("\n")) {
    if (line.startsWith("worktree ")) {
      cur = { path: line.slice("worktree ".length), head: "", branch: "", detached: false, locked: false, prunable: false };
      out.push(cur);
    } else if (!cur) {
      continue;
    } else if (line.startsWith("HEAD ")) cur.head = line.slice(5);
    else if (line.startsWith("branch ")) cur.branch = line.slice(7);
    else if (line === "detached") cur.detached = true;
    else if (line.startsWith("locked")) cur.locked = true;
    else if (line.startsWith("prunable")) cur.prunable = true;
  }
  return out;
}

export function isOverseerWorktreePath(root, wtPath) {
  const rel = path.relative(path.resolve(root), path.resolve(wtPath));
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return false;
  return OVERSEER_WORKTREE_PATTERNS.some((re) => re.test(rel.split(path.sep).join("/")));
}

// Is `rel` (relative to `root`) a directory that is a linked worktree of THIS repository? A `.git` FILE saying
// `gitdir: <common>/worktrees/<name>` is not enough on its own (anything can write that file); the admin dir's own
// `gitdir` back-pointer must name this exact `.git` file, which only `git worktree add` produces. Used by the
// blast-radius guard so a worktree parked inside the repo root is not reported as dirty source.
export function isLinkedWorktreeDir(root, rel) {
  try {
    const dir = path.join(root, String(rel || "").replace(/\/+$/, ""));
    if (dir === path.resolve(root)) return false;
    const dotGit = path.join(dir, ".git");
    if (!fs.lstatSync(dotGit).isFile()) return false;
    const m = /^gitdir:\s*(.+)$/m.exec(fs.readFileSync(dotGit, "utf8"));
    if (!m) return false;
    const admin = fs.realpathSync(path.resolve(dir, m[1].trim()));
    const common = git(root, ["rev-parse", "--path-format=absolute", "--git-common-dir"], RO).out.trim();
    if (!common || path.dirname(admin) !== path.join(fs.realpathSync(common), "worktrees")) return false;
    return fs.realpathSync(fs.readFileSync(path.join(admin, "gitdir"), "utf8").trim()) === fs.realpathSync(dotGit);
  } catch {
    return false;
  }
}

// ---- tip classification ----------------------------------------------------------------------------------------

// Where does `sha` stand relative to `head`?
//   ancestor              already part of HEAD
//   descendant            HEAD is an ancestor of it (fast-forwardable)
//   patch-equivalent      every tip-only commit has an identical patch in HEAD (git cherry; no merges)
//   content-equivalent    merging it into HEAD yields HEAD's own tree (merge-tree no-op)
//   superseded-closure    every tip-only commit declares Closes-source-request files that commits already in HEAD
//                         declared, and those commits touched every path the tip touches
//   unique-clean|conflict diverged work HEAD lacks (merge-tree clean / conflicting)
export function classifyOverseerTip(root, head, sha) {
  const info = { sha, state: "", ahead: 0, behind: 0, closes: [], paths: [], stale_base: false };
  if (isAncestor(root, sha, head)) return { ...info, state: "ancestor" };
  info.ahead = countRange(root, `${head}..${sha}`);
  info.behind = countRange(root, `${sha}..${head}`);
  const tipRecords = logRecords(root, [`--max-count=${MAX_TIP_COMMITS}`, `${head}..${sha}`], `%H${FS}%B`);
  info.closes = closesIn(tipRecords);
  const base = git(root, ["merge-base", head, sha], RO).out.trim();
  info.paths = base ? pathsBetween(root, base, sha).slice(0, 12) : [];
  if (isAncestor(root, head, sha)) return { ...info, state: "descendant" };
  const equivalence = contentEquivalence(root, head, sha, info);
  if (equivalence) return { ...info, state: equivalence };
  if (supersededByDeclaredClosure(root, head, sha, base, tipRecords)) return { ...info, state: "superseded-closure" };
  return { ...info, state: git(root, ["merge-tree", "--write-tree", head, sha], RO).ok ? "unique-clean" : "unique-conflict" };
}

function contentEquivalence(root, head, sha, info) {
  if (info.behind <= CHERRY_BEHIND_LIMIT) {
    const marks = lines(git(root, ["cherry", head, sha], RO).out).map((l) => l[0]);
    const merges = git(root, ["rev-list", "--count", "--min-parents=2", `${head}..${sha}`], RO).out.trim();
    if (marks.length && marks.every((m) => m === "-") && merges === "0") return "patch-equivalent";
  } else {
    info.stale_base = true;
  }
  const headTree = git(root, ["rev-parse", `${head}^{tree}`], RO).out.trim();
  const mt = git(root, ["merge-tree", "--write-tree", head, sha], RO);
  return mt.ok && headTree && mt.out.split("\n")[0].trim() === headTree ? "content-equivalent" : "";
}

function supersededByDeclaredClosure(root, head, sha, base, tipRecords) {
  if (!tipRecords.length || !base) return false;
  const wanted = new Set();
  for (const [, body] of tipRecords) {
    const names = declaredClosuresFromMessage(body);
    if (!names.length) return false;
    names.forEach((n) => wanted.add(n));
  }
  const declared = new Set();
  const covered = new Set();
  const headDecl = git(root, ["log", "--fixed-strings", "--grep=Closes-source-request:", "--max-count=2000", `--format=%H${FS}%B${RS}`, `${sha}..${head}`], RO);
  for (const rec of headDecl.out.split(RS)) {
    const [h, body] = rec.replace(/^\n+/, "").split(FS);
    if (!h || !body) continue;
    const names = declaredClosuresFromMessage(body).filter((n) => wanted.has(n));
    if (!names.length) continue;
    names.forEach((n) => declared.add(n));
    for (const p of git(root, ["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", "-z", h.trim()], RO).out.split("\0")) if (p) covered.add(p);
  }
  if (![...wanted].every((n) => declared.has(n))) return false;
  const tipPaths = pathsBetween(root, base, sha);
  return tipPaths.length > 0 && tipPaths.every((p) => covered.has(p));
}

// ---- trust rule --------------------------------------------------------------------------------------------------

export function checkTipProvenance(root, head, sha, env = process.env) {
  const { email } = overseerGitIdentity(env);
  const want = email.toLowerCase();
  const records = logRecords(root, ["--reverse", `--max-count=${MAX_TIP_COMMITS + 1}`, `${head}..${sha}`],
    `%H${FS}%ae${FS}%ce${FS}%(trailers:key=${OVERSEER_PASS_TRAILER},valueonly,separator=%x2c)`);
  const bad = [];
  for (const [h, ae, ce, trailer] of records) {
    const short = String(h).trim().slice(0, 12);
    if (String(ae).trim().toLowerCase() !== want || String(ce).trim().toLowerCase() !== want) bad.push({ sha: short, why: "identity" });
    else if (!String(trailer || "").trim()) bad.push({ sha: short, why: "no-pass-trailer" });
    else if (!String(trailer).split(",").every((t) => PASS_ID_RE.test(t.trim()))) bad.push({ sha: short, why: "bad-pass-id" });
  }
  return { ok: bad.length === 0 && records.length <= MAX_TIP_COMMITS, commits: records.length, bad, expect: email };
}

// ---- verification ------------------------------------------------------------------------------------------------

// Bounded, change-scoped verification of a landed commit. The self-host path used to inherit the full gate (the whole Go suite
// plus ~25 harnesses); it stalled for tens of minutes, the model gave up and interrupted it, and the fix never shipped. This runs
// only what the commit's change set can affect, inside a hard wall-clock budget, and answers with a typed `verify-timeout` instead
// of hanging. The full suite stays with operator deploys from the local checkout (deploy-m2.sh over SSH).
export const VERIFY_BUDGET_MS_DEFAULT = 600000;
const VERIFY_MAX_TESTS = 24;
const VERIFY_MAX_IMPORTER_PKGS = 12;
const NODE_TEST_TIMEOUT_MS = 120000;
const PY_TEST_TIMEOUT_MS = 180000;
// Shell bundles run several independently bounded checks; cap the aggregate with the overall verifier budget.
const SH_TEST_TIMEOUT_MS = VERIFY_BUDGET_MS_DEFAULT;

export function verifyBudgetMs(env = process.env) {
  const sec = Number(String(env.APPLEWORM_OVERSEER_LANDING_VERIFY_BUDGET_SEC ?? "").trim());
  return Number.isFinite(sec) && sec > 0 ? sec * 1000 : VERIFY_BUDGET_MS_DEFAULT;
}

// Run one check inside the remaining budget. A check that overruns (ETIMEDOUT, the structured signal from the child-process
// layer, never output text) or finds the budget already spent is `verify-timeout`; any other failure is a plain failure.
function runCheck(cwd, cmd, args, timeoutMs, deadline) {
  const label = `${cmd} ${args.join(" ")}`.slice(0, 160);
  const left = deadline - Date.now();
  if (left <= 0) return { ok: false, code: "verify-timeout", label, output: "verification budget exhausted before this check ran" };
  try {
    execFileSync(cmd, args, { cwd, stdio: ["ignore", "pipe", "pipe"], timeout: Math.min(timeoutMs, left), killSignal: "SIGKILL", maxBuffer: 16 * 1024 * 1024 });
    return null;
  } catch (e) {
    return { ok: false, ...(e.code === "ETIMEDOUT" ? { code: "verify-timeout" } : {}), label, output: clip(`${e.stdout || ""}${e.stderr || ""}${e.message || ""}`, 600) };
  }
}

function firstLine(tree, file) {
  try { return fs.readFileSync(path.join(tree, file), "utf8").split("\n")[0] || ""; } catch { return ""; }
}

// Same per-file syntax gates as scriptSyntaxCheck in runner/overseer.mjs.
function syntaxCheckFor(tree, file) {
  if (/\.(?:mjs|js)$/.test(file)) return ["node", ["--check", file]];
  if (file.endsWith(".py")) return ["python3", ["-I", "-c", "import ast,sys;ast.parse(open(sys.argv[1],'rb').read())", file]];
  if (file.endsWith(".sh")) return [/zsh/.test(firstLine(tree, file)) ? "zsh" : "bash", ["-n", file]];
  return null;
}

function testRunnerFor(tree, file) {
  if (/^runner\/(?:test-[^/]+\.mjs|[^/]+\.test\.mjs)$/.test(file)) return ["node", [file], NODE_TEST_TIMEOUT_MS];
  if (/^scripts\/test[-_][^/]+\.py$/.test(file)) return ["python3", [file], PY_TEST_TIMEOUT_MS];
  if (/^scripts\/test-[^/]+\.sh$/.test(file)) return [/zsh/.test(firstLine(tree, file)) ? "zsh" : "bash", [file], SH_TEST_TIMEOUT_MS];
  return null;
}

// Tests a change set can affect, derived from the diff and the tree (no list of test names to maintain), best matches first:
//   0 the commit added or changed the test itself      1 exact name (runner/x.mjs -> test-x.mjs, x.test.mjs, scripts/test_x.py)
//   2 name family (test-x-*.mjs)                       3 the test's source mentions the touched file by name
export function relatedTests(tree, files) {
  const tests = [];
  for (const dir of ["runner", "scripts"]) {
    let names = [];
    try { names = fs.readdirSync(path.join(tree, dir)); } catch { /* absent dir: no tests there */ }
    for (const name of names) if (testRunnerFor(tree, `${dir}/${name}`)) tests.push(`${dir}/${name}`);
  }
  const rank = new Map();
  const add = (rel, pri) => { if (!rank.has(rel) || rank.get(rel) > pri) rank.set(rel, pri); };
  const present = files.filter((f) => fs.existsSync(path.join(tree, f)));
  for (const f of present) if (tests.includes(f)) add(f, 0);
  for (const f of present) {
    if (!/^(?:runner|scripts)\//.test(f) || tests.includes(f)) continue;
    const base = path.posix.basename(f);
    const stem = base.replace(/\.[^.]+$/, "");
    for (const t of tests) {
      const tb = path.posix.basename(t);
      if ([`test-${stem}.mjs`, `${stem}.test.mjs`, `test-${stem}.sh`, `test_${stem}.py`, `test-${stem}.py`].includes(tb)) add(t, 1);
      else if (tb.startsWith(`test-${stem}-`) || tb.startsWith(`test_${stem}_`)) add(t, 2);
      else {
        let body = "";
        try { body = fs.readFileSync(path.join(tree, t), "utf8"); } catch { body = ""; }
        if (body.includes(base)) add(t, 3);
      }
    }
  }
  const ordered = [...rank.entries()].sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0])).map(([rel]) => rel);
  return { run: ordered.slice(0, VERIFY_MAX_TESTS), skipped: Math.max(0, ordered.length - VERIFY_MAX_TESTS) };
}

// Go packages the change set touched, plus the packages that import them directly (a signature change breaks the importer's
// build or tests, not the touched package's). `go list` supplies the import graph; nothing is guessed from names.
export function goVerificationPackages(tree, files, deadline) {
  const touched = [...new Set(files.filter((f) => f.endsWith(".go") && /^(?:cmd|internal)\//.test(f)).map((f) => path.posix.dirname(f)))].sort();
  if (!touched.length) return { touched, importers: [] };
  let mod = "";
  try { mod = (/^module\s+(\S+)/m.exec(fs.readFileSync(path.join(tree, "go.mod"), "utf8")) || [])[1] || ""; } catch { mod = ""; }
  if (!mod) return { touched, importers: [] };
  const left = deadline - Date.now();
  if (left <= 0) return { touched, importers: [] };
  let listing = "";
  try {
    listing = execFileSync("go", ["list", "-f", "{{.ImportPath}}|{{join .Imports \" \"}} {{join .TestImports \" \"}} {{join .XTestImports \" \"}}", "./cmd/...", "./internal/..."],
      { cwd: tree, encoding: "utf8", timeout: Math.min(120000, left), killSignal: "SIGKILL", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 16 * 1024 * 1024 });
  } catch { return { touched, importers: [] }; }
  const touchedImports = new Set(touched.map((d) => `${mod}/${d}`));
  const importers = [];
  for (const line of listing.split("\n")) {
    const [pkg, imports = ""] = line.split("|");
    if (!pkg || touchedImports.has(pkg) || !pkg.startsWith(`${mod}/`)) continue;
    if (imports.split(/\s+/).some((i) => touchedImports.has(i))) importers.push(pkg.slice(mod.length + 1));
  }
  return { touched, importers: importers.sort().slice(0, VERIFY_MAX_IMPORTER_PKGS) };
}

// Hermetic verification of a landed commit: a clean snapshot of `newHead`, so unrelated dirty bytes in the live checkout (another
// actor's work in progress) can neither fail nor mask the result and build output never lands in the live tree. Runs, in order and
// inside one deadline: per-file syntax; `go build` of the module (compile errors anywhere); `go vet` and `go test` for the touched
// Go packages plus their direct importers; then the tests the change set can affect (relatedTests). -trimpath keeps the Go cache
// shareable across snapshots. Returns { ok: true, tests, skipped } or { ok: false, code?, label, output }.
export function verifyLandedCommit({ root, newHead, changed, env = process.env, budgetMs }) {
  const deadline = Date.now() + (budgetMs || verifyBudgetMs(env));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-landing-verify-"));
  const tree = path.join(tmp, "tree");
  const gitEnv = { ...process.env, GIT_OPTIONAL_LOCKS: "0" };
  try {
    for (const [args, cwd] of [[["clone", "--shared", "--no-checkout", "--quiet", root, tree], root], [["checkout", "--detach", "--quiet", newHead], tree]]) {
      try {
        execFileSync("git", args, { cwd, stdio: ["ignore", "pipe", "pipe"], timeout: 120000, env: gitEnv });
      } catch (e) {
        return { ok: false, label: `git ${args[0]} (verify snapshot)`, output: clip(`${e.stderr || ""}${e.message || ""}`, 300) };
      }
    }
    // Untracked dependency trees are not in the snapshot; link the live ones so a test never fails for a missing install.
    for (const dep of ["runner/node_modules"]) {
      try { if (fs.existsSync(path.join(root, dep))) fs.symlinkSync(path.join(root, dep), path.join(tree, dep)); } catch { /* best effort */ }
    }
    const files = changed.filter((f) => fs.existsSync(path.join(tree, f)));
    for (const f of files) {
      const syntax = syntaxCheckFor(tree, f);
      const fail = syntax && runCheck(tree, syntax[0], syntax[1], 60000, deadline);
      if (fail) return fail;
    }
    const goChanged = files.some((f) => f.endsWith(".go") || f === "go.mod" || f === "go.sum");
    if (goChanged) {
      const fail = runCheck(tree, "go", ["build", "-trimpath", "./cmd/...", "./internal/..."], 240000, deadline);
      if (fail) return fail;
      const { touched, importers } = goVerificationPackages(tree, files, deadline);
      const toPkg = (d) => `./${d}`;
      if (touched.length) {
        const vet = runCheck(tree, "go", ["vet", "-trimpath", ...touched.map(toPkg)], 240000, deadline);
        if (vet) return vet;
      }
      const testPkgs = [...touched, ...importers].map(toPkg);
      if (testPkgs.length) {
        // The inner -timeout outlives the outer kill by a minute: the outer ETIMEDOUT is the typed signal, the inner one only
        // guarantees an orphaned test binary dies shortly after its parent is killed.
        const outer = Math.max(1000, Math.min(420000, deadline - Date.now()));
        const fail = runCheck(tree, "go", ["test", "-trimpath", "-count=1", `-timeout=${Math.ceil(outer / 1000) + 60}s`, ...testPkgs], 420000, deadline);
        if (fail) return fail;
      }
    }
    const tests = relatedTests(tree, files);
    for (const f of tests.run) {
      const runner = testRunnerFor(tree, f);
      const fail = runner && runCheck(tree, runner[0], runner[1], runner[2], deadline);
      if (fail) return fail;
    }
    return { ok: true, tests: tests.run.length, skipped: tests.skipped };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// A sha whose verification failed or timed out is not re-verified every pass: the result for an unchanged commit is the same, and
// a hung verifier would otherwise cost its whole budget at the start of every hourly pass. The model's fix is a NEW sha (merge
// main, repair), which is evaluated immediately. Rows come from the landing ledger (overseer_landing.jsonl), keyed by short sha.
export const VERIFY_COOLDOWN_SEC_DEFAULT = 6 * 3600;
export function readLandingCooldowns(ledgerFile, nowSec = Math.floor(Date.now() / 1000), windowSec = VERIFY_COOLDOWN_SEC_DEFAULT) {
  const out = new Map();
  let text = "";
  try {
    const fd = fs.openSync(ledgerFile, "r");
    try {
      const size = fs.fstatSync(fd).size;
      const len = Math.min(size, 262144);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, size - len);
      text = buf.toString("utf8");
    } finally { fs.closeSync(fd); }
  } catch { return out; }
  for (const line of text.split("\n")) {
    let row; try { row = JSON.parse(line); } catch { continue; }
    if (!row || !Number.isFinite(row.ts) || nowSec - row.ts > windowSec) continue;
    for (const r of row.rejected || []) {
      if ((r.code === "verify-failed" || r.code === "verify-timeout") && r.sha) out.set(String(r.sha).slice(0, 12), { code: r.code, ts: row.ts, until: row.ts + windowSec });
    }
  }
  return out;
}

// The prepare-commit-msg hook stamps the Appleworm-Pass-Id trailer the trust rule requires. It lives in the shared hooks dir, so
// linked worktrees inherit it; deploy-m2.sh installs it, and this re-installs it if a checkout lost it (a missing hook would make
// every overseer commit a silent `foreign-author` rejection). Returns present | installed | failed:<why>.
export function ensureCommitHooks(root) {
  const hook = git(root, ["rev-parse", "--git-path", "hooks/prepare-commit-msg"], RO).out.trim();
  const abs = hook ? path.resolve(root, hook) : "";
  try {
    if (abs && fs.readFileSync(abs, "utf8").includes("APPLEWORM overseer pass trailer")) return "present";
  } catch { /* not installed yet */ }
  const installer = path.join(root, "scripts", "install-autopush-hook.sh");
  if (!fs.existsSync(installer)) return "failed:installer-missing";
  try {
    execFileSync("sh", [installer, root], { cwd: root, stdio: ["ignore", "pipe", "pipe"], timeout: 30000 });
    return "installed";
  } catch (e) {
    return `failed:${clip(e.stderr || e.message, 100)}`;
  }
}

// ---- landing ---------------------------------------------------------------------------------------------------

function collectCandidates(root, remote, branch) {
  const found = [];
  const add = (name, sha, kind) => { if (sha) found.push({ name, sha, kind }); };
  add(`${remote}/${branch}`, rev(root, `refs/remotes/${remote}/${branch}`), "origin");
  for (const line of lines(git(root, ["for-each-ref", "--format=%(refname) %(objectname)", "refs/heads/overseer/"], RO).out)) {
    const [ref, sha] = line.split(" ");
    add(ref.slice("refs/heads/".length), sha, "branch");
  }
  for (const wt of listWorktrees(root)) {
    if (wt.detached && wt.head && !wt.prunable && isOverseerWorktreePath(root, wt.path)) add(`detached:${path.relative(root, wt.path)}`, wt.head, "detached");
  }
  const bySha = new Map();
  for (const c of found) {
    const cur = bySha.get(c.sha);
    if (cur) cur.also.push(c.name);
    else bySha.set(c.sha, { ...c, also: [] });
  }
  return [...bySha.values()];
}

function maintenanceMarkerActive(root, env = process.env, nowMs = Date.now()) {
  const seconds = Number(env.APPLEWORM_MAINTENANCE_RESTART_GRACE_SEC || "900");
  const graceMs = Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : 900000;
  try {
    return Math.max(0, nowMs - fs.statSync(path.join(root, "data", "APPLEWORM_MAINTENANCE_RESTART")).mtimeMs) <= graceMs;
  } catch {
    return false;
  }
}

// A hunt child can leave the SHARED runtime checkout on a foreign branch (`git checkout -b`);
// hunter-source-sandbox.mjs warns about it and hunt-orchestrator restores tracked FILES but never
// the working BRANCH, so every later overseer landing returned wrong-branch and no fix could reach
// the runtime tree (measured 2026-10-27: the checkout sat on retrospective/CVE-2026-86914 and 12
// landing passes rejected). Repair is byte-safe plumbing for the common case: HEAD already descends
// from the target branch, so the branch ref and symbolic HEAD are moved with update-ref +
// symbolic-ref, which touch neither the index nor one worktree byte, and every dirty/staged/untracked
// file survives. If HEAD does NOT descend from the branch (a foreign fork), repair is skipped and the
// caller keeps the existing wrong-branch reject, because deciding which side loses history is a
// judgement this must not make blind.
function repairCheckoutBranch(root, branch) {
  const branchRef = `refs/heads/${branch}`;
  const head = rev(root, "HEAD");
  const target = rev(root, branchRef);
  if (!head || !target) return { repaired: false, reason: "no HEAD or no target branch" };
  if (!isAncestor(root, target, head)) return { repaired: false, reason: `HEAD does not descend from ${branchRef}` };
  const setRef = git(root, ["update-ref", branchRef, head, target]);
  if (!setRef.ok) return { repaired: false, reason: `update-ref failed: ${clip(setRef.err, 120)}` };
  const setHead = git(root, ["symbolic-ref", "HEAD", branchRef]);
  if (!setHead.ok) {
    git(root, ["update-ref", branchRef, target, head]);
    return { repaired: false, reason: `symbolic-ref failed: ${clip(setHead.err, 120)}` };
  }
  return { repaired: true, from: head, branch };
}

function reject(cand, code, detail, extra = {}) {
  return { tip: cand.name, also: cand.also || [], sha: cand.sha, short: cand.sha.slice(0, 12), code, detail, actionable: cand.kind !== "origin", ...extra };
}

// opts: root, env, tips[] (explicit refs/shas; skips fetch), trust ("overseer" | "operator-invoked"), isEditablePath,
// maintenanceActive(), ignoreMaintenance, verify({root,oldHead,newHead,changed}) -> {ok,label?,output?}, passId, dryRun,
// fetch (default true), log.
export function landOverseerWork(opts = {}) {
  const root = path.resolve(opts.root || process.cwd());
  const env = opts.env || process.env;
  const remote = env.APPLEWORM_GIT_PUSH_REMOTE || "origin";
  const branch = !env.APPLEWORM_GIT_PUSH_BRANCH || env.APPLEWORM_GIT_PUSH_BRANCH === "HEAD" ? "main" : env.APPLEWORM_GIT_PUSH_BRANCH; // same rule as appleworm-git-push-relay.sh
  const ctx = {
    env, passId: opts.passId || env.APPLEWORM_OVERSEER_PASS_ID || "", isEditable: opts.isEditablePath || defaultEditablePath,
    operator: opts.trust === "operator-invoked", verify: opts.verify || verifyLandedCommit,
    pushTarget: "",
  };
  const log = opts.log || (() => {});
  const cooldowns = opts.cooldowns instanceof Map ? opts.cooldowns : new Map();
  const passBudgetMs = opts.passVerifyBudgetMs || 2 * verifyBudgetMs(env);
  let verifySpentMs = 0;
  const report = {
    schema: 1, root, pass_id: ctx.passId, head_before: rev(root, "HEAD"), head_after: "", skipped: "", fetch: "skipped",
    landed: [], reconciled: [], rejected: [], already: 0, reload_required: false,
  };
  report.head_after = report.head_before;
  const global = (code, detail) => {
    report.skipped = code;
    report.rejected.push({ tip: "*", also: [], sha: "", short: "", code, detail, actionable: false });
    return report;
  };
  const maintenance = opts.maintenanceActive || (() => maintenanceMarkerActive(root, env));
  if (!opts.ignoreMaintenance && maintenance()) return global("maintenance", "APPLEWORM_MAINTENANCE_RESTART marker is fresh; a deploy owns the checkout");
  let headRef = git(root, ["symbolic-ref", "-q", "HEAD"], RO).out.trim();
  if (headRef !== `refs/heads/${branch}`) {
    const beforeRef = headRef;
    const repair = opts.repairBranch === false ? { repaired: false, reason: "disabled" } : repairCheckoutBranch(root, branch);
    if (repair.repaired) {
      headRef = git(root, ["symbolic-ref", "-q", "HEAD"], RO).out.trim();
      log(`repaired checkout branch ${beforeRef || "detached"} -> refs/heads/${branch} (byte-safe: HEAD descends from ${branch})`);
    }
    if (headRef !== `refs/heads/${branch}`) {
      const why = repair.repaired ? "" : ` (self-repair skipped: ${repair.reason})`;
      return global("wrong-branch", `runtime checkout is on ${headRef || "a detached HEAD"}; landing only advances refs/heads/${branch}${why}`);
    }
  }

  let candidates;
  if (opts.tips && opts.tips.length) {
    candidates = opts.tips.map((t) => ({ name: t, sha: rev(root, t), kind: "explicit", also: [] })).filter((c) => c.sha);
  } else {
    if (opts.fetch !== false) {
      const f = git(root, ["fetch", "--no-tags", "--quiet", remote, `+refs/heads/${branch}:refs/remotes/${remote}/${branch}`], {
        timeout: 60000, env: { GIT_TERMINAL_PROMPT: "0", GIT_SSH_COMMAND: env.GIT_SSH_COMMAND || "ssh -o BatchMode=yes -o ConnectTimeout=15" },
      });
      report.fetch = f.ok ? "ok" : `failed: ${clip(f.err, 120)}`;
    }
    candidates = collectCandidates(root, remote, branch);
  }

  ctx.pushTarget = rev(root, `refs/remotes/${remote}/${branch}`);
  const attempted = new Map();
  for (let sweep = 0; sweep < MAX_SWEEPS; sweep += 1) {
    const head = rev(root, "HEAD");
    const sweepRejected = [];
    let already = 0;
    let acted = false;
    const ranked = candidates.map((c) => ({ ...c, ahead: countRange(root, `${head}..${c.sha}`) }))
      .sort((a, b) => a.ahead - b.ahead || a.name.localeCompare(b.name));
    for (const cand of ranked) {
      if (attempted.has(cand.sha)) { sweepRejected.push(attempted.get(cand.sha)); continue; }
      if (isAncestor(root, cand.sha, head)) { already += 1; continue; }
      const verdict = evaluateCandidate(root, head, cand, ctx);
      if (verdict.kind === "already") { already += 1; continue; }
      if (verdict.kind === "reject") { sweepRejected.push(verdict.row); continue; }
      if (verdict.kind === "land") {
        const cool = cooldowns.get(cand.sha.slice(0, 12));
        if (cool && !opts.dryRun) {
          const row = reject(cand, cool.code, `cooldown: this exact commit already ${cool.code === "verify-timeout" ? "timed out" : "failed"} verification at ${new Date(cool.ts * 1000).toISOString()}; push a new commit (git merge main, repair) to re-evaluate it before ${new Date(cool.until * 1000).toISOString()}`, { paths: verdict.paths.slice(0, 12), cooldown: true });
          attempted.set(cand.sha, row); sweepRejected.push(row); continue;
        }
        if (verifySpentMs >= passBudgetMs && !opts.dryRun) {
          const row = reject(cand, "verify-timeout", "pass-level verification budget exhausted; this tip is re-evaluated next pass", { paths: verdict.paths.slice(0, 12) });
          attempted.set(cand.sha, row); sweepRejected.push(row); continue;
        }
      }
      if (opts.dryRun) { report.landed.push({ tip: cand.name, sha: cand.sha, short: cand.sha.slice(0, 12), kind: verdict.kind, paths: verdict.paths || [], dry_run: true }); continue; }
      const started = Date.now();
      const done = verdict.kind === "reconcile" ? reconcileTip(root, head, cand, verdict, ctx) : landTip(root, head, cand, verdict, ctx);
      verifySpentMs += Date.now() - started;
      if (done.ok) {
        (verdict.kind === "reconcile" ? report.reconciled : report.landed).push(done.row);
        if (done.reload) report.reload_required = true;
        log(`${verdict.kind} ${cand.name}@${cand.sha.slice(0, 12)} -> HEAD ${rev(root, "HEAD").slice(0, 12)}`);
        acted = true;
        break;
      }
      attempted.set(cand.sha, done.row);
      sweepRejected.push(done.row);
    }
    report.rejected = sweepRejected;
    report.already = already;
    if (!acted) break;
  }
  report.head_after = rev(root, "HEAD");
  return report;
}

function evaluateCandidate(root, head, cand, ctx) {
  if (!isAncestor(root, head, cand.sha)) {
    const info = classifyOverseerTip(root, head, cand.sha);
    const equivalent = info.state === "patch-equivalent" || info.state === "content-equivalent";
    // A history-only merge has exactly one purpose: making HEAD descend from the push target so the relay can fast-forward origin.
    // It is only ever built from an EQUIVALENT tip (nothing is discarded); a superseded tip's content differs from HEAD's, so
    // merging it tree-neutrally would silently drop that content, and that stays a typed `diverged` for the push relay's real merge.
    if (equivalent && cand.sha === ctx.pushTarget) return { kind: "reconcile", equivalence: info.state };
    // Every other tip whose work HEAD already carries (local branch, detached worktree) needs no landing and is no rejection: the
    // prune step archives and removes it. Reporting it as actionable would send the model after a merge that has no purpose.
    if (LANDED_TIP_STATES.includes(info.state) && cand.sha !== ctx.pushTarget) return { kind: "already", state: info.state };
    return { kind: "reject", row: reject(cand, "diverged", `HEAD and tip diverged (ahead=${info.ahead} behind=${info.behind} state=${info.state}); merge the runtime main branch into the tip`, { state: info.state, ahead: info.ahead, behind: info.behind, closes: info.closes, paths: info.paths }) };
  }
  const tipRecords = logRecords(root, [`--max-count=${MAX_TIP_COMMITS}`, `${head}..${cand.sha}`], `%H${FS}%B`);
  if (!ctx.operator) {
    const prov = checkTipProvenance(root, head, cand.sha, ctx.env);
    if (!prov.ok) {
      const why = prov.commits > MAX_TIP_COMMITS ? "too-many-commits" : prov.bad.map((b) => `${b.sha}:${b.why}`).join(",");
      return { kind: "reject", row: reject(cand, "foreign-author", `commits=${prov.commits} bad=${why} expect=${prov.expect}`, { commits: prov.commits }) };
    }
  }
  const paths = pathsBetween(root, head, cand.sha);
  const outside = ctx.operator ? [] : paths.filter((p) => !ctx.isEditable(p));
  if (outside.length) return { kind: "reject", row: reject(cand, "out-of-scope", `paths outside overseer source authority: ${outside.slice(0, 6).join(",")}`, { paths: outside.slice(0, 12) }) };
  const dirty = dirtyTrackedPaths(root);
  const blocked = [...paths.filter((p) => dirty.has(p)), ...pathsBetween(root, head, cand.sha, "A").filter((p) => fs.existsSync(path.join(root, p)))];
  if (blocked.length) return { kind: "reject", row: reject(cand, "dirty-overlap", `tip changes dirty or untracked paths: ${blocked.slice(0, 6).join(",")}`, { paths: blocked.slice(0, 12) }) };
  return { kind: "land", paths, commits: tipRecords.length, closes: closesIn(tipRecords) };
}

function landTip(root, head, cand, verdict, ctx) {
  const merged = git(root, ["merge", "--ff-only", cand.sha], { timeout: 60000 });
  if (!merged.ok || rev(root, "HEAD") !== cand.sha) {
    return { ok: false, row: reject(cand, "merge-failed", clip(merged.err || "HEAD did not advance to the tip"), { paths: verdict.paths.slice(0, 12) }) };
  }
  let result;
  try {
    result = ctx.verify({ root, oldHead: head, newHead: cand.sha, changed: verdict.paths, env: ctx.env });
  } catch (e) {
    result = { ok: false, label: "verify threw", output: String(e && e.message || e) };
  }
  if (!result || result.ok !== true) {
    const code = result && result.code === "verify-timeout" ? "verify-timeout" : "verify-failed";
    const why = `${result && result.label}: ${clip(result && result.output, 300)}`;
    // Compare-and-swap rollback: only if HEAD is still the commit we landed. If something committed on top,
    // rolling back would discard it, so leave the tree alone and say so.
    if (rev(root, "HEAD") !== cand.sha) return { ok: false, row: reject(cand, code, `${why}; HEAD moved during verification, rollback skipped`, { paths: verdict.paths.slice(0, 12) }) };
    const back = git(root, ["reset", "--keep", head], { timeout: 60000 });
    return { ok: false, row: reject(cand, code, `${why}; ${back.ok ? `rolled back to ${head.slice(0, 12)}` : `ROLLBACK FAILED: ${clip(back.err, 160)}`}`, { paths: verdict.paths.slice(0, 12) }) };
  }
  return {
    ok: true,
    reload: verdict.paths.some((p) => OVERSEER_RELOAD_PATH_RE.test(p)),
    row: { tip: cand.name, also: cand.also || [], sha: cand.sha, short: cand.sha.slice(0, 12), commits: verdict.commits, paths: verdict.paths.slice(0, 12), closes: verdict.closes, verified: { tests: result.tests ?? null, skipped: result.skipped ?? null } },
  };
}

// Content-neutral merge: HEAD already holds everything the tip adds, so the merge commit reuses HEAD's tree. commit-tree
// + update-ref never read or write the index or worktree, so staged/unstaged work in progress is untouched; update-ref's
// old-value argument makes it a compare-and-swap against a concurrent commit.
function reconcileTip(root, head, cand, verdict, ctx) {
  const trailer = ctx.passId ? `\n${OVERSEER_PASS_TRAILER}: ${ctx.passId}\n` : "";
  const message = `overseer: reconcile ${cand.name} (${cand.sha.slice(0, 12)}) already present in HEAD\n\n${verdict.equivalence}: the tip adds no content HEAD lacks; merged for history only so HEAD descends from it and the push relay can fast-forward.\n${trailer}`;
  const identity = overseerGitEnv(ctx.env, ctx.passId);
  const tree = git(root, ["rev-parse", `${head}^{tree}`], RO).out.trim();
  const made = git(root, ["commit-tree", tree, "-p", head, "-p", cand.sha, "-m", message], { env: identity });
  const mergeCommit = made.out.trim();
  if (!made.ok || !mergeCommit) return { ok: false, row: reject(cand, "merge-failed", `commit-tree failed: ${clip(made.err, 160)}`) };
  const swapped = git(root, ["update-ref", "-m", `overseer reconcile ${cand.name}`, "HEAD", mergeCommit, head], { env: identity });
  if (!swapped.ok) return { ok: false, row: reject(cand, "merge-failed", `update-ref CAS failed: ${clip(swapped.err, 160)}`) };
  return { ok: true, reload: false, row: { tip: cand.name, also: cand.also || [], sha: cand.sha, short: cand.sha.slice(0, 12), equivalence: verdict.equivalence, merge_commit: mergeCommit.slice(0, 12) } };
}

// ---- pruning -----------------------------------------------------------------------------------------------------

function archiveRefFor(root, name, sha) {
  const base = `${OVERSEER_ARCHIVE_REF_PREFIX}${name.replace(/^overseer\//, "").replace(/[^A-Za-z0-9._/-]/g, "_")}`;
  const existing = rev(root, base);
  return !existing || existing === sha ? base : `${base}-${sha.slice(0, 8)}`;
}

const worktreeIsClean = (wtPath) => {
  const r = git(wtPath, ["status", "--porcelain", "--untracked-files=all"], RO);
  return r.ok && r.out.trim() === "";
};

// Archive first, then delete: the archive ref keeps every commit reachable, so a wrong prune is one
// `git branch <name> <archive-ref>` away from undone.
export function pruneOverseerWorktrees(opts = {}) {
  const root = path.resolve(opts.root || process.cwd());
  const log = opts.log || (() => {});
  const result = { pruned: [], kept: [], stranded: [] };
  const head = rev(root, "HEAD");
  if (!head) return result;
  const wts = listWorktrees(root);
  const mainWt = wts[0] && path.resolve(wts[0].path);
  const items = [];
  for (const line of lines(git(root, ["for-each-ref", "--format=%(refname) %(objectname)", "refs/heads/overseer/"], RO).out)) {
    const [ref, sha] = line.split(" ");
    items.push({ name: ref.slice("refs/heads/".length), ref, sha, wt: wts.find((w) => w.branch === ref) });
  }
  for (const wt of wts) {
    if (wt.detached && wt.head && !wt.prunable && path.resolve(wt.path) !== mainWt && isOverseerWorktreePath(root, wt.path)) {
      items.push({ name: `detached:${path.relative(root, wt.path)}`, ref: "", sha: wt.head, wt });
    }
  }
  for (const item of items) {
    const info = classifyOverseerTip(root, head, item.sha);
    const wtRel = item.wt ? path.relative(root, item.wt.path) : "";
    if (!LANDED_TIP_STATES.includes(info.state)) {
      result.stranded.push({ tip: item.name, short: item.sha.slice(0, 12), state: info.state, ahead: info.ahead, behind: info.behind, closes: info.closes, paths: info.paths, worktree: wtRel });
      continue;
    }
    const row = { tip: item.name, short: item.sha.slice(0, 12), state: info.state, archived: "", worktree_removed: false };
    const archive = () => {
      if (row.archived || info.state === "ancestor") return;
      row.archived = archiveRefFor(root, item.name.replace(/^detached:/, "detached-"), item.sha);
      git(root, ["update-ref", row.archived, item.sha]);
    };
    if (item.wt && path.resolve(item.wt.path) !== mainWt) {
      if (!isOverseerWorktreePath(root, item.wt.path)) { result.kept.push({ ...row, why: "worktree-not-overseer-owned" }); continue; }
      if (item.wt.locked) { result.kept.push({ ...row, why: "worktree-locked" }); continue; }
      if (item.wt.prunable) {
        git(root, ["worktree", "prune"]);
        row.worktree_removed = true;
      } else {
        if (!worktreeIsClean(item.wt.path)) { result.kept.push({ ...row, why: "worktree-dirty" }); continue; }
        archive(); // a detached worktree's HEAD is otherwise referenced by nothing once the worktree is gone
        const removed = git(root, ["worktree", "remove", item.wt.path], { timeout: 60000 });
        if (!removed.ok) { result.kept.push({ ...row, why: `worktree-remove-failed: ${clip(removed.err, 100)}` }); continue; }
        row.worktree_removed = true;
      }
    }
    if (item.ref) {
      archive();
      const del = git(root, ["branch", "-D", item.name]);
      if (!del.ok) { result.kept.push({ ...row, why: `branch-delete-failed: ${clip(del.err, 100)}` }); continue; }
    }
    result.pruned.push(row);
    log(`pruned ${item.name}@${row.short} (${info.state})`);
  }
  return result;
}

// ---- prompt rows -------------------------------------------------------------------------------------------------

export function renderLandingContext(landing = {}, prune = {}, drain = {}, maxChars = 900) {
  const out = [];
  for (const r of landing.landed || []) out.push(`landed: ${r.tip}@${r.short}${r.commits ? ` (+${r.commits})` : ""} paths=${(r.paths || []).slice(0, 4).join(",")}${(r.closes || []).length ? ` closes=${r.closes.join(",")}` : ""}`);
  for (const r of landing.reconciled || []) out.push(`reconciled: ${r.tip}@${r.short} ${r.equivalence} (tree unchanged, merged for history)`);
  for (const r of (landing.rejected || []).filter((x) => x.actionable)) out.push(`rejected: ${r.tip}@${r.short} code=${r.code} ${r.detail}`);
  for (const r of prune.stranded || []) out.push(`stranded: ${r.tip}@${r.short} state=${r.state} ahead=${r.ahead} behind=${r.behind}${r.closes.length ? ` closes=${r.closes.join(",")}` : ""}${r.worktree ? ` worktree=${r.worktree}` : ""}`);
  for (const r of prune.pruned || []) out.push(`pruned: ${r.tip}@${r.short} ${r.state}${r.archived ? ` archived=${r.archived}` : ""}`);
  for (const r of drain.receipts || []) out.push(`drained: ${r.file}`);
  if (!out.length) return "";
  const needsAction = (landing.rejected || []).some((x) => x.actionable) || (prune.stranded || []).length > 0;
  const hint = needsAction
    ? "Action: in each stranded/rejected tip's worktree run `git merge main` (rebase is disallowed) and commit with the injected overseer identity; the next pass lands it, or run `node runner/overseer-landing.mjs --tip <branch>` now. These rows never forbid landing your own committed work."
    : "";
  const text = [...out, hint].filter(Boolean).join("\n");
  return text.length > maxChars ? `${text.slice(0, maxChars - 20)}\n...(truncated)...` : text;
}

// ---- self-host deploy ------------------------------------------------------------------------------------------

function cliBinaryRevision(binPath) {
  try {
    const out = execFileSync("go", ["version", "-m", binPath], { encoding: "utf8", timeout: 30000, stdio: ["ignore", "pipe", "pipe"] });
    return { rev: (out.match(/\bvcs\.revision=([0-9a-f]{7,40})\b/) || [])[1] || "", modified: /\bvcs\.modified=true\b/.test(out) };
  } catch {
    return { rev: "", modified: false };
  }
}

// Build from a clean detached checkout of `head` (unrelated runtime writes cannot stamp vcs.modified=true), then
// rename over the live binary. rename(2) is atomic, so a concurrently exec'ing hunter child sees the old or the new
// appleworm-mem, never a partial file.
export function rebuildCliAtomically(root, head, binPath) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-selfhost-build-"));
  const staged = `${binPath}.clean-new`;
  try {
    const tree = path.join(tmp, "tree");
    const steps = [
      ["git", ["clone", "--shared", "--no-checkout", root, tree], root, 60000],
      ["git", ["checkout", "--detach", head], tree, 60000],
      ["go", ["build", "-o", path.join(tmp, "appleworm-mem"), "./cmd/appleworm-mem"], tree, 180000],
    ];
    for (const [cmd, args, cwd, timeout] of steps) {
      execFileSync(cmd, args, { cwd, timeout, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" } });
    }
    const info = cliBinaryRevision(path.join(tmp, "appleworm-mem"));
    if (info.modified || (info.rev && info.rev !== head)) return { ok: false, output: `built binary revision=${info.rev || "?"} modified=${info.modified}, expected ${head.slice(0, 12)}` };
    fs.mkdirSync(path.dirname(binPath), { recursive: true });
    fs.copyFileSync(path.join(tmp, "appleworm-mem"), staged);
    fs.chmodSync(staged, 0o755);
    fs.renameSync(staged, binPath);
    return { ok: true, output: "" };
  } catch (e) {
    try { fs.unlinkSync(staged); } catch {}
    return { ok: false, output: clip(`${e.stderr || ""}${e.message || e}`, 400) };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// The deploy for callers already on the runtime host. The full deploy-m2.sh flow refuses whenever a hunter child is live
// (almost always), so overseer fixes never shipped. What a source change needs is independent of the hunters:
//   cmd/, internal/ only        bin/appleworm-mem is rebuilt atomically (temp file + rename); running hunters are never touched
//                               -> cli-rebuilt, deploy complete.
//   runner/, scripts/, prompts/ the files are already live on disk once landed, and every loop reloads itself at its own cycle
//                               boundary (hunt-orchestrator.mjs and overseer.mjs currentSourceReloadNeeded -> exit 75 -> launchd).
//                               The verify/restart half is deploy-m2.sh's existing graceful drain (APPLEWORM_DEPLOY_DRAIN=1, bounded
//                               by APPLEWORM_DEPLOY_DRAIN_TIMEOUT_SEC), which the caller runs next
//                               -> reload-scheduled; the caller records the baseline with --record-deployed-head only after that
//                               flow succeeds, so a failed verification is retried by the next deploy instead of masked.
//   anything else               -> refused-<code>, nothing changed.
// Result codes: current | cli-rebuilt | reload-scheduled | refused-<reject code | dirty-worktree | bad-tip | build-failed>.
// This function never signals, drains, restarts or interrupts a hunter or the overseer.
export function selfHostDeploy(opts = {}) {
  const root = path.resolve(opts.root || process.cwd());
  const result = { schema: 1, code: "", detail: "", head: "", landed: null, cli_rebuilt: false, reload_paths: [], rejected: [], baseline: "" };
  const done = (code, detail = "") => ({ ...result, code, detail, head: rev(root, "HEAD") });
  const refuse = (code, detail) => done(`refused-${code}`, detail);

  if (opts.sourceRoot && path.resolve(opts.sourceRoot) !== root && git(opts.sourceRoot, ["status", "--porcelain", "--untracked-files=no"], RO).out.trim()) {
    return refuse("dirty-worktree", "the deploying worktree has uncommitted tracked changes; commit them before deploying");
  }
  const before = rev(root, "HEAD");
  if (opts.tip) {
    const tipSha = rev(root, opts.tip);
    if (!tipSha) return refuse("bad-tip", `${opts.tip} does not resolve to a commit in ${root}`);
    if (!isAncestor(root, tipSha, before)) {
      const report = landOverseerWork({ ...opts, root, tips: [opts.tip], fetch: false });
      result.landed = { head_before: report.head_before, head_after: report.head_after, landed: report.landed, reconciled: report.reconciled };
      result.rejected = report.rejected;
      if (report.rejected.length && !isAncestor(root, tipSha, rev(root, "HEAD"))) {
        const first = report.rejected[0];
        return refuse(first.code, first.detail);
      }
    }
  }
  const head = rev(root, "HEAD");
  // What the hunters and the overseer have not yet been verified against: everything since the last COMPLETED self-host deploy.
  // With no record (first run) only what this call brought in is classified; the loops reload by mtime regardless.
  let baseline = readDeployedHead(root);
  if (baseline && !isAncestor(root, baseline, head)) baseline = "";
  result.baseline = baseline ? "recorded" : "none";
  if (!baseline) baseline = before;
  const changed = baseline !== head ? pathsBetween(root, baseline, head) : [];
  result.reload_paths = changed.filter((p) => HUNTER_EXEC_PATH_RE.test(p)).slice(0, 20);

  // CLI parity uses the binary's own build info, the same oracle the overseer's pass-start repair uses, so a missed earlier
  // deploy is caught here too rather than only the delta of this one.
  // Derived from `root` alone, never from APPLEWORM_MEM_BIN: under the overseer that variable names the LIVE binary, and a caller whose
  // root is a scratch repo must not be able to replace it.
  const binPath = opts.binPath || path.join(root, "bin", "appleworm-mem");
  const bin = (opts.binInfo || cliBinaryRevision)(binPath);
  const binCurrent = Boolean(bin.rev) && !bin.modified && isAncestor(root, bin.rev, head)
    && !pathsBetween(root, bin.rev, head).some((p) => CLI_PATH_RE.test(p));
  if (!binCurrent) {
    const built = (opts.rebuild || (() => rebuildCliAtomically(root, head, binPath)))({ root, head, binPath });
    if (!built.ok) return refuse("build-failed", built.output);
    result.cli_rebuilt = true;
  }
  if (result.reload_paths.length) {
    return done("reload-scheduled", `hunter/overseer source changed (${result.reload_paths.slice(0, 4).join(",")}); each loop reloads at its own cycle boundary, the caller runs the graceful drain/verify`);
  }
  recordDeployedHead(root, head);
  return done(result.cli_rebuilt ? "cli-rebuilt" : "current", result.cli_rebuilt ? "bin/appleworm-mem rebuilt atomically; hunters untouched" : "nothing to do");
}

function readDeployedHead(root) {
  try { return fs.readFileSync(path.join(root, SELF_HOST_DEPLOYED_HEAD_FILE), "utf8").trim(); } catch { return ""; }
}

// Atomic (temp + rename) so a concurrent reader never sees a partial sha.
export function recordDeployedHead(root, head = "") {
  const sha = head || rev(root, "HEAD");
  const file = path.join(root, SELF_HOST_DEPLOYED_HEAD_FILE);
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(`${file}.${process.pid}.tmp`, `${sha}\n`);
    fs.renameSync(`${file}.${process.pid}.tmp`, file);
    return sha;
  } catch {
    return "";
  }
}

// ---- CLI ---------------------------------------------------------------------------------------------------------

export function landingExitCode(report) {
  return report.landed.some((r) => r.dry_run) ? 0 : (report.rejected.length ? 3 : 0);
}

const USAGE = `overseer-landing — fast-forward the runtime checkout onto verified overseer work

  node runner/overseer-landing.mjs [--root <runtime repo>] [--tip <ref-or-sha>]... [--dry-run] [--no-fetch]
                                   [--operator-invoked] [--verify snapshot|none] [--ignore-maintenance] [--json]
  node runner/overseer-landing.mjs --self-host-deploy [--root <runtime repo>] [--tip <ref-or-sha>] [--source-root <worktree>]
                                   [--operator-invoked] [--json]
  node runner/overseer-landing.mjs --record-deployed-head [--root <runtime repo>]

With no --tip it evaluates origin/main, overseer/* branches and detached overseer worktrees (what the overseer runs at
the start of every pass). Exit 0: landed or already in HEAD. Exit 3: at least one typed rejection / refused deploy.
--self-host-deploy lands --tip (when given), rebuilds bin/appleworm-mem atomically if it is stale and prints
SELF_HOST_RESULT=<current|cli-rebuilt|reload-scheduled|refused-<code>>. After a reload-scheduled flow completes, deploy-m2.sh runs
--record-deployed-head so the next deploy classifies only what changed since.`;

function parseArgs(argv) {
  const opts = { root: "", tips: [], dryRun: false, fetch: true, verify: "snapshot", ignoreMaintenance: false, json: false, trust: "overseer", selfHost: false, sourceRoot: "", recordHead: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--root") opts.root = argv[++i];
    else if (a === "--tip") opts.tips.push(argv[++i]);
    else if (a === "--source-root") opts.sourceRoot = argv[++i];
    else if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--no-fetch") opts.fetch = false;
    else if (a === "--verify") opts.verify = argv[++i];
    else if (a === "--ignore-maintenance") opts.ignoreMaintenance = true;
    else if (a === "--operator-invoked") opts.trust = "operator-invoked";
    else if (a === "--self-host-deploy") opts.selfHost = true;
    else if (a === "--record-deployed-head") opts.recordHead = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--help" || a === "-h") opts.help = true;
    else throw new Error(`unknown flag ${a}`);
  }
  if (!["snapshot", "none"].includes(opts.verify)) throw new Error(`--verify must be snapshot or none, got ${opts.verify}`);
  return opts;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) { console.log(USAGE); process.exit(0); }
    const root = path.resolve(opts.root || path.join(path.dirname(fileURLToPath(import.meta.url)), ".."));
    const common = {
      root, trust: opts.trust, ignoreMaintenance: opts.ignoreMaintenance,
      verify: opts.verify === "none" ? () => ({ ok: true }) : verifyLandedCommit,
      passId: process.env.APPLEWORM_OVERSEER_PASS_ID || newOverseerPassId("cli"),
    };
    if (opts.recordHead) {
      const sha = recordDeployedHead(root);
      console.log(sha ? `recorded deployed head ${sha.slice(0, 12)}` : "could not record deployed head");
      process.exit(sha ? 0 : 3);
    }
    if (opts.selfHost) {
      const res = selfHostDeploy({ ...common, tip: opts.tips[0] || "", sourceRoot: opts.sourceRoot });
      if (opts.json) console.log(JSON.stringify(res, null, 2));
      else console.log(`SELF_HOST_RESULT=${res.code}${res.detail ? ` ${res.detail}` : ""}`);
      process.exit(res.code.startsWith("refused-") ? 3 : 0);
    }
    const report = landOverseerWork({ ...common, tips: opts.tips, dryRun: opts.dryRun, fetch: opts.fetch, log: (m) => { if (!opts.json) console.log(`overseer-landing: ${m}`); } });
    if (opts.json) console.log(JSON.stringify(report, null, 2));
    else {
      for (const r of report.landed) console.log(`${r.dry_run ? "would land" : "landed"} ${r.tip}@${r.short} paths=${(r.paths || []).join(",")}`);
      for (const r of report.reconciled) console.log(`reconciled ${r.tip}@${r.short} (${r.equivalence})`);
      for (const r of report.rejected) console.error(`rejected ${r.tip}@${r.short} code=${r.code} ${r.detail}`);
      if (!report.landed.length && !report.reconciled.length && !report.rejected.length) console.log(`nothing to land (${report.already} tip(s) already in HEAD)`);
    }
    process.exit(landingExitCode(report));
  } catch (err) {
    console.error("overseer-landing:", String(err && err.message || err));
    process.exit(2);
  }
}

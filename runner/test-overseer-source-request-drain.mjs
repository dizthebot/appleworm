#!/usr/bin/env node
// Paired adversarial coverage for the overseer source-request drain.
//
// The inbox had a writer (hunt children), a reader (pipeline-metrics), and NO drain: retirement was
// a prose instruction to `mv` a file, so 449 requests accumulated with zero unfixed and 35 ever
// resolved. These cases pin both edges of every retirement decision: what the drain must retire,
// and — more importantly — what it must refuse to retire even when explicitly asked.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { overseerSourceRequests, overseerSourceRequestRows, pipelineAlerts } from "./pipeline-metrics.mjs";
import {
  OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS,
  OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT,
} from "./hunter-contracts.mjs";
import {
  RETIREMENT_RECEIPTS_FILE,
  drainDeclaredClosures,
  drainOverseerSourceRequests,
  listOverseerSourceRequests,
  selectListable,
  selectRetirable,
} from "./overseer-source-request-drain.mjs";

const drainSource = fs.readFileSync(new URL("./overseer-source-request-drain.mjs", import.meta.url), "utf8");
const DAY = 86400;
const nowSec = Math.floor(Date.now() / 1000);

function makeRepo() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-drain-")));
  const inbox = path.join(root, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const resolved = path.join(inbox, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT);
  const git = (args, unix) => execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  git(["init", "-q", "-b", "main"]);
  fs.mkdirSync(path.join(root, "runner"), { recursive: true });
  for (const f of ["already-fixed.mjs", "other-fixed.mjs", "still-broken.mjs"]) {
    fs.writeFileSync(path.join(root, "runner", f), "v1\n");
  }
  git(["add", "-A"]);
  git(["commit", "-qm", "seed"], nowSec - 40 * DAY);

  const write = (name, body, ageDays) => {
    fs.mkdirSync(inbox, { recursive: true });
    const file = path.join(inbox, name);
    fs.writeFileSync(file, body);
    const when = new Date((nowSec - ageDays * DAY) * 1000);
    fs.utimesSync(file, when, when);
    return file;
  };
  write("2026-07-30-already-fixed.md", "# reply id dropped\nFix runner/already-fixed.mjs so the id survives.\n", 30);
  write("2026-07-30-other-fixed.md", "# second candidate\nFix runner/other-fixed.mjs.\n", 30);
  write("2026-07-30-still-broken.md", "# trusted field lost\nFix runner/still-broken.mjs so the field is checked.\n", 30);
  write("2026-07-30-unanchored.md", "# something is wrong somewhere\nNo repo path is named anywhere in this request body.\n", 30);

  // Each fix commit NAMES the request it closes. A commit that merely touched the anchor is not a
  // retirement candidate (see the hot-anchor case in test-pipeline-metrics-overseer-source-requests),
  // so the fixture has to carry the corroborating subjects the oracle scores.
  fs.writeFileSync(path.join(root, "runner", "already-fixed.mjs"), "v2\n");
  git(["add", "-A"]);
  git(["commit", "-qm", "fix the dropped reply id"], nowSec - 10 * DAY);
  fs.writeFileSync(path.join(root, "runner", "other-fixed.mjs"), "v2\n");
  git(["add", "-A"]);
  git(["commit", "-qm", "close the second candidate marker"], nowSec - 10 * DAY);
  return { root, inbox, resolved };
}

const inboxFiles = (dir) => fs.readdirSync(dir).filter((f) => f.endsWith(".md")).sort();
const receiptRows = (resolved) => {
  const p = path.join(resolved, RETIREMENT_RECEIPTS_FILE);
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
};

// Operator-facing documentation must match the retirement oracle: candidate-fixed can be proven by
// an anchor route or by the stricter commit-message route for structural fixes outside a guessed path.
{
  assert.match(
    drainSource,
    /candidate-fixed -- a corroborated post-filing commit either touched a named anchor or used the\s+\/\/\s+higher-bar commit-message route/,
  );
  assert.match(
    drainSource,
    /candidate-fixed: a corroborated post-filing commit used either the anchor or commit-message route; confirmed and retired by the overseer/,
  );
}

// Baseline: the fixture reproduces the live inbox shape (candidate-fixed + unfixed + unanchored).
{
  const { root } = makeRepo();
  const m = overseerSourceRequests(root);
  assert.equal(m.open, 4);
  assert.equal(m.candidate_fixed_open, 2);
  assert.equal(m.actionable_open, 1);
  assert.equal(m.unanchored_open, 1, "one request names no tracked path");
}

// Case 1 -- DRY RUN is the default and mutates nothing. A drain whose preview moved files could
// never be reviewed before it ran.
{
  const { root, inbox, resolved } = makeRepo();
  const before = inboxFiles(inbox);
  const res = drainOverseerSourceRequests(root, { states: ["unanchored"] });
  assert.equal(res.applied, false);
  assert.equal(res.selected, 1, "the unanchored request is selected");
  assert.equal(res.receipts[0].file, "2026-07-30-unanchored.md");
  assert.deepEqual(inboxFiles(inbox), before, "dry run must not move a single file");
  assert.equal(fs.existsSync(path.join(resolved, RETIREMENT_RECEIPTS_FILE)), false, "dry run must not write a receipt");
}

// Case 2 -- apply retires the unanchored request AND NOTHING ELSE. This is the must-still-fail edge:
// the unfixed request is the whole reason the alert exists.
{
  const { root, inbox, resolved } = makeRepo();
  const res = drainOverseerSourceRequests(root, { states: ["unanchored"], apply: true });
  assert.equal(res.retired, 1);
  assert.deepEqual(inboxFiles(inbox), [
    "2026-07-30-already-fixed.md",
    "2026-07-30-other-fixed.md",
    "2026-07-30-still-broken.md",
  ], "candidate-fixed and unfixed requests must survive an unanchored drain");
  assert.ok(fs.existsSync(path.join(resolved, "2026-07-30-unanchored.md")), "the request text is preserved, not deleted");
  const rows = receiptRows(resolved);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].state, "unanchored");
  assert.deepEqual(rows[0].anchors, [], "an unanchored receipt must not invent an anchor");
  assert.match(rows[0].reason, /names no tracked repo path/);
  assert.notEqual(rows[0].source_rev, "UNKNOWN", "the receipt pins the source rev the decision was made at");

  // Opposite edge on the METRIC: the unfixed request still alerts after the drain.
  const after = overseerSourceRequests(root);
  assert.equal(after.open, 3);
  assert.equal(after.unanchored_open, 0);
  assert.equal(after.actionable_open, 1, "draining noise must never drain the work");
  assert.equal(after.resolved, 2, "resolved counts the retired request and its receipt ledger");
  const line = pipelineAlerts({
    variants: { needs_diff_leads: [], diffed_leads: [], running: [] },
    queue_metrics: {}, escalations: [], yield_queue: [], feedback: {},
    submissions: { package_blockers: [] }, history: {}, hunter: {}, lab_health: {},
    research_intel: {}, conversion: {}, queue_service: {}, variant_service: {},
    capability_gates: {}, mlx: {}, token_usage: {}, log_telemetry: {}, queue_consistency: {},
    model_capability: {}, hunter_throughput: {}, hunter_time_health: {}, resource_posture: {},
    overseer_source_requests: after,
  }).find((l) => /overseer source-request inbox/.test(l));
  assert.ok(line, "a surviving unfixed request must still alert after a drain");
  assert.match(line, /2026-07-30-still-broken\.md/, "the alert must still name the unfixed request");
}

// Case 3 -- the drain REFUSES to retire unfixed work, even when explicitly asked for it.
{
  const { root, inbox } = makeRepo();
  assert.throws(
    () => drainOverseerSourceRequests(root, { states: ["unfixed"], apply: true }),
    /refusing to retire state "unfixed"/,
  );
  assert.equal(inboxFiles(inbox).length, 4, "a refused drain must leave the inbox untouched");
  assert.throws(() => selectRetirable([], { states: ["resolved"] }), /unknown retirement state/);
}

// Case 4 -- candidate-fixed needs an EXPLICIT state, and --match scopes it to a proven cluster.
// Retiring 369 requests on one flag is exactly the blind bulk close the design forbids.
{
  const { root, inbox, resolved } = makeRepo();
  const notAsked = drainOverseerSourceRequests(root, { states: ["unanchored"] });
  assert.ok(notAsked.receipts.every((r) => r.state !== "candidate-fixed"), "candidate-fixed is not retired by default");

  const res = drainOverseerSourceRequests(root, {
    states: ["candidate-fixed"], match: "already-fixed", apply: true, reason: "runtime readback proves the defect is gone",
  });
  assert.equal(res.retired, 1);
  assert.deepEqual(inboxFiles(inbox), [
    "2026-07-30-other-fixed.md",
    "2026-07-30-still-broken.md",
    "2026-07-30-unanchored.md",
  ], "--match must scope the retirement to the named cluster only");
  const rows = receiptRows(resolved);
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].anchors, ["runner/already-fixed.mjs"]);
  assert.deepEqual(rows[0].fixing_paths, ["runner/already-fixed.mjs"]);
  assert.equal(rows[0].fixing_commits.length, 1, "the receipt cites the commit the retirement rested on");
  // The receipt must cite the CORROBORATED commit and the token evidence the state rested on, not
  // "some commit touched this path". Without the shared tokens a reviewer cannot re-check the call.
  assert.match(rows[0].fixing_commits[0], /^\d+ fix the dropped reply id \[route: anchor\] \[shared: [a-z0-9,]+\]$/);
  assert.match(rows[0].oracle, /commit-subject corroboration/);
  assert.match(rows[0].reason, /runtime readback proves the defect is gone/);
}

// Case 5 -- limit bounds a drain, and a non-matching regex retires nothing rather than everything.
{
  const { root, inbox } = makeRepo();
  const capped = drainOverseerSourceRequests(root, { states: ["candidate-fixed"], limit: 1, apply: true });
  assert.equal(capped.retired, 1, "--limit bounds the blast radius of a drain");
  assert.equal(inboxFiles(inbox).length, 3);
  const none = drainOverseerSourceRequests(root, { states: ["candidate-fixed"], match: "no-such-request", apply: true });
  assert.equal(none.retired, 0, "a regex that matches nothing must retire nothing");
  assert.equal(inboxFiles(inbox).length, 3);
}

// Case 6 -- FAIL CLOSED. Without the git oracle the drain must refuse, never bulk-close.
{
  const { root, inbox } = makeRepo();
  const scan = overseerSourceRequestRows(root);
  const blind = { ...scan, repo_anchored: false };
  assert.throws(
    () => drainOverseerSourceRequests(root, { states: ["unanchored"], apply: true, scan: blind }),
    /git retirement oracle unavailable/,
  );
  assert.equal(inboxFiles(inbox).length, 4, "an unobservable oracle must leave every request open");
}

// Case 7 -- legacy scan rows. A caller handing in rows from a scanner that predates the
// corroboration fields must still get a cited receipt, via the bounded per-path lookup, rather than
// an empty fixing_commits list that reads like "retired on no evidence".
{
  const { root, resolved } = makeRepo();
  const scan = overseerSourceRequestRows(root);
  const legacy = {
    ...scan,
    rows: scan.rows.map((r) => {
      const { fixing_commits, fix_evidence_tokens, touched_unconfirmed, ...rest } = r;
      return rest;
    }),
  };
  const res = drainOverseerSourceRequests(root, {
    states: ["candidate-fixed"], match: "already-fixed", apply: true, scan: legacy,
  });
  assert.equal(res.retired, 1);
  const rows = receiptRows(resolved);
  assert.equal(rows[0].fixing_commits.length, 1, "the fallback lookup must still cite a commit");
  assert.match(rows[0].fixing_commits[0], /^[0-9a-f]{40} \d+ fix the dropped reply id$/);
}

// Case 8 -- CLUSTER ENUMERATION. The alert ranks the inbox by ANCHOR cluster and the only structured
// exit route is a `Closes-source-request:` trailer that matches EXACTLY on basename. Before --list,
// --match tested filename+title only, so an anchor cluster could not be enumerated and no single fix
// could ever close it. RED edge: the unfixed member is listable and the trailer names it.
{
  const { root, inbox } = makeRepo();
  const before = inboxFiles(inbox);
  const res = listOverseerSourceRequests(root, { match: "runner/still-broken\\.mjs" });
  assert.equal(res.selected, 1, "an anchor-only regex must select the request that names that anchor");
  assert.equal(res.rows[0].file, "2026-07-30-still-broken.md");
  assert.equal(res.rows[0].state, "unfixed", "--list is the only route allowed to see unfixed");
  assert.equal(res.trailer, "Closes-source-request: 2026-07-30-still-broken.md");
  assert.equal(res.retired, 0);
  assert.equal(res.applied, false);
  assert.deepEqual(inboxFiles(inbox), before, "listing must not move a single file");
  assert.equal(fs.existsSync(path.join(inbox, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT, RETIREMENT_RECEIPTS_FILE)), false,
    "listing must not write a receipt");

  // A multi-member cluster yields ONE trailer line naming every member verbatim.
  const cluster = listOverseerSourceRequests(root, { match: "runner/(already|other)-fixed\\.mjs" });
  assert.equal(cluster.selected, 2);
  assert.equal(cluster.trailer,
    "Closes-source-request: 2026-07-30-already-fixed.md, 2026-07-30-other-fixed.md");
  assert.ok(cluster.rows.every((r) => r.file !== "2026-07-30-still-broken.md"),
    "the trailer may only name requests the selection proved are in the cluster");

  const literalRows = [
    { file: "a.md", title: "", anchors: ["scripts/kernel-func-diff.py[xnu-core]"], state: "unfixed" },
    { file: "b.md", title: "", anchors: ["scripts/kernel-func-diff.pyxnu-core"], state: "unfixed" },
  ];
  const literal = selectListable(literalRows, { match: "scripts/kernel-func-diff.py[xnu-core]", literal: true });
  assert.deepEqual(literal.map((r) => r.file), ["a.md"], "literal clusters with regex punctuation select only exact anchors");
  assert.deepEqual(selectListable(literalRows, { match: "scripts/kernel-func-diff.pyxnu-core", literal: true }).map((r) => r.file), ["b.md"]);
}

// Case 9 -- the opposite edge. Widening the match haystack to anchors must not widen what RETIREMENT
// may select: `unfixed` stays refused under every flag combination, and --list cannot be upgraded
// into a mutation by pairing it with --apply.
{
  const { root, inbox } = makeRepo();
  // The same anchor regex that Case 8 listed must retire NOTHING, because its row is unfixed.
  const res = drainOverseerSourceRequests(root, {
    states: ["candidate-fixed"], match: "runner/still-broken\\.mjs", apply: true,
  });
  assert.equal(res.retired, 0, "an anchor match must never promote an unfixed row into a retirement");
  assert.equal(inboxFiles(inbox).length, 4);
  assert.throws(
    () => selectRetirable([], { states: ["unfixed"] }),
    /refusing to retire state "unfixed"/,
    "the unfixed guard must survive the anchor-match change",
  );
  assert.throws(() => selectListable([], { states: ["resolved"] }), /unknown request state/);
  // selectListable accepts unfixed; selectRetirable never does. Same rows, different authority.
  const scan = overseerSourceRequestRows(root);
  assert.equal(selectListable(scan.rows, { states: ["unfixed"] }).length, 1);
  const cliPath = fileURLToPath(new URL("./overseer-source-request-drain.mjs", import.meta.url));
  assert.throws(
    () => execFileSync(process.execPath, [cliPath, "--root", root, "--list", "--apply"], {
      encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
    }),
    (err) => /--list is read-only/.test(String(err.stderr || "")),
    "--list --apply must be refused so the safe flag cannot silently upgrade into the destructive one",
  );
  assert.equal(inboxFiles(inbox).length, 4, "the refused combination must leave the inbox untouched");
}

// Case 10 -- a declared closure is the retirement authority, but its receipt must still identify
// the committed anchor changes the independent checker verified. Otherwise a declaration-only
// receipt proves who closed the request but drops what actually fixed it.
{
  const { root, resolved } = makeRepo();
  const git = (args, unix) => execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  fs.writeFileSync(path.join(root, "runner", "still-broken.mjs"), "v2\n");
  git(["add", "runner/still-broken.mjs"]);
  git(["commit", "-qm", "maintenance sweep"], nowSec - 5 * DAY);
  const fixingHash = git(["rev-parse", "HEAD"]).trim();
  git([
    "commit", "--allow-empty", "-qm", "declare verified closure",
    "-m", "Closes-source-request: 2026-07-30-still-broken.md",
  ], nowSec - DAY);
  const declarationHash = git(["rev-parse", "HEAD"]).trim();

  const res = drainOverseerSourceRequests(root, {
    states: ["candidate-fixed"], match: "2026-07-30-still-broken.md", apply: true,
  });
  assert.equal(res.retired, 1);
  const [receipt] = receiptRows(resolved);
  assert.ok(receipt.declared_closure_commits.some((entry) => entry.includes(declarationHash.slice(0, 12))),
    "receipt must cite the authoritative declaration commit");
  assert.ok(receipt.fixing_commits.some((entry) => entry.startsWith(fixingHash)),
    "declared closure receipt must preserve the verified post-filing anchor commit");
  assert.ok(receipt.fixing_commits.some((entry) => entry.includes(declarationHash.slice(0, 12))),
    "declaring commit must continue to lead the candidate-fixed evidence list");
}

// Case 11 -- a typed fixing-commit claim is provenance, not prose. If the referenced commit cannot
// be resolved, the drain must fail closed and preserve the request rather than write an unauditable
// receipt under the otherwise-authoritative declaration.
{
  const { root, inbox } = makeRepo();
  execFileSync("git", [
    "commit", "--allow-empty", "-qm", "declare with invalid fixing provenance",
    "-m", "Closes-source-request: 2026-07-30-still-broken.md",
    "-m", "Fixing-commits: deadbee",
  ], {
    cwd: root,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
    },
  });
  assert.throws(
    () => drainOverseerSourceRequests(root, {
      states: ["candidate-fixed"], match: "2026-07-30-still-broken.md", apply: true,
    }),
    /declared fixing commit is not resolvable/,
  );
  assert.ok(inboxFiles(inbox).includes("2026-07-30-still-broken.md"),
    "invalid typed fixing provenance must leave the request open");
}

// Case 12 -- a later declaration is a correction, not an additive trailer. Otherwise one malformed
// Fixing-commits claim poisons the request forever even after an operator posts a valid replacement.
{
  const { root, resolved } = makeRepo();
  const git = (args, unix) => execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  fs.writeFileSync(path.join(root, "README.md"), "unrelated\n");
  git(["add", "README.md"]);
  git(["commit", "-qm", "unrelated change"], nowSec - 5 * DAY);
  const unrelatedHash = git(["rev-parse", "HEAD"]).trim();
  git([
    "commit", "--allow-empty", "-qm", "declare wrong fixing evidence",
    "-m", "Closes-source-request: 2026-07-30-still-broken.md",
    "-m", `Fixing-commits: ${unrelatedHash}`,
  ], nowSec - 4 * DAY);

  fs.writeFileSync(path.join(root, "runner", "still-broken.mjs"), "v2\n");
  git(["add", "runner/still-broken.mjs"]);
  git(["commit", "-qm", "repair still-broken"], nowSec - 3 * DAY);
  const fixingHash = git(["rev-parse", "HEAD"]).trim();
  git([
    "commit", "--allow-empty", "-qm", "correct fixing evidence",
    "-m", "Closes-source-request: 2026-07-30-still-broken.md",
    "-m", `Fixing-commits: ${fixingHash}`,
  ], nowSec - 2 * DAY);

  const res = drainOverseerSourceRequests(root, {
    states: ["candidate-fixed"], match: "2026-07-30-still-broken.md", apply: true,
  });
  assert.equal(res.retired, 1);
  const [receipt] = receiptRows(resolved);
  assert.ok(receipt.fixing_commits.some((entry) => entry.startsWith(fixingHash)),
    "corrected declaration must retain the replacement fixing commit");
  assert.ok(!receipt.fixing_commits.some((entry) => entry.startsWith(unrelatedHash)),
    "superseded malformed fixing evidence must not poison or enter the receipt");
}

// Case 12 -- the overseer's per-pass drain (drainDeclaredClosures) retires ONLY requests that a commit reachable from HEAD closed
// by name. The landing step's contract: a fix that lands (or already sits in HEAD) retires its request; a declaration on a commit
// that is NOT an ancestor of HEAD retires nothing; and an inferred candidate-fixed row is never retired without a declaration.
{
  const gitIn = (root, args, unix) => execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });

  // (a) landed declaration retires; the unlanded one stays open.
  {
    const { root, inbox, resolved } = makeRepo();
    gitIn(root, ["checkout", "-q", "-b", "overseer/unlanded"]);
    fs.writeFileSync(path.join(root, "runner", "still-broken.mjs"), "branch-only fix\n");
    gitIn(root, ["add", "-A"]);
    gitIn(root, ["commit", "-q", "-m", "fix on a branch main never received", "-m", "Closes-source-request: 2026-07-30-still-broken.md"], nowSec - 3 * DAY);
    gitIn(root, ["checkout", "-q", "main"]);
    // The request that main DOES hold a declaration for: the landed closure commit.
    fs.writeFileSync(path.join(root, "runner", "already-fixed.mjs"), "v3\n");
    gitIn(root, ["add", "-A"]);
    gitIn(root, ["commit", "-q", "-m", "overseer: landed fix", "-m", "Closes-source-request: 2026-07-30-already-fixed.md"], nowSec - 2 * DAY);

    const dry = drainDeclaredClosures(root, { apply: false });
    assert.deepEqual(dry.receipts.map((r) => r.file), ["2026-07-30-already-fixed.md"], "only the request declared by a commit in HEAD is selected");
    assert.deepEqual(inboxFiles(inbox).sort(), ["2026-07-30-already-fixed.md", "2026-07-30-other-fixed.md", "2026-07-30-still-broken.md", "2026-07-30-unanchored.md"], "a dry run moves nothing");

    const res = drainDeclaredClosures(root, { apply: true });
    assert.equal(res.retired, 1, JSON.stringify(res));
    assert.deepEqual(res.failures, []);
    assert.deepEqual(inboxFiles(resolved), ["2026-07-30-already-fixed.md"]);
    assert.ok(inboxFiles(inbox).includes("2026-07-30-still-broken.md"), "a declaration on an UNLANDED branch commit must not retire the request");
    assert.ok(inboxFiles(inbox).includes("2026-07-30-other-fixed.md"), "an inferred candidate-fixed row is never retired without a declaration");
    assert.ok(inboxFiles(inbox).includes("2026-07-30-unanchored.md"), "unanchored rows are not this step's business");
    const [receipt] = receiptRows(resolved);
    assert.match(receipt.reason, /declared/, "the receipt says it was a declared closure");
    assert.ok(receipt.declared_closure_commits.length >= 1);

    // (b) landing the branch commit afterwards retires the remaining request on the next pass.
    gitIn(root, ["merge", "-q", "--no-edit", "overseer/unlanded"], nowSec - 1 * DAY);
    const again = drainDeclaredClosures(root, { apply: true });
    assert.equal(again.retired, 1, JSON.stringify(again));
    assert.deepEqual(inboxFiles(resolved).sort(), ["2026-07-30-already-fixed.md", "2026-07-30-still-broken.md"]);
    // (c) idempotent: nothing left to retire, no failure.
    const third = drainDeclaredClosures(root, { apply: true });
    assert.equal(third.retired, 0);
    assert.deepEqual(third.failures, []);
  }

  // (d) one malformed declaration must not block the others (per-request attempts).
  {
    const { root, inbox, resolved } = makeRepo();
    fs.writeFileSync(path.join(root, "runner", "already-fixed.mjs"), "v3\n");
    gitIn(root, ["add", "-A"]);
    gitIn(root, ["commit", "-q", "-m", "bad declaration", "-m", "Closes-source-request: 2026-07-30-still-broken.md", "-m", "Fixing-commits: 0123456789abcdef0123456789abcdef01234567"], nowSec - 3 * DAY);
    gitIn(root, ["commit", "--allow-empty", "-q", "-m", "good declaration", "-m", "Closes-source-request: 2026-07-30-already-fixed.md"], nowSec - 2 * DAY);
    const res = drainDeclaredClosures(root, { apply: true });
    assert.equal(res.retired, 1, JSON.stringify(res));
    assert.deepEqual(inboxFiles(resolved), ["2026-07-30-already-fixed.md"]);
    assert.equal(res.failures.length, 1, "the unresolvable Fixing-commits ref is reported, not thrown");
    assert.equal(res.failures[0].file, "2026-07-30-still-broken.md");
    assert.ok(inboxFiles(inbox).includes("2026-07-30-still-broken.md"));
  }

  // (e) selectRetirable narrows by exact file and by declaration, and can never reach `unfixed`.
  {
    const rows = [
      { file: "a.md", state: "candidate-fixed", declared_closure_commits: [{ hash: "x" }] },
      { file: "b.md", state: "candidate-fixed", declared_closure_commits: [] },
      { file: "c.md", state: "unfixed", declared_closure_commits: [{ hash: "y" }] },
    ];
    assert.deepEqual(selectRetirable(rows, { states: ["candidate-fixed"], declaredOnly: true }).map((r) => r.file), ["a.md"]);
    assert.deepEqual(selectRetirable(rows, { states: ["candidate-fixed"], files: ["b.md"] }).map((r) => r.file), ["b.md"]);
    assert.deepEqual(selectRetirable(rows, { states: ["candidate-fixed"], files: ["c.md"], declaredOnly: true }).map((r) => r.file), [], "unfixed stays out of reach");
    assert.throws(() => selectRetirable(rows, { states: ["unfixed"], files: ["c.md"] }), /refusing to retire/);
  }

  // (f) fail closed: no git oracle, no retirement.
  {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-drain-nogit-")));
    const inbox = path.join(root, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
    fs.mkdirSync(inbox, { recursive: true });
    fs.writeFileSync(path.join(inbox, "x.md"), "# x\nFix runner/x.mjs\n");
    const res = drainDeclaredClosures(root, { apply: true });
    assert.equal(res.retired, 0);
    assert.ok(fs.existsSync(path.join(inbox, "x.md")), "an unobservable oracle must never retire a request");
  }
}

// A legacy request may cite an exact reachable commit. A fabricated ref must stay open.
{
  const { root, inbox } = makeRepo();
  const good = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
  const request = path.join(inbox, "2026-07-30-still-broken.md");
  fs.appendFileSync(request, `\nresolved_by: ${good}\n`);
  let scan = overseerSourceRequestRows(root);
  assert.equal(scan.rows.find((r) => r.file === path.basename(request)).state, "candidate-fixed");
  assert.equal(drainDeclaredClosures(root, { scan }).retired, 1);
  const fake = path.join(inbox, "2026-07-30-unanchored.md");
  fs.appendFileSync(fake, `\nresolved_by: ${"0".repeat(40)}\n`);
  scan = overseerSourceRequestRows(root);
  assert.equal(scan.rows.find((r) => r.file === path.basename(fake)).state, "unanchored");
}

console.log("ok - test-overseer-source-request-drain");

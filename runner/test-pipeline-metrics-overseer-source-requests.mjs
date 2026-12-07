#!/usr/bin/env node
// Paired adversarial coverage for the overseer source-request inbox reader.
// HUNTER_SOURCE_MAINTENANCE_CONTRACT forces hunters to file APPLEWORM source defects into
// work/overseer-source-requests/ instead of fixing them. That inbox had writers and no readers, so
// leads parked on "overseer request filed; retry-later" waited forever. These cases pin both edges:
// an open backlog must alert, and every not-a-backlog state must stay silent.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  appleCveIntelDBPath,
  appleCveLedgerIndex,
  appleCveLedgerSatisfaction,
  appleCveMarkExpectation,
  appleCveVariantDemandExpectation,
  appleCveVariantDemandIndex,
  appleCveVariantDemandSatisfaction,
  declaredClosuresFromMessage,
  declaredFixingCommitsFromMessage,
  derivedSubsystemAnchors,
  normalizeDeclaredClosureName,
  overseerSourceRequestRows,
  overseerSourceRequests,
  pipelineAlerts,
  requestBoilerplateTokens,
  sourceRequestDrainHint,
  trackedSubsystemAnchorIndex,
} from "./pipeline-metrics.mjs";
import {
  drainOverseerSourceRequests,
  listOverseerSourceRequests,
  selectRetirable,
} from "./overseer-source-request-drain.mjs";
import {
  HUNTER_PROTECTED_SOURCE_EDIT_SUFFIX,
  OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS,
  OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT,
} from "./hunter-contracts.mjs";

const root = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-"));
const inbox = path.join(root, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
const resolvedDir = path.join(inbox, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT);
const DAY_MS = 86400 * 1000;

// Diagnostic output placed beside a request must never become an actionable request.
const admissionRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-request-admission-"));
const admissionInbox = path.join(admissionRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
fs.mkdirSync(admissionInbox, { recursive: true });
fs.writeFileSync(path.join(admissionInbox, "doctor.raw.log"), "[PASS] data dir writable — data/learning\n");
fs.writeFileSync(path.join(admissionInbox, "real-request.md"), "# Repair runner/overseer.mjs\n");
fs.writeFileSync(path.join(admissionInbox, "legacy-request.txt"), "Repair runner/overseer.mjs\n");
assert.deepEqual(
  overseerSourceRequestRows(admissionRoot).rows.map((row) => row.file).sort(),
  ["legacy-request.txt", "real-request.md"],
  "only Markdown and legacy text request documents enter the inbox",
);

// A neighbouring alert that must keep firing in every case: the inbox reader may not swallow or
// displace the alerts that already exist.
const NEIGHBOUR_ALERT = /variant-refresh has no timestamped completion/;
function baseMetrics(sourceRequests) {
  return {
    variants: { needs_diff_leads: [], diffed_leads: [], running: [] },
    queue_metrics: {},
    escalations: [],
    yield_queue: [],
    feedback: {},
    submissions: { package_blockers: [] },
    history: {},
    hunter: {},
    lab_health: {},
    research_intel: {},
    conversion: {},
    queue_service: {},
    variant_service: {},
    capability_gates: {},
    mlx: {},
    token_usage: {},
    log_telemetry: {},
    queue_consistency: {},
    model_capability: {},
    hunter_throughput: {},
    hunter_time_health: {},
    resource_posture: {},
    overseer_source_requests: sourceRequests,
  };
}
const inboxAlert = (alerts) => alerts.find((line) => /overseer source-request inbox/.test(line));
const alertsHaveNeighbour = (alerts) => alerts.some((line) => NEIGHBOUR_ALERT.test(line));

// A drain instruction must be executable against a non-empty bucket. The live alert previously
// hardcoded `unanchored` even when that bucket was empty and candidate-fixed held every drainable
// row, making the operator-visible recovery command a guaranteed no-op.
assert.match(sourceRequestDrainHint(0, 159), /--state candidate-fixed/, "candidate-fixed-only backlog must name its non-empty bucket");
assert.doesNotMatch(sourceRequestDrainHint(0, 159), /--state unanchored/, "candidate-fixed-only backlog must not recommend an empty bucket");
assert.match(sourceRequestDrainHint(1, 159), /--state unanchored --apply/, "real unanchored debt remains directly drainable");
assert.equal(sourceRequestDrainHint(0, 0), "", "an empty drainable backlog must not emit a drain instruction");
// The trailer matches exactly on basename, so an unfixed backlog is only closable if the alert also
// names the read-only step that enumerates a ranked ANCHOR cluster's members. Paired edges: present
// whenever unfixed work exists, absent when it does not (no dead advice in a clean alert).
assert.match(sourceRequestDrainHint(0, 2, 139), /--list --state unfixed --match/, "an unfixed backlog must name the enumerate step that produces its trailer");
assert.match(sourceRequestDrainHint(0, 2, 139), /Closes-source-request/, "the enumerate step must stay paired with the declare route it feeds");
assert.doesNotMatch(sourceRequestDrainHint(1, 0, 0), /--list --state unfixed/, "with zero unfixed work the alert must not advertise the unfixed enumerator");
assert.doesNotMatch(sourceRequestDrainHint(0, 2, 0), /--list --state unfixed/, "a candidate-fixed-only backlog must not advertise the unfixed enumerator");

{
  const longTitle = "source request title ".repeat(30);
  const sourceRequests = {
    available: true,
    open: 240,
    open_recent: 18,
    recent_days: 7,
    resolved: 620,
    auto_revert_notices: 105,
    repo_anchored: true,
    actionable_open: 200,
    candidate_fixed_open: 12,
    declared_closed_open: 3,
    ledger_satisfied_open: 2,
    unanchored_open: 4,
    derived_anchor_open: 22,
    oldest_open_age_days: 61,
    stale_days: 14,
    stale_open: 171,
    resolved_dir: "work/overseer-source-requests/resolved",
    samples: Array.from({ length: 8 }, (_, i) => ({ file: `new-${i}.md`, age_days: i, title: longTitle })),
    oldest_samples: Array.from({ length: 8 }, (_, i) => ({ file: `old-${i}.md`, age_days: 60 - i, title: longTitle })),
    regression_test_landed_open: 5,
    regression_test_landed_samples: Array.from({ length: 5 }, (_, i) => ({ file: `landed-${i}.md`, age_days: 20 + i, tests: ["a_test.go", "b_test.go", "c_test.go"] })),
    clusters: ["alpha", "bravo", "charlie", "delta"].map((token, i) => ({ token: `${token}-svc`, open: 60 - i, stale: 40 - i, oldest_age_days: 50 - i })),
    unclustered: 80,
  };
  const line = inboxAlert(pipelineAlerts(baseMetrics(sourceRequests)));
  assert.ok(line, "oversized inbox must still alert");
  assert.ok(line.length <= 2200, `source-request alert must stay prompt-bounded, got ${line.length}`);
  assert.match(line, /top unfixed root causes:/, "compaction must preserve ranked root causes");
  assert.match(line, /newest unfixed:/, "compaction must preserve newest sample heading");
  assert.match(line, /oldest unfixed:/, "compaction must preserve oldest sample heading");
  assert.match(line, /Closes-source-request/, "compaction must preserve closure route");
}

function writeRequest(dir, name, body, ageDays = 0) {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name);
  fs.writeFileSync(file, body);
  if (ageDays > 0) {
    const when = new Date(Date.now() - ageDays * DAY_MS);
    fs.utimesSync(file, when, when);
  }
  return file;
}

// Case 0 -- missing inbox is a provable empty state, never a phantom alert and never a fake
// producer failure.
const absent = overseerSourceRequests(root);
assert.equal(absent.available, true, "an inbox no hunter has written to yet is observable and empty");
assert.equal(absent.open, 0);
assert.equal(absent.dir, path.join(...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS), "reader must resolve the same path the writer uses");
{
  const alerts = pipelineAlerts(baseMetrics(absent));
  assert.equal(inboxAlert(alerts), undefined, "an absent inbox must not raise a backlog alert");
  assert.ok(alerts.some((line) => NEIGHBOUR_ALERT.test(line)), "neighbouring alerts must still fire");
}

// Case 1 -- open hand-written requests are an actionable backlog: counted, sampled newest-first,
// and alerted with the exact resolution action.
writeRequest(inbox, "2026-08-10-stale-ledger.md", "# Stale submitted-surfaces ledger\nbody\n", 20);
writeRequest(inbox, "2026-08-27-variantdiff-allmissing.md", "# variantdiff allMissing side returns nil,nil\nbody\n", 3);
writeRequest(inbox, "2026-08-28-verify-vm-status-mismatch.md", "# verify-vm status disagrees with the parsed IPS\nbody\n", 1);
const open = overseerSourceRequests(root);
assert.equal(open.available, true);
assert.equal(open.open, 3, "every hand-written request in the inbox is open work");
assert.equal(open.open_recent, 2, `only requests inside the ${open.recent_days}d window count as recent`);
assert.equal(open.oldest_open_age_days, 20);
assert.equal(open.resolved, 0);
assert.equal(open.auto_revert_notices, 0);
assert.deepEqual(
  open.samples.map((r) => r.file),
  ["2026-08-28-verify-vm-status-mismatch.md", "2026-08-27-variantdiff-allmissing.md", "2026-08-10-stale-ledger.md"],
  "samples are newest-first so the alert shows what just landed",
);
assert.equal(open.samples[0].title, "verify-vm status disagrees with the parsed IPS", "sample titles come from the request's own first line");
{
  const alerts = pipelineAlerts(baseMetrics(open));
  const line = inboxAlert(alerts);
  assert.ok(line, "an open maintenance-request backlog must be operator-visible");
  assert.match(line, /3 open hunter maintenance request\(s\)/);
  assert.match(line, /2 in the last 7d/);
  assert.match(line, /unfixed oldest 20d/);
  assert.match(line, /2026-08-28-verify-vm-status-mismatch\.md \(1d\): verify-vm status disagrees with the parsed IPS/);
  assert.match(line, new RegExp(`moving the file into ${path.join(...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT)}/`), "the alert must name the exact close action");
  assert.ok(alerts.some((l) => NEIGHBOUR_ALERT.test(l)), "neighbouring alerts must still fire alongside the inbox alert");
}

// Case 2 -- opposite edge: closing the requests clears the alert. Without this the reader would be
// a permanent siren that no overseer action can silence.
for (const name of fs.readdirSync(inbox)) {
  if (!fs.statSync(path.join(inbox, name)).isFile()) continue;
  fs.mkdirSync(resolvedDir, { recursive: true });
  fs.renameSync(path.join(inbox, name), path.join(resolvedDir, name));
}
const cleared = overseerSourceRequests(root);
assert.equal(cleared.open, 0, "moving a request into resolved/ closes it");
assert.equal(cleared.resolved, 3, "resolved requests stay counted as completed overseer work");
assert.equal(cleared.oldest_open_age_days, 0);
assert.deepEqual(cleared.samples, []);
{
  const alerts = pipelineAlerts(baseMetrics(cleared));
  assert.equal(inboxAlert(alerts), undefined, "a fully resolved inbox must not alert");
  assert.ok(alerts.some((line) => NEIGHBOUR_ALERT.test(line)), "neighbouring alerts must survive the cleared inbox");
}

// Case 3 -- must-still-not-fire: auto blast-radius receipts are machine telemetry, not requests an
// overseer can action file-by-file. They are counted, but they may never manufacture a backlog.
writeRequest(inbox, `2026-08-29T00-00-00-000Z${HUNTER_PROTECTED_SOURCE_EDIT_SUFFIX}`, "HUNTER_PROTECTED_SOURCE_EDIT_ATTEMPT\n", 1);
writeRequest(inbox, `2026-08-29T01-00-00-000Z${HUNTER_PROTECTED_SOURCE_EDIT_SUFFIX}`, "HUNTER_PROTECTED_SOURCE_EDIT_ATTEMPT\n", 1);
const autosOnly = overseerSourceRequests(root);
assert.equal(autosOnly.auto_revert_notices, 2, "auto receipts are counted separately");
assert.equal(autosOnly.open, 0, "auto receipts are not open maintenance requests");
assert.equal(inboxAlert(pipelineAlerts(baseMetrics(autosOnly))), undefined, "auto receipts alone must not raise the backlog alert");

// Case 4 -- one real request next to the receipts alerts, and reports the receipts as context.
writeRequest(inbox, "2026-08-29-real-request.md", "# needs an overseer source fix\n", 0);
const mixed = overseerSourceRequests(root);
assert.equal(mixed.open, 1);
assert.equal(mixed.auto_revert_notices, 2);
{
  const line = inboxAlert(pipelineAlerts(baseMetrics(mixed)));
  assert.ok(line);
  assert.match(line, /1 open hunter maintenance request\(s\)/);
  assert.match(line, /2 auto revert receipt\(s\)/);
}

// Case 5 -- unobservable is not clean. An unreadable inbox must fail OPEN so a real backlog can
// never hide behind a permission error.
const denied = path.join(root, "denied");
fs.mkdirSync(denied, { recursive: true });
fs.chmodSync(denied, 0o000);
try {
  const unreadable = overseerSourceRequests(root, { dir: denied });
  if (unreadable.available === false) {
    assert.equal(unreadable.open, 0);
    assert.match(unreadable.unavailable_reason, /unreadable/);
    const line = pipelineAlerts(baseMetrics(unreadable)).find((l) => /overseer source-request inbox unreadable/.test(l));
    assert.ok(line, "a producer failure must surface as an alert, not as an OK verdict");
  } else {
    // Running as root defeats the permission gate; assert the fail-open branch directly instead of
    // skipping the guarantee.
    const line = pipelineAlerts(baseMetrics({ ...unreadable, available: false, unavailable_reason: "work/overseer-source-requests unreadable: EACCES" }))
      .find((l) => /overseer source-request inbox unreadable/.test(l));
    assert.ok(line, "a producer failure must surface as an alert, not as an OK verdict");
  }
} finally {
  fs.chmodSync(denied, 0o755);
}

// Case 6 -- the tail must be visible. Newest-first sampling alone starved the oldest requests: the
// live inbox reached 468 open / 0 resolved / oldest 30d because the alert only ever named the three
// requests that had just landed. The reader must additionally name the OLDEST unresolved requests
// (oldest-first, never a duplicate of the newest list) and count how many blew the stale budget.
const tailRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-tail-"));
const tailInbox = path.join(tailRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
writeRequest(tailInbox, "2026-07-30-variantdiff-staging-contract.md", "# variant-diff staging contract\n", 30);
writeRequest(tailInbox, "2026-08-08-yield-next-artifact-filter.md", "# yield-next artifact admission filter\n", 21);
writeRequest(tailInbox, "2026-08-27-variantdiff-allmissing.md", "# variantdiff allMissing side returns nil,nil\n", 2);
writeRequest(tailInbox, "2026-08-28-verify-vm-status-mismatch.md", "# verify-vm status disagrees with the parsed IPS\n", 1);
writeRequest(tailInbox, "2026-08-29-notes-standalone-pair.md", "# Notes standalone pair producer request\n", 0);
const tail = overseerSourceRequests(tailRoot);
assert.equal(tail.open, 5);
assert.equal(tail.stale_days, 14, "the stale budget is a named constant the alert can cite");
assert.equal(tail.stale_open, 2, "only requests past the stale budget count as rot");
assert.deepEqual(
  tail.oldest_samples.map((r) => r.file),
  ["2026-07-30-variantdiff-staging-contract.md", "2026-08-08-yield-next-artifact-filter.md"],
  "oldest samples are oldest-first so each pass drains the tail",
);
assert.equal(tail.oldest_samples[0].age_days, 30);
assert.equal(tail.oldest_samples[0].title, "variant-diff staging contract", "tail samples carry their own title, not the newest request's");
assert.equal(
  tail.oldest_samples.filter((r) => tail.samples.some((n) => n.file === r.file)).length,
  0,
  "the tail list may never re-print a newest sample",
);
{
  const line = inboxAlert(pipelineAlerts(baseMetrics(tail)));
  assert.ok(line);
  assert.match(line, /2 past the 14d stale budget/);
  assert.match(line, /oldest unfixed: 2026-07-30-variantdiff-staging-contract\.md \(30d\): variant-diff staging contract/);
  assert.match(line, /newest unfixed: 2026-08-29-notes-standalone-pair\.md/, "the newest list must survive the tail addition");
  assert.ok(alertsHaveNeighbour(pipelineAlerts(baseMetrics(tail))), "neighbouring alerts must still fire");
}

// Case 7 -- opposite edge / must-still-not-fire: a fresh, serviced inbox has no rot. No stale claim,
// and no tail list, because every open request is already in the newest sample list. Without this the
// alert would manufacture a phantom "oldest unfixed" backlog out of requests filed today.
const freshRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-fresh-"));
const freshInbox = path.join(freshRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
writeRequest(freshInbox, "2026-08-29-a.md", "# fresh request a\n", 0);
writeRequest(freshInbox, "2026-08-28-b.md", "# fresh request b\n", 1);
writeRequest(freshInbox, "2026-08-27-c.md", "# fresh request c\n", 2);
const fresh = overseerSourceRequests(freshRoot);
assert.equal(fresh.open, 3);
assert.equal(fresh.stale_open, 0, "a serviced inbox has no request past the stale budget");
assert.deepEqual(fresh.oldest_samples, [], "when every open request is already sampled there is no separate tail");
{
  const line = inboxAlert(pipelineAlerts(baseMetrics(fresh)));
  assert.ok(line, "an open backlog still alerts even when nothing is stale");
  assert.doesNotMatch(line, /stale budget/, "a fresh inbox must not be reported as rotting");
  assert.doesNotMatch(line, /oldest unfixed/, "no phantom tail list on a fully sampled inbox");
  assert.match(line, /3 open hunter maintenance request\(s\)/);
}
fs.rmSync(tailRoot, { recursive: true, force: true });
fs.rmSync(freshRoot, { recursive: true, force: true });

// ---------------------------------------------------------------------------------------------
// Cases 8-11 -- the git retirement oracle. A request is "open" only because nobody moved the file,
// so a defect that was fixed and committed weeks ago keeps occupying the ranked worklist forever.
// Measured on the live 452-request inbox: 185 of the 205 path-naming requests named a path that had
// already been committed since filing and only 20 named a path nobody had touched. These cases pin
// all four edges: retire-candidate, must-still-surface, unanchored, and fail-open.
const gitRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-git-")));
const gitInbox = path.join(gitRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
const nowSec = Math.floor(Date.now() / 1000);
const git = (args, unix) => execFileSync("git", args, {
  cwd: gitRoot,
  encoding: "utf8",
  env: {
    ...process.env,
    GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
    GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
    ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
  },
});
git(["init", "-q", "-b", "main"]);
fs.mkdirSync(path.join(gitRoot, "runner"), { recursive: true });
fs.writeFileSync(path.join(gitRoot, "runner", "already-fixed.mjs"), "v1\n");
fs.writeFileSync(path.join(gitRoot, "runner", "rangefixed.mjs"), "v1\n");
fs.writeFileSync(path.join(gitRoot, "runner", "still-broken.mjs"), "v1\n");
git(["add", "-A"]);
git(["commit", "-qm", "seed"], nowSec - 40 * 86400);

writeRequest(gitInbox, "2026-07-30-already-fixed.md", "# frobnicator drops the reply id\nFix runner/already-fixed.mjs:12-14 so the id survives.\n", 30);
writeRequest(gitInbox, "2026-07-30-line-range.md", "# explicit line range should normalize\nFix `runner/rangefixed.mjs:12-14`.\n", 30);
writeRequest(gitInbox, "2026-07-30-still-broken.md", "# frobnicator loses the trusted field\nFix runner/still-broken.mjs so the field is checked.\n", 30);
writeRequest(gitInbox, "2026-07-30-unanchored.md", "# apple-cves mark collapses duplicate lead keys\nThe ./bin/appleworm-mem apple-cves subcommand is wrong.\n", 30);

// Only the two named paths get a follow-up commit, after every request was filed, and each commit
// SUBJECT names the request it closes. A bare touch is not evidence of a fix (case 8b pins that),
// so the corroborating tokens have to be there for these two to become retire candidates.
fs.writeFileSync(path.join(gitRoot, "runner", "already-fixed.mjs"), "v2\n");
git(["add", "-A"]);
git(["commit", "-qm", "fix the frobnicator reply id"], nowSec - 10 * 86400);
fs.writeFileSync(path.join(gitRoot, "runner", "rangefixed.mjs"), "v2\n");
git(["add", "-A"]);
git(["commit", "-qm", "normalize the explicit line range anchor"], nowSec - 10 * 86400);

// Case 8 -- classification. `open` stays the honest total; the buckets partition it exactly.
const anchoredInbox = overseerSourceRequests(gitRoot);
assert.equal(anchoredInbox.repo_anchored, true, "inside a git repo the retirement oracle is observable");
assert.equal(anchoredInbox.open, 4, "every request is still open until someone moves the file");
assert.equal(anchoredInbox.candidate_fixed_open, 2, "requests whose named paths were committed after filing are retire candidates, including explicit line ranges");
assert.equal(anchoredInbox.unanchored_open, 1, "a request naming no tracked path can never be retired by the oracle");
assert.equal(anchoredInbox.actionable_open, 1, "only the request whose named path nobody touched is still unfixed work");
assert.equal(
  anchoredInbox.actionable_open + anchoredInbox.candidate_fixed_open + anchoredInbox.unanchored_open,
  anchoredInbox.open,
  "the buckets must partition `open` exactly, or the split hides requests",
);

// Case 9 -- must-still-surface (opposite edge). The unfixed request is the ONLY thing ranked, and it
// keeps its rot signal. A split that quietly dropped it would be worse than the flat count.
assert.deepEqual(anchoredInbox.samples.map((r) => r.file), ["2026-07-30-still-broken.md"], "the unfixed request is what gets ranked");
assert.equal(anchoredInbox.stale_open, 1, "an unfixed request past the stale budget still reports rot");
assert.equal(anchoredInbox.oldest_open_age_days, 30, "oldest age is measured over unfixed work");
{
  const line = inboxAlert(pipelineAlerts(baseMetrics(anchoredInbox)));
  assert.ok(line, "an unfixed backlog must still alert");
  assert.match(line, /4 open hunter maintenance request\(s\)/, "the honest total stays visible");
  assert.match(line, /1 unfixed \(no commit since filing names this request's defect\)/);
  assert.match(line, /2 candidate-fixed \(a commit naming this defect touched the named path — confirm and retire\)/);
  assert.match(line, /1 unanchored \(names no tracked path; HUNTER_SOURCE_MAINTENANCE_CONTRACT requires the path\)/);
  assert.match(line, /newest unfixed: 2026-07-30-still-broken\.md/, "the request nobody has fixed must be named");
  assert.doesNotMatch(line, /already-fixed\.md/, "a retire candidate must not occupy the ranked worklist");
  assert.doesNotMatch(line, /oracle unavailable/, "the oracle ran, so it must not claim otherwise");
  assert.ok(alertsHaveNeighbour(pipelineAlerts(baseMetrics(anchoredInbox))), "neighbouring alerts must still fire");
}

// Case 10 -- must-still-fire after the last unfixed request is retired: the alert reports the
// remaining backlog honestly instead of going silent on a non-empty inbox.
fs.mkdirSync(path.join(gitInbox, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT), { recursive: true });
fs.renameSync(
  path.join(gitInbox, "2026-07-30-still-broken.md"),
  path.join(gitInbox, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT, "2026-07-30-still-broken.md"),
);
const drained = overseerSourceRequests(gitRoot);
assert.equal(drained.actionable_open, 0, "closing the unfixed request empties the actionable FIFO");
assert.equal(drained.open, 3, "the retire candidates and the unanchored request are still open files");
assert.deepEqual(drained.samples, [], "there is nothing unfixed left to rank");
assert.equal(drained.stale_open, 0, "no unfixed work means no rot claim");
{
  const line = inboxAlert(pipelineAlerts(baseMetrics(drained)));
  assert.ok(line, "a non-empty inbox must stay visible even when nothing is unfixed");
  assert.match(line, /0 unfixed \(no commit since filing names this request's defect\)/);
  assert.doesNotMatch(line, /past the 14d stale budget/, "a drained FIFO must not manufacture rot");
}

// Case 11 -- fail open. Outside a git repo the oracle is UNOBSERVABLE, which is not the same as
// "everything is fixed". Guessing `fixed` here would silently delete the whole backlog.
const noGitRoot = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-nogit-"));
writeRequest(path.join(noGitRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS), "2026-07-30-a.md", "# needs runner/already-fixed.mjs\n", 30);
const failOpen = overseerSourceRequests(noGitRoot);
assert.equal(failOpen.repo_anchored, false, "no git history means the oracle is unobservable");
assert.equal(failOpen.actionable_open, 1, "an unobservable oracle must leave every request actionable");
assert.equal(failOpen.candidate_fixed_open, 0);
assert.equal(failOpen.unanchored_open, 0, "unanchored is a verdict the oracle makes; it may not be guessed");
{
  const line = inboxAlert(pipelineAlerts(baseMetrics(failOpen)));
  assert.match(line, /git retirement oracle unavailable, every request treated as unfixed/, "the operator must be told the oracle did not run");
  assert.match(line, /newest unfixed: 2026-07-30-a\.md/);
}
fs.rmSync(gitRoot, { recursive: true, force: true });
fs.rmSync(noGitRoot, { recursive: true, force: true });

fs.rmSync(root, { recursive: true, force: true });
console.log("ok - test-pipeline-metrics-overseer-source-requests");

// --- Root-cause clustering -------------------------------------------------------------------
// Naming 3-newest + 3-oldest per pass cannot drain a four-figure inbox against a steady inflow: the
// operator sees six opaque filenames and never learns that one subsystem accounts for dozens of
// requests a single fix would close. These cases pin that the clustering is DERIVED from the titles
// (no hardcoded subsystem list), that it partitions honestly, and that it refuses to invent a class.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-request-clusters-"));
  const write = (name, title, ageDays = 0) => {
    const f = path.join(dir, name);
    fs.writeFileSync(f, `# ${title}\n`);
    const t = new Date(Date.now() - ageDays * DAY_MS);
    fs.utimesSync(f, t, t);
  };
  // A subsystem the reader has never heard of must still cluster, purely from title repetition.
  write("a.md", "frobnicator-svc drops the reply id", 30);
  write("b.md", "frobnicator-svc target-image extractor splits on whitespace", 3);
  write("c.md", "frobnicator-svc emits N keys but mark collapses to one row", 1);
  write("d.md", "widget-pump run-slot wait burns a whole cycle", 20);
  write("e.md", "widget-pump never captures a fast reboot", 2);
  // A singleton is one request, not a root cause; it must not be promoted to a class.
  write("f.md", "lonely-thing has a typo", 1);
  // A CVE id repeats across titles but identifies a request, not a subsystem.
  write("g.md", "cve-2026-11111 frobnicator-svc mapping gap", 1);

  const m = overseerSourceRequests(dir, { dir });
  assert.equal(m.open, 7);
  const byToken = Object.fromEntries(m.clusters.map((c) => [c.token, c]));

  assert.ok(byToken["frobnicator-svc"], "a repeated title token must become a cluster with no hardcoded list");
  assert.equal(byToken["frobnicator-svc"].open, 4, "every frobnicator-svc request must land in one group");
  assert.equal(byToken["frobnicator-svc"].oldest_age_days, 30, "cluster must carry its oldest member's age");
  assert.equal(byToken["frobnicator-svc"].stale, 1, "only the 30d member is past the 14d stale budget");
  assert.equal(byToken["widget-pump"].open, 2);

  // MUST-STILL-FAIL: no singleton class, no CVE-id class, and clusters are ranked by size.
  assert.ok(!byToken["lonely-thing"], "a single request must not be reported as a root cause");
  assert.ok(!byToken["cve-2026-11111"], "a CVE id identifies a request, not a subsystem");
  assert.equal(m.clusters[0].token, "frobnicator-svc", "clusters must rank by open count");

  // Honest accounting: the partition plus unclustered always reconciles to `open`.
  const covered = m.clusters.reduce((n, c) => n + c.open, 0);
  assert.equal(covered + m.unclustered, m.open, "clusters + unclustered must sum to open");
  assert.equal(m.unclustered, 1, "the singleton is unclustered, not silently dropped");

  // The alert must surface the ranked root causes, not just the six filenames.
  const alerts = pipelineAlerts(baseMetrics(m));
  const line = alerts.find((a) => a.includes("overseer source-request inbox"));
  assert.ok(line, "inbox alert must still fire");
  assert.match(line, /top unfixed root causes: frobnicator-svc=4/, "biggest root cause must be named first");
  assert.match(line, /widget-pump=2/, "secondary root cause must be named");
  assert.ok(!line.includes("lonely-thing="), "a singleton must not be advertised as a root cause");
  assert.ok(alerts.some((a) => NEIGHBOUR_ALERT.test(a)), "neighbouring alerts must keep firing");

  fs.rmSync(dir, { recursive: true, force: true });
}

// OPPOSITE EDGE: an inbox with no repeated subsystem produces no clusters at all rather than
// manufacturing a root cause out of one-offs, and the alert simply omits the section.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-request-noclusters-"));
  fs.writeFileSync(path.join(dir, "x.md"), "# one-off alpha problem\n");
  fs.writeFileSync(path.join(dir, "y.md"), "# unrelated beta problem\n");
  const m = overseerSourceRequests(dir, { dir });
  assert.equal(m.open, 2);
  assert.deepEqual(m.clusters, [], "no repetition means no derived class");
  assert.equal(m.unclustered, 2);
  const line = pipelineAlerts(baseMetrics(m)).find((a) => a.includes("overseer source-request inbox"));
  assert.ok(line && !line.includes("top root causes"), "alert must omit the section when nothing clusters");
  fs.rmSync(dir, { recursive: true, force: true });
}

// OPPOSITE EDGE: with MORE distinct root causes than the display cap, the alert names only the top
// few — but the accounting must stay exact. A truncated tail silently vanishing would read as
// "these four are the whole backlog" when they are not.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-request-truncation-"));
  // Six subsystems of descending size: 6,5,4,3,2,2 requests = 22 total.
  const sizes = { alpha: 6, bravo: 5, charlie: 4, delta: 3, echo: 2, foxtrot: 2 };
  let n = 0;
  for (const [sub, count] of Object.entries(sizes)) {
    for (let i = 0; i < count; i += 1) {
      fs.writeFileSync(path.join(dir, `r${n++}.md`), `# ${sub}-svc defect number ${i}\n`);
    }
  }
  const total = Object.values(sizes).reduce((a, b) => a + b, 0);
  const m = overseerSourceRequests(dir, { dir });
  assert.equal(m.open, total);
  assert.equal(m.clusters.length, 4, "only the top root causes are named");
  assert.deepEqual(m.clusters.map((c) => c.token), ["alpha-svc", "bravo-svc", "charlie-svc", "delta-svc"]);
  const named = m.clusters.reduce((acc, c) => acc + c.open, 0);
  assert.equal(named, 18);
  // The truncated tail (echo/foxtrot, 4 requests) must be accounted for, not dropped.
  assert.equal(m.unclustered, 4, "requests below the display cap must still be counted");
  assert.equal(named + m.unclustered, m.open, "named clusters + unclustered must reconcile to open");
  fs.rmSync(dir, { recursive: true, force: true });
}

// STRUCTURED KEY FIRST: cluster on the row's resolved repo anchors, fall back to title tokens.
// CLAUDE.md's "Structured signals, not substring matching" hard rule binds every classifier, and
// this one was keying purely off free-text titles while the rows already carried `anchors`, a typed
// list of paths the scanner resolved against `git ls-files`. Measured on the live 198-row inbox the
// token-only route named 48 rows (24%) and swept 150 into an `unclustered` bucket the alert never
// printed. These cases pin the structured route, the fallback, and the no-double-count boundary.
{
  const aRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-request-anchor-clusters-")));
  const aInbox = path.join(aRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const aNow = Math.floor(Date.now() / 1000);
  const agit = (args, unix) => execFileSync("git", args, {
    cwd: aRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  agit(["init", "-q", "-b", "main"]);
  fs.mkdirSync(path.join(aRoot, "internal", "variantdiff"), { recursive: true });
  fs.mkdirSync(path.join(aRoot, "scripts"), { recursive: true });
  fs.mkdirSync(path.join(aRoot, "cmd", "appleworm-mem"), { recursive: true });
  for (const rel of [
    "internal/variantdiff/diff.go",
    "scripts/variant-stage.sh",
    "cmd/appleworm-mem/apple_cves.go",
    "cmd/appleworm-mem/yield_plan.go",
    "cmd/appleworm-mem/verifyvm.go",
  ]) fs.writeFileSync(path.join(aRoot, rel), "v1\n");
  agit(["add", "-A"]);
  agit(["commit", "-qm", "seed"], aNow - 40 * 86400);

  // Three requests against ONE file, with three UNRELATED titles. No hyphenated token repeats, so
  // the title route cannot see them at all -- yet they are one fix in one file.
  writeRequest(aInbox, "a1.md", "# stale-window guard drops the last row\nFix internal/variantdiff/diff.go.\n", 30);
  writeRequest(aInbox, "a2.md", "# empty-manifest input returns success\nFix internal/variantdiff/diff.go.\n", 12);
  writeRequest(aInbox, "a3.md", "# symbol-table lookup is off by one\nFix internal/variantdiff/diff.go.\n", 2);
  // Two requests against a second file that DO share a title token, so the anchor route and the
  // title route both want them. The anchor route must win and the token must not re-claim them.
  writeRequest(aInbox, "b1.md", "# needs-diff cue never leaves the queue\nFix scripts/variant-stage.sh.\n", 5);
  writeRequest(aInbox, "b2.md", "# needs-diff staging skips the kernelcache\nFix scripts/variant-stage.sh.\n", 4);
  // Two requests whose paths are singletons but whose titles repeat: the title fallback must still
  // place them, or making the anchor primary would LOSE coverage the token route already had.
  writeRequest(aInbox, "c1.md", "# flake-guard misses the retry\nFix cmd/appleworm-mem/yield_plan.go.\n", 3);
  writeRequest(aInbox, "c2.md", "# flake-guard drops the second lease\nFix cmd/appleworm-mem/verifyvm.go.\n", 3);
  // Neither route can place this one: unique path, unique title. It must be counted, not hidden.
  writeRequest(aInbox, "d1.md", "# lonely-oddity typo in a comment\nFix cmd/appleworm-mem/apple_cves.go.\n", 1);

  const m = overseerSourceRequests(aRoot);
  assert.equal(m.repo_anchored, true);
  assert.equal(m.open, 8);
  assert.equal(m.actionable_open, 8, "no commit since filing, so every request is unfixed work");
  const byToken = Object.fromEntries(m.clusters.map((c) => [c.token, c]));

  // MUST-FIRE: the structured anchor names the class, and the key is the file an overseer opens.
  const diffGo = byToken["internal/variantdiff/diff.go"];
  assert.ok(diffGo, "requests sharing a resolved repo anchor must cluster on it");
  assert.equal(diffGo.kind, "anchor", "the placing signal must be reported as structured, not prose");
  assert.equal(diffGo.open, 3);
  assert.equal(diffGo.oldest_age_days, 30, "cluster must carry its oldest member's age");
  assert.equal(diffGo.stale, 1, "only the 30d member is past the 14d stale budget");
  assert.equal(diffGo.class, "", "titles sharing no token must yield an empty class, never an invented one");
  assert.equal(m.clusters[0].token, "internal/variantdiff/diff.go", "clusters must still rank by open count");

  // The defect class survives the switch to a path key: an anchor says which file, class says what.
  const stageSh = byToken["scripts/variant-stage.sh"];
  assert.ok(stageSh);
  assert.equal(stageSh.kind, "anchor");
  assert.equal(stageSh.open, 2);
  assert.equal(stageSh.class, "needs-diff", "the shared title token must survive as the defect class");

  // OPPOSITE EDGE: rows the anchor route cannot place must still reach the title fallback.
  assert.ok(byToken["flake-guard"], "a repeated title token must still cluster when no anchor repeats");
  assert.equal(byToken["flake-guard"].kind, "title");
  assert.equal(byToken["flake-guard"].open, 2);

  // MUST-STILL-FAIL: no singleton class from either route, and no double-count.
  assert.ok(!byToken["cmd/appleworm-mem/apple_cves.go"], "a path named by one request is not a root cause");
  assert.ok(!byToken["needs-diff"], "a title token must not re-claim rows the anchor route already placed");
  const named = m.clusters.reduce((n, c) => n + c.open, 0);
  assert.equal(named, 7);
  assert.equal(m.unclustered, 1, "the unplaceable request must be counted, not silently dropped");
  assert.equal(named + m.unclustered, m.open, "clusters + unclustered must reconcile to open");

  // The alert must print the file, the class, and the residual the ranked list does not name.
  const line = inboxAlert(pipelineAlerts(baseMetrics(m)));
  assert.ok(line, "inbox alert must still fire");
  assert.match(line, /top unfixed root causes: internal\/variantdiff\/diff\.go=3/, "biggest root cause first, keyed by file");
  assert.match(line, /scripts\/variant-stage\.sh\[needs-diff\]=2/, "the defect class must be rendered next to the file");
  assert.match(line, /\+1 unclustered/, "the residual must be visible so truncation is never silent");
  // Scoped to the ranked segment: the newest-unfixed sample list legitimately prints the singleton's
  // filename, and asserting against the whole line would pass for the wrong reason.
  const ranked = line.split("top unfixed root causes: ")[1].split("; newest unfixed")[0];
  assert.ok(!ranked.includes("lonely-oddity"), "a singleton must not be advertised as a root cause");
  assert.ok(!ranked.includes("apple_cves.go"), "a singleton's path must not be advertised as a root cause");
  assert.ok(alertsHaveNeighbour(pipelineAlerts(baseMetrics(m))), "neighbouring alerts must keep firing");

  fs.rmSync(aRoot, { recursive: true, force: true });
}

console.log("ok - test-pipeline-metrics-overseer-source-request-clusters");

// --- Derived subsystem anchors ----------------------------------------------------------------
// Requests name the SUBSYSTEM far more often than the file. On the live inbox 257 of 449 open
// requests named no repo path at all, so the git retirement oracle could not see them -- yet 176 of
// those named a tool whose tracked file is derivable (apple-cves -> cmd/appleworm-mem/apple_cves.go).
// They were reported as an unretireable quality bucket while real unfixed defects hid inside it.
// These cases pin the derivation and, just as importantly, the edges where it must NOT fire.
{
  const dRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-derived-")));
  const dInbox = path.join(dRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const dNow = Math.floor(Date.now() / 1000);
  const dgit = (args, unix) => execFileSync("git", args, {
    cwd: dRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  dgit(["init", "-q", "-b", "main"]);
  fs.mkdirSync(path.join(dRoot, "cmd", "appleworm-mem"), { recursive: true });
  // Two tracked subsystem files: one gets a later commit, one never does.
  fs.writeFileSync(path.join(dRoot, "cmd", "appleworm-mem", "apple_cves.go"), "v1\n");
  fs.writeFileSync(path.join(dRoot, "cmd", "appleworm-mem", "yield_plan.go"), "v1\n");
  fs.writeFileSync(path.join(dRoot, "cmd", "appleworm-mem", "verifyvm.go"), "v1\n");
  dgit(["add", "-A"]);
  dgit(["commit", "-qm", "seed"], dNow - 40 * 86400);

  // (1) names only the tool, whose file nobody touched since filing -> unfixed, and RANKED.
  writeRequest(dInbox, "2026-07-30-yield-plan-bound.md", "# yield-plan serves a forbidden bound\nThe ./bin/appleworm-mem yield-plan next row is wrong.\n", 30);
  // (2) names only the tool, whose file received a commit naming this specific defect ->
  //     candidate-fixed. The tool name itself is routing context, not corroboration.
  writeRequest(dInbox, "2026-07-30-apple-cves-mark.md", "# apple-cves mark loses durable query visibility\nmark reports success but query cannot see the durable row.\n", 30);
  // (3) names a tool with NO tracked file -> derivation must not invent an anchor.
  writeRequest(dInbox, "2026-07-30-frobnicator.md", "# frobnicator-svc drops the reply id\nNo such component exists in this tree.\n", 30);
  // (4) an EXPLICIT path that nobody committed, in a request that also mentions the committed
  //     apple-cves tool. The explicit contract path must win, or a request would be retired by a
  //     commit to a file it never asked anyone to change.
  writeRequest(dInbox, "2026-07-30-explicit-wins.md", "# verify-vm clone oracle\nFix cmd/appleworm-mem/verifyvm.go; the apple-cves path is unrelated.\n", 30);

  fs.writeFileSync(path.join(dRoot, "cmd", "appleworm-mem", "apple_cves.go"), "v2\n");
  dgit(["add", "-A"]);
  dgit(["commit", "-qm", "apple-cves mark: restore durable query visibility"], dNow - 5 * 86400);

  const m = overseerSourceRequests(dRoot);
  assert.equal(m.repo_anchored, true);
  assert.equal(m.open, 4);
  // MUST-FIRE: the tool-named request nobody fixed is now real, ranked, unfixed work.
  assert.equal(m.actionable_open, 2, "yield-plan (derived) and verifyvm (explicit) are both unfixed");
  assert.deepEqual(
    m.samples.map((r) => r.file).sort(),
    ["2026-07-30-explicit-wins.md", "2026-07-30-yield-plan-bound.md"],
    "a request that names only its subsystem must enter the ranked FIFO",
  );
  // Opposite edge: the derived anchor also retires, not only promotes.
  assert.equal(m.candidate_fixed_open, 1, "apple-cves resolves to a file committed after filing");
  // MUST-STILL-FAIL: no tracked file means no anchor. Derivation may not manufacture one.
  assert.equal(m.unanchored_open, 1, "a subsystem with no tracked file stays unanchored");
  assert.equal(
    m.actionable_open + m.candidate_fixed_open + m.unanchored_open,
    m.open,
    "buckets must still partition open exactly",
  );
  // Provenance: exactly the two requests classified from a tool name, never the explicit one.
  assert.equal(m.derived_anchor_open, 2, "derived-anchor provenance must be reported, not assumed");
  {
    const line = inboxAlert(pipelineAlerts(baseMetrics(m)));
    assert.ok(line);
    assert.match(line, /2 anchored by named subsystem rather than an explicit path/);
    assert.match(line, /1 unanchored/, "the residual writer-contract defect must stay visible");
    assert.doesNotMatch(line, /apple-cves-mark\.md/, "a derived retire candidate must not occupy the worklist");
    assert.ok(alertsHaveNeighbour(pipelineAlerts(baseMetrics(m))), "neighbouring alerts must still fire");
  }

  // MUST-STILL-FAIL (precision): matching is exact on the squashed stem, never a prefix or
  // substring, so a near-miss token cannot absorb an unrelated file.
  const idx = trackedSubsystemAnchorIndex(new Set(["cmd/appleworm-mem/apple_cves.go", "cmd/appleworm-mem/io.go"]));
  assert.deepEqual(
    derivedSubsystemAnchors({ file: "x.md", body: "# apple-cves defect\n" }, idx),
    ["cmd/appleworm-mem/apple_cves.go"],
  );
  assert.deepEqual(
    derivedSubsystemAnchors({ file: "x.md", body: "# apple-cve defect\n" }, idx),
    [],
    "a prefix of a tracked stem must not anchor",
  );
  assert.deepEqual(
    derivedSubsystemAnchors({ file: "x.md", body: "# apple-cves-mark defect\n" }, idx),
    [],
    "a longer token that merely contains a tracked stem must not anchor",
  );
  assert.equal(idx.has("io"), false, "two-character stems are too collision-prone to index");
  const feedbackIdx = trackedSubsystemAnchorIndex(new Set([
    "internal/huntstrategy/learning/feedback.go",
    "cmd/appleworm-mem/yield_plan.go",
  ]));
  assert.deepEqual(
    derivedSubsystemAnchors({
      file: "typed-reachability.md",
      body: "# Typed reachability subtype\n- Root cause boundary: feedback producer/schema boundary\n- Measured symptom: yield-plan reports legacy-untyped\n",
    }, feedbackIdx),
    ["internal/huntstrategy/learning/feedback.go", "cmd/appleworm-mem/yield_plan.go"],
    "an exact tracked stem in a labeled root-cause field must anchor the producer as well as the hyphenated consumer",
  );
  assert.deepEqual(
    derivedSubsystemAnchors({ file: "x.md", body: "# queue issue\nOperator feedback mentions the symptom\n" }, feedbackIdx),
    [],
    "an ordinary prose mention of a plain basename stem must not manufacture an anchor",
  );
  // MUST-STILL-FAIL: only a tail mention, past the head window, must not anchor the request.
  assert.deepEqual(
    derivedSubsystemAnchors({ file: "x.md", body: `# unrelated\n${"filler ".repeat(400)}apple-cves` }, idx),
    [],
    "an incidental mention past the head window is not what the request is about",
  );

  fs.rmSync(dRoot, { recursive: true, force: true });
}

console.log("ok - test-pipeline-metrics-overseer-source-request-derived-anchors");

// Case 12 -- the hot-shared-anchor defect (RED/GREEN on the real inbox failure mode).
//
// Measured on the live inbox before this case existed: 369 of 369 open requests classified
// candidate-fixed, i.e. the whole hunter backlog was invisible and the alert instructed a bulk
// retire. Cause: the oracle asked only "did any commit touch a named anchor since filing". Two
// anchors carry a third of the inbox between them (cmd/appleworm-mem/apple_cves.go = 182 requests,
// internal/intelligence/apple_cves.go = 151), and those files are committed most weeks, so the
// predicate was true by construction for every request naming them, including one filed the same
// day. A commit must NAME the defect it closes, or the retirement oracle is a tautology.
{
  const hRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-hot-")));
  const hInbox = path.join(hRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const hNow = Math.floor(Date.now() / 1000);
  const hgit = (args, unix) => execFileSync("git", args, {
    cwd: hRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  hgit(["init", "-q", "-b", "main"]);
  fs.mkdirSync(path.join(hRoot, "cmd", "appleworm-mem"), { recursive: true });
  fs.writeFileSync(path.join(hRoot, "cmd", "appleworm-mem", "apple_cves.go"), "v1\n");
  hgit(["add", "-A"]);
  hgit(["commit", "-qm", "seed"], hNow - 40 * 86400);

  // Two requests against the SAME hot anchor, describing two unrelated defects.
  writeRequest(hInbox, "2026-08-30-yield-next-derived-variant-artifact-path.md",
    "# Derive variant-diff artifact path in generated next_command\nFix cmd/appleworm-mem/apple_cves.go; the emitted path is hardcoded.\n", 20);
  writeRequest(hInbox, "2026-08-20-apple-cves-mark-duplicate-keys.md",
    "# apple-cves mark collapses duplicate lead keys\nFix cmd/appleworm-mem/apple_cves.go; mark writes one row for N keys.\n", 20);

  // A later commit touches the hot anchor, but closes NEITHER request.
  fs.writeFileSync(path.join(hRoot, "cmd", "appleworm-mem", "apple_cves.go"), "v2\n");
  hgit(["add", "-A"]);
  hgit(["commit", "-qm", "appleworm-mem: reject untransportable target-image tokens at admission"], hNow - 3 * 86400);

  const hot = overseerSourceRequests(hRoot);
  // MUST-FIRE: an unrelated commit to a shared path is not a fix, so both stay actionable backlog.
  assert.equal(hot.open, 2);
  assert.equal(hot.candidate_fixed_open, 0, "a commit that names neither defect may not retire either request");
  assert.equal(hot.actionable_open, 2, "both requests are still unfixed work the overseer owes the hunter");
  assert.deepEqual(
    hot.samples.map((r) => r.file).sort(),
    ["2026-08-20-apple-cves-mark-duplicate-keys.md", "2026-08-30-yield-next-derived-variant-artifact-path.md"],
    "uncorroborated requests must occupy the ranked worklist, not the retire bucket",
  );
  {
    const rows = overseerSourceRequestRows(hRoot).rows;
    assert.equal(rows.length, 2);
    for (const r of rows) {
      assert.equal(r.state, "unfixed");
      // Provenance, so "touched but unconfirmed" stays a visible structured field rather than an
      // unexplained unfixed row an operator would re-derive by hand.
      assert.equal(r.touched_unconfirmed, true, "the anchor WAS committed; only the corroboration is missing");
      assert.deepEqual(r.fixing_paths, ["cmd/appleworm-mem/apple_cves.go"]);
      assert.deepEqual(r.fixing_commits, [], "an uncorroborated commit may not be recorded as the fix");
    }
  }
  // MUST-STILL-FAIL: the drain may not retire an uncorroborated request even when the operator
  // explicitly asks for the retireable state.
  {
    const dry = drainOverseerSourceRequests(hRoot, { states: ["candidate-fixed"] });
    assert.equal(dry.selected, 0, "nothing is a retire candidate, so the drain must select nothing");
  }

  // OPPOSITE EDGE: corroboration still works THROUGH the hot shared path. Naming the defect in the
  // subject retires exactly one request and leaves the other untouched.
  fs.writeFileSync(path.join(hRoot, "cmd", "appleworm-mem", "apple_cves.go"), "v3\n");
  hgit(["add", "-A"]);
  hgit(["commit", "-qm", "apple-cves mark: write one row per duplicate lead key"], hNow - 1 * 86400);

  const fixedOne = overseerSourceRequests(hRoot);
  assert.equal(fixedOne.candidate_fixed_open, 1, "the request the commit subject names becomes a retire candidate");
  assert.equal(fixedOne.actionable_open, 1, "the request nobody addressed stays unfixed");
  assert.deepEqual(
    fixedOne.samples.map((r) => r.file),
    ["2026-08-30-yield-next-derived-variant-artifact-path.md"],
    "only the still-unfixed request is ranked",
  );
  {
    const dry = drainOverseerSourceRequests(hRoot, { states: ["candidate-fixed"] });
    assert.equal(dry.selected, 1, "the corroborated request is drainable");
    assert.equal(dry.receipts[0].file, "2026-08-20-apple-cves-mark-duplicate-keys.md");
    assert.equal(dry.receipts[0].fixing_commits.length, 1, "the receipt must cite the corroborating commit");
    assert.match(
      dry.receipts[0].fixing_commits[0],
      /apple-cves mark: write one row per duplicate lead key \[route: anchor\] \[shared: /,
      "the receipt must record which commit named this defect, on what route, and on what token evidence",
    );
    // MUST-STILL-FAIL: the never-retired guard is independent of corroboration.
    assert.throws(() => drainOverseerSourceRequests(hRoot, { states: ["unfixed"] }), /refusing to retire state/);
  }

  fs.rmSync(hRoot, { recursive: true, force: true });
}

console.log("ok - test-pipeline-metrics-overseer-source-request-hot-anchor-corroboration");

// Case 12a -- an anchor's own basename is routing context, not defect corroboration.
// `kernel-func-diff.py` appears in every request and commit about that tool, so accepting
// `kernel` + `func` alone lets an unrelated same-file change retire open work.
{
  const aRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-anchor-vocab-")));
  const aInbox = path.join(aRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const aNow = Math.floor(Date.now() / 1000);
  const agit = (args, unix) => execFileSync("git", args, {
    cwd: aRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  agit(["init", "-q", "-b", "main"]);
  fs.mkdirSync(path.join(aRoot, "scripts"), { recursive: true });
  fs.writeFileSync(path.join(aRoot, "scripts", "kernel-func-diff.py"), "v1\n");
  agit(["add", "-A"]);
  agit(["commit", "-qm", "seed"], aNow - 40 * 86400);

  writeRequest(
    aInbox,
    "kernel-func-diff-size-census-is-not-a-change-oracle.md",
    "# kernel func size census misses instruction shape changes\nFix scripts/kernel-func-diff.py so size-neutral bounds clamps remain visible.\n",
    20,
  );
  fs.writeFileSync(path.join(aRoot, "scripts", "kernel-func-diff.py"), "v2\n");
  agit(["add", "-A"]);
  agit(["commit", "-qm", "kernel-func-diff: detect authorization gate insertions"], aNow - 2 * 86400);

  const unrelated = overseerSourceRequestRows(aRoot).rows[0];
  assert.equal(unrelated.state, "unfixed", "anchor basename tokens alone may not corroborate a different defect");
  assert.equal(unrelated.touched_unconfirmed, true, "the same-file touch remains visible for manual review");
  assert.deepEqual(unrelated.fixing_commits, [], "an unrelated same-tool commit may not be cited as fixing evidence");

  // Opposite edge: defect-specific overlap beyond the anchor vocabulary still corroborates.
  fs.writeFileSync(path.join(aRoot, "scripts", "kernel-func-diff.py"), "v3\n");
  agit(["add", "-A"]);
  agit(["commit", "-qm", "kernel-func-diff: detect size neutral instruction shape clamps"], aNow - 1 * 86400);
  const fixed = overseerSourceRequestRows(aRoot).rows[0];
  assert.equal(fixed.state, "candidate-fixed", "defect-specific same-file subject overlap must remain corroborating evidence");
  assert.ok(fixed.fix_evidence_tokens.includes("size"), "receipt evidence must name defect vocabulary, not only the tool");
  fs.rmSync(aRoot, { recursive: true, force: true });
}

console.log("ok - test-pipeline-metrics-overseer-source-request-anchor-vocabulary");

// Case 12 -- the STRUCTURAL-FIX penalty. A request names the file it GUESSES holds the defect, and
// the path-only enumeration made that guess load-bearing: if the real fix landed anywhere else the
// request could never be corroborated, no matter how precisely the commit named the defect.
// Measured on the live 207-request inbox: commit 980a8f07 closed two 32-day-old requests BY NAME in
// its own body ("guard: reject generated feedback action next_command that omits required
// cheap-filter/oracle flags") and both stayed `unfixed`, because it landed in
// cmd/appleworm-mem/feedback_command_contract.go while the requests had anchored on
// cmd/appleworm-mem/yield_plan.go. The oracle punished the fix for being structural.
//
// These cases pin all four edges: the anchor-independent route must fire on real evidence, must NOT
// fire one token below the bar, must NOT fire on the inbox's own filing boilerplate, and must
// record which route the retirement decision rested on.
{
  const cRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-crossfile-")));
  const cInbox = path.join(cRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const cNow = Math.floor(Date.now() / 1000);
  const cgit = (args, unix) => execFileSync("git", args, {
    cwd: cRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  cgit(["init", "-q", "-b", "main"]);
  fs.mkdirSync(path.join(cRoot, "runner"), { recursive: true });
  // The file the request GUESSED. Never touched again, which is the whole point.
  fs.writeFileSync(path.join(cRoot, "runner", "yieldplan.mjs"), "v1\n");
  // The file the STRUCTURAL fix actually landed in.
  fs.writeFileSync(path.join(cRoot, "runner", "actioncontract.mjs"), "v1\n");
  fs.writeFileSync(path.join(cRoot, "runner", "unrelated.mjs"), "v1\n");
  cgit(["add", "-A"]);
  cgit(["commit", "-qm", "seed"], cNow - 40 * 86400);

  // A real inbox, not two files: the filing-boilerplate stopwords are DERIVED from the corpus, so
  // the corpus has to exist for the boilerplate edge to be exercised at all.
  for (let i = 0; i < 26; i += 1) {
    writeRequest(cInbox, `2026-07-29-filler-${i}.md`, `# Overseer source request: maintenance item ${i}\nNothing to see.\n`, 30);
  }
  writeRequest(
    cInbox,
    "2026-07-29-feedback-action-cheap-filter.md",
    "# Overseer source request: feedback action next_command omits required cheap filter\nFix runner/yieldplan.mjs so the flag is emitted.\n",
    30,
  );
  // One token below the bar: three shared non-boilerplate tokens is a same-area coincidence, not
  // evidence that this defect was addressed.
  writeRequest(
    cInbox,
    "2026-07-29-near-miss.md",
    "# Overseer source request: method rotation omits required cheap value\nFix runner/yieldplan.mjs so the value is emitted.\n",
    30,
  );
  // Overlaps a commit on FOUR words, every one of them the filing template's own vocabulary.
  writeRequest(
    cInbox,
    "2026-07-29-boilerplate-only.md",
    "# Overseer source request: maintenance for the widget\nFix runner/yieldplan.mjs so the widget works.\n",
    30,
  );

  // The structural fix: names the defect precisely, lands nowhere near the guessed anchor.
  fs.writeFileSync(path.join(cRoot, "runner", "actioncontract.mjs"), "v2\n");
  cgit(["add", "-A"]);
  cgit(["commit", "-qm", "guard: reject generated feedback action next_command that omits required cheap filter flags"], cNow - 5 * 86400);
  // A commit that shares ONLY filing boilerplate with the whole inbox.
  fs.writeFileSync(path.join(cRoot, "runner", "unrelated.mjs"), "v2\n");
  cgit(["add", "-A"]);
  cgit(["commit", "-qm", "overseer: source request maintenance sweep"], cNow - 4 * 86400);

  const cScan = overseerSourceRequestRows(cRoot);
  const byFile = new Map(cScan.rows.map((r) => [r.file, r]));
  const target = byFile.get("2026-07-29-feedback-action-cheap-filter.md");
  const nearMiss = byFile.get("2026-07-29-near-miss.md");
  const boilerOnly = byFile.get("2026-07-29-boilerplate-only.md");

  // RED before the fix: the commit named this defect eight ways and the request stayed unfixed.
  assert.equal(target.state, "candidate-fixed", "a commit that names the defect corroborates it even when the structural fix landed outside the guessed anchor");
  assert.deepEqual(target.fixing_paths, [], "the guessed anchor was never touched; the evidence is the commit message, and the row must say so");
  assert.equal(target.fixing_commits.length, 1, "exactly the commit that named the defect");
  assert.equal(target.fixing_commits[0].route, "commit-message", "an anchor-independent match must be recorded as such, never as a path-confirmed one");
  assert.ok(target.fixing_commits[0].shared.length >= 4, "the anchor-independent route requires twice the anchored token evidence");

  // MUST-STILL-FAIL 1 (one token below the bar).
  assert.equal(nearMiss.state, "unfixed", "three shared tokens is coincidence, not corroboration, and must stay in the actionable FIFO");
  assert.deepEqual(nearMiss.fixing_commits, [], "a sub-threshold match may not be cited as evidence anywhere");

  // MUST-STILL-FAIL 2 (the inbox's own filing template can never corroborate anything).
  assert.equal(boilerOnly.state, "unfixed", "overlap on the filing template's vocabulary is not evidence about any request");
  const boiler = requestBoilerplateTokens(cScan.rows);
  for (const t of ["overseer", "source", "request", "maintenance"]) {
    assert.ok(boiler.has(t), `filing boilerplate must be derived from the corpus, missing: ${t}`);
  }
  assert.ok(!boiler.has("feedback"), "a token specific to one request must remain usable evidence");
  // The corpus floor: below it a ratio is meaningless and would strip the entire vocabulary.
  assert.equal(requestBoilerplateTokens(cScan.rows.slice(0, 3)).size, 0, "no stopwords may be derived from a corpus too small to have a frequency");

  // The drain must expose the route it rested on, and must still refuse the protected bucket.
  {
    const dry = drainOverseerSourceRequests(cRoot, { states: ["candidate-fixed"] });
    assert.deepEqual(
      dry.receipts.map((r) => r.file),
      ["2026-07-29-feedback-action-cheap-filter.md"],
      "only the corroborated request is drainable",
    );
    assert.match(
      dry.receipts[0].fixing_commits[0],
      /\[route: commit-message\] \[shared: /,
      "a receipt for an anchor-independent retirement must name that route so a reviewer can weigh it",
    );
    assert.throws(() => drainOverseerSourceRequests(cRoot, { states: ["unfixed"] }), /refusing to retire state/);
  }

  // The alert still ranks the two genuinely unfixed requests and never the retire candidate.
  {
    const line = inboxAlert(pipelineAlerts(baseMetrics(overseerSourceRequests(cRoot))));
    assert.ok(line, "a backlog with unfixed work must still alert");
    assert.doesNotMatch(line, /feedback-action-cheap-filter/, "a retire candidate must not occupy the ranked worklist");
  }

  fs.rmSync(cRoot, { recursive: true, force: true });
}

console.log("ok - test-pipeline-metrics-overseer-source-request-crossfile-corroboration");

// ---------------------------------------------------------------------------------------------
// Case 13 -- DECLARED CLOSURE (the structured retirement route).
//
// The inferred routes score commit-subject vocabulary, which is a guess and does not converge:
// measured on the live inbox, cmd/appleworm-mem/apple_cves.go had 10+ post-filing commits (one of them
// naming verbatim the forced-deferred defect 64 requests describe) and candidate_fixed_open was
// still 0 with oldest unfixed 31d. A fix must be able to STATE what it closed. These cases pin the
// RED->GREEN edge and every must-still-fail edge around it.
{
  // Parser edges first: exact basename, path prefixes and punctuation stripped, non-.md rejected.
  assert.equal(normalizeDeclaredClosureName("work/overseer-source-requests/a-b.md"), "a-b.md");
  assert.equal(normalizeDeclaredClosureName("`a-b.md`,"), "a-b.md");
  // .txt requests (self_audit/doctor strict dumps, capability-reinforce notes) are real inbox
  // entries and MUST be closeable via the trailer; a .md-only guard rotted the .txt half forever.
  assert.equal(normalizeDeclaredClosureName("doctor-20261001.txt"), "doctor-20261001.txt");
  assert.equal(normalizeDeclaredClosureName("work/overseer-source-requests/self-audit-20261001.txt"), "self-audit-20261001.txt");
  assert.equal(normalizeDeclaredClosureName("cmd/appleworm-mem/apple_cves.go"), "", "a source path is not a request declaration");
  assert.equal(normalizeDeclaredClosureName("scripts/kernel-func-diff.py"), "", "a non-request source extension declares nothing");
  assert.equal(normalizeDeclaredClosureName("just-a-word"), "", "an extensionless token declares nothing");
  assert.equal(normalizeDeclaredClosureName(""), "");
  assert.deepEqual(
    declaredClosuresFromMessage("subject\n\nCloses-source-request: a.md, b.md\nCloses-source-request: c.md\n"),
    ["a.md", "b.md", "c.md"],
    "a commit may declare several requests, on one line or several",
  );
  assert.deepEqual(
    declaredClosuresFromMessage("mentions Closes-source-request: inline a.md in prose"),
    [],
    "the trailer is line-anchored; an inline mention in prose declares nothing",
  );
  assert.deepEqual(
    declaredFixingCommitsFromMessage("subject\n\nFixing-commits: a1b2c3d, `0123456789abcdef`\n"),
    ["a1b2c3d", "0123456789abcdef"],
    "verification-only declarations may carry exact abbreviated or full fixing commit ids",
  );
  assert.deepEqual(
    declaredFixingCommitsFromMessage("mentions Fixing-commits: deadbee inline"),
    [],
    "fixing commit provenance must be a line-anchored trailer",
  );

  const dRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-declared-")));
  const dInbox = path.join(dRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const dgit = (args, unix) => execFileSync("git", args, {
    cwd: dRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  dgit(["init", "-q", "-b", "main"]);
  fs.mkdirSync(path.join(dRoot, "cmd", "appleworm-mem"), { recursive: true });
  const hot = path.join(dRoot, "cmd", "appleworm-mem", "apple_cves.go");
  fs.writeFileSync(hot, "v1\n");
  dgit(["add", "-A"]);
  dgit(["commit", "-qm", "seed"], nowSec - 40 * 86400);
  const preFilingFixHash = dgit(["rev-parse", "HEAD"]).trim();

  // Four requests, deliberately worded so NO inferred route can corroborate any of them: each names
  // the same hot anchor, and no commit subject below shares its defect vocabulary.
  writeRequest(dInbox, "2026-08-01-declared.md", "# mark disposition collapses\nFix cmd/appleworm-mem/apple_cves.go so the row persists.\n", 30);
  writeRequest(dInbox, "2026-08-01-not-declared.md", "# mark disposition collapses elsewhere\nFix cmd/appleworm-mem/apple_cves.go so the row persists.\n", 30);
  writeRequest(dInbox, "2026-08-01-declared-too-early.md", "# mark disposition collapses earlier\nFix cmd/appleworm-mem/apple_cves.go so the row persists.\n", 30);
  writeRequest(dInbox, "2026-08-01-declared-unanchored.md", "# something with no tracked path at all\nThe ./bin/appleworm-mem behaviour is wrong.\n", 30);

  // MUST-STILL-FAIL edge A: a declaration that predates the filing cannot retire the request. A
  // re-filed regression must not be closed by the commit that closed its previous incarnation.
  fs.writeFileSync(hot, "v2\n");
  dgit(["add", "-A"]);
  dgit(["commit", "-qm", "unrelated touch\n\nCloses-source-request: 2026-08-01-declared-too-early.md\n"], nowSec - 35 * 86400);

  // The RED->GREEN edge: one commit declares two requests by exact name, after filing. It also
  // touches the hot anchor, which on its own is explicitly NOT evidence (case 8b).
  fs.writeFileSync(hot, "v3\n");
  dgit(["add", "-A"]);
  dgit([
    "commit", "-qm",
    `apple-cves: restore the mapping stage a legacy missing-cache blocker demoted\n\nCloses-source-request: 2026-08-01-declared.md\nCloses-source-request: \`work/overseer-source-requests/2026-08-01-declared-unanchored.md\`\nFixing-commits: ${preFilingFixHash.slice(0, 12)}\n`,
  ], nowSec - 5 * 86400);

  const declaredInbox = overseerSourceRequests(dRoot);
  assert.equal(declaredInbox.open, 4, "declaring a closure does not move the file; the drain does");
  assert.equal(declaredInbox.declared_closed_open, 2, "exactly the two requests the commit named are declared closed");
  assert.equal(declaredInbox.candidate_fixed_open, 2, "a declared closure is a retire candidate, never an auto-close");
  // MUST-STILL-FAIL edge B: the sibling request, same anchor, same words, no declaration, stays
  // unfixed. This is the protection the whole inbox exists for.
  // MUST-STILL-FAIL edge C: the pre-filing declaration also stays unfixed.
  assert.equal(declaredInbox.actionable_open, 2, "an undeclared sibling on the same hot anchor and a pre-filing declaration both stay unfixed");
  assert.deepEqual(
    declaredInbox.samples.map((r) => r.file).sort(),
    ["2026-08-01-declared-too-early.md", "2026-08-01-not-declared.md"],
    "only the undeclared and the too-early requests are ranked as work",
  );
  assert.equal(
    declaredInbox.actionable_open + declaredInbox.candidate_fixed_open + declaredInbox.unanchored_open,
    declaredInbox.open,
    "the buckets must still partition `open` exactly",
  );
  // MUST-STILL-FAIL edge D: a declared request that names no tracked path is NOT reported as
  // unanchored — the declaration anchors it — but it also must not be silently discarded.
  assert.equal(declaredInbox.unanchored_open, 0, "a declaration anchors a request no path oracle could reach");

  {
    const line = inboxAlert(pipelineAlerts(baseMetrics(declaredInbox)));
    assert.ok(line, "a backlog with undeclared work must still alert");
    assert.match(line, /2 unfixed \(no commit since filing names this request's defect\)/);
    assert.match(line, /of which 2 declared closed by a Closes-source-request commit trailer/);
    assert.doesNotMatch(line, /newest unfixed: 2026-08-01-declared\.md/, "a declared closure must not occupy the ranked worklist");
  }

  // The drain retires the declared rows on the stated fact, records the trailer route and the
  // declaring commit hash in the receipt, and still refuses to touch `unfixed` under any flag.
  {
    const dry = drainOverseerSourceRequests(dRoot, { states: ["candidate-fixed"] });
    assert.equal(dry.selected, 2, "both declared closures are selectable");
    const receipt = dry.receipts.find((r) => r.file === "2026-08-01-declared.md");
    assert.ok(receipt, "the declared request must appear in the receipts");
    assert.match(receipt.oracle, /Closes-source-request/, "the receipt names the route the decision rested on");
    assert.match(receipt.reason, /declared/, "a declared retirement must not be filed under the token-guess reason");
    assert.match(receipt.fixing_commits[0], /\[route: declared-trailer\]/, "the declaring commit leads the evidence list");
    assert.ok(receipt.fixing_commits.some((entry) => entry.startsWith(preFilingFixHash) && /declared-fixing-commit/.test(entry)),
      "the receipt must preserve an exact verified fixing commit even when it predates the request");
    assert.equal(receipt.declared_closure_commits.length, 1, "the receipt carries the declaring commit verbatim");
    assert.throws(
      () => drainOverseerSourceRequests(dRoot, { states: ["unfixed"] }),
      /refusing to retire state/,
      "no route, declared or inferred, may ever retire an unfixed request",
    );
  }

  fs.rmSync(dRoot, { recursive: true, force: true });
}

// Case 10 -- LEDGER-SATISFIED: the typed-outcome retirement route.
//
// The inbox's largest recurrence class is one defect on cmd/appleworm-mem/apple_cves.go filed 64 times:
// `apple-cves mark -status needs-diff` printed `marked` and persisted `deferred`. The fix landed;
// no commit subject shared enough non-house vocabulary with the filing template, so all 64 stayed
// `unfixed` forever and the alert stopped being a worklist. These cases pin BOTH halves of the
// replacement oracle and every must-still-fail edge around it.
{
  // Pure-predicate edges first: they must hold with no filesystem, git, or sqlite at all.
  assert.deepEqual(
    appleCveMarkExpectation("run `./bin/appleworm-mem apple-cves mark -lead apple-cve-x -status needs-diff -evidence e.md`"),
    { lead: "apple-cve-x", status: "needs-diff" },
    "the expectation is parsed from the structured -lead/-status flags",
  );
  assert.equal(
    appleCveMarkExpectation("the apple-cves mark command lost the row for apple-cve-x"),
    null,
    "prose naming the command without both structured flags states no expectation",
  );
  assert.equal(appleCveMarkExpectation(""), null, "an empty body states no expectation");
  const expectation = { lead: "apple-cve-x", status: "needs-diff" };
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "needs-diff", target_images: '["/a"]', diff_evidence: "e.md" }).satisfied,
    true,
    "status match plus preserved mapping and evidence satisfies the request",
  );
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "needs-diff", target_images: '["/a"]', diff_evidence: "e.md" }).route,
    "asked-status",
    "the satisfied route is named so a receipt states which oracle closed the request",
  );
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "deferred", target_images: '["/a"]', diff_evidence: "e.md" }).satisfied,
    false,
    "a different persisted status with NO typed reason is drift, exactly the defect the request reported",
  );
  // GREEN for the typed-disposition route: the store answered with a different status and SAID WHY
  // in structured columns. That is a resolution, not a lost row.
  {
    const typed = appleCveLedgerSatisfaction(expectation, {
      status: "deferred",
      target_images: '["/a"]',
      diff_evidence: "e.md",
      status_substatus: "below-chain-floor",
      status_reason: "version is older than the oldest release in the variant-target chain",
    });
    assert.equal(typed.satisfied, true, "a typed status_substatus + status_reason answers the request");
    assert.equal(typed.route, "typed-disposition", "the typed route is distinguishable from the asked-status route");
    assert.equal(typed.status_substatus, "below-chain-floor", "the receipt carries the observed typed disposition");
    assert.ok(typed.status_reason.length > 0, "the receipt carries the observed typed reason");
  }
  // MUST-STILL-FAIL: half a typed disposition is not a typed disposition.
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "deferred", target_images: '["/a"]', diff_evidence: "e.md", status_substatus: "blocked", status_reason: "" }).satisfied,
    false,
    "a substatus with no reason states no answer",
  );
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "deferred", target_images: '["/a"]', diff_evidence: "e.md", status_substatus: "", status_reason: "some prose" }).satisfied,
    false,
    "a reason with no typed substatus is prose, not a structured signal",
  );
  // MUST-STILL-FAIL: the typed route may not launder away a lost mapping.
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "deferred", target_images: "[]", diff_evidence: "e.md", status_substatus: "blocked", status_reason: "why" }).satisfied,
    false,
    "a typed disposition with the mapping cleared still lost half the reported defect",
  );
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "deferred", target_images: '["/a"]', diff_evidence: "", status_substatus: "blocked", status_reason: "why" }).satisfied,
    false,
    "a typed disposition with the evidence dropped still lost half the reported defect",
  );
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "", target_images: '["/a"]', diff_evidence: "e.md", status_substatus: "blocked", status_reason: "why" }).satisfied,
    false,
    "an empty status is an unwritten row, never a typed answer",
  );
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "needs-diff", target_images: "[]", diff_evidence: "e.md" }).satisfied,
    false,
    "a cleared target_images is the other half of the reported defect",
  );
  assert.equal(
    appleCveLedgerSatisfaction(expectation, { status: "needs-diff", target_images: '["/a"]', diff_evidence: "" }).satisfied,
    false,
    "a dropped evidence path is not a preserved mapping",
  );
  assert.equal(appleCveLedgerSatisfaction(expectation, null).satisfied, false, "an absent row satisfies nothing");
  assert.equal(appleCveLedgerSatisfaction(null, { status: "needs-diff" }), null, "no expectation means no verdict");

  const variantExpectation = appleCveVariantDemandExpectation(`# exact historical pair\nLead: apple-cve-cve-2024-44156-macos-14-7-1-packagekit\nRepair data/intel/macos_variant_targets.json through scripts/variant-stage.sh.\nNeed exact N(23H124 = 14.7) -> N+1(23H222 = 14.7.1) pair.\n`);
  assert.deepEqual(
    variantExpectation,
    { lead: "apple-cve-cve-2024-44156-macos-14-7-1-packagekit", old_build: "23H124", new_build: "23H222", kind: "variant-demand" },
    "an exact macOS pair request becomes a typed demand expectation",
  );
  assert.equal(
    appleCveVariantDemandExpectation(`# disk pressure\nLead: apple-cve-cve-2026-64778-safari-26-6-1-webkit-history\nscripts/variant-stage.sh cannot stage 25G83 because disk is full.\n`),
    null,
    "an unrelated variant-stage defect with one build is not a pair-demand request",
  );
  assert.equal(
    appleCveVariantDemandExpectation(`# iOS on-disk extraction\nRequested by apple-cve-cve-2026-64745-macos-26-6-siri\nscripts/variant-stage.sh must extract iOS 23F84 -> 23G71 SpringBoard.\n`),
    null,
    "an iOS extraction request sharing the stage script is not a macOS pair-demand request",
  );
  assert.equal(
    appleCveVariantDemandSatisfaction(variantExpectation, null, { lead_key: variantExpectation.lead, old_build: "23H124", new_build: "23H222" }).satisfied,
    true,
    "the exact typed demand row satisfies the historical prose request",
  );
  assert.equal(
    appleCveVariantDemandSatisfaction(variantExpectation, null, { lead_key: variantExpectation.lead, old_build: "23H124", new_build: "23H999" }).satisfied,
    false,
    "a different pair under the same lead cannot retire the request",
  );
  assert.equal(
    appleCveVariantDemandSatisfaction(variantExpectation, {
      status: "deferred",
      status_substatus: "below-chain-floor",
      status_reason: "blocker=below-chain-floor: version is older than the oldest release in the variant-target chain",
      diff_evidence: "work/leads/x/evidence/map.md",
    }, null).satisfied,
    true,
    "a typed below-chain-floor disposition explicitly answers a historical widen-the-chain request",
  );

  const lRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-ledger-")));
  const lInbox = path.join(lRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const savedIntelDB = process.env.APPLEWORM_INTEL_DB;
  delete process.env.APPLEWORM_INTEL_DB;
  try {
    assert.equal(
      appleCveIntelDBPath(lRoot),
      path.join(lRoot, "data", "intel", "cve.db"),
      "the ledger path mirrors cmd/appleworm-mem/intel.go intelDBPath()",
    );
    // UNOBSERVABLE ledger fails CLOSED: no database means no retirement, not a bulk close.
    assert.equal(appleCveLedgerIndex(lRoot, ["apple-cve-x"]), null, "a missing store is unobservable, never an empty answer");
    assert.deepEqual(appleCveLedgerIndex(lRoot, []), new Map(), "no expectations means no query and no oracle result");

    const lgit = (args, unix) => execFileSync("git", args, {
      cwd: lRoot,
      encoding: "utf8",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
        GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
        ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
      },
    });
    lgit(["init", "-q", "-b", "main"]);
    fs.mkdirSync(path.join(lRoot, "cmd", "appleworm-mem"), { recursive: true });
    const marked = path.join(lRoot, "cmd", "appleworm-mem", "apple_cves.go");
    const untouched = path.join(lRoot, "cmd", "appleworm-mem", "yield_plan.go");
    fs.writeFileSync(marked, "v1\n");
    fs.writeFileSync(untouched, "v1\n");
    lgit(["add", "-A"]);
    lgit(["commit", "-qm", "seed"], nowSec - 40 * 86400);

    const db = path.join(lRoot, "data", "intel", "cve.db");
    fs.mkdirSync(path.dirname(db), { recursive: true });
    execFileSync("sqlite3", [db, [
      "create table apple_cve_matrix (lead_key text primary key, status text, target_images text, diff_evidence text, status_substatus text, status_reason text);",
      "create table apple_cve_variant_demand (lead_key text primary key, old_version text, old_build text, new_version text, new_build text, updated_at text);",
      "insert into apple_cve_matrix values ('lead-satisfied','needs-diff','[\"/System/Library/Frameworks/A.framework/A\"]','work/leads/a/evidence/map.md','','');",
      "insert into apple_cve_matrix values ('lead-still-deferred','deferred','[\"/System/Library/Frameworks/B.framework/B\"]','work/leads/b/evidence/map.md','','');",
      "insert into apple_cve_matrix values ('lead-untouched-anchor','needs-diff','[\"/System/Library/Frameworks/C.framework/C\"]','work/leads/c/evidence/map.md','','');",
      "insert into apple_cve_matrix values ('lead-targets-cleared','needs-diff','[]','work/leads/d/evidence/map.md','','');",
      "insert into apple_cve_matrix values ('lead-typed-disposition','deferred','[\"/System/Library/Frameworks/E.framework/E\"]','work/leads/e/evidence/map.md','below-chain-floor','blocker=below-chain-floor: no old/new pair can be staged for this release');",
      "insert into apple_cve_matrix values ('lead-typed-no-reason','deferred','[\"/System/Library/Frameworks/F.framework/F\"]','work/leads/f/evidence/map.md','blocked','');",
      "insert into apple_cve_matrix values ('lead-typed-mapping-lost','deferred','[]','work/leads/g/evidence/map.md','below-chain-floor','blocker=below-chain-floor: no old/new pair can be staged for this release');",
      "insert into apple_cve_variant_demand values ('lead-variant-demand','14.7','23H124','14.7.1','23H222','2026-08-02T00:00:00Z');",
    ].join(" ")], { encoding: "utf8" });
    assert.equal(
      appleCveVariantDemandIndex(lRoot, ["lead-variant-demand"]).get("lead-variant-demand").new_build,
      "23H222",
      "the persisted typed demand relation is queryable as the retirement oracle",
    );

    // OPPOSITE EDGE for the schema-derived query: a store that PREDATES the typed disposition
    // columns must still answer the asked-status route. Deriving the column list from
    // pragma table_info is what keeps an old schema observable instead of failing the whole query
    // and silently rendering every request unretirable.
    {
      const legacy = path.join(lRoot, "data", "intel", "legacy.db");
      execFileSync("sqlite3", [legacy, [
        "create table apple_cve_matrix (lead_key text primary key, status text, target_images text, diff_evidence text);",
        "insert into apple_cve_matrix values ('lead-satisfied','needs-diff','[\"/System/Library/Frameworks/A.framework/A\"]','work/leads/a/evidence/map.md');",
      ].join(" ")], { encoding: "utf8" });
      const legacyIdx = appleCveLedgerIndex(lRoot, ["lead-satisfied"], { dbPath: legacy });
      assert.ok(legacyIdx instanceof Map, "an old schema stays observable instead of failing closed");
      const legacyRow = legacyIdx.get("lead-satisfied");
      assert.equal(legacyRow.status_substatus, "", "a missing typed column reads as empty, never as a fabricated answer");
      assert.equal(
        appleCveLedgerSatisfaction({ lead: "lead-satisfied", status: "needs-diff" }, legacyRow).route,
        "asked-status",
        "the asked-status route still closes requests on an old schema",
      );
      assert.equal(
        appleCveLedgerSatisfaction({ lead: "lead-satisfied", status: "deferred" }, legacyRow).satisfied,
        false,
        "an old schema can never reach the typed-disposition route, so it cannot over-retire",
      );
    }

    const markCmd = (lead) => `./bin/appleworm-mem apple-cves mark -lead ${lead} -status needs-diff -evidence work/leads/x/evidence/map.md`;
    // The GREEN row.
    writeRequest(lInbox, "2026-08-01-ledger-satisfied.md", `# row disposition collapses\nRepair cmd/appleworm-mem/apple_cves.go.\n\n${markCmd("lead-satisfied")}\n`, 30);
    // MUST-STILL-FAIL edge A: the store still holds the status the request reported as wrong.
    writeRequest(lInbox, "2026-08-01-ledger-still-deferred.md", `# row disposition collapses again\nRepair cmd/appleworm-mem/apple_cves.go.\n\n${markCmd("lead-still-deferred")}\n`, 30);
    // MUST-STILL-FAIL edge B: typed outcome satisfied, but NOTHING was committed to the path this
    // request named. A later hunt cycle re-marking a row by hand is not a source fix.
    writeRequest(lInbox, "2026-08-01-ledger-untouched-anchor.md", `# row disposition collapses elsewhere\nRepair cmd/appleworm-mem/yield_plan.go.\n\n${markCmd("lead-untouched-anchor")}\n`, 30);
    // MUST-STILL-FAIL edge C: right status, mapping cleared — half the reported defect survives.
    writeRequest(lInbox, "2026-08-01-ledger-targets-cleared.md", `# row disposition collapses once more\nRepair cmd/appleworm-mem/apple_cves.go.\n\n${markCmd("lead-targets-cleared")}\n`, 30);
    // MUST-STILL-FAIL edge D: the request names no lead the ledger knows.
    writeRequest(lInbox, "2026-08-01-ledger-absent-row.md", `# row disposition collapses yet again\nRepair cmd/appleworm-mem/apple_cves.go.\n\n${markCmd("lead-never-persisted")}\n`, 30);
    // MUST-STILL-FAIL edge E: the untouched baseline — same hot anchor, no typed expectation at all.
    writeRequest(lInbox, "2026-08-01-ledger-no-expectation.md", "# row disposition collapses without a command\nRepair cmd/appleworm-mem/apple_cves.go.\n", 30);
    // The SECOND GREEN row: the store re-parked this lead to a different status and stated why in
    // structured columns. This is the shape of the largest real cluster in this inbox.
    writeRequest(lInbox, "2026-08-01-ledger-typed-disposition.md", `# row re-parked below the chain floor\nRepair cmd/appleworm-mem/apple_cves.go.\n\n${markCmd("lead-typed-disposition")}\n`, 30);
    // MUST-STILL-FAIL edge F: a different status with a substatus but no reason states no answer.
    writeRequest(lInbox, "2026-08-01-ledger-typed-no-reason.md", `# row re-parked with no stated reason\nRepair cmd/appleworm-mem/apple_cves.go.\n\n${markCmd("lead-typed-no-reason")}\n`, 30);
    // MUST-STILL-FAIL edge G: a typed disposition may not launder away a lost mapping.
    writeRequest(lInbox, "2026-08-01-ledger-typed-mapping-lost.md", `# row re-parked and mapping cleared\nRepair cmd/appleworm-mem/apple_cves.go.\n\n${markCmd("lead-typed-mapping-lost")}\n`, 30);

    // A post-filing commit to the hot anchor whose subject corroborates NOTHING: on its own this is
    // the `touched_unconfirmed` case the inbox already refuses to retire (case 8b).
    fs.writeFileSync(marked, "v2\n");
    lgit(["add", "-A"]);
    lgit(["commit", "-qm", "chore rotate build metadata"], nowSec - 5 * 86400);

    const ledgerInbox = overseerSourceRequests(lRoot);
    assert.equal(ledgerInbox.open, 9, "retirement is the drain's job; classification never moves a file");
    assert.equal(ledgerInbox.ledger_satisfied_open, 2, "exactly the requests whose typed row answers them — asked status or typed disposition — are retirable");
    assert.equal(ledgerInbox.actionable_open, 7, "every must-still-fail edge stays in the bucket the alert protects");
    assert.equal(ledgerInbox.candidate_fixed_open, 0, "the ledger route must not borrow the inferred bucket");
    assert.equal(
      ledgerInbox.actionable_open + ledgerInbox.candidate_fixed_open + ledgerInbox.unanchored_open + ledgerInbox.ledger_satisfied_open,
      ledgerInbox.open,
      "the buckets must still partition `open` exactly",
    );
    const states = new Map(overseerSourceRequestRows(lRoot).rows.map((r) => [r.file, r.state]));
    assert.equal(states.get("2026-08-01-ledger-satisfied.md"), "ledger-satisfied");
    assert.equal(states.get("2026-08-01-ledger-typed-disposition.md"), "ledger-satisfied");
    for (const f of [
      "2026-08-01-ledger-still-deferred.md",
      "2026-08-01-ledger-untouched-anchor.md",
      "2026-08-01-ledger-targets-cleared.md",
      "2026-08-01-ledger-absent-row.md",
      "2026-08-01-ledger-no-expectation.md",
      "2026-08-01-ledger-typed-no-reason.md",
      "2026-08-01-ledger-typed-mapping-lost.md",
    ]) {
      assert.equal(states.get(f), "unfixed", `${f} must stay unfixed`);
    }

    {
      const line = inboxAlert(pipelineAlerts(baseMetrics(ledgerInbox)));
      assert.ok(line, "a backlog with unfixed work must still alert");
      assert.match(line, /2 ledger-satisfied \(the typed row the request names answers it — asked status, or a different one with a typed status_substatus\/status_reason\)/);
      assert.match(line, /--state ledger-satisfied --apply/, "the alert must name a bucket that is actually non-empty");
      assert.doesNotMatch(line, /newest unfixed: 2026-08-01-ledger-satisfied\.md/, "a retirable request must not occupy the ranked worklist");
      assert.ok(alertsHaveNeighbour(pipelineAlerts(baseMetrics(ledgerInbox))), "the inbox reader may not displace neighbouring alerts");
    }

    {
      const dry = drainOverseerSourceRequests(lRoot, { states: ["ledger-satisfied"] });
      assert.equal(dry.selected, 2, "only the ledger-satisfied rows are selectable");
      const byFile = new Map(dry.receipts.map((r) => [r.file, r]));
      const typed = byFile.get("2026-08-01-ledger-typed-disposition.md");
      assert.ok(typed, "the typed-disposition retirement writes its own receipt");
      assert.equal(typed.ledger_observed.route, "typed-disposition", "the receipt states which route retired the request");
      assert.equal(typed.ledger_observed.observed_status, "deferred", "the receipt states the status the store actually held");
      assert.equal(typed.ledger_observed.status_substatus, "below-chain-floor", "the receipt states the typed disposition");
      assert.ok(typed.ledger_observed.status_reason.length > 0, "the receipt states the typed reason");
      assert.match(typed.oracle, /status_substatus/, "the oracle string names the typed columns it read");
      const receipt = byFile.get("2026-08-01-ledger-satisfied.md");
      assert.equal(receipt.file, "2026-08-01-ledger-satisfied.md");
      assert.equal(receipt.ledger_observed.route, "asked-status", "the asked-status route is still labelled as itself");
      assert.match(receipt.oracle, /apple_cve_matrix typed row readback/, "the receipt names the typed oracle, not a token guess");
      assert.deepEqual(receipt.ledger_expectation, { lead: "lead-satisfied", status: "needs-diff" });
      assert.equal(receipt.ledger_observed.observed_status, "needs-diff");
      assert.equal(receipt.ledger_observed.target_images, 1);
      assert.ok(receipt.fixing_commits.length > 0, "the receipt cites the post-filing commit to the named anchor");
      assert.throws(
        () => drainOverseerSourceRequests(lRoot, { states: ["unfixed"] }),
        /refusing to retire state/,
        "no route may ever retire an unfixed request",
      );
      const applied = drainOverseerSourceRequests(lRoot, { states: ["ledger-satisfied"], apply: true });
      assert.equal(applied.retired, 2);
      assert.equal(fs.existsSync(path.join(lInbox, "2026-08-01-ledger-satisfied.md")), false, "an applied retirement moves the file");
      assert.equal(
        fs.existsSync(path.join(lInbox, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT, "2026-08-01-ledger-satisfied.md")),
        true,
        "the request text is preserved verbatim in resolved/",
      );
      assert.equal(overseerSourceRequests(lRoot).actionable_open, 7, "draining a retirable row leaves the protected backlog untouched");
    }
  } finally {
    if (savedIntelDB === undefined) delete process.env.APPLEWORM_INTEL_DB;
    else process.env.APPLEWORM_INTEL_DB = savedIntelDB;
    fs.rmSync(lRoot, { recursive: true, force: true });
  }
}

console.log("ok - test-pipeline-metrics-overseer-source-request-ledger-satisfied");

console.log("ok - test-pipeline-metrics-overseer-source-request-declared-closure");

// Case R -- REGRESSION-TEST LANDING: the "already fixed, never declared" reporting bucket.
//
// Measured defect this pins: on the live inbox 91 of 98 unfixed requests had a post-filing commit on
// a named anchor, so the alert could only rank root-cause clusters, which reads as "re-implement
// this". Two overseer passes re-derived fixes that were already at HEAD. The discriminating signal
// is the request's OWN named regression test moving after filing, because AGENTS.md requires a
// paired regression test with every APPLEWORM source fix. This is REPORTING ONLY: the row stays
// `unfixed`, no retirement state is added, and closure still requires the author's trailer.
{
  const rRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-testlanded-")));
  const rInbox = path.join(rRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const rgit = (args, unix) => execFileSync("git", args, {
    cwd: rRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  try {
    rgit(["init", "-q", "-b", "main"]);
    fs.mkdirSync(path.join(rRoot, "internal", "variantdiff"), { recursive: true });
    fs.mkdirSync(path.join(rRoot, "cmd", "appleworm-mem"), { recursive: true });
    const src = path.join(rRoot, "internal", "variantdiff", "diff.go");
    const tst = path.join(rRoot, "internal", "variantdiff", "diff_test.go");
    const hot = path.join(rRoot, "cmd", "appleworm-mem", "apple_cves.go");
    fs.writeFileSync(src, "v1\n");
    fs.writeFileSync(tst, "func TestSeed(t *testing.T) {}\n");
    fs.writeFileSync(hot, "v1\n");
    rgit(["add", "-A"]);
    rgit(["commit", "-qm", "seed"], nowSec - 40 * 86400);

    // All three requests are worded so NO inferred route can corroborate them: the commit subject
    // below is the overseer wrapper's defect-agnostic auto-commit line, which is exactly how a landed
    // fix becomes invisible to the inbox oracle in the first place.
    writeRequest(rInbox, "2026-08-05-landed-with-test.md",
      "# predicate-only changes are dropped\nFix internal/variantdiff/diff.go.\nVerification: go test ./internal/variantdiff/ -run TestPredicateOnlyChangeIsKept (add it to internal/variantdiff/diff_test.go).\n", 25);
    // The measured 2026-09-03 miss: this request names its own test too, the SAME test file gains a
    // commit, but the identifier it asked for is never written. Path-touch flagged it as landed and
    // the alert told the overseer to verify-and-close a defect that is fully unfixed.
    writeRequest(rInbox, "2026-08-05-named-test-never-written.md",
      "# one-sided component tree emits false new surfaces\nFix internal/variantdiff/diff.go.\nVerification: go test ./internal/variantdiff/ -run TestNewSurfaceBinaryRequiresOldSideCoverage (add it to internal/variantdiff/diff_test.go).\n", 25);
    writeRequest(rInbox, "2026-08-05-hot-path-only.md",
      "# an unrelated mapping stage regressed\nFix cmd/appleworm-mem/apple_cves.go so the row persists.\n", 25);

    fs.writeFileSync(src, "v2\n");
    // The unrelated test the commit actually carried. It answers the first request by name and says
    // nothing about the second.
    fs.writeFileSync(tst, "func TestSeed(t *testing.T) {}\nfunc TestPredicateOnlyChangeIsKept(t *testing.T) {}\n");
    fs.writeFileSync(hot, "v2\n");
    rgit(["add", "-A"]);
    rgit(["commit", "-qm", "overseer: auto-commit verified source improvements"], nowSec - 2 * 86400);

    const scan = overseerSourceRequestRows(rRoot);
    const landed = scan.rows.find((r) => r.file === "2026-08-05-landed-with-test.md");
    const namedNotWritten = scan.rows.find((r) => r.file === "2026-08-05-named-test-never-written.md");
    const hotOnly = scan.rows.find((r) => r.file === "2026-08-05-hot-path-only.md");

    // RED -> GREEN: the request whose own named test moved is flagged.
    assert.deepEqual(landed.regression_test_landed, ["internal/variantdiff/diff_test.go"],
      "a request whose own named regression test was committed after filing must carry that path as a structured field");
    // MUST-STILL-FAIL edge A: flagging is not reclassification. The row stays in the protected bucket.
    assert.equal(landed.state, "unfixed",
      "a landed regression test is a reporting signal, never a state change; only a trailer may close a request");

    // MUST-STILL-FAIL edge A2 (the measured 2026-09-03 false flag): the request names its own test,
    // the same commit touched the very test file it named, but the named identifier is absent at
    // HEAD. Path evidence says "landed"; the structured identifier says the defect is untouched.
    assert.deepEqual(namedNotWritten.regression_test_landed, [],
      "a request whose named test identifier is absent from the committed test file must not be flagged as landed");
    assert.equal(namedNotWritten.state, "unfixed");

    // MUST-STILL-FAIL edge B (the opposite edge): a shared hot path touched by the same commit,
    // with no test anchor, must NOT enter the bucket. This is the false-close the design forbids.
    assert.deepEqual(hotOnly.regression_test_landed, [],
      "an incidental touch of a shared hot source path is not a landed fix and must not be flagged");
    assert.equal(hotOnly.state, "unfixed");
    assert.equal(hotOnly.touched_unconfirmed, true,
      "the pre-existing touched-but-uncorroborated signal must be unchanged by this route");

    const inboxR = overseerSourceRequests(rRoot);
    assert.equal(inboxR.actionable_open, 3, "all requests stay unfixed; the bucket count must not move work out of the backlog");
    assert.equal(inboxR.regression_test_landed_open, 1, "exactly the request with the moved test file is counted");
    assert.equal(inboxR.regression_test_landed_samples[0].file, "2026-08-05-landed-with-test.md");
    assert.deepEqual(inboxR.regression_test_landed_samples[0].tests, ["internal/variantdiff/diff_test.go"]);

    {
      const line = inboxAlert(pipelineAlerts(baseMetrics(inboxR)));
      assert.ok(line, "a backlog with unfixed work must still alert");
      assert.match(line, /1 unfixed request\(s\) had their OWN named regression test committed after filing/);
      assert.match(line, /Closes-source-request/, "the clause must name the declare route it feeds");
      assert.match(line, /--regression-test-landed/, "the clause must name the read-only enumerator that produces the trailer");
      assert.match(line, /2026-08-05-landed-with-test\.md/);
      assert.doesNotMatch(line, /2026-08-05-hot-path-only\.md \(\d+d, test moved/,
        "the hot-path-only request must never appear inside the landed-test sample list");
      assert.ok(alertsHaveNeighbour(pipelineAlerts(baseMetrics(inboxR))), "the new clause must not displace neighbouring alerts");
    }

    // The read-only enumerator selects exactly the flagged row and prints its trailer.
    const listed = listOverseerSourceRequests(rRoot, { states: ["unfixed"], regressionTestLanded: true });
    assert.equal(listed.selected, 1);
    assert.equal(listed.rows[0].file, "2026-08-05-landed-with-test.md");
    assert.equal(listed.trailer, "Closes-source-request: 2026-08-05-landed-with-test.md");
    assert.deepEqual(listed.rows[0].regression_test_landed, ["internal/variantdiff/diff_test.go"]);

    // MUST-STILL-FAIL edge C: the filter is not a retirement oracle under any flag combination.
    assert.throws(
      () => drainOverseerSourceRequests(rRoot, { states: ["unfixed"], regressionTestLanded: true }),
      /refusing to retire state/,
      "unfixed stays unretirable even when a regression test landed",
    );
    assert.equal(
      selectRetirable(scan.rows, { states: ["unanchored"], regressionTestLanded: true }).length,
      0,
      "selectRetirable must ignore the list-only filter and must never select a flagged unfixed row",
    );

    // The alert clause must vanish when nothing qualifies, so it can never become dead advice.
    {
      const clean = { ...inboxR, regression_test_landed_open: 0, regression_test_landed_samples: [] };
      const line = inboxAlert(pipelineAlerts(baseMetrics(clean)));
      assert.doesNotMatch(line, /had their OWN named regression test/,
        "with nothing to declare the alert must not advertise the enumerator");
    }
  } finally {
    fs.rmSync(rRoot, { recursive: true, force: true });
  }
}

console.log("ok - test-pipeline-metrics-overseer-source-request-regression-test-landed");


// --- Tracked data/control files are anchors, not "unanchored" ---------------------------------
// CLAUDE.md's APPLEWORM SOURCE AUTHORITY lists tracked durable data/control files (data/skill_index.json,
// data/reachable_parsers.tsv, tracked data/intel/*.json) as editable source. The path extractor's
// prefix set omitted `data/`, so a request whose ONLY path-to-change was one of them classified as
// `unanchored` — the single bucket the drain may delete — and the alert queued it for deterministic
// retirement. Measured 2026-09-04 on 2026-09-03-reachable-parsers-tsv-font-location-misscoped.md.
{
  const dRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-source-requests-datapath-")));
  const dInbox = path.join(dRoot, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const dgit = (args, unix) => execFileSync("git", args, {
    cwd: dRoot,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t",
      GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t",
      ...(unix ? { GIT_AUTHOR_DATE: `@${unix} +0000`, GIT_COMMITTER_DATE: `@${unix} +0000` } : {}),
    },
  });
  try {
    dgit(["init", "-q", "-b", "main"]);
    fs.mkdirSync(path.join(dRoot, "data", "learning"), { recursive: true });
    fs.writeFileSync(path.join(dRoot, "data", "reachable_parsers.tsv"), "surface\tvictim\tlocation\n");
    fs.writeFileSync(path.join(dRoot, "data", "learning", "coverage.json"), "{}\n");
    dgit(["add", "-A"]);
    dgit(["commit", "-qm", "seed"], nowSec - 30 * 86400);
    // Untracked generated runtime state, written after the seed commit and never added.
    fs.writeFileSync(path.join(dRoot, "data", "learning", "scratch.json"), "{}\n");

    writeRequest(dInbox, "2026-09-03-tracked-data-control-file.md",
      "# the Spotlight font row names a framework the victim never calls\nRepo-relative path to change: `data/reachable_parsers.tsv`\n", 1);
    writeRequest(dInbox, "2026-09-03-untracked-runtime-state.md",
      "# a generated row looks wrong\nRepo-relative path to change: `data/learning/scratch.json`\n", 1);
    writeRequest(dInbox, "2026-09-03-wall-hold-source-defect.md",
      "# build bounded hold wall source defect\nRepo path mentioned: `data/learning/coverage.json`\nSource defect: observe lacks typed wall fields.\n", 1);
    fs.writeFileSync(path.join(dRoot, "data", "learning", "coverage.json"), "{\"new\":true}\n");
    dgit(["add", "data/learning/coverage.json"]);
    dgit(["commit", "-qm", "build bounded hold wall snapshot"], nowSec);

    const scan = overseerSourceRequestRows(dRoot);
    const trackedRow = scan.rows.find((r) => r.file === "2026-09-03-tracked-data-control-file.md");
    const untrackedRow = scan.rows.find((r) => r.file === "2026-09-03-untracked-runtime-state.md");
    const generatedRow = scan.rows.find((r) => r.file === "2026-09-03-wall-hold-source-defect.md");
    assert.equal(generatedRow.state, "unfixed", "generated learning snapshot commit cannot close a source defect");
    assert.equal(selectRetirable(scan.rows, { states: ["candidate-fixed"] }).some((r) => r.file === generatedRow.file), false);

    // RED -> GREEN: a tracked durable control file is a real anchor, so the request is protected
    // `unfixed` work instead of drain-eligible `unanchored`.
    assert.deepEqual(trackedRow.anchors, ["data/reachable_parsers.tsv"],
      "a tracked data/control file named as the path-to-change must anchor the request");
    assert.equal(trackedRow.state, "unfixed",
      "an anchored request must stay in the protected unfixed bucket, never in the deletable unanchored one");
    assert.equal(
      selectRetirable(scan.rows, { states: ["unanchored"] }).some((r) => r.file === trackedRow.file),
      false,
      "the drain must not be able to select a request that names a tracked control file",
    );

    // MUST-STILL-FAIL edge: widening the prefix must not let untracked generated runtime state
    // anchor a request. The tracked-path filter, not the prefix list, is what excludes it.
    assert.deepEqual(untrackedRow.anchors, [],
      "untracked generated state under data/ must never become an anchor");
    assert.equal(untrackedRow.state, "unanchored");
  } finally {
    fs.rmSync(dRoot, { recursive: true, force: true });
  }
}

console.log("ok - test-pipeline-metrics-overseer-source-request-tracked-data-anchors");

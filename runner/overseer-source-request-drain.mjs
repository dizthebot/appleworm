// Overseer source-request drain.
//
// HUNTER_SOURCE_MAINTENANCE_CONTRACT makes work/overseer-source-requests/ the only channel a hunter
// has to report an APPLEWORM source defect, and the pipeline alert tells the overseer to "fix or close
// each by moving the file into resolved/". Nothing ever did: the inbox had a writer, a reader, and
// no drain. Measured on the live inbox: 449 open, 46 filed in the last 7d, 35 resolved EVER, and
// zero of the 449 unfixed. So the alert printed a four-figure backlog with no work item in it every
// pass, forever, while genuinely unfixed requests would have been buried in the same number.
//
// This is the drain, and it retires ONLY on the git oracle already used by the metric:
//   unanchored      -- names no tracked path, so no oracle can ever retire it and no overseer can
//                      ever act on it as filed. It is a request-QUALITY defect against the writer
//                      contract, not overseer work. Retired with that reason recorded.
//   candidate-fixed -- a corroborated post-filing commit either touched a named anchor or used the
//                      higher-bar commit-message route for a structural fix outside the path the
//                      request guessed. A bare touch of a shared hot path is NOT this state and never
//                      was drainable evidence: it classifies unfixed. Retired only when the
//                      operator/overseer names the state explicitly (--state candidate-fixed), and the
//                      receipt records the exact anchors, routes, and commits the decision rested on.
//   ledger-satisfied -- the request states its own typed verification (`apple-cves mark -lead X
//                      -status Y`), a post-filing commit touched a source path it named, and the
//                      apple_cve_matrix row for X answers it with target_images and diff_evidence
//                      preserved — either by holding status Y (route asked-status), or by holding a
//                      different status whose structured status_substatus/status_reason state why
//                      (route typed-disposition). A different status with NO typed reason is drift
//                      and stays unfixed. Both halves are required; either alone classifies unfixed.
//                      The receipt records the expectation, the route, and the observed typed row.
//   unfixed         -- NEVER retired by this tool, under any flag combination. That is the bucket
//                      the alert exists to protect.
//
// Retirement MOVES the file into resolved/ and appends a typed receipt. Nothing is deleted, so any
// retirement is auditable and reversible with a single `git`-free `mv` back.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { overseerSourceRequestRows } from "./pipeline-metrics.mjs";

const DEFAULT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export const RETIREMENT_RECEIPTS_FILE = "RETIREMENT_RECEIPTS.jsonl";
// The one state this tool refuses to touch. Kept as data so the guard is a lookup, not a condition
// somebody can reword away.
export const NEVER_RETIRED_STATES = new Set(["unfixed"]);
export const RETIREABLE_STATES = new Set(["unanchored", "candidate-fixed", "ledger-satisfied"]);

const DEFAULT_REASONS = {
  unanchored: "unanchored: names no tracked repo path, so no git oracle can retire it and no overseer can action it as filed (HUNTER_SOURCE_MAINTENANCE_CONTRACT requires the path)",
  "candidate-fixed": "candidate-fixed: a corroborated post-filing commit used either the anchor or commit-message route; confirmed and retired by the overseer",
  "ledger-satisfied": "ledger-satisfied: a post-filing commit touched a source path this request named AND the typed apple_cve_matrix row it names answers it — holding the asked status, or a different status whose typed status_substatus/status_reason state why — with target_images and diff_evidence preserved",
};

// A declared closure is not the same evidence as a token match and must not be retired under the
// same sentence. The trailer route rests on a commit that NAMED this request file; the inferred
// routes rest on shared vocabulary. An operator auditing resolved/ has to be able to tell which.
const DECLARED_CLOSURE_REASON = "candidate-fixed (declared): a post-filing commit closed this request by name via a Closes-source-request trailer";

// Bounded per-retired-request lookup. Only runs for rows actually being retired, so the ~500-spawn
// cost the metric avoids never appears here.
export function fixingCommits(root, relPath, sinceUnix, { limit = 5, exec = execFileSync } = {}) {
  if (!relPath || !(sinceUnix > 0)) return [];
  try {
    const out = exec("git", [
      "log", `--since=@${Math.floor(sinceUnix)}`, `-n${limit}`, "--pretty=format:%H %ct %s", "--", relPath,
    ], { cwd: root, encoding: "utf8", maxBuffer: 4 * 1024 * 1024, timeout: 30000, stdio: ["ignore", "pipe", "pipe"] });
    return String(out).split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, limit);
  } catch {
    return [];
  }
}

export function sourceRev(root, { exec = execFileSync } = {}) {
  try {
    return String(exec("git", ["rev-parse", "HEAD"], {
      cwd: root, encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"],
    })).trim();
  } catch {
    return "UNKNOWN";
  }
}

function declaredFixingCommits(root, row, { exec = execFileSync } = {}) {
  const declarations = row.declared_closure_commits || [];
  // Declarations are newest-first. A later declaration is the operator's replacement evidence,
  // not an additive trailer; otherwise one malformed claim can poison this request forever even
  // after a valid correction lands. Keep the full declaration history in the receipt, but verify
  // typed fixing provenance from the authoritative newest declaration only.
  const authoritative = declarations[0] || null;
  const refs = [...new Set((authoritative && authoritative.fixing_commits) || [])].slice(0, 16);
  if (!refs.length) return [];
  const declarationHashes = [String((authoritative && authoritative.hash) || "").trim()].filter(Boolean);
  const anchors = new Set(row.anchors || []);
  const out = [];
  for (const ref of refs) {
    let hash;
    try {
      hash = String(exec("git", ["rev-parse", "--verify", `${ref}^{commit}`], {
        cwd: root, encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"],
      })).trim();
    } catch {
      throw new Error(`declared fixing commit is not resolvable: ${ref}`);
    }
    if (declarationHashes.includes(hash)) {
      throw new Error(`declared fixing commit may not be the declaration itself: ${ref}`);
    }
    if (declarationHashes.length) {
      const isAncestor = declarationHashes.some((declarationHash) => {
        try {
          exec("git", ["merge-base", "--is-ancestor", hash, declarationHash], {
            cwd: root, encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"],
          });
          return true;
        } catch {
          return false;
        }
      });
      if (!isAncestor) throw new Error(`declared fixing commit is not an ancestor of the declaration: ${ref}`);
    }
    let changedPaths = [];
    try {
      changedPaths = String(exec("git", ["diff-tree", "--root", "--no-commit-id", "--name-only", "-r", hash], {
        cwd: root, encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"],
      })).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    } catch {
      throw new Error(`declared fixing commit paths are unreadable: ${ref}`);
    }
    if (anchors.size && !changedPaths.some((p) => anchors.has(p))) {
      throw new Error(`declared fixing commit touched no named request anchor: ${ref}`);
    }
    try {
      const summary = String(exec("git", ["show", "-s", "--format=%H %ct %s", hash], {
        cwd: root, encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"],
      })).trim();
      out.push(`${summary} [route: declared-fixing-commit]`);
    } catch {
      throw new Error(`declared fixing commit metadata is unreadable: ${ref}`);
    }
  }
  return out;
}

// The haystack a --match regex is tested against. The pipeline alert ranks the inbox by ANCHOR
// cluster ("top unfixed root causes: scripts/variant-stage.sh[on-disk]=26"), and 48 of the live
// inbox's anchors are DERIVED from a named subsystem, so they appear in neither the filename nor the
// title. Matching only file+title therefore made the very cluster the alert tells the overseer to
// fix unselectable by construction: there was no way to enumerate its members, and the only
// structured exit route (a `Closes-source-request:` trailer) needs each member's basename verbatim.
function matchHaystack(row) {
  return `${row.file} ${row.title || ""} ${(row.anchors || []).join(" ")}`;
}

function matchPattern(match, literal) {
  return match ? new RegExp(literal ? match.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") : match, "i") : null;
}

// Selection is pure: no filesystem mutation, so the dry-run and the apply run select identically.
export function selectRetirable(rows, { states, match, literal = false, limit = 0, files = null, declaredOnly = false } = {}) {
  const wanted = new Set(states && states.length ? states : ["unanchored"]);
  for (const s of wanted) {
    if (NEVER_RETIRED_STATES.has(s)) {
      throw new Error(`refusing to retire state "${s}": unfixed requests are the backlog this inbox exists to protect`);
    }
    if (!RETIREABLE_STATES.has(s)) {
      throw new Error(`unknown retirement state "${s}"; expected one of ${[...RETIREABLE_STATES].join(", ")}`);
    }
  }
  const re = matchPattern(match, literal);
  // `files` is an exact-basename allowlist and `declaredOnly` keeps only rows a commit reachable from HEAD closed by
  // name (a Closes-source-request trailer). Both only narrow the selection; neither can widen it past `wanted`.
  const only = files ? new Set(files) : null;
  const out = [];
  for (const row of rows) {
    if (NEVER_RETIRED_STATES.has(row.state)) continue;
    if (!wanted.has(row.state)) continue;
    if (only && !only.has(row.file)) continue;
    if (declaredOnly && !((row.declared_closure_commits || []).length > 0)) continue;
    if (re && !re.test(matchHaystack(row))) continue;
    out.push(row);
    if (limit > 0 && out.length >= limit) break;
  }
  return out;
}

// LIST is a strictly READ-ONLY view over the SAME scanner+classifier the drain retires from, and it
// is the only route allowed to see `unfixed`. It exists because enumeration and retirement are
// different acts: an overseer who FIXES a cluster's root cause must name every member basename in
// the commit's `Closes-source-request:` trailer, and the trailer matches EXACTLY on basename. Before
// this, the 26-member scripts/variant-stage.sh cluster the alert ranked #1 could not be enumerated
// by any tool, so no single fix could ever close it and 101 requests aged past the stale budget.
//
// Listing cannot retire anything: it returns rows, the caller never reaches the mv/receipt path, and
// `unfixed` stays in NEVER_RETIRED_STATES so every retirement route still refuses it.
// regressionTestLanded narrows a LISTING to the rows whose own named regression test was committed
// after filing — a fix that landed and was never declared. It is deliberately a LIST-only filter and
// is never read by selectRetirable: a moved test file proves work happened on the named path, not
// that every item the request asked for is done, so the closure decision stays with the author's
// Closes-source-request trailer. Reused from the metric's structured row field, not recomputed here.
export function selectListable(rows, { states, match, literal = false, limit = 0, regressionTestLanded = false } = {}) {
  const wanted = new Set(states && states.length ? states : []);
  for (const s of wanted) {
    if (!RETIREABLE_STATES.has(s) && !NEVER_RETIRED_STATES.has(s)) {
      throw new Error(`unknown request state "${s}"; expected one of ${[...RETIREABLE_STATES, ...NEVER_RETIRED_STATES].join(", ")}`);
    }
  }
  const re = matchPattern(match, literal);
  const out = [];
  for (const row of rows) {
    if (wanted.size && !wanted.has(row.state)) continue;
    if (regressionTestLanded && !((row.regression_test_landed || []).length > 0)) continue;
    if (re && !re.test(matchHaystack(row))) continue;
    out.push(row);
    if (limit > 0 && out.length >= limit) break;
  }
  return out;
}

// The trailer is the payload of a listing: a fix commit pastes this line verbatim and the inbox
// oracle retires every request it names. Emitted from the selected basenames only, so it can never
// name a request the selection did not prove is in the cluster.
export function closureTrailer(rows) {
  const files = rows.map((r) => r.file).filter(Boolean);
  return files.length ? `Closes-source-request: ${files.join(", ")}` : "";
}

export function listOverseerSourceRequests(root = DEFAULT_ROOT, {
  states = [], match = "", literal = false, limit = 0, scan = null, regressionTestLanded = false,
} = {}) {
  const inbox = scan || overseerSourceRequestRows(root);
  if (inbox.available === false) {
    throw new Error(`inbox unreadable: ${inbox.unavailable_reason}`);
  }
  const selected = selectListable(inbox.rows, { states, match, literal, limit, regressionTestLanded });
  return {
    listed: true,
    applied: false,
    retired: 0,
    selected: selected.length,
    trailer: closureTrailer(selected),
    rows: selected.map((r) => ({
      file: r.file,
      state: r.state,
      age_days: r.age_days,
      title: r.title || "",
      anchors: r.anchors || [],
      anchor_derived: Boolean(r.anchor_derived),
      regression_test_landed: r.regression_test_landed || [],
    })),
    resolved_dir: inbox.resolved_dir,
  };
}

export function drainOverseerSourceRequests(root = DEFAULT_ROOT, {
  states = ["unanchored"],
  match = "",
  literal = false,
  limit = 0,
  apply = false,
  reason = "",
  nowSec = Math.floor(Date.now() / 1000),
  exec = execFileSync,
  scan = null,
  files = null,
  declaredOnly = false,
} = {}) {
  const inbox = scan || overseerSourceRequestRows(root);
  if (inbox.available === false) {
    throw new Error(`inbox unreadable: ${inbox.unavailable_reason}`);
  }
  // Fail closed. Without the git oracle every row classifies unfixed anyway, but an explicit guard
  // means a future oracle change can never silently turn this tool into a bulk deleter.
  if (!inbox.repo_anchored && inbox.rows.length) {
    throw new Error("git retirement oracle unavailable; refusing to retire any request");
  }
  const selected = selectRetirable(inbox.rows, { states, match, literal, limit, files, declaredOnly });
  const rev = sourceRev(root, { exec });
  const receipts = [];
  for (const row of selected) {
    // Prefer the corroborated commits the classifier already proved name this request; they are the
    // evidence the state rests on. Fall back to the bounded per-path lookup only if a caller hands
    // in rows from an older scanner that did not carry them.
    // The route is part of the evidence, not decoration: `anchor` means a commit touched a path the
    // request named AND its subject corroborated; `commit-message` means the subject corroborated at
    // the higher unanchored bar while the fix landed outside the anchor the request guessed. An
    // operator confirming a retirement has to be able to tell those apart.
    const declaredClosureCommits = row.declared_closure_commits || [];
    const corroborated = (row.fixing_commits || [])
      .map((c) => `${c.unix} ${c.subject}${c.route ? ` [route: ${c.route}]` : ""}${c.shared && c.shared.length ? ` [shared: ${c.shared.join(",")}]` : ""}`);
    const declaredAnchorHistory = declaredClosureCommits.length
      ? (row.fixing_paths || []).flatMap((rel) => fixingCommits(root, rel, row.mtime_unix, { exec }))
      : [];
    const declaredTypedFixing = declaredClosureCommits.length
      ? declaredFixingCommits(root, row, { exec })
      : [];
    const fixing = row.state === "ledger-satisfied"
      ? (row.fixing_paths || []).flatMap((rel) => fixingCommits(root, rel, row.mtime_unix, { exec }))
      : row.state !== "candidate-fixed"
      ? []
      : declaredClosureCommits.length
        ? [...new Set([...corroborated, ...declaredTypedFixing, ...declaredAnchorHistory])]
        : corroborated.length
        ? corroborated
        : (row.fixing_paths || []).flatMap((rel) => fixingCommits(root, rel, row.mtime_unix, { exec }));
    receipts.push({
      retired_at_unix: nowSec,
      file: row.file,
      state: row.state,
      age_days: row.age_days,
      title: row.title || "",
      anchors: row.anchors || [],
      fixing_paths: row.fixing_paths || [],
      fixing_commits: fixing,
      declared_closure_commits: declaredClosureCommits.map((c) => `${c.unix} ${c.subject}`),
      // The typed evidence a ledger retirement rests on, verbatim, so the receipt an operator reads
      // states the row, the asked status, and what the store actually held.
      ledger_expectation: row.state === "ledger-satisfied" ? (row.ledger_expectation || null) : null,
      ledger_observed: row.state === "ledger-satisfied" ? (row.ledger_satisfaction || null) : null,
      oracle: row.state === "ledger-satisfied"
        ? "git log --since=<request mtime> -- <named anchor> + apple_cve_matrix typed row readback (status, status_substatus, status_reason, target_images, diff_evidence) for the lead the request names"
        : (row.declared_closure_commits || []).length
          ? "git log --grep=Closes-source-request: — commit declared this exact request file closed"
          : "git ls-files + git log --since=<request mtime> + commit-subject corroboration",
      reason: reason || ((row.declared_closure_commits || []).length ? DECLARED_CLOSURE_REASON : DEFAULT_REASONS[row.state]) || row.state,
      source_rev: rev,
      applied: Boolean(apply),
    });
  }
  if (!apply) {
    return { applied: false, retired: 0, selected: receipts.length, receipts, resolved_dir: inbox.resolved_dir };
  }
  fs.mkdirSync(inbox.abs_resolved_dir, { recursive: true });
  const ledger = path.join(inbox.abs_resolved_dir, RETIREMENT_RECEIPTS_FILE);
  let retired = 0;
  const failures = [];
  for (const receipt of receipts) {
    const from = path.join(inbox.abs_dir, receipt.file);
    const to = path.join(inbox.abs_resolved_dir, receipt.file);
    try {
      // The request text itself is preserved verbatim in resolved/. A drain that deleted evidence
      // could not be audited, and an unreviewable retirement is worse than an undrained inbox.
      fs.renameSync(from, to);
      fs.appendFileSync(ledger, `${JSON.stringify(receipt)}\n`);
      retired += 1;
    } catch (err) {
      failures.push({ file: receipt.file, error: String(err && err.message || err) });
    }
  }
  return { applied: true, retired, selected: receipts.length, receipts, failures, resolved_dir: inbox.resolved_dir, receipts_ledger: path.relative(root, ledger) };
}

// The overseer's per-pass drain. It retires ONLY requests that a commit reachable from HEAD closed by name (the
// classifier's `declared_closure_commits`, built from the Closes-source-request trailers in HEAD's history), so a landed
// fix retires its request on the pass that lands it, and a trailer already in HEAD (a fix the model landed itself)
// retires on the next pass. Inferred candidate-fixed rows and `unfixed` stay open: those need an author's declaration or
// an operator's explicit --state. One request per attempt, so one malformed declaration (for example an unresolvable
// Fixing-commits ref, which makes drainOverseerSourceRequests throw) cannot block the rest of the inbox.
export function drainDeclaredClosures(root = DEFAULT_ROOT, { apply = true, scan = null, nowSec, exec } = {}) {
  const out = { applied: Boolean(apply), retired: 0, receipts: [], failures: [], skipped: "" };
  let inbox;
  try {
    inbox = scan || overseerSourceRequestRows(root);
  } catch (err) {
    out.skipped = `scan-failed: ${String(err && err.message || err).slice(0, 160)}`;
    return out;
  }
  if (inbox.available === false) { out.skipped = `inbox-unreadable: ${inbox.unavailable_reason}`; return out; }
  if (!inbox.repo_anchored && inbox.rows.length) { out.skipped = "git-oracle-unavailable"; return out; }
  const declared = inbox.rows.filter((r) => r.state === "candidate-fixed" && (r.declared_closure_commits || []).length > 0);
  for (const row of declared) {
    try {
      const res = drainOverseerSourceRequests(root, {
        states: ["candidate-fixed"], files: [row.file], declaredOnly: true, apply, scan: inbox,
        ...(nowSec ? { nowSec } : {}), ...(exec ? { exec } : {}),
      });
      out.receipts.push(...res.receipts);
      out.retired += res.retired;
      out.failures.push(...(res.failures || []));
    } catch (err) {
      out.failures.push({ file: row.file, error: String(err && err.message || err).slice(0, 200) });
    }
  }
  return out;
}

function parseArgs(argv) {
  const opts = { root: DEFAULT_ROOT, states: [], match: "", literal: false, limit: 0, apply: false, list: false, reason: "", json: false, regressionTestLanded: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--root") opts.root = argv[++i];
    else if (a === "--state") opts.states.push(String(argv[++i] || "").trim());
    else if (a === "--match") opts.match = String(argv[++i] || "");
    else if (a === "--literal") opts.literal = true;
    else if (a === "--limit") opts.limit = Number(argv[++i]) || 0;
    else if (a === "--reason") opts.reason = String(argv[++i] || "");
    else if (a === "--apply") opts.apply = true;
    else if (a === "--list") opts.list = true;
    else if (a === "--regression-test-landed") opts.regressionTestLanded = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--help" || a === "-h") opts.help = true;
    else throw new Error(`unknown flag ${a}`);
  }
  // --list is read-only enumeration and --apply mutates the inbox. Accepting both would make the
  // safer flag silently upgrade into the destructive one.
  if (opts.list && opts.apply) throw new Error("--list is read-only; it cannot be combined with --apply");
  // The filter reports a landed regression test, which is not a retirement oracle. Allowing it on a
  // retiring run would let a moved test file close a request nobody verified.
  if (opts.regressionTestLanded && !opts.list) throw new Error("--regression-test-landed is a --list-only filter; it is not a retirement oracle");
  // A listing with no --state means "every open request", which is the useful default for
  // enumerating a cluster. A drain with no --state keeps its narrow unanchored default.
  if (!opts.list && !opts.states.length) opts.states = ["unanchored"];
  return opts;
}

const USAGE = `overseer-source-request-drain — retire inbox requests the git oracle proves nobody can action

  node runner/overseer-source-request-drain.mjs [--state unanchored|candidate-fixed|ledger-satisfied]... [--match <regex>] [--literal]
                                               [--limit N] [--reason <text>] [--apply] [--json]
  node runner/overseer-source-request-drain.mjs --list [--state <any state incl. unfixed>]... [--match <regex>] [--literal] [--regression-test-landed] [--limit N] [--json]

Default is a DRY RUN. "unfixed" requests are never retired. Retirement moves the request into
work/overseer-source-requests/resolved/ and appends a typed receipt naming the anchors, the commits,
and the source rev the decision rested on.

--list is READ-ONLY enumeration and is the only mode that may select "unfixed". Use it to enumerate
an anchor cluster the pipeline alert ranked (--match matches the filename, the title, AND the
request's anchors), then paste the printed "Closes-source-request:" line into the commit that fixes
that cluster's root cause; the inbox oracle retires every request the trailer names.
Use --literal when pasting a ranked anchor/cluster containing regex punctuation such as [xnu-core].

--regression-test-landed narrows a listing to unfixed requests whose OWN named regression test was
committed after filing: a fix that landed and was never declared. Verify each request's stated pass
condition, then close it with the printed trailer. It is a LIST-only filter, never a retirement route.`;

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.help) {
      console.log(USAGE);
      process.exit(0);
    }
    if (opts.list) {
      const res = listOverseerSourceRequests(opts.root, opts);
      if (opts.json) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(`${res.selected} request(s) [states=${opts.states.length ? opts.states.join(",") : "any"}${opts.match ? ` match=${opts.match}` : ""}]`);
        for (const r of res.rows) {
          console.log(`  ${r.file} (${r.age_days}d) state=${r.state}${r.anchors.length ? ` anchors=${r.anchors.join(",")}${r.anchor_derived ? " (derived)" : ""}` : ""}`);
        }
        if (res.trailer) console.log(`\n${res.trailer}`);
      }
      process.exit(0);
    }
    const res = drainOverseerSourceRequests(opts.root, opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`${opts.apply ? "retired" : "would retire"} ${opts.apply ? res.retired : res.selected} request(s) [states=${opts.states.join(",")}${opts.match ? ` match=${opts.match}` : ""}] -> ${res.resolved_dir}/`);
      for (const r of res.receipts.slice(0, 10)) {
        console.log(`  ${r.file} (${r.age_days}d) state=${r.state}${r.fixing_paths.length ? ` fixed_by=${r.fixing_paths.join(",")}` : ""}`);
      }
      if (res.receipts.length > 10) console.log(`  ... and ${res.receipts.length - 10} more`);
      if (res.failures && res.failures.length) {
        for (const f of res.failures) console.error(`  FAILED ${f.file}: ${f.error}`);
        process.exit(1);
      }
    }
  } catch (err) {
    console.error("overseer-source-request-drain:", String(err && err.message || err));
    process.exit(2);
  }
}

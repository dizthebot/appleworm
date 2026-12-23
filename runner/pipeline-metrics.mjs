import fs from "node:fs";
import { tartMaxConcurrent } from "./lib/tart-cap.mjs";
import { RESOURCE_ABSENCE_SUBTYPES } from "./resource-absence-subtypes.mjs";
import { readLogTailLines } from "./log-tail.mjs";
import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  capabilityOpportunities,
  queueRowIsStarvationDerived,
  collectModelBenchmarkMetrics,
  collectModelCapabilityMetrics,
  dynamicMaxWorkers,
  parseTartRunningVMs,
  pipelineTrend,
  recurringFeedbackRoutedByYieldQueue,
  renderCapabilityOpportunities,
  renderModelCapabilityPrompt,
  resourcePosture,
  tartRefreshBlocksFeedback,
} from "./adaptive-control.mjs";
import {
  CAPABILITY_ALERT_ADVISORY_WHEN_HUNT_READY,
  CAPABILITY_ALERT_LOCAL_RUNTIME_KINDS,
  CAPABILITY_QUEUE_STRUCTURAL_KINDS,
  CVE_PATCH_LEARNING_QUEUE_KINDS,
  PATCH_BYPASS_QUEUE_KINDS,
  QUEUE_KIND,
  PACKAGE_BLOCKER_KINDS,
  PACKAGE_CONVERSION_REPAIR_KINDS,
  PACKAGE_READY_BLOCKING_KINDS,
  PIPELINE_ACTIONABLE_HUNT_KINDS,
  QUEUE_SERVICE_YIELD_WORK_KINDS,
  QUEUE_STARVATION_ADMIN_KINDS,
  queueKindAutonomousConversionBlocker,
  queueKindFromFeedbackActionType,
  queueKindFromLeadNamespace,
  queueKindFromLeadPrefixGuess,
  queueRowIsBlockerUnlock,
} from "./queue-kinds.mjs";
import { actionabilityOrderedYieldRows, huntActionabilityHaystack, huntActionabilityScore, huntActionabilityUrgency, leadManifestBlocksLease, rawQueueRank } from "./hunt-actionability.mjs";
import {
  HUNTER_PROTECTED_SOURCE_EDIT_SUFFIX,
  OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS,
  OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT,
} from "./hunter-contracts.mjs";

const DEFAULT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_MEM = path.join(DEFAULT_ROOT, "bin", "appleworm-mem");
const PIPELINE_METRICS_ACTIVE_ENV = "APPLEWORM_PIPELINE_METRICS_ACTIVE";
const now = () => Math.floor(Date.now() / 1000);
const LOG_TELEMETRY_WINDOW_SEC = 6 * 3600;
const OVERSEER_SESSION_START_RE = /^\[overseer\]\s+session-start\b/i;
const HUNTER_SESSION_START_RE = /^\[runner up\]\s+run=.*\bpid=\d+/i;
const LOG_ERROR_RE = /error|exception|fatal|panic/i;
const LOG_STALL_RE = /\b(?:stall(?:ed|ing)?|timeout|timed out|killed)\b/i;
const CAPABILITY_SMOKE_MAX_AGE_SEC = 24 * 3600;
const OVERSEER_SERVICE_LOG_LINES = 1200;
const MOVED_ITEM_NEAR_ARTIFACT_SEC = 10 * 60;
const MOVED_ITEM_EXACT_ARTIFACT_SEC = 24 * 3600;
const MOVED_ITEM_PENDING_REPAIR_ACTION_SEC = 45 * 60;
// A paired feedback observation may only launder a parked ledger hold when its own
// outcome is NOT a terminal negative verdict. The retryable signal itself is the typed
// failure_class + next_action pair, never the observation's incidental outcome enum.
const MOVED_ITEM_TERMINAL_NEGATIVE_OUTCOME_RE = /^(?:wall|rejected|quarantined|illegal|suppressed|dead)$/;
const MOVED_ITEM_RETRYABLE_FAILURE_CLASSES = new Set(["stale-evidence", "transient-infra"]);
const RECENT_MOVED_ITEM_LIMIT = (() => {
  const n = Number(process.env.APPLEWORM_RECENT_MOVED_ITEM_LIMIT);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 10;
})();

function localLaunchDisabled(root = DEFAULT_ROOT) {
  try {
    return fs.existsSync(path.join(root, "data", "APPLEWORM_LOCAL_DISABLED"));
  } catch {
    return false;
  }
}

const APPLEWORM_MEM_SOURCE_PATHS = ["cmd/appleworm-mem", "internal", "go.mod", "go.sum"];

function shortRevision(rev = "") {
  const s = String(rev || "").trim();
  return s.length > 12 ? s.slice(0, 12) : s || "unknown";
}

export function applewormMemBinarySourceParity({ binaryRevision = "", sourceRevision = "", modified = false, containsSource = false } = {}) {
  const binary = String(binaryRevision || "").trim();
  const source = String(sourceRevision || "").trim();
  if (!binary || !source) {
    return { ok: false, detail: `binary=${shortRevision(binary)} source=${shortRevision(source)}; rebuild with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'` };
  }
  if (!containsSource) {
    const dirty = modified ? " vcs.modified=true" : "";
    return { ok: false, detail: `binary=${shortRevision(binary)} source=${shortRevision(source)}${dirty} binary does not contain source; rebuild from a clean committed tree with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'` };
  }
  if (modified) {
    return { ok: true, detail: `binary=${shortRevision(binary)} contains source=${shortRevision(source)} (vcs.modified=true from runtime data, source paths unchanged)` };
  }
  return { ok: true, detail: `binary=${shortRevision(binary)} contains source=${shortRevision(source)}` };
}

function gitRevisionForPaths(root = DEFAULT_ROOT, paths = []) {
  try {
    return execFileSync("git", ["log", "-1", "--format=%H", "--", ...paths], {
      cwd: root, encoding: "utf8", timeout: 10000,
    }).trim();
  } catch {
    return "";
  }
}

function goBinaryBuildInfo(binaryPath, root = DEFAULT_ROOT) {
  try {
    const raw = execFileSync("go", ["version", "-m", binaryPath], {
      cwd: root, encoding: "utf8", timeout: 30000,
    });
    return {
      ok: true,
      revision: (raw.match(/\bvcs\.revision=([0-9a-f]{7,40})\b/) || [])[1] || "",
      modified: /\bvcs\.modified=true\b/.test(raw),
      raw,
    };
  } catch (e) {
    return { ok: false, revision: "", modified: false, raw: "", error: String(e?.message || e).trim() };
  }
}

function gitRevisionContains(root = DEFAULT_ROOT, ancestor = "", descendant = "") {
  if (!ancestor || !descendant) return false;
  try {
    execFileSync("git", ["merge-base", "--is-ancestor", ancestor, descendant], {
      cwd: root, stdio: "ignore", timeout: 10000,
    });
    return true;
  } catch {
    return false;
  }
}

export function applewormMemBinaryMetrics(root = DEFAULT_ROOT, mem = DEFAULT_MEM) {
  const binary = path.isAbsolute(mem) ? mem : path.join(root, mem);
  const rel = path.relative(root, binary) || binary;
  const build = goBinaryBuildInfo(binary, root);
  const sourceRevision = gitRevisionForPaths(root, APPLEWORM_MEM_SOURCE_PATHS);
  if (!build.ok) {
    return {
      ok: false,
      binary: rel,
      binary_revision: "",
      source_revision: sourceRevision,
      modified: false,
      detail: `${rel} build metadata unavailable: ${build.error || "go version -m failed"}`,
    };
  }
  const containsSource = gitRevisionContains(root, sourceRevision, build.revision);
  const parity = applewormMemBinarySourceParity({
    binaryRevision: build.revision,
    sourceRevision,
    modified: build.modified,
    containsSource,
  });
  return {
    ok: parity.ok,
    binary: rel,
    binary_revision: build.revision,
    source_revision: sourceRevision,
    modified: build.modified,
    contains_source: containsSource,
    detail: parity.detail,
  };
}
// selfAuditHealth surfaces the STRUCTURED self-audit / doctor verdict in the snapshot.
//
// Observed 2026-08-22: `appleworm-mem doctor` hard-FAILed on the victim launch environment (a stale
// DYLD_INSERT_LIBRARIES in the user/501 launchd domain aborted every launchd-spawned victim before
// main), scripts/self_audit.py recorded it as a CRIT finding, and the snapshot the overseer and the
// operator actually read still said `alerts: []` for 4.5h. Health verdicts that never reach the
// alert array cannot route work. This reads the same structured artifact the Go side and the
// overseer already key off (level + key enums, never report prose) so a CRIT/FAIL doctor row is an
// operator-visible pipeline alert by construction.
const SELF_AUDIT_SUMMARY_REL = path.join("data", "self_audit_summary.json");
const SELF_AUDIT_PLIST_REL = path.join("scripts", "com.appleworm.selfaudit.plist");
const SELF_AUDIT_MISSED_RUNS_BEFORE_STALE = 3;
const SELF_AUDIT_BLOCKING_LEVELS = new Set(["CRIT", "FAIL"]);
const CRITICAL_OUTPUT_STALE_SEC = (() => {
	const n = Number(process.env.APPLEWORM_CRITICAL_OUTPUT_STALE_SEC);
	return Number.isFinite(n) && n > 0 ? Math.floor(n) : 7 * 24 * 3600;
})();

// Derived, not hardcoded: the staleness budget is N missed runs of the launchd job that writes the
// summary. If the plist is unreadable the summary's own cadence cannot be asserted, so no staleness
// claim is made.
function selfAuditIntervalSec(root = DEFAULT_ROOT) {
  try {
    const plist = fs.readFileSync(path.join(root, SELF_AUDIT_PLIST_REL), "utf8");
    const m = plist.match(/<key>\s*StartInterval\s*<\/key>\s*<integer>\s*(\d+)\s*<\/integer>/i);
    const n = m ? Number(m[1]) : 0;
    return Number.isFinite(n) && n > 0 ? n : 0;
  } catch {
    return 0;
  }
}

function selfAuditSourceDirtyWarning(row = {}) {
  const text = `${row?.key || ""} ${row?.detail || ""}`;
  return /\bappleworm-mem\b/i.test(text) && /\b(?:runtime source dirty|dirty\/untracked)\b/i.test(text);
}

function runtimeSourceClean(root = DEFAULT_ROOT) {
  try {
    const out = execFileSync("git", [
      "status", "--short", "--",
      "AGENTS.md", "CLAUDE.md", "Makefile",
      "cmd", "internal", "runner", "scripts", "skills", "config", "docs",
      "go.mod", "go.sum", "package.json", "package-lock.json",
    ], {
      cwd: root,
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
    return out === "";
  } catch {
    return false;
  }
}

export function selfAuditHealth(root = DEFAULT_ROOT, opts = {}) {
  const file = opts.summary || process.env.APPLEWORM_SELF_AUDIT_SUMMARY || path.join(root, SELF_AUDIT_SUMMARY_REL);
  let doc = null;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    // Unobservable is not clean: report the producer failure instead of an OK verdict.
    return {
      available: false,
      unavailable_reason: `${path.relative(root, file) || file} unreadable: ${String(err && err.message || err).slice(0, 160)}`,
      health: "",
      blocking: [],
      warnings: [],
      warn_count: 0,
      stale: false,
    };
  }
  const findings = Array.isArray(doc?.findings) ? doc.findings : [];
  const level = (f) => String(f?.level || "").trim().toUpperCase();
  const blocking = findings
    .filter((f) => SELF_AUDIT_BLOCKING_LEVELS.has(level(f)))
    .map((f) => ({
      key: String(f?.key || "").trim() || "unkeyed",
      level: level(f),
      detail: String(f?.detail || "").replace(/\s+/g, " ").trim(),
    }));
  const sourceClean = typeof opts.sourceClean === "boolean" ? opts.sourceClean : runtimeSourceClean(root);
  const warnings = findings
    .filter((f) => level(f) === "WARN")
    .map((f) => ({
      key: String(f?.key || "").trim() || "unkeyed",
      level: "WARN",
      detail: String(f?.detail || "").replace(/\s+/g, " ").trim(),
    }))
    .filter((row) => !(sourceClean && selfAuditSourceDirtyWarning(row)));
  const updatedUnix = Number(doc?.updated_unix) || 0;
  const timestampValid = typeof doc?.updated_unix === "number" && Number.isFinite(updatedUnix) && updatedUnix > 0;
  const intervalSec = selfAuditIntervalSec(root);
  const ageSec = timestampValid ? Math.max(0, now() - updatedUnix) : null;
  const staleAfterSec = intervalSec > 0 ? intervalSec * SELF_AUDIT_MISSED_RUNS_BEFORE_STALE : 0;
  return {
    available: timestampValid,
    unavailable_reason: timestampValid ? "" : `${path.relative(root, file) || file} has missing or invalid updated_unix timestamp; freshness unknown`,
    health: String(doc?.health || "").trim().toUpperCase(),
    cycle: Number(doc?.cycle) || 0,
    updated_unix: updatedUnix,
    age_sec: ageSec,
    stale_after_sec: staleAfterSec,
    stale: Boolean(timestampValid && staleAfterSec > 0 && ageSec > staleAfterSec),
    blocking,
    nonactionable_crit_keys: Array.isArray(doc?.nonactionable_crit_keys) ? doc.nonactionable_crit_keys.map((k) => String(k)) : [],
    warnings,
    warn_count: warnings.length,
  };
}

// HUNTER_SOURCE_MAINTENANCE_CONTRACT makes work/overseer-source-requests/ the ONLY sanctioned
// channel for a hunter to report an APPLEWORM source defect, and hunters are forbidden from fixing it
// themselves. Until this collector existed the directory had writers and no readers, so every lead
// parked on "overseer request filed; retry-later" waited on a repair nobody could see. Counting the
// inbox turns those requests into an operator-visible alert instead of dead files.
const OVERSEER_SOURCE_REQUEST_RECENT_DAYS = 7;
const OVERSEER_SOURCE_REQUEST_SAMPLES = 3;
const OVERSEER_SOURCE_REQUEST_ALERT_SAMPLES = 1;
const OVERSEER_SOURCE_REQUEST_ALERT_TITLE_BYTES = 56;
const OVERSEER_SOURCE_REQUEST_ALERT_BYTES = 2200;
// Newest-first sampling alone starves the tail: with a steady request inflow the oldest requests
// never appear in the alert, so they are never worked and `resolved` stays 0 while `open` grows
// without bound (observed: 468 open / 0 resolved / oldest 30d). Naming the oldest unresolved
// requests every pass turns the count into a bounded, drainable FIFO work item.
const OVERSEER_SOURCE_REQUEST_STALE_DAYS = 14;
const OVERSEER_SOURCE_REQUEST_TITLE_BYTES = 400;
const DAY_SEC = 86400;

// A 451-file inbox named 3-newest + 3-oldest per pass cannot converge against a ~39/week inflow:
// the operator sees six opaque filenames and never learns that one subsystem accounts for dozens of
// requests a single fix would close (measured on the live inbox: apple-cves 53, needs-diff 39,
// variant-diff 24, verify-vm 17). Clustering by a DERIVED subsystem token turns the flat list into a
// ranked root-cause worklist. Tokens are derived from the request titles themselves, never from a
// hardcoded subsystem list, so a new tool that starts generating requests clusters automatically.
const OVERSEER_SOURCE_REQUEST_CLUSTERS = 4;
const OVERSEER_SOURCE_REQUEST_MIN_CLUSTER = 2;
// Hyphenated lowercase identifiers are how these titles name tools and subsystems (apple-cves,
// verify-vm, variant-diff, llm-scout). Dates and CVE ids match the same shape but identify a single
// request rather than a class, so they are normalized out; this is generic normalization, not a
// target list.
const OVERSEER_SOURCE_REQUEST_TOKEN_RE = /\b[a-z][a-z0-9]*(?:-[a-z0-9]+)+\b/g;
const OVERSEER_SOURCE_REQUEST_TOKEN_SKIP_RE = /^(?:cve-|\d)/;

function overseerSourceRequestTokens(title) {
  const out = new Set();
  for (const m of String(title || "").toLowerCase().matchAll(OVERSEER_SOURCE_REQUEST_TOKEN_RE)) {
    const t = m[0];
    if (OVERSEER_SOURCE_REQUEST_TOKEN_SKIP_RE.test(t)) continue;
    out.add(t);
  }
  return [...out];
}

// Cluster keys come from the row's STRUCTURED anchor set first, and only fall back to free-text
// title tokens for rows the anchor route cannot place. CLAUDE.md's "Structured signals, not
// substring matching" hard rule binds every classifier, and this is one: `anchors` is a typed list
// of tracked repo paths the scanner already resolved against `git ls-files`, so it says which file
// an overseer opens, while a title token only says what a hunter happened to call the defect.
// Measured on the live 198-row inbox: the token-only route named 48 rows (24%) and left 150 in an
// `unclustered` bucket the alert never printed; anchor-first names 192 (97%) with the same
// partition discipline.
function overseerSourceRequestAnchorKeys(row) {
  const out = new Set();
  for (const a of row.anchors || []) {
    const rel = String(a || "").trim();
    if (rel) out.add(rel);
  }
  return [...out];
}

// Each request is assigned to exactly ONE cluster: its most globally-frequent key, ties broken
// alphabetically so the grouping is deterministic. Partitioning (rather than overlapping counts)
// keeps the reported totals honest — the clusters plus `unclustered` always sum to `open`. Shared
// by both routes so the structured and the fallback path can never drift apart.
function partitionOverseerSourceRequests(rows, keysOf) {
  const freq = new Map();
  const keys = new Map();
  for (const r of rows) {
    const ks = keysOf(r);
    keys.set(r, ks);
    for (const k of ks) freq.set(k, (freq.get(k) || 0) + 1);
  }
  const groups = new Map();
  const rest = [];
  for (const r of rows) {
    const best = (keys.get(r) || [])
      .filter((k) => (freq.get(k) || 0) >= OVERSEER_SOURCE_REQUEST_MIN_CLUSTER)
      .sort((a, b) => (freq.get(b) - freq.get(a)) || (a < b ? -1 : a > b ? 1 : 0))[0];
    // A group of one is a single request, not a class worth naming as a root cause. It stays
    // unplaced here so the next route (or `unclustered`) gets an honest shot at it.
    if (!best) { rest.push(r); continue; }
    if (!groups.has(best)) groups.set(best, []);
    groups.get(best).push(r);
  }
  return { groups, rest };
}

// The defect CLASS inside a group: the most frequent title token among its members. An anchor names
// the file to open; the class names what is wrong with it, so an anchor-keyed cluster does not lose
// the description the token route used to carry. Empty when the members share no token.
function overseerSourceRequestClusterClass(rows) {
  const freq = new Map();
  for (const r of rows) {
    for (const t of overseerSourceRequestTokens(r.title)) freq.set(t, (freq.get(t) || 0) + 1);
  }
  const best = [...freq.entries()]
    .filter(([, n]) => n >= OVERSEER_SOURCE_REQUEST_MIN_CLUSTER)
    .sort((a, b) => (b[1] - a[1]) || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))[0];
  return best ? best[0] : "";
}

export function overseerSourceRequestClusters(rows) {
  const byAnchor = partitionOverseerSourceRequests(rows, overseerSourceRequestAnchorKeys);
  // Title tokens are frequency-counted over the LEFTOVERS ONLY. Counting them over every row would
  // let a prose token re-claim a request the structured route already placed, and the reported
  // totals would stop reconciling against `open`.
  const byTitle = partitionOverseerSourceRequests(byAnchor.rest, (r) => overseerSourceRequestTokens(r.title));
  const describe = (kind) => ([token, rs]) => ({
    token,
    // Which signal placed the group: `anchor` is the structured tracked-path key, `title` is the
    // free-text fallback. Reported so a low anchor share is visible as a request-QUALITY defect
    // against the writer contract instead of looking like a clustering failure.
    kind,
    class: overseerSourceRequestClusterClass(rs),
    open: rs.length,
    stale: rs.filter((r) => r.stale).length,
    oldest_age_days: rs.reduce((m, r) => Math.max(m, Number(r.age_days) || 0), 0),
  });
  const ranked = [
    ...[...byAnchor.groups.entries()].map(describe("anchor")),
    ...[...byTitle.groups.entries()].map(describe("title")),
  ]
    .filter((c) => c.open >= OVERSEER_SOURCE_REQUEST_MIN_CLUSTER)
    .sort((a, b) => (b.open - a.open) || (a.token < b.token ? -1 : a.token > b.token ? 1 : 0));
  const clusters = ranked.slice(0, OVERSEER_SOURCE_REQUEST_CLUSTERS);
  // `unclustered` is everything NOT attributed to a NAMED cluster, including the groups that fell
  // below the display cap. Computing it from the displayed set keeps the reported accounting exact
  // under truncation: naming the top few root causes must not silently lose the remainder.
  const named = clusters.reduce((n, c) => n + c.open, 0);
  return { clusters, unclustered: rows.length - named };
}

// A request stays "open" purely because nobody moved the file. That makes the backlog a false
// count: this file already runs an implemented-later-by-git oracle over the memory/intervention
// ledger (sourceFixImplementedLaterByGit), but the inbox — the one backlog an overseer is told to
// drain every pass — never applied it. Measured on the live inbox at 452 open: only 20 requests
// named a tracked path that NO commit had touched since the request was filed, while 185 named a
// path already committed since, and 247 named no tracked path at all (a violation of
// HUNTER_SOURCE_MAINTENANCE_CONTRACT, which requires the request to name the path). Reporting one
// undifferentiated 452 buries the 20 that are genuinely unfixed. Anchors are derived from the
// request body and intersected with `git ls-files`; there is no per-request or per-subsystem list.
const OVERSEER_SOURCE_REQUEST_BODY_BYTES = 16384;

function gitTrackedPaths(root) {
  try {
    const out = execFileSync("git", ["ls-files", "-z"], {
      cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024, timeout: 30000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return new Set(String(out).split("\0").filter(Boolean));
  } catch {
    // Not a repo, or git is unavailable. The oracle is UNOBSERVABLE, which is not the same as
    // "every request is fixed": callers must fail open toward actionable.
    return null;
  }
}

// path -> the commits touching it at or after `sinceUnix`, newest first, each carrying the subject
// line. One git invocation for the whole inbox; a per-request `git log` would be ~500 spawns per pass.
//
// The subject is read here because "a commit touched this path" is NOT evidence that the commit
// addressed a particular request. Measured on the live 369-request inbox: 182 requests anchored on
// cmd/appleworm-mem/apple_cves.go and 151 on internal/intelligence/apple_cves.go, both committed most
// days, so a path-only oracle classified 369/369 as candidate-fixed and left the unfixed FIFO the
// alert exists to protect permanently EMPTY — including a request filed the same day. The subject
// is what lets classification ask whether the commit named this request's defect.
function gitPathCommitsSince(root, sinceUnix) {
  if (!(sinceUnix > 0)) return { byPath: new Map(), commonSubjectTokens: new Set() };
  let out = "";
  try {
    out = execFileSync("git", ["log", `--since=@${Math.floor(sinceUnix)}`, "--pretty=format:@%ct %s", "--name-only"], {
      cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout: 60000,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch {
    return null;
  }
  const byPath = new Map();
  const subjectDocFreq = new Map();
  // The same single `git log` pass also yields the FLAT commit list. The anchor-independent
  // corroboration route needs commits the request's guessed anchors never name, and collecting them
  // here keeps that route at zero extra git spawns.
  const all = [];
  let subjects = 0;
  let ts = 0;
  let subject = "";
  for (const raw of String(out).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("@")) {
      const sp = line.indexOf(" ");
      const parsed = Number(sp > 0 ? line.slice(1, sp) : line.slice(1));
      ts = Number.isFinite(parsed) ? parsed : 0;
      subject = sp > 0 ? line.slice(sp + 1) : "";
      if (ts) {
        subjects += 1;
        all.push({ ts, subject });
        for (const t of new Set(sourceRequestFixTokens(subject))) {
          subjectDocFreq.set(t, (subjectDocFreq.get(t) || 0) + 1);
        }
      }
      continue;
    }
    if (!ts) continue;
    let list = byPath.get(line);
    if (!list) {
      list = [];
      byPath.set(line, list);
    }
    // git log is newest-first, so the head of each list is the most recent touch. Bounded so a hot
    // path in a long window cannot grow the index without limit.
    if (list.length < OVERSEER_SOURCE_REQUEST_MAX_PATH_COMMITS) list.push({ ts, subject });
  }
  // Stopwords are DERIVED from this repo's own commit subjects, never hardcoded: a token carried by
  // more than OVERSEER_SOURCE_REQUEST_COMMON_SUBJECT_TOKEN_RATIO of subjects ("appleworm", "fix",
  // "variant" in a variant-heavy month) is house vocabulary and cannot corroborate anything.
  // A ratio needs a corpus. Below OVERSEER_SOURCE_REQUEST_MIN_SUBJECT_CORPUS subjects every token a
  // commit uses is trivially "frequent" (1 of 2 subjects = 50%), which would strip the whole
  // vocabulary and make every request unfixed forever. Under that floor, derive no stopwords.
  const commonSubjectTokens = new Set();
  if (subjects >= OVERSEER_SOURCE_REQUEST_MIN_SUBJECT_CORPUS) {
    for (const [t, n] of subjectDocFreq) {
      if (n / subjects > OVERSEER_SOURCE_REQUEST_COMMON_SUBJECT_TOKEN_RATIO) commonSubjectTokens.add(t);
    }
  }
  return { byPath, commonSubjectTokens, all };
}

// DECLARED CLOSURE — the structured retirement route.
//
// Every other route here infers "did a commit fix this request?" from fuzzy token overlap against a
// commit SUBJECT. That inference is the only channel a fix has, and it does not converge: measured
// on this repo's live inbox at 186 open requests, cmd/appleworm-mem/apple_cves.go carried 10+ post-filing
// commits (including `c3e88d49 "apple-cves: restore the mapping stage a legacy missing-cache blocker
// demoted"`, which is verbatim the forced-deferred defect 64 of those requests describe) and
// candidate_fixed_open was still 0, oldest unfixed 31d. An oracle that can only guess is also
// exactly what CLAUDE.md's "Structured signals, not substring matching" hard rule forbids for a gate.
//
// So a fix may DECLARE what it closed, with a git trailer naming the request file(s) verbatim:
//
//   Closes-source-request: 2026-08-01-cve-24156-sonoma-xsan-mark-disappears.md
//   Closes-source-request: a.md, b.md
//
// Matching is EXACT on the request's basename, never a prefix, substring, or token score, so a
// commit can only ever close the request it names. The trailer is authoritative because the author
// asserted it in a signed, immutable, auditable commit; the receipt records the hash. Requests with
// no trailer keep the existing anchor/commit-message behaviour unchanged, so this route can only
// ever ADD retirable rows, never reclassify an unfixed one on a guess.
const OVERSEER_SOURCE_REQUEST_CLOSURE_TRAILER = "Closes-source-request";
const OVERSEER_SOURCE_REQUEST_CLOSURE_TRAILER_RE = new RegExp(`^${OVERSEER_SOURCE_REQUEST_CLOSURE_TRAILER}:[ \\t]*(.+)$`, "gim");
const OVERSEER_SOURCE_REQUEST_FIXING_COMMITS_TRAILER = "Fixing-commits";
const OVERSEER_SOURCE_REQUEST_FIXING_COMMITS_TRAILER_RE = new RegExp(`^${OVERSEER_SOURCE_REQUEST_FIXING_COMMITS_TRAILER}:[ \\t]*(.+)$`, "gim");
const OVERSEER_SOURCE_REQUEST_FIXING_COMMIT_RE = /^[0-9a-f]{7,40}$/i;
const OVERSEER_SOURCE_REQUEST_MAX_CLOSURE_COMMITS = 500;
// Node refuses NUL bytes in argv, so the record separator is ASCII RS (0x1e), not NUL.
const CLOSURE_RECORD_SEP = "\u001e";
const CLOSURE_FIELD_SEP = "\u001f";

// Only the basename is meaningful: the inbox is flat, and a declaring commit may write the path
// with or without the work/overseer-source-requests/ prefix, backticks, or trailing punctuation.
export function normalizeDeclaredClosureName(token = "") {
  const raw = String(token || "").trim().replace(/^[`'"(\[]+|[`'"),.;\]]+$/g, "").trim();
  if (!raw) return "";
  const base = raw.slice(raw.lastIndexOf("/") + 1).trim();
  // The inbox files requests as both .md (hand-written) and .txt (self_audit/doctor strict dumps,
  // capability-reinforce notes). A .md-only guard silently dropped every .txt declaration, so a
  // correct `Closes-source-request: doctor-YYYYMMDD.txt` trailer never retired its request and the
  // .txt half of the inbox rotted un-closeable. Accept the extensions the inbox actually files;
  // an extensionless token (a source path, a bare word) still declares nothing.
  return /\.(md|txt)$/i.test(base) ? base : "";
}

export function declaredClosuresFromMessage(message = "") {
  const out = new Set();
  OVERSEER_SOURCE_REQUEST_CLOSURE_TRAILER_RE.lastIndex = 0;
  let m;
  while ((m = OVERSEER_SOURCE_REQUEST_CLOSURE_TRAILER_RE.exec(String(message || "")))) {
    for (const tok of String(m[1]).split(/[\s,]+/)) {
      const name = normalizeDeclaredClosureName(tok);
      if (name) out.add(name);
    }
  }
  return [...out];
}

export function declaredFixingCommitsFromMessage(message = "") {
  const out = new Set();
  OVERSEER_SOURCE_REQUEST_FIXING_COMMITS_TRAILER_RE.lastIndex = 0;
  let m;
  while ((m = OVERSEER_SOURCE_REQUEST_FIXING_COMMITS_TRAILER_RE.exec(String(message || "")))) {
    for (const tok of String(m[1]).split(/[\s,]+/)) {
      const ref = tok.trim().replace(/^[`'"(\[]+|[`'"),.;\]]+$/g, "");
      if (OVERSEER_SOURCE_REQUEST_FIXING_COMMIT_RE.test(ref)) out.add(ref.toLowerCase());
    }
  }
  return [...out];
}

// request basename -> declaring commits, newest first. One extra bounded `git log`, filtered by
// --grep to the trailer itself, so on a repo with no declarations it costs a single empty spawn.
function gitDeclaredClosureCommits(root, sinceUnix, { exec = execFileSync } = {}) {
  const byRequest = new Map();
  if (!(sinceUnix > 0)) return byRequest;
  let out = "";
  try {
    out = exec("git", [
      "log", `--since=@${Math.floor(sinceUnix)}`, `-n${OVERSEER_SOURCE_REQUEST_MAX_CLOSURE_COMMITS}`,
      "--fixed-strings", `--grep=${OVERSEER_SOURCE_REQUEST_CLOSURE_TRAILER}:`,
      `--pretty=format:%ct${CLOSURE_FIELD_SEP}%H${CLOSURE_FIELD_SEP}%s${CLOSURE_FIELD_SEP}%B${CLOSURE_RECORD_SEP}`,
    ], { cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024, timeout: 60000, stdio: ["ignore", "pipe", "pipe"] });
  } catch {
    // Unobservable, not empty. Callers still fail open toward actionable via the other routes.
    return byRequest;
  }
  for (const rec of String(out).split(CLOSURE_RECORD_SEP)) {
    const parts = rec.split(CLOSURE_FIELD_SEP);
    if (parts.length < 4) continue;
    const ts = Number(String(parts[0]).replace(/[^0-9]/g, ""));
    if (!Number.isFinite(ts) || ts <= 0) continue;
    const hash = String(parts[1]).trim();
    const subject = String(parts[2]).trim();
    const fixingCommits = declaredFixingCommitsFromMessage(parts[3]);
    for (const name of declaredClosuresFromMessage(parts[3])) {
      if (!byRequest.has(name)) byRequest.set(name, []);
      byRequest.get(name).push({ unix: ts, hash, subject, fixing_commits: fixingCommits });
    }
  }
  return byRequest;
}

// Request-side mirror of commonSubjectTokens. A token carried by more than
// OVERSEER_SOURCE_REQUEST_COMMON_REQUEST_TOKEN_RATIO of the inbox's own titles/filenames is the
// filing template speaking, not this request's defect, and it may not corroborate anything. Same
// corpus floor as the commit side: below OVERSEER_SOURCE_REQUEST_MIN_REQUEST_CORPUS rows a ratio is
// meaningless and would strip the whole vocabulary.
export function requestBoilerplateTokens(rows = []) {
  const out = new Set();
  const total = rows.length;
  if (total < OVERSEER_SOURCE_REQUEST_MIN_REQUEST_CORPUS) return out;
  const freq = new Map();
  for (const r of rows) {
    for (const t of new Set(sourceRequestFixTokens(`${r.title || ""} ${r.file || ""}`))) {
      freq.set(t, (freq.get(t) || 0) + 1);
    }
  }
  for (const [t, n] of freq) {
    if (n / total > OVERSEER_SOURCE_REQUEST_COMMON_REQUEST_TOKEN_RATIO) out.add(t);
  }
  return out;
}

// Word tokens used to corroborate a commit against a request. Deliberately different from
// overseerSourceRequestTokens (which requires hyphenated compounds for CLUSTERING): corroboration
// needs plain words, because commit subjects are prose.
function sourceRequestFixTokens(text = "") {
  const out = [];
  for (const t of String(text || "").toLowerCase().split(/[^a-z0-9]+/)) {
    if (t.length < OVERSEER_SOURCE_REQUEST_MIN_FIX_TOKEN_CHARS) continue;
    if (/^\d+$/.test(t)) continue;
    out.push(t);
  }
  return out;
}

// A commit corroborates a request when its subject shares at least
// OVERSEER_SOURCE_REQUEST_MIN_FIX_EVIDENCE_TOKENS distinct non-house tokens with the request's own
// title and filename. Fewer is not evidence: one shared generic word ("image", "admission") matches
// half the inbox against any commit that touched a hot file.
// A commit that did NOT touch a named anchor may still corroborate, at
// OVERSEER_SOURCE_REQUEST_MIN_UNANCHORED_FIX_EVIDENCE_TOKENS -- twice the anchored bar, because
// there is no path evidence under it. Each accepted commit carries the `route` it qualified on so
// the receipt an operator reads can never present a subject-only match as a path-confirmed one.
function corroboratingFixCommits(row, pathCommits, stopTokens) {
  // A named anchor identifies WHERE the fix belongs; its basename does not identify WHICH
  // defect was fixed. Every commit to kernel-func-diff.py naturally shares "kernel" and "func"
  // with every request against that tool. Counting those words as defect evidence turns a normal
  // same-file touch into candidate-fixed. Derive and remove that routing vocabulary so fuzzy
  // corroboration must carry request-specific meaning; exact closure trailers remain unaffected.
  const anchorTokens = new Set((row.anchors || []).flatMap((rel) => {
    const base = String(rel || "").split("/").pop() || "";
    return sourceRequestFixTokens(base.replace(/\.[^.]+$/, ""));
  }));
  const want = new Set(
    sourceRequestFixTokens(`${row.title || ""} ${row.file || ""}`)
      .filter((t) => !stopTokens.has(t) && !anchorTokens.has(t)),
  );
  const commits = [];
  const evidence = new Set();
  if (!want.size) return { commits, evidence: [] };
  const seen = new Set();
  const consider = (c, route, minTokens) => {
    if (!(c.ts > row.mtime_unix)) return;
    const key = `${c.ts} ${c.subject}`;
    if (seen.has(key)) return;
    const shared = [...new Set(sourceRequestFixTokens(c.subject)
      .filter((t) => !stopTokens.has(t) && !anchorTokens.has(t) && want.has(t)))];
    if (shared.length < minTokens) return;
    seen.add(key);
    commits.push({ unix: c.ts, subject: c.subject, shared, route });
    for (const t of shared) evidence.add(t);
  };
  // Anchored first, so a commit that has BOTH path and token evidence is always recorded as the
  // stronger `anchor` route rather than being claimed by the weaker one.
  for (const rel of row.fixing_paths || []) {
    for (const c of pathCommits.byPath.get(rel) || []) {
      consider(c, "anchor", OVERSEER_SOURCE_REQUEST_MIN_FIX_EVIDENCE_TOKENS);
    }
  }
  for (const c of pathCommits.all || []) {
    consider(c, "commit-message", OVERSEER_SOURCE_REQUEST_MIN_UNANCHORED_FIX_EVIDENCE_TOKENS);
  }
  return { commits, evidence: [...evidence] };
}

// Requests name the SUBSYSTEM, not always the file. The retirement oracle below only accepted a
// literal repo-relative path, so a request that says "apple-cves mark does not persist the row" was
// classified `unanchored` and could never be retired — even though the implementing file is in the
// repo. Measured on the live inbox at 449 open: 257 named no path, and 176 of those named a TOOL
// whose tracked file is derivable (apple-cves -> cmd/appleworm-mem/apple_cves.go, yield-plan ->
// cmd/appleworm-mem/yield_plan.go, verify-vm -> cmd/appleworm-mem/verifyvm.go). Deriving that anchor moves
// them into the same unfixed/candidate-fixed split as every other request and leaves `unanchored`
// meaning what it says: a request no oracle can ever anchor.
//
// The index is DERIVED from `git ls-files` every pass — there is no tool list, no subsystem list,
// and a new command clusters and anchors the moment its file is tracked. Matching is exact on the
// separator-squashed basename stem (verify-vm == verifyvm.go), never a prefix or substring, so an
// unrelated file cannot absorb a token.
const OVERSEER_SOURCE_REQUEST_ANCHOR_DIR_RE = /^(?:cmd|internal|runner|scripts|skills|docs|config|campaigns)\//;
// Derived subsystem tokens are read only from the filename plus the head of the body: that is where
// a request states the subsystem it is about. Explicit tracked paths are still extracted from the
// complete bounded body by sourcePathsFromTextRaw(), so a precise path in the patch/verification
// tail remains authoritative. Scanning the whole body for fuzzy subsystem tokens lets an incidental
// late mention anchor a request to unrelated source and makes candidate-fixed retirement unsound.
const OVERSEER_SOURCE_REQUEST_ANCHOR_HEAD_BYTES = 1200;
// Two-character stems (io.go, db.go) collide with ordinary prose fragments once separators are
// squashed out. The token regex already requires a hyphen, so this only guards the index side.
const OVERSEER_SOURCE_REQUEST_MIN_ANCHOR_KEY = 3;
// Fix-corroboration tuning. A commit earns "candidate-fixed" only by naming the request's defect;
// a bare touch of a shared hot path does not. Erring toward MORE unfixed is the safe direction:
// unfixed is never retired by the drain, so an over-strict oracle costs a re-read, while an
// over-loose one silently retires open work.
// REGRESSION-TEST LANDING — the "already fixed, never declared" bucket.
//
// Measured on the live inbox at 98 unfixed: 91 of them have a post-filing commit on a named anchor,
// so "the anchor moved" ranks almost the whole backlog and cannot direct anyone. The alert therefore
// ranked root-cause clusters, which reads as "re-implement this", and an overseer pass burned its
// budget re-deriving two fixes that were already at HEAD (2026-09-02-variantdiff-authz-state-blindspot,
// whose detectPredicateTermDelta gate landed in 9508f4a2, and 2026-09-02-per-row-kernel-diff-attribution,
// whose kernel `diffed` precondition landed in 2f882f36).
//
// The discriminating signal is the request's OWN NAMED TEST IDENTIFIER, present at HEAD in the test
// file a post-filing commit touched. AGENTS.md requires a paired regression test with every APPLEWORM
// source fix, so the identifier the request asked for existing IS the fix landing. The test PATH
// alone is not that signal: one unrelated commit on a shared test file flags every open request that
// named it (see regressionTestFixPaths).
//
// This is a REPORTING route only. It sets a structured row field and a counter so the alert can say
// "verify and declare these first"; it does NOT add a retirement state, does NOT reclassify the row
// (it stays `unfixed`), and the drain still refuses `unfixed` under every flag. Closing still requires
// the author to assert it with a Closes-source-request trailer, because a landed regression test
// proves work happened on the named file, not that every item the request asked for is done.
const OVERSEER_SOURCE_REQUEST_TEST_PATH_RE = /(?:^|\/)(?:[^/]+_test\.go|test[-_][^/]+\.(?:mjs|js|py)|[^/]+[._]test\.(?:mjs|js)|test_[^/]+\.py)$/;

export function isRegressionTestPath(rel = "") {
  return OVERSEER_SOURCE_REQUEST_TEST_PATH_RE.test(String(rel || ""));
}

// A test PATH is not a request's OWN test. Measured 2026-09-03: commit ef787502 ("variantdiff: strip
// the ipsw raw-byte column") added TestGuardDetectionIsInvariantToRawByteColumn to
// internal/variantdiff/diff_test.go, and that single unrelated touch flagged all three open
// variantdiff requests as "a landed fix that was never declared" — while none of the identifiers
// they asked for (TestNewSurfaceBinaryRequiresOldSideCoverage,
// ipswAddedGuardIsInlinedOutOfLinePredicate, sibling_vaddr_old) existed at HEAD. The alert then tells
// the overseer to VERIFY-AND-CLOSE three genuinely unfixed defects, which is the exact false closure
// this route exists to prevent.
//
// So the bucket keys off a STRUCTURED identifier, not a path: the request must NAME a test
// (Go TestXxx / python test_xxx, however it is spelled in the verification command or the failing
// scenario) AND that identifier must be present in the tracked test file the commit touched. A
// request that names no test has no "own named regression test" and cannot enter the bucket.
const OVERSEER_SOURCE_REQUEST_TEST_NAME_RE = /\b(?:Test[A-Z][A-Za-z0-9_]*|test_[a-z0-9_]+)\b/g;

export function namedRegressionTests(row = {}) {
  const out = new Set();
  for (const m of String(row.body || "").matchAll(OVERSEER_SOURCE_REQUEST_TEST_NAME_RE)) out.add(m[0]);
  return [...out];
}

// Derived from the row's already-computed fixing_paths, so this costs zero extra git spawns; it reads
// only the handful of test files those paths name.
export function regressionTestFixPaths(row = {}, root = DEFAULT_ROOT) {
  const names = namedRegressionTests(row);
  if (!names.length) return [];
  const seen = new Set();
  for (const rel of row.fixing_paths || []) {
    if (!rel || !isRegressionTestPath(rel)) continue;
    let body = "";
    try {
      body = fs.readFileSync(path.join(root, rel), "utf8");
    } catch {
      continue;
    }
    if (names.some((name) => new RegExp(`\\b${name}\\b`).test(body))) seen.add(rel);
  }
  return [...seen];
}

const OVERSEER_SOURCE_REQUEST_MIN_FIX_EVIDENCE_TOKENS = 2;
// The anchor-independent route. A request names the file it GUESSES holds the defect, but the
// STRUCTURAL fix routinely lands somewhere else: measured on the live 207-request inbox, commit
// 980a8f07 ("guard: reject generated feedback action next_command that omits required
// cheap-filter/oracle flags") closed two requests by name in its own body, yet both stayed
// `unfixed` forever because it landed in cmd/appleworm-mem/feedback_command_contract.go while the
// requests had anchored on cmd/appleworm-mem/yield_plan.go. Path-only enumeration therefore penalises
// exactly the fixes the STRUCTURAL-FIX MANDATE demands, and the inbox can only converge for
// band-aids applied in the file the hunter happened to name.
//
// So a commit may also corroborate WITHOUT touching a named anchor -- but the evidence bar scales
// inversely with path evidence: no path evidence means twice the token evidence. Measured on the
// live inbox this bar admits 7 rows and every one is the commit that closed it; dropping to 3
// starts admitting same-tool/different-defect commits.
const OVERSEER_SOURCE_REQUEST_MIN_UNANCHORED_FIX_EVIDENCE_TOKENS = 4;
// Filing boilerplate is the request-side mirror of the commit-side house vocabulary. Hunter
// requests are titled from a template ("Overseer source request: ...", "Maintenance request:
// ...", "... needs-diff ..."), so without this the anchor-independent route would corroborate any
// request against any commit that used the same three template words. Derived from the inbox's own
// titles every pass -- there is no boilerplate word list.
const OVERSEER_SOURCE_REQUEST_COMMON_REQUEST_TOKEN_RATIO = 0.08;
const OVERSEER_SOURCE_REQUEST_MIN_REQUEST_CORPUS = 25;
const OVERSEER_SOURCE_REQUEST_MIN_FIX_TOKEN_CHARS = 4;
const OVERSEER_SOURCE_REQUEST_COMMON_SUBJECT_TOKEN_RATIO = 0.08;
const OVERSEER_SOURCE_REQUEST_MIN_SUBJECT_CORPUS = 25;
const OVERSEER_SOURCE_REQUEST_MAX_PATH_COMMITS = 20;

const squashSourceToken = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");

// A request may name a producer in a structured field with an ordinary one-word basename
// (`feedback`, `doctor`, `diff`) rather than a hyphenated command. Do not widen the free-text token
// scan: those words are common in prose. Only exact tracked stems in fields that explicitly name
// the source/root-cause/patch boundary are producer anchors.
const OVERSEER_SOURCE_REQUEST_ANCHOR_FIELD_RE = /^\s*(?:[-*]\s*)?(?:source anchor|root cause boundary|minimal patch shape|target)\s*:\s*(.*)$/gim;

function overseerSourceRequestFieldTokens(head = "") {
  const out = new Set();
  OVERSEER_SOURCE_REQUEST_ANCHOR_FIELD_RE.lastIndex = 0;
  for (const match of String(head).matchAll(OVERSEER_SOURCE_REQUEST_ANCHOR_FIELD_RE)) {
    for (const token of String(match[1] || "").match(/[A-Za-z][A-Za-z0-9_-]*/g) || []) out.add(token);
  }
  return [...out];
}

// squashed basename stem -> tracked source paths.
export function trackedSubsystemAnchorIndex(tracked) {
  const idx = new Map();
  if (!tracked) return idx;
  for (const rel of tracked) {
    if (!OVERSEER_SOURCE_REQUEST_ANCHOR_DIR_RE.test(rel)) continue;
    const stem = rel.slice(rel.lastIndexOf("/") + 1).replace(/\.[A-Za-z0-9]+$/, "");
    const key = squashSourceToken(stem);
    if (key.length < OVERSEER_SOURCE_REQUEST_MIN_ANCHOR_KEY) continue;
    if (!idx.has(key)) idx.set(key, []);
    idx.get(key).push(rel);
  }
  return idx;
}

export function derivedSubsystemAnchors(row = {}, index) {
  if (!index || !index.size) return [];
  const head = `${row.file || ""} ${String(row.body || "").slice(0, OVERSEER_SOURCE_REQUEST_ANCHOR_HEAD_BYTES)}`;
  const out = new Set();
  for (const token of overseerSourceRequestFieldTokens(head)) {
    for (const rel of index.get(squashSourceToken(token)) || []) out.add(rel);
  }
  for (const token of overseerSourceRequestTokens(head)) {
    for (const rel of index.get(squashSourceToken(token)) || []) out.add(rel);
  }
  return [...out];
}

// LEDGER-SATISFIED — the typed-outcome retirement route.
//
// The inferred routes above ask a commit SUBJECT whether it fixed a request. That question has no
// answer for the inbox's largest recurrence class: 64 of 186 open requests describe one defect on
// cmd/appleworm-mem/apple_cves.go (an `apple-cves mark -status needs-diff` that printed `marked` and
// persisted `deferred` with `target_images` cleared), the fix landed weeks ago, and every one of
// those requests still classified `unfixed` because no commit subject shared enough non-house
// vocabulary with the filing template. A backlog that cannot shrink is not a worklist.
//
// But that class of request carries its own ORACLE, and it is structured, not prose: the request
// states the exact typed CLI invocation and the typed row state it expects afterwards. So this
// route asks the LEDGER instead of the commit log — did the row the request names now hold the
// status the request asked for, with its mapping preserved?
//
// Retirement needs BOTH halves and neither alone:
//   1. a post-filing commit touched a source path the request named (`fixing_paths`), and
//   2. the typed apple_cve_matrix row the request names holds the requested status with a non-empty
//      target_images and a non-empty diff_evidence.
// (1) alone is the `touched_unconfirmed` case this file already refuses to retire. (2) alone could
// be a later hunt cycle re-marking the row by hand while the source defect survives. Together they
// are the same standard the rest of APPLEWORM uses: a source change plus an observed typed outcome.
//
// Fails CLOSED in every unobservable case: no expectation, no database, no sqlite3, unparsable
// output, or a row that does not match all leave the request exactly where it was — `unfixed`.
const APPLE_CVE_MARK_INVOCATION_RE = /apple-cves\s+mark\b[^\n`]*/g;
const APPLE_CVE_MARK_LEAD_RE = /-lead\s+([A-Za-z0-9._:-]+)/;
const APPLE_CVE_MARK_STATUS_RE = /-status\s+([a-z][a-z-]*)/;
// One bounded query per pass. The inbox is a few hundred files; this caps the IN-list so a runaway
// inbox can never build an unbounded SQL statement.
const APPLE_CVE_LEDGER_MAX_LEADS = 500;

// The request's own verification command is the expectation. Parsed from the STRUCTURED CLI flags
// (`-lead`, `-status`), never from surrounding prose, per CLAUDE.md "Structured signals, not
// substring matching".
export function appleCveMarkExpectation(body = "") {
  APPLE_CVE_MARK_INVOCATION_RE.lastIndex = 0;
  const invocations = String(body || "").match(APPLE_CVE_MARK_INVOCATION_RE) || [];
  for (const cmd of invocations) {
    const lead = cmd.match(APPLE_CVE_MARK_LEAD_RE);
    const status = cmd.match(APPLE_CVE_MARK_STATUS_RE);
    if (lead && status) return { lead: lead[1], status: status[1] };
  }
  return null;
}

const APPLE_CVE_LEAD_TOKEN_RE = /\bapple-cve-cve-[A-Za-z0-9._:-]+\b/g;
const APPLE_BUILD_TOKEN = "[0-9]{2}[A-Z][A-Z0-9]{2,}";

// Historical missing-pair requests predate the typed variant-demand contract. Recognize only the
// narrow structural shape that contract replaced: one exact Apple-CVE lead, the macOS producer
// anchor/context, and an explicit old->new build pair. Shared-anchor defects such as disk pressure, cache
// readability, symbol warming, and on-disk iOS extraction therefore remain ordinary unfixed work.
export function appleCveVariantDemandExpectation(body = "") {
  const text = String(body || "");
  if (!text.includes("scripts/variant-stage.sh")) return null;
  const head = text.slice(0, 700);
  if (!/macos_variant_targets\.json|\bmacOS\b|\bSonoma\b|\bSequoia\b/.test(head)) return null;
  const leads = [...new Set(text.match(APPLE_CVE_LEAD_TOKEN_RE) || [])];
  if (leads.length !== 1) return null;
  const patterns = [
    new RegExp(`-required-pair-old\\s+[^\\s/]+/(${APPLE_BUILD_TOKEN})[\\s\\S]{0,400}-required-pair-new\\s+[^\\s/]+/(${APPLE_BUILD_TOKEN})`, "i"),
    new RegExp(`build_pair\\s+(${APPLE_BUILD_TOKEN})__(${APPLE_BUILD_TOKEN})`, "i"),
    new RegExp(`(${APPLE_BUILD_TOKEN})[^\\n]{0,40}?(?:->|→)[^\\n]{0,40}?(${APPLE_BUILD_TOKEN})`),
  ];
  for (const pattern of patterns) {
    const match = text.match(pattern);
    if (match && match[1] !== match[2]) {
      return { lead: leads[0], old_build: match[1], new_build: match[2], kind: "variant-demand" };
    }
  }
  return null;
}

// Mirrors cmd/appleworm-mem/intel.go intelDBPath(): APPLEWORM_INTEL_DB wins, else data/intel/cve.db. Derived
// from the producer's own resolution order rather than hardcoded, so a redirected store is read by
// the same rule the writer used.
export function appleCveIntelDBPath(root = DEFAULT_ROOT) {
  const env = String(process.env.APPLEWORM_INTEL_DB || "").trim();
  if (env) return path.isAbsolute(env) ? env : path.join(root, env);
  return path.join(root, "data", "intel", "cve.db");
}

// lead_key -> typed row, or null when the ledger is UNOBSERVABLE (missing db, missing sqlite3,
// query failure, unparsable output). null and empty-Map are deliberately different: null means "no
// oracle ran", which must never retire anything.
export function appleCveLedgerIndex(root = DEFAULT_ROOT, leadKeys = [], { exec = execFileSync, dbPath = "" } = {}) {
  const keys = [...new Set((leadKeys || []).filter(Boolean).map(String))].slice(0, APPLE_CVE_LEDGER_MAX_LEADS);
  if (!keys.length) return new Map();
  const db = dbPath || appleCveIntelDBPath(root);
  try {
    if (!fs.statSync(db).isFile()) return null;
  } catch {
    return null;
  }
  const quoted = keys.map((k) => `'${k.replace(/'/g, "''")}'`).join(",");
  // The typed disposition columns are DERIVED from the live schema, never assumed. An older store
  // that predates status_substatus/status_reason must still answer the asked-status route instead of
  // failing the whole query and rendering the ledger unobservable.
  let columns = [];
  try {
    columns = String(exec("sqlite3", ["-readonly", "-json", db, "pragma table_info(apple_cve_matrix);"], {
      cwd: root, encoding: "utf8", maxBuffer: 4 * 1024 * 1024, timeout: 30000, stdio: ["ignore", "pipe", "pipe"],
    }) || "").trim();
    columns = (JSON.parse(columns || "[]") || []).map((c) => String((c && c.name) || ""));
  } catch {
    return null;
  }
  const has = (name) => columns.includes(name);
  if (!has("lead_key") || !has("status")) return null;
  const optional = (name) => (has(name) ? `coalesce(${name},'') as ${name}` : `'' as ${name}`);
  let out = "";
  try {
    out = exec("sqlite3", [
      "-readonly", "-json", db,
      `select lead_key, status, ${optional("target_images")}, ${optional("diff_evidence")}, ${optional("status_substatus")}, ${optional("status_reason")} from apple_cve_matrix where lead_key in (${quoted});`,
    ], { cwd: root, encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: 30000, stdio: ["ignore", "pipe", "pipe"] });
  } catch {
    return null;
  }
  let rows = [];
  try {
    rows = JSON.parse(String(out).trim() || "[]");
  } catch {
    return null;
  }
  const idx = new Map();
  for (const r of rows || []) {
    if (r && r.lead_key) idx.set(String(r.lead_key), r);
  }
  return idx;
}

// lead_key -> exact typed old/new pair. This reads the persisted demand relation rather than the
// ranked `missing_builds` projection, so the retirement oracle remains valid after both sides stage.
export function appleCveVariantDemandIndex(root = DEFAULT_ROOT, leadKeys = [], { exec = execFileSync, dbPath = "" } = {}) {
  const keys = [...new Set((leadKeys || []).filter(Boolean).map(String))].slice(0, APPLE_CVE_LEDGER_MAX_LEADS);
  if (!keys.length) return new Map();
  const db = dbPath || appleCveIntelDBPath(root);
  try {
    if (!fs.statSync(db).isFile()) return null;
  } catch {
    return null;
  }
  const quoted = keys.map((k) => `'${k.replace(/'/g, "''")}'`).join(",");
  try {
    const raw = exec("sqlite3", ["-readonly", "-json", db,
      `select lead_key, old_version, old_build, new_version, new_build, updated_at from apple_cve_variant_demand where lead_key in (${quoted});`,
    ], { cwd: root, encoding: "utf8", maxBuffer: 8 * 1024 * 1024, timeout: 30000, stdio: ["ignore", "pipe", "pipe"] });
    const idx = new Map();
    for (const row of JSON.parse(String(raw).trim() || "[]")) {
      if (row && row.lead_key) idx.set(String(row.lead_key), row);
    }
    return idx;
  } catch {
    return null;
  }
}

function appleCveTargetImageCount(raw) {
  const text = String(raw == null ? "" : raw).trim();
  if (!text) return 0;
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed.filter((x) => String(x || "").trim()).length;
  } catch {}
  // A non-JSON non-empty column still names at least one target; counting it as one keeps the
  // predicate honest without pretending to parse a shape the store did not write.
  return 1;
}

// The predicate, kept separate from the query so both edges are directly testable.
//
// TWO typed routes satisfy a request, and both require the mapping the request contributed to still
// be there (target_images plus diff_evidence):
//
//   asked-status      -- the store now holds exactly the status the request asked for.
//   typed-disposition -- the store holds a DIFFERENT status and states WHY in the structured
//                        status_substatus + status_reason columns. That is the store answering the
//                        request, not losing it.
//
// The second route exists because the largest cluster in this inbox reported "apple-cves mark
// returns marked but the row is unreachable at that status". Every one of those rows had in fact
// persisted; a later typed policy re-parked it (below-chain-floor, no-same-line-predecessor,
// blocked, closed) and the hunter's status-scoped listing therefore returned nothing. Under an
// asked-status-only predicate those requests can never be satisfied by any fix, so they rot past the
// stale budget forever and bury genuinely unfixed work — the exact monotonic-backlog failure this
// reader was built to prevent. A different status with NO typed reason stays unfixed: an unexplained
// status is drift, and drift is the defect the requests reported.
export function appleCveLedgerSatisfaction(expectation, row) {
  if (!expectation || !expectation.lead || !expectation.status) return null;
  if (!row) {
    return { lead: expectation.lead, expected_status: expectation.status, observed_status: "", target_images: 0, diff_evidence: "", status_substatus: "", status_reason: "", route: "", satisfied: false };
  }
  const observed = String(row.status || "").trim();
  const targets = appleCveTargetImageCount(row.target_images);
  const evidence = String(row.diff_evidence || "").trim();
  const substatus = String(row.status_substatus || "").trim();
  const reason = String(row.status_reason || "").trim();
  const mappingPreserved = targets > 0 && evidence !== "";
  const askedStatus = observed === expectation.status && mappingPreserved;
  const typedDisposition = !askedStatus
    && observed !== ""
    && observed !== expectation.status
    && substatus !== ""
    && reason !== ""
    && mappingPreserved;
  return {
    lead: expectation.lead,
    expected_status: expectation.status,
    observed_status: observed,
    target_images: targets,
    diff_evidence: evidence.slice(0, 200),
    status_substatus: substatus,
    status_reason: reason.slice(0, 200),
    route: askedStatus ? "asked-status" : typedDisposition ? "typed-disposition" : "",
    satisfied: askedStatus || typedDisposition,
  };
}

export function appleCveVariantDemandSatisfaction(expectation, row, demand) {
  if (!expectation || expectation.kind !== "variant-demand") return null;
  const exactDemand = demand
    && String(demand.lead_key || "") === expectation.lead
    && String(demand.old_build || "") === expectation.old_build
    && String(demand.new_build || "") === expectation.new_build;
  const substatus = String((row && row.status_substatus) || "").trim();
  const reason = String((row && row.status_reason) || "").trim();
  const evidence = String((row && row.diff_evidence) || "").trim();
  const typedDisposition = substatus === "below-chain-floor"
    && reason.includes("variant-target chain")
    && evidence !== "";
  return {
    lead: expectation.lead,
    old_build: expectation.old_build,
    new_build: expectation.new_build,
    observed_status: String((row && row.status) || "").trim(),
    status_substatus: substatus,
    status_reason: reason.slice(0, 200),
    diff_evidence: evidence.slice(0, 200),
    demand_updated_at: exactDemand ? String(demand.updated_at || "") : "",
    route: exactDemand ? "variant-demand" : typedDisposition ? "typed-disposition" : "",
    satisfied: Boolean(exactDemand || typedDisposition),
  };
}

// unfixed          -- names a tracked path and no commit SINCE FILING names this request's defect.
//                     Includes the touched-but-uncorroborated case (`row.touched_unconfirmed`): a
//                     hot shared anchor such as cmd/appleworm-mem/apple_cves.go is committed most days,
//                     so "the path moved" is not evidence about any one request. This is the
//                     drainable FIFO; everything the alert ranks comes from here.
// candidate-fixed  -- a commit after filing touched a named anchor AND its subject shares at least
//                     OVERSEER_SOURCE_REQUEST_MIN_FIX_EVIDENCE_TOKENS non-house tokens with the
//                     request's title/filename, so it plausibly repaired THIS defect.
//                     Confirm-and-retire work, not re-read-the-defect work. Never auto-closed.
// unanchored       -- names no tracked path, so no oracle can ever retire it. That is a request
//                     QUALITY defect against the writer contract, reported as its own bucket.
// ledger-satisfied -- would have been `unfixed`, but the request names a typed `apple-cves mark`
//                     expectation, a post-filing commit touched an anchor it named, AND the typed
//                     apple_cve_matrix row answers it: either holding the requested status, or
//                     holding a different status whose structured status_substatus/status_reason
//                     state why — with its mapping and evidence preserved in both cases. A typed
//                     outcome, not a subject-token guess.
function classifyOverseerSourceRequest(row, tracked, pathCommits, anchorIndex, stopTokens, closureIndex, root = DEFAULT_ROOT) {
  row.declared_closure_commits = [];
  if (!tracked || !pathCommits) {
    row.anchors = [];
    row.fixing_paths = [];
    row.fixing_commits = [];
    row.fix_evidence_tokens = [];
    row.regression_test_landed = [];
    row.touched_unconfirmed = false;
    return "unfixed";
  }
  // Declared closure runs FIRST and outranks every inferred route. A commit that names this exact
  // request file is a stated fact about this request; anchor/token overlap is a guess about it. Only
  // declarations made AFTER filing count, so a request re-filed for a regression is not retired by
  // the commit that closed its previous incarnation.
  const declared = ((closureIndex && closureIndex.get(row.file)) || [])
    .filter((c) => c.unix > row.mtime_unix)
    .map((c) => ({
      unix: c.unix,
      hash: c.hash,
      subject: `${c.hash.slice(0, 12)} ${c.subject}`,
      fixing_commits: c.fixing_commits || [],
      shared: [],
      route: "declared-trailer",
    }));
  // Legacy and out-of-band fixes can name their exact resolving commit in the request.
  // Verify reachability from HEAD before treating the field as closure authority.
  const resolvedBy = String(row.body || "").match(/^resolved_by:\s*([0-9a-f]{40})\s*$/im)?.[1];
  if (resolvedBy) {
    try {
      execFileSync("git", ["merge-base", "--is-ancestor", resolvedBy, "HEAD"],
        { cwd: root, stdio: "ignore", timeout: 15000 });
      const meta = String(execFileSync("git", ["show", "-s", "--format=%ct%x1f%s", resolvedBy],
        { cwd: root, encoding: "utf8", timeout: 15000 })).trim().split("\x1f");
      declared.push({ unix: Number(meta[0]), hash: resolvedBy, subject: `${resolvedBy.slice(0, 12)} ${meta[1] || ""}`, fixing_commits: [], shared: [], route: "resolved-by" });
    } catch { /* An unknown or unreachable ref is not closure evidence. */ }
  }
  row.declared_closure_commits = declared;
  let anchors = sourcePathsFromTextRaw(row.body).filter((rel) => tracked.has(rel));
  // An explicit path is the contract; a derived subsystem anchor is the fallback that keeps a
  // correctly-filed-but-path-less request inside the oracle instead of rotting outside it.
  if (!anchors.length) {
    anchors = derivedSubsystemAnchors(row, anchorIndex);
    row.anchor_derived = anchors.length > 0;
  }
  // The anchors, the subset a later commit touched, and the commits that actually NAME this
  // request's defect are the ONLY evidence a retirement decision may cite. Exposing them on the row
  // is what lets a drain write an auditable receipt instead of closing a request on a say-so.
  row.anchors = anchors;
  row.fixing_paths = anchors.filter((rel) => {
    const commits = pathCommits.byPath.get(rel) || [];
    return commits.some((c) => c.ts > row.mtime_unix);
  });
  // Reporting-only signal, computed from fixing_paths so it adds no git spawn. It never changes the
  // returned state; it tells the alert which unfixed rows are cheapest to VERIFY-AND-DECLARE rather
  // than re-implement.
  row.regression_test_landed = regressionTestFixPaths(row, root);
  // Corroboration runs BEFORE the unanchored verdict. A request whose defect a commit provably
  // names is a retire candidate on that evidence; calling it "unanchored" would retire it under a
  // reason that is false and would throw away the commit the decision actually rests on.
  const corroborated = corroboratingFixCommits(row, pathCommits, stopTokens);
  row.fixing_commits = corroborated.commits;
  row.fix_evidence_tokens = corroborated.evidence;
  if (declared.length) {
    // Declaration wins outright, with or without an anchor: the commit named the file. Inferred
    // commits stay on the row as extra receipt evidence, but the declaration leads the list.
    row.fixing_commits = [...declared, ...corroborated.commits];
    row.touched_unconfirmed = false;
    return "candidate-fixed";
  }
  // Generated learning snapshots are observations, not source fixes. A request may mention one
  // while naming a source defect elsewhere; fuzzy subject overlap must not make a snapshot commit
  // sufficient to retire that defect. An explicit closure trailer remains authoritative above.
  if (anchors.length && anchors.every((rel) => rel.startsWith("data/learning/"))) {
    row.touched_unconfirmed = row.fixing_paths.length > 0;
    return "unfixed";
  }
  if (!anchors.length) {
    row.touched_unconfirmed = false;
    return corroborated.commits.length ? "candidate-fixed" : "unanchored";
  }
  // Touched but uncorroborated: the anchor moved, nothing says it moved FOR this request. That is
  // unfixed work, not a retire candidate. Flagged so a receipt/alert can say which it was.
  row.touched_unconfirmed = row.fixing_paths.length > 0 && corroborated.commits.length === 0;
  if (corroborated.commits.length) return "candidate-fixed";
  // Additive by construction: the ledger route is consulted ONLY where the request would otherwise
  // have classified `unfixed`, so it can never reclassify a row another route already owns. Both
  // halves are required — a touched anchor after filing AND the typed row holding the asked state.
  if (row.fixing_paths.length > 0 && row.ledger_satisfaction && row.ledger_satisfaction.satisfied === true) {
    return "ledger-satisfied";
  }
  return "unfixed";
}

// One bounded read per request serves BOTH the title and the repo-path anchors. The previous
// title-only reader was called twice per file (samples, then clusters) and could never see the
// body, so the inbox had no way to learn which path a request was asking to have fixed.
function overseerSourceRequestBody(file) {
  try {
    const fd = fs.openSync(file, "r");
    try {
      const buf = Buffer.alloc(OVERSEER_SOURCE_REQUEST_BODY_BYTES);
      const read = fs.readSync(fd, buf, 0, OVERSEER_SOURCE_REQUEST_BODY_BYTES, 0);
      return buf.slice(0, read).toString("utf8");
    } finally {
      fs.closeSync(fd);
    }
  } catch {}
  return "";
}

function overseerSourceRequestTitle(body = "") {
  for (const line of String(body).slice(0, OVERSEER_SOURCE_REQUEST_TITLE_BYTES).split("\n")) {
    const t = line.replace(/^#+\s*/, "").trim();
    if (t) return t;
  }
  return "";
}

// overseerSourceRequestRows is the SINGLE scanner+classifier for the inbox. The metric consumes it
// to count buckets; the drain (runner/overseer-source-request-drain.mjs) consumes the same rows to
// retire them. Two readers with two classifiers would let the alert and the drain disagree about
// what "candidate-fixed" means, which is exactly how a backlog becomes undrainable.
export function overseerSourceRequestRows(root = DEFAULT_ROOT, opts = {}) {
  const dir = opts.dir || path.join(root, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const relDir = path.relative(root, dir) || dir;
  const base = {
    available: true,
    unavailable_reason: "",
    dir: relDir,
    resolved_dir: path.join(relDir, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT),
    abs_dir: dir,
    abs_resolved_dir: path.join(dir, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT),
    rows: [],
    auto_revert_notices: 0,
    resolved: 0,
    repo_anchored: false,
  };
  let entries = null;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (err) {
    // An absent inbox is a provable empty state (no hunter has filed yet). Any other read failure
    // is unobservable, not clean: report the producer failure so the alert fails open.
    if (err && err.code === "ENOENT") return base;
    return {
      ...base,
      available: false,
      unavailable_reason: `${relDir} unreadable: ${String(err && err.message || err).slice(0, 160)}`,
    };
  }
  const nowSec = now();
  const ageDays = (mtimeSec) => (mtimeSec > 0 ? Math.floor(Math.max(0, nowSec - mtimeSec) / DAY_SEC) : 0);
  const open = [];
  let autoRevertNotices = 0;
  for (const ent of entries) {
    if (!ent.isFile()) continue;
    // This directory also holds diagnostic logs from request verification. Only request
    // documents participate in the actionable inbox and its closure classifier.
    if (!/\.(?:md|txt)$/i.test(ent.name)) continue;
    const full = path.join(dir, ent.name);
    let mtimeSec = 0;
    try { mtimeSec = Math.floor(fs.statSync(full).mtimeMs / 1000); } catch {}
    if (ent.name.endsWith(HUNTER_PROTECTED_SOURCE_EDIT_SUFFIX)) {
      // Auto blast-radius receipts are machine-written telemetry, not a request an overseer can
      // action file-by-file. Count them separately so they never inflate the actionable backlog.
      autoRevertNotices += 1;
      continue;
    }
    open.push({
      file: ent.name,
      abs_path: full,
      mtime_unix: mtimeSec,
      age_days: ageDays(mtimeSec),
      body: overseerSourceRequestBody(full),
    });
  }
  let resolved = 0;
  try {
    resolved = fs.readdirSync(path.join(dir, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT), { withFileTypes: true })
      .filter((e) => e.isFile()).length;
  } catch {}
  open.sort((a, b) => b.mtime_unix - a.mtime_unix);
  const oldestOpenUnix = open.reduce((m, r) => (r.mtime_unix > 0 && (m === 0 || r.mtime_unix < m) ? r.mtime_unix : m), 0);
  const tracked = open.length ? gitTrackedPaths(root) : null;
  const pathCommits = open.length && tracked ? gitPathCommitsSince(root, oldestOpenUnix) : null;
  const closureIndex = open.length && tracked ? gitDeclaredClosureCommits(root, oldestOpenUnix) : null;
  // Fail OPEN: when the git oracle is unobservable every request stays actionable. A reader that
  // guessed "fixed" here would silently delete the entire backlog on any host without git history.
  const repoAnchored = Boolean(tracked && pathCommits);
  const anchorIndex = trackedSubsystemAnchorIndex(tracked);
  // Title FIRST, for EVERY row, before any classification: it is the strongest description of the
  // defect, the fix-corroboration oracle scores a commit subject against it, and the filing
  // boilerplate is derived from the whole title corpus. Classifying inside this loop would let the
  // first rows be scored against a half-built stopword set.
  for (const r of open) r.title = overseerSourceRequestTitle(r.body);
  const stopTokens = new Set([
    ...(pathCommits ? pathCommits.commonSubjectTokens : []),
    ...requestBoilerplateTokens(open),
  ]);
  // The typed-outcome oracle: parse each request's own structured verification command, then ask the
  // ledger once for every lead named. `null` (unobservable ledger) leaves every row's satisfaction
  // null, which classifies exactly as before.
  for (const r of open) r.ledger_expectation = appleCveVariantDemandExpectation(r.body) || appleCveMarkExpectation(r.body);
  const ledgerIndex = open.some((r) => r.ledger_expectation)
    ? appleCveLedgerIndex(root, open.map((r) => (r.ledger_expectation ? r.ledger_expectation.lead : "")), opts.ledger || {})
    : new Map();
  const variantExpectations = open.filter((r) => r.ledger_expectation && r.ledger_expectation.kind === "variant-demand");
  const demandIndex = variantExpectations.length
    ? appleCveVariantDemandIndex(root, variantExpectations.map((r) => r.ledger_expectation.lead), opts.ledger || {})
    : new Map();
  for (const r of open) {
    if (!ledgerIndex || !r.ledger_expectation) r.ledger_satisfaction = null;
    else if (r.ledger_expectation.kind === "variant-demand") {
      r.ledger_satisfaction = appleCveVariantDemandSatisfaction(
        r.ledger_expectation,
        ledgerIndex.get(r.ledger_expectation.lead),
        demandIndex && demandIndex.get(r.ledger_expectation.lead),
      );
    } else r.ledger_satisfaction = appleCveLedgerSatisfaction(r.ledger_expectation, ledgerIndex.get(r.ledger_expectation.lead));
  }
  for (const r of open) {
    r.state = classifyOverseerSourceRequest(r, tracked, pathCommits, anchorIndex, stopTokens, closureIndex, root);
  }
  return { ...base, rows: open, auto_revert_notices: autoRevertNotices, resolved, repo_anchored: repoAnchored };
}

export function overseerSourceRequests(root = DEFAULT_ROOT, opts = {}) {
  const dir = opts.dir || path.join(root, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const relDir = path.relative(root, dir) || dir;
  const empty = {
    available: true,
    unavailable_reason: "",
    dir: relDir,
    resolved_dir: path.join(relDir, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT),
    open: 0,
    open_recent: 0,
    recent_days: OVERSEER_SOURCE_REQUEST_RECENT_DAYS,
    auto_revert_notices: 0,
    resolved: 0,
    repo_anchored: false,
    actionable_open: 0,
    regression_test_landed_open: 0,
    regression_test_landed_samples: [],
    candidate_fixed_open: 0,
    declared_closed_open: 0,
    ledger_satisfied_open: 0,
    unanchored_open: 0,
    derived_anchor_open: 0,
    oldest_open_age_days: 0,
    stale_days: OVERSEER_SOURCE_REQUEST_STALE_DAYS,
    stale_open: 0,
    samples: [],
    oldest_samples: [],
    clusters: [],
    unclustered: 0,
  };
  const scan = overseerSourceRequestRows(root, opts);
  if (scan.available === false) {
    return { ...empty, available: false, unavailable_reason: scan.unavailable_reason };
  }
  const open = scan.rows;
  if (!open.length && !scan.auto_revert_notices && !scan.resolved) return empty;
  const nowSec = now();
  const autoRevertNotices = scan.auto_revert_notices;
  const resolved = scan.resolved;
  const repoAnchored = scan.repo_anchored;
  const recentCutoff = nowSec - OVERSEER_SOURCE_REQUEST_RECENT_DAYS * DAY_SEC;
  // Only unfixed requests are ranked, sampled, and clustered. A candidate-fixed request re-read
  // every pass is the exact waste this split exists to remove.
  const actionable = open.filter((r) => r.state === "unfixed");
  // Unfixed rows whose own named regression test already moved after filing: fixes that landed and
  // were never declared. Ranked ahead of root-cause clusters because verifying and declaring one is
  // minutes of work, while re-implementing it is the whole pass an overseer already lost twice.
  const regressionTestLanded = actionable.filter((r) => (r.regression_test_landed || []).length > 0);
  const withTitle = (r) => ({ file: r.file, mtime_unix: r.mtime_unix, age_days: r.age_days, title: r.title || overseerSourceRequestTitle(r.body) });
  const samples = actionable.slice(0, OVERSEER_SOURCE_REQUEST_SAMPLES).map(withTitle);
  const newestFiles = new Set(samples.map((r) => r.file));
  // Oldest-first, and never a re-print of the newest sample list: on a small inbox the same file is
  // both newest and oldest, and echoing it would hide the fact that nothing else is rotting.
  const oldestSamples = actionable
    .slice()
    .reverse()
    .filter((r) => !newestFiles.has(r.file))
    .slice(0, OVERSEER_SOURCE_REQUEST_SAMPLES)
    .map(withTitle);
  const staleCutoff = nowSec - OVERSEER_SOURCE_REQUEST_STALE_DAYS * DAY_SEC;
  const isStale = (r) => r.mtime_unix > 0 && r.mtime_unix <= staleCutoff;
  // Clusters rank ROOT CAUSES of work that still has to be done, so they are derived from the
  // actionable set for the same reason the samples are.
  // `anchors` is passed through explicitly: it is the STRUCTURED key the clusterer partitions on,
  // and the sample projection deliberately omits it (samples are printed, anchors are not). Dropping
  // it here is what forced the clusterer onto free-text titles in the first place.
  const clustered = overseerSourceRequestClusters(
    actionable.map((r) => ({ ...withTitle(r), anchors: r.anchors || [], stale: isStale(r) })),
  );
  return {
    ...empty,
    clusters: clustered.clusters,
    unclustered: clustered.unclustered,
    open: open.length,
    open_recent: open.filter((r) => r.mtime_unix > 0 && r.mtime_unix >= recentCutoff).length,
    auto_revert_notices: autoRevertNotices,
    resolved,
    repo_anchored: repoAnchored,
    actionable_open: actionable.length,
    // Scoped to the ACTIONABLE bucket on purpose: a candidate-fixed row already has a retirement
    // route, so surfacing its test landing would double-report the same work.
    regression_test_landed_open: regressionTestLanded.length,
    regression_test_landed_samples: regressionTestLanded
      .slice(0, OVERSEER_SOURCE_REQUEST_SAMPLES)
      .map((r) => ({ file: r.file, age_days: r.age_days, tests: r.regression_test_landed })),
    candidate_fixed_open: open.filter((r) => r.state === "candidate-fixed").length,
    // The declared subset of candidate-fixed: retirable on a stated fact rather than a token guess.
    declared_closed_open: open.filter((r) => (r.declared_closure_commits || []).length > 0).length,
    // Drainable on the typed ledger outcome the request itself named, not on commit prose.
    ledger_satisfied_open: open.filter((r) => r.state === "ledger-satisfied").length,
    unanchored_open: open.filter((r) => r.state === "unanchored").length,
    // How many classified requests owe their classification to a DERIVED subsystem anchor rather
    // than an explicitly named path. Reported so a bucket move is never silently attributed to an
    // exact path the request never wrote.
    derived_anchor_open: open.filter((r) => r.anchor_derived === true && r.state !== "unanchored").length,
    oldest_open_age_days: actionable.length ? actionable[actionable.length - 1].age_days : 0,
    // Rot is only meaningful for work that still has to be done: a candidate-fixed request sitting
    // past the stale budget is a filing artefact, not a defect anyone is waiting on.
    stale_open: actionable.filter(isStale).length,
    samples,
    oldest_samples: oldestSamples,
  };
}

const PIPELINE_YIELD_QUEUE_HARD_CAP = 20;
const PIPELINE_YIELD_QUEUE_N = (() => {
	const n = Number(process.env.APPLEWORM_PIPELINE_YIELD_N || process.env.APPLEWORM_YIELD_LEASE_N);
	return Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), PIPELINE_YIELD_QUEUE_HARD_CAP) : PIPELINE_YIELD_QUEUE_HARD_CAP;
})();
const PIPELINE_YIELD_QUEUE_TIMEOUT_MS = (() => {
  const n = Number(process.env.APPLEWORM_PIPELINE_YIELD_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 120000;
})();
// The Go producer's deadline must expire before this process deadline: it still
// annotates, sorts, and serializes the partial queue after its producers stop.
export function yieldQueueProducerDeadlineMs(timeoutMs, requestedMs = 0) {
  const outer = Math.max(1, Math.floor(Number(timeoutMs) || 0));
  const reserve = Math.min(30000, Math.max(1000, Math.floor(outer / 4)));
  const budget = Math.max(1, outer - reserve);
  const requested = Math.floor(Number(requestedMs) || 0);
  return requested > 0 ? Math.min(requested, budget) : budget;
}
const PIPELINE_QUEUE_ADMISSION_TIMEOUT_MS = (() => {
  const n = Number(process.env.APPLEWORM_PIPELINE_QUEUE_ADMISSION_TIMEOUT_MS);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 180000;
})();
// Terminal package statuses mirror cmd/appleworm-mem/package_status.go
// packageStatusSuppressesPackageWork: once a package is sent, suppressed, or a
// resolved duplicate of a canonical package, no further package work exists for
// it. Keeping this family in one place stops JS telemetry from re-opening a
// package the Go control plane already closed.
const TERMINAL_PACKAGE_STATUSES = new Set(["sent", "suppressed", "duplicate-sent", "duplicate-suppressed"]);
const LIFECYCLE_QUIET_PACKAGE_STATUSES = new Set(["follow-up-evidence", "addendum-ready"]);
const QUIET_PACKAGE_STATUSES = new Set([...TERMINAL_PACKAGE_STATUSES, ...LIFECYCLE_QUIET_PACKAGE_STATUSES, "hold"]);
const NEEDS_AUDIT_QUIET_PACKAGE_STATUSES = new Set([...QUIET_PACKAGE_STATUSES, "quarantined", "submit-ready"]);
const PACKAGE_HOLD_TIMEOUT_DAYS = (() => {
	const n = Number(process.env.APPLEWORM_PACKAGE_HOLD_TIMEOUT_DAYS || 7);
	return Number.isFinite(n) && n > 0 ? n : 7;
})();
const TOP_HUNT_QUEUE_PRODUCER_DEBT_STATUSES = new Set(["external-admission-blocked", "missing-version-cache", "precondition-missing", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required"]);
const TOP_HUNT_QUEUE_LIFECYCLE_DEFERRED_STATUSES = new Set(["blocked", "hold", "triage-ready", "gated-review", "not-ready", "quarantined"]);

function normalizedStatusToken(status = "") {
	return String(status || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
}

function canonicalPackageStatus(status = "") {
	const s = normalizedStatusToken(status);
	switch (s) {
		case "submit":
		case "submit-ready":
		case "submission-ready":
		case "ready-to-submit":
		case "submit-ready-followup":
		case "submit-ready-follow-up":
		case "followup-ready":
		case "follow-up-ready":
			return "submit-ready";
		case "review-ready":
			return "triage-ready";
		case "gated":
		case "blocked":
			return "gated-review";
		case "submitted":
		case "apple-submitted":
			return "sent";
		case "duplicate-submitted":
			return "duplicate-sent";
		case "non-viable":
		case "nonviable":
		case "not-viable":
			return "suppressed";
		case "quarantine":
			return "quarantined";
		case "follow-up":
		case "followup":
			return "follow-up-evidence";
		case "addendum":
			return "addendum-ready";
		default:
			return s;
	}
}

function readPackageStatusFromDir(root, fullPath) {
	try {
		const rec = JSON.parse(fs.readFileSync(path.join(fullPath, "PACKAGE_STATUS.json"), "utf8"));
		return canonicalPackageStatus(rec?.status || "");
	} catch {
		return "";
	}
}

// Mirror of cmd/appleworm-mem/package_status.go inferPackageStatusOwner. The Go read
// path (normalizePackageStatusRecord) fills an empty owner from the typed
// reason/blocker_class; JS telemetry read PACKAGE_STATUS.json raw and skipped
// that step, so a Gate-4-complete gated-review handoff (reason
// package-lint-auto-resolved) kept owner="" and was mis-accounted as an active
// autonomous package blocker every pass instead of an operator handoff. Keep
// this keyed on the structured reason/blocker_class, never the free-text note.
const PACKAGE_STATUS_OPERATOR_REASONS = new Set([
	"operator-set",
	"lab-resource-hardwall",
	"yield-score-package-block",
	"evidence-integrity-hold",
	"package-lint-auto-resolved",
	"apple-no-security-issue",
	"no-security-issue",
	"closed-no-security-issue",
	"not-a-security-issue",
]);
// Mirrors cmd/appleworm-mem/package_status.go inferPackageStatusOwner. autonomous-set is the reason a
// hunter cycle's CLI status write records (packageStatusReasonAutonomousSet) so the loop's own
// decisions are never attributed to the operator. Keep these two copies in sync.
const PACKAGE_STATUS_AUTONOMOUS_REASONS = new Set([
	"package-lint-auto-blocked",
	"package-lint-terminal",
	"autonomous-set",
]);
const PACKAGE_STATUS_AUTONOMOUS_BLOCKER_CLASSES = new Set([
	"repackage-needed",
	"package-lint",
	"lab-base-absent",
]);

export function inferPackageStatusOwner(rec = {}) {
	const reason = String(rec?.reason || "").trim().toLowerCase();
	if (PACKAGE_STATUS_OPERATOR_REASONS.has(reason)) return "operator";
	if (PACKAGE_STATUS_AUTONOMOUS_REASONS.has(reason) || reason.startsWith("auto-blocked")) return "autonomous";
	const blockerClass = String(rec?.blocker_class || "").trim().toLowerCase();
	if (PACKAGE_STATUS_AUTONOMOUS_BLOCKER_CLASSES.has(blockerClass)) return "autonomous";
	return "";
}

function packageStatusRecordFromDir(fullPath) {
	try {
		const rec = JSON.parse(fs.readFileSync(path.join(fullPath, "PACKAGE_STATUS.json"), "utf8"));
		if (rec && typeof rec === "object" && !Array.isArray(rec) && !String(rec.owner || "").trim()) {
			const inferred = inferPackageStatusOwner(rec);
			if (inferred) rec.owner = inferred;
		}
		return rec;
	} catch {
		return null;
	}
}

function packageHoldExpired(rec, nowMs = Date.now()) {
	if (canonicalPackageStatus(rec?.status || "") !== "hold") return false;
	let updatedMs = Number(rec?.updated_unix) * 1000;
	if (!Number.isFinite(updatedMs) || updatedMs <= 0) updatedMs = Date.parse(String(rec?.updated_at || ""));
	if (!Number.isFinite(updatedMs) || updatedMs <= 0) return false;
	return nowMs - updatedMs >= PACKAGE_HOLD_TIMEOUT_DAYS * 86400000;
}

function needsAuditPackageStatusIsQuiet(fullPath) {
	const rec = packageStatusRecordFromDir(fullPath);
	const status = canonicalPackageStatus(rec?.status || "");
	if (submitReadyHumanPackageHandoffRow({
		kind: QUEUE_KIND.PACKAGE_UPGRADE,
		status,
		status_substatus: rec?.status_substatus || "",
		owner: rec?.owner || "",
		blocker_class: rec?.blocker_class || "",
	})) return true;
	if (status === "hold" && packageHoldExpired(rec)) return false;
	return NEEDS_AUDIT_QUIET_PACKAGE_STATUSES.has(status);
}

function packageHasMaterializedEvidence(fullPath) {
	const files = [
		"apple/REPORT.md", "apple/EVIDENCE_MANIFEST.txt", "REPORT.md", "report.txt",
		"README.md", "README.txt", "EVIDENCE_MANIFEST.txt",
	];
	const dirs = ["apple/evidence", "evidence", "poc", "xcode-poc"];
	return files.some((rel) => {
		try { return fs.statSync(path.join(fullPath, rel)).isFile(); } catch { return false; }
	}) || dirs.some((rel) => {
		try {
			const dir = path.join(fullPath, rel);
			return fs.statSync(dir).isDirectory() && fs.readdirSync(dir).length > 0;
		} catch { return false; }
	});
}

function packageStatusIsQuiet(status = "") {
	return QUIET_PACKAGE_STATUSES.has(canonicalPackageStatus(status));
}

function packageRowQuietStatus(row = {}, status = "") {
	const canonicalStatus = canonicalPackageStatus(status);
	if (!canonicalStatus) return false;
	if (TERMINAL_PACKAGE_STATUSES.has(canonicalStatus) || LIFECYCLE_QUIET_PACKAGE_STATUSES.has(canonicalStatus) || canonicalStatus === "quarantined") return true;
	if (canonicalStatus === "gated-review") {
		const owner = String(row.owner || "").trim().toLowerCase();
		return owner === "operator" || owner === "external";
	}
	if (canonicalStatus === "submit-ready") return !packageConversionRepairRow(row);
	if (canonicalStatus === "hold" && row.hold_expired === true) return false;
	if (packageStatusIsQuiet(canonicalStatus)) return !autonomousPackageRepairStatus(row) && !autonomousPackageConversionStatus(row) && !packageConversionRepairRow(row);
	return false;
}

function packageRowHasQuietStatus(row = {}) {
	return packageRowQuietStatus(row, row.status) || packageRowQuietStatus(row, row.status_substatus);
}

function autonomousPackageRepairStatus(row = {}) {
	// Mirrors cmd/appleworm-mem/package_status.go packageStatusAutonomousRepairable:
	// a terminal package has no repair lane, whatever its blocker class says.
	if (TERMINAL_PACKAGE_STATUSES.has(canonicalPackageStatus(row.status))) return false;
	const owner = String(row.owner || "").trim().toLowerCase();
	const blocker = String(row.blocker_class || "").trim().toLowerCase();
	return owner === "autonomous" && ["repackage-needed", "package-lint"].includes(blocker);
}

function autonomousPackageConversionStatus(row = {}) {
	if (TERMINAL_PACKAGE_STATUSES.has(canonicalPackageStatus(row.status))) return false;
	const owner = String(row.owner || "").trim().toLowerCase();
	const blocker = String(row.blocker_class || "").trim().toLowerCase();
	const kind = String(row.kind || "").trim().toLowerCase();
	return owner === "autonomous" && queueKindAutonomousConversionBlocker(kind, blocker);
}

function packageConversionRepairRow(row = {}) {
	const status = canonicalPackageStatus(row.status);
	if (TERMINAL_PACKAGE_STATUSES.has(status) || status === "quarantined") return false;
	const owner = String(row.owner || "").trim().toLowerCase();
	if (owner === "operator" || owner === "external") return false;
	const kind = String(row.kind || "").trim().toLowerCase();
	return PACKAGE_CONVERSION_REPAIR_KINDS.has(kind);
}

function submitReadyHumanPackageHandoffForStatus(row = {}, rawStatus = "") {
	const status = canonicalPackageStatus(rawStatus);
	if (status === "submit-ready") return !packageConversionRepairRow(row);
	if (status === "hold" || status === "gated-review") {
		const owner = String(row.owner || "").trim().toLowerCase();
		return owner === "operator" || owner === "external";
	}
	return false;
}

function submitReadyHumanPackageHandoffRow(row = {}) {
	return submitReadyHumanPackageHandoffForStatus(row, row.status) || submitReadyHumanPackageHandoffForStatus(row, row.status_substatus);
}

function conversionRepairOverridesDeferredStatus(row = {}, rawStatus = row.status) {
	const raw = normalizedStatusToken(rawStatus);
	const status = canonicalPackageStatus(rawStatus);
	return raw !== "blocked" && (status === "hold" || status === "submit-ready" || status === "gated-review") && packageConversionRepairRow(row);
}

function packageQueuePath(row = {}) {
	return String(row.package_dir || row.target || row.lead_key || "").trim();
}

function packagePathInQuarantine(raw = "") {
	const normalized = String(raw || "").trim().replaceAll("\\", "/").replace(/\/+$/, "");
	if (!normalized) return false;
	const relative = path.isAbsolute(normalized) ? path.relative(DEFAULT_ROOT, normalized).replaceAll("\\", "/") : normalized;
	const parts = relative.split("/").filter(Boolean);
	for (let i = 0; i < parts.length - 1; i++) {
		if (parts[i] === "submissions" && parts[i + 1] === "quarantine") return true;
	}
	return false;
}

function packageRowHasSubmissionPath(row = {}) {
	const normalized = packageQueuePath(row).replaceAll("\\", "/").replace(/\/+$/, "");
	if (!normalized) return false;
	const relative = path.isAbsolute(normalized) ? path.relative(DEFAULT_ROOT, normalized).replaceAll("\\", "/") : normalized.replace(/^\.\//, "");
	return relative === "submissions" || relative.startsWith("submissions/");
}

export function activePackageBlocker(row = {}) {
	const quarantined = packagePathInQuarantine(packageQueuePath(row));
	const operatorGatedReview = canonicalPackageStatus(row.status) === "gated-review" && String(row.owner || "").trim().toLowerCase() === "operator";
	return PACKAGE_BLOCKER_KINDS.has(String(row.kind || "")) && !quarantined && !operatorGatedReview && !submitReadyHumanPackageHandoffRow(row) && !packageRowHasQuietStatus(row);
}

export function activeSubmissionPackageBlocker(row = {}) {
	const kind = String(row.kind || "").trim().toLowerCase();
	if (!PACKAGE_READY_BLOCKING_KINDS.has(kind) || !packageRowHasSubmissionPath(row)) return false;
	if (packagePathInQuarantine(packageQueuePath(row))) return false;
	const operatorGatedReview = canonicalPackageStatus(row.status) === "gated-review" && String(row.owner || "").trim().toLowerCase() === "operator";
	return !operatorGatedReview && !submitReadyHumanPackageHandoffRow(row) && !packageRowHasQuietStatus(row);
}

export function topHuntQueueRows(rows = []) {
	return (Array.isArray(rows) ? rows : []).filter((row) => {
		const kind = String(row?.kind || "");
		if (kind === QUEUE_KIND.CAPABILITY_OPPORTUNITY || kind === QUEUE_KIND.PACKAGE_BLOCKER || QUEUE_STARVATION_ADMIN_KINDS.has(kind)) return false;
		const status = normalizedStatusToken(row?.status);
		const substatus = normalizedStatusToken(row?.status_substatus);
		const canonicalStatus = canonicalPackageStatus(status);
		if (TERMINAL_PACKAGE_STATUSES.has(canonicalStatus) || submitReadyHumanPackageHandoffRow(row)) return false;
		if (LIFECYCLE_QUIET_PACKAGE_STATUSES.has(canonicalStatus)) return false;
		if (TOP_HUNT_QUEUE_PRODUCER_DEBT_STATUSES.has(status) || TOP_HUNT_QUEUE_PRODUCER_DEBT_STATUSES.has(canonicalStatus)) return false;
		if ((TOP_HUNT_QUEUE_LIFECYCLE_DEFERRED_STATUSES.has(status) || TOP_HUNT_QUEUE_LIFECYCLE_DEFERRED_STATUSES.has(canonicalStatus)) && row?.hold_expired !== true && !conversionRepairOverridesDeferredStatus(row, row.status)) return false;
		if (queueRowDeferredSubstatus(row)) return false;
		if (kind === QUEUE_KIND.VARIANT_NEEDS_DIFF && (status === "missing-version-cache" || substatus === "missing-version-cache")) return false;
		if (PACKAGE_BLOCKER_KINDS.has(kind)) return activePackageBlocker(row);
		return true;
	});
}

export function rankedTopHuntQueueRows(rows = []) {
	const ranked = (Array.isArray(rows) ? rows : []).map((row, index) => ({
		...row,
		raw_queue_rank: rawQueueRank(row, index),
	}));
	return actionabilityOrderedYieldRows(topHuntQueueRows(ranked));
}

const LOCAL_DISABLED_RUNTIME_BLOCKER_CLASSES = new Set([
	"external-admission",
	"verification-lab",
]);
const YIELD_QUEUE_DISPLAY_LIMIT = 80;
const TOP_HUNT_QUEUE_DISPLAY_LIMIT = 32;

function queueRowBlockerClass(row = {}) {
	const target = String(row.target || row.lead_key || "").trim();
	const targetMatch = target.match(/^blocker-unlock:([^:]+)/);
	return String(row.blocker_class || targetMatch?.[1] || "").trim().toLowerCase();
}

function localDisabledRuntimeBlockerRow(row = {}) {
	if (!queueRowIsBlockerUnlock(row)) return false;
	return LOCAL_DISABLED_RUNTIME_BLOCKER_CLASSES.has(queueRowBlockerClass(row));
}

export function displayYieldQueueRows(metricsOrRows = {}, opts = {}) {
	const rows = Array.isArray(metricsOrRows)
		? metricsOrRows
		: (Array.isArray(metricsOrRows?.yield_queue)
			? metricsOrRows.yield_queue
			: (Array.isArray(metricsOrRows?.yield_queue_display) ? metricsOrRows.yield_queue_display : []));
	const localDisabled = opts.localDisabled ?? (Array.isArray(metricsOrRows) ? false : Boolean(metricsOrRows?.local_disabled || metricsOrRows?.runtime?.local_disabled));
	const root = opts.root || (Array.isArray(metricsOrRows) ? "" : (metricsOrRows?.runtime_root || metricsOrRows?.root || ""));
	let out = localDisabled ? rows.filter((row) => !localDisabledRuntimeBlockerRow(row)) : rows.slice();
	if (!opts.includeLocalHolds && root) out = out.filter((row) => !locallyHeldTactic(row, root));
	return out;
}

function compactContract(contract = {}) {
	if (!contract || typeof contract !== "object") return null;
	return sparseDisplayObject({
		kind: contract.kind || "",
		target: clip(contract.target || "", 180),
		required_artifact: clip(contract.required_artifact || "", 260),
		reject_if: clip(contract.reject_if || "", 260),
		oracle: clip(contract.oracle || "", 220),
		metric: clip(contract.metric || "", 220),
	});
}

function compactConversionContract(contract = {}) {
	if (!contract || typeof contract !== "object") return null;
	return sparseDisplayObject({
		changed_leaf: clip(contract.changed_leaf || "", 180),
		pattern_kind: clip(contract.pattern_kind || "", 120),
		trusted_field: clip(contract.trusted_field || "", 240),
		consumer: clip(contract.consumer || "", 180),
		input_shape: clip(contract.input_shape || "", 220),
		observer: clip(contract.observer || "", 220),
		reject_if: clip(contract.reject_if || "", 240),
	});
}

function sparseDisplayObject(row = {}) {
	const out = {};
	for (const [key, value] of Object.entries(row)) {
		if (value === undefined || value === null || value === "" || value === false) continue;
		if (Array.isArray(value) && !value.length) continue;
		if (typeof value === "object" && !Array.isArray(value) && !Object.keys(value).length) continue;
		out[key] = value;
	}
	return Object.keys(out).length ? out : null;
}

function compactQueueDisplayRow(row = {}) {
	const next = clip(row.next || row.next_command || "", 320);
	const rawNextCommand = String(row.next_command || row.next || "").trim();
	const nextCommand = rawNextCommand.length <= 320 ? rawNextCommand : "";
	return sparseDisplayObject({
		kind: row.kind || "",
		priority: row.priority ?? "",
		lead_key: row.lead_key || row.lead || row.target || "",
		lease_key: row.lease_key || "",
		target: row.target || row.lead_key || row.lead || "",
		cue_id: row.cue_id || "",
		vicinity: row.vicinity || "",
		status: row.status || "",
		status_substatus: row.status_substatus || "",
		status_note: clip(row.status_note || "", 220),
		stop_rule: clip(row.stop_rule || "", 220),
		loop_kind: row.loop_kind || "",
		loop_trigger: row.loop_trigger || "",
		progress_marker: clip(row.progress_marker || "", 220),
		resource_delta: Boolean(row.resource_delta),
		skill: row.skill || "",
		reward_ceiling_usd: row.reward_ceiling_usd ?? "",
		expected_value: row.expected_value ?? row.ev ?? row.score ?? "",
		chain_probability: row.chain_probability ?? "",
		confirmation_debt: row.confirmation_debt ?? "",
		actionability_score: row.actionability_score ?? "",
		raw_queue_rank: row.raw_queue_rank ?? "",
		next,
		next_command: nextCommand && nextCommand !== next ? nextCommand : "",
		// Carry the fragment marker through the display projection: this row withholds the
		// executable command whenever the upstream row was clipped or the command exceeds the
		// display budget, so `next` alone must never be promoted back into a command.
		next_truncated: Boolean(row.next_truncated) || rawNextCommand.length > 320,
		next_action: clip(row.next_action || "", 220),
		why: clip(row.why || "", 260),
		required_artifact: clip(row.required_artifact || "", 320),
		reject_if: clip(row.reject_if || "", 320),
		hardware_gated: Boolean(row.hardware_gated),
		blocker_class: row.blocker_class || "",
		failure_class: row.failure_class || "",
		failure_subtype: row.failure_subtype || "",
		missing_artifact: clip(row.missing_artifact || "", 220),
		owner: row.owner || "",
		blocker_count: Array.isArray(row.blockers) && row.blockers.length ? row.blockers.length : undefined,
		related_lead_keys: Array.isArray(row.related_lead_keys) ? row.related_lead_keys.slice(0, 8) : [],
		oracle_contract: compactContract(row.oracle_contract),
		conversion_contract: compactConversionContract(row.conversion_contract),
	});
}

export function queueDisplayMetrics(metrics = {}) {
	const rawQueue = Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [];
	const localHoldSourceQueue = displayYieldQueueRows(metrics, { includeLocalHolds: true });
	const fullDisplayQueue = displayYieldQueueRows(metrics);
	const displayQueue = fullDisplayQueue.slice(0, YIELD_QUEUE_DISPLAY_LIMIT).map(compactQueueDisplayRow);
	return {
		yield_queue_display: displayQueue,
		yield_queue_display_total: fullDisplayQueue.length,
		yield_queue_display_omitted: Math.max(0, fullDisplayQueue.length - displayQueue.length),
		local_disabled_runtime_rows_hidden: Math.max(0, rawQueue.length - localHoldSourceQueue.length),
		local_hold_rows_hidden: Math.max(0, localHoldSourceQueue.length - fullDisplayQueue.length),
		top_hunt_queue: rankedTopHuntQueueRows(fullDisplayQueue).slice(0, TOP_HUNT_QUEUE_DISPLAY_LIMIT).map(compactQueueDisplayRow),
	};
}

export function logStallLine(line) {
  return LOG_STALL_RE.test(String(line || ""));
}

function sh(root, cmd, args = [], opts = {}) {
  try {
    return execFileSync(cmd, args, {
      cwd: root,
      encoding: "utf8",
      timeout: opts.timeout || 15000,
      maxBuffer: opts.maxBuffer || 8 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, ...(opts.env || {}) },
    }).trim();
  } catch (e) {
    if (typeof opts.onError === "function") opts.onError(e);
    return (e.stdout || e.stderr || e.message || "").toString().trim();
  }
}

function mem(root, memBin, args, opts = {}) {
  return sh(root, memBin, args, { ...opts, timeout: opts.timeout || 20000 });
}

export function variantMatrixLimit(summary = {}) {
  const rows = Number(summary.rows);
  if (!Number.isFinite(rows) || rows <= 0) return 1000;
  return Math.min(100000, Math.max(1000, Math.ceil(rows)));
}

function labResources(root, memBin) {
  const configured = process.env.APPLEWORM_LAB_RESOURCES_CONFIG || "";
  const rel = configured || "config/lab-resources.yaml";
  const args = fs.existsSync(path.isAbsolute(rel) ? rel : path.join(root, rel))
    ? ["lab-resources", "-config", rel, "-json"]
    : ["lab-resources", "-json"];
  return parseJson(mem(root, memBin, args, { timeout: 10000 }), {});
}

function tartNamesFromList(out = "") {
  const parsed = parseJson(out, null);
  const names = new Set();
  if (Array.isArray(parsed)) {
    for (const row of parsed) {
      const name = String(row?.Name || row?.name || "").trim();
      if (name) names.add(name);
    }
    return names;
  }
  for (const line of lines(out)) {
    for (const tok of line.split(/\s+/)) {
      if (tok && !/^(name|source|state|size|disk|running|accessed|local|-|\d+)$/i.test(tok)) names.add(tok);
    }
  }
  return names;
}

function hostMacOS(root) {
return {
version: sh(root, "sw_vers", ["-productVersion"], { timeout: 5000 }),
build: sh(root, "sw_vers", ["-buildVersion"], { timeout: 5000 }),
};
}

function tartBaseRefreshBlocker(root, host) {
const blocker = parseJson(read(root, "work/tart-base-refresh.blocker.json"), {});
if (!blocker || !blocker.class) return {};
if (host?.version && blocker.host_version && blocker.host_version !== host.version) return {};
if (host?.build && blocker.host_build && blocker.host_build !== host.build) return {};
return blocker;
}

export function exactSipOnRuntimeRecoveryUnix(root, baseName = "", build = "") {
  const expectedLead = `verify-vm:${String(baseName || "").trim()}`.toLowerCase();
  const expectedBuild = String(build || "").trim().toLowerCase();
  if (!expectedLead || expectedLead === "verify-vm:") return 0;
  let latest = 0;
  for (const row of jsonl(root, "data/learning/feedback.jsonl", 4000)) {
    if (row?.kind !== "observation") continue;
    if (feedbackLeadKey(row).toLowerCase() !== expectedLead) continue;
    if (String(row.outcome || "").toLowerCase() !== "completed_no_crash") continue;
    if (String(row.failure_class || "").toLowerCase() !== "none") continue;
    const text = rowText(row).toLowerCase();
    if (!/\b(?:sip enabled|csrutil=enabled|system integrity protection status:\s*enabled)\b/i.test(text)) continue;
    if (expectedBuild && !text.includes(expectedBuild) && !expectedLead.includes(expectedBuild)) continue;
    latest = Math.max(latest, rowUnix(row));
  }
  return latest;
}

export function tartLabHealth(root, memBin) {
  const lab = labResources(root, memBin);
  const host = hostMacOS(root);
  const listJSON = sh(root, "tart", ["list", "--format", "json"], { timeout: 7000 });
  const listText = listJSON || sh(root, "tart", ["list"], { timeout: 7000 });
  const names = tartNamesFromList(listText);
  const protectedBases = new Set((lab?.tart?.protected_bases || []).map((s) => String(s || "").trim()).filter(Boolean));
  const metaByName = new Map((lab?.tart?.bases || []).map((b) => [String(b?.name || "").trim(), b]).filter(([name]) => name));
  const expected = [
    { role: "sip-off", name: String(lab?.tart?.sip_off_base || "").trim(), wantSip: "off" },
    { role: "sip-on", name: String(lab?.tart?.sip_on_base || "").trim(), wantSip: "on" },
  ].filter((b) => b.name);
  const bases = expected.map((base) => {
    const meta = metaByName.get(base.name) || {};
    const reasons = [];
    if (!names.has(base.name)) reasons.push("missing-from-tart-list");
    if (!protectedBases.has(base.name)) reasons.push("not-protected");
    const sip = String(meta.sip || "").trim().toLowerCase();
    if (sip && sip !== base.wantSip) reasons.push(`sip=${sip}-want-${base.wantSip}`);
    const version = String(meta.macos_version || "").trim();
    const build = String(meta.build || "").trim();
    if (host.version && version && version !== host.version) reasons.push(`version=${version}-host-${host.version}`);
    if (host.build && build && build !== host.build) reasons.push(`build=${build}-host-${host.build}`);
    return {
      ...base,
      meta_role: String(meta.role || "").trim().toLowerCase(),
      present: names.has(base.name),
      protected: protectedBases.has(base.name),
      version,
      build,
      sip,
      suggested_name: host.version && host.build ? `macos-${host.version}-${host.build.toLowerCase()}-${base.role.replace(/^sip-/, "sip")}` : "",
      reasons,
    };
  });
  const exactIpswCandidates = host.version && host.build ? candidateIpswPaths(host.version, host.build) : [];
const exactIpsw = exactIpswCandidates.find((p) => fs.existsSync(p)) || "";
const refreshNeeded = bases.some((b) => b.reasons.length > 0);
// Unselected/stale APPLEWORM-managed SIP bases: a managed-convention guest in the tart list that is
// NOT one of the two selected host-exact bases, NOT protected, and NOT itself host-exact. These
// are exactly what doctor flags as "unselected/stale APPLEWORM-managed macOS SIP base" and what
// scripts/tart-base-refresh.sh's delete_stale_managed_bases prunes. They are NOT in `bases` (only
// the two expected roles are), so refresh_needed stays false and nothing schedules the one
// remediation that prunes them. Surfacing them lets adaptive-control route the drift to an
// actuator instead of leaving doctor RED in unactuated limbo. Regex mirrors the shell pruner.
const managedSipBaseName = /^(?:macos-.*-sip(?:on|off)(?:\.candidate\..*)?|appleworm-refresh-macos-.*-sip(?:on|off)\..*)$/;
const selectedBaseNames = new Set(expected.map((b) => b.name).filter(Boolean));
const hostExactBaseNames = new Set(
  host.version && host.build
    ? [`macos-${host.version}-${String(host.build).toLowerCase()}-sipon`, `macos-${host.version}-${String(host.build).toLowerCase()}-sipoff`]
    : [],
);
const staleManagedBases = [...names]
  .filter((name) => managedSipBaseName.test(name)
    && !selectedBaseNames.has(name)
    && !protectedBases.has(name)
    && !hostExactBaseNames.has(name))
  .sort();
const refreshBlocker = tartBaseRefreshBlocker(root, host);
const exactSipOnBase = bases.find((b) => (
  b.role === "sip-on" &&
  b.present &&
  b.protected &&
  b.sip === "on" &&
  (!host.version || b.version === host.version) &&
  (!host.build || b.build === host.build) &&
  b.reasons.length === 0
));
const labConfigMtime = fileMtimeUnix(root, "config/lab-resources.yaml");
const runtimeRecoveryUnix = exactSipOnBase
  ? exactSipOnRuntimeRecoveryUnix(root, exactSipOnBase.name, exactSipOnBase.build)
  : 0;
return {
    host,
    configured_bases: bases,
    config_mtime_unix: labConfigMtime,
    refresh_needed: refreshNeeded,
    stale_managed_bases: staleManagedBases,
    drift_count: bases.filter((b) => b.reasons.some((r) => /^version=|^build=/.test(r))).length,
    missing_count: bases.filter((b) => !b.present).length,
exact_ipsw_present: Boolean(exactIpsw),
exact_ipsw_path: exactIpsw,
exact_ipsw_candidates: exactIpswCandidates,
exact_sip_on_base: exactSipOnBase?.name || "",
exact_sip_on_recovery_unix: exactSipOnBase ? Math.max(labConfigMtime, runtimeRecoveryUnix) : 0,
refresh_blocked: Boolean(refreshBlocker.class),
refresh_blocker: refreshBlocker,
next_action: refreshNeeded
? (refreshBlocker.next_action || "stage exact host IPSW if absent; create refreshed SIP-on/SIP-off protected Tart bases; update config/lab-resources.yaml; run appleworm-mem verify-vm once per SIP mode")
: "none",
};
}

function read(root, rel) {
  try {
    return fs.readFileSync(path.join(root, rel), "utf8");
  } catch {
    return "";
  }
}

function fileMtimeUnix(root, rel) {
  try {
    return Math.floor(fs.statSync(path.join(root, rel)).mtimeMs / 1000);
  } catch {
    return 0;
  }
}

function lines(s) {
  return String(s || "").split("\n").map((l) => l.trim()).filter(Boolean);
}

function logSessionStartPatterns(rel) {
  const normalized = String(rel || "").replace(/\\/g, "/");
  if (normalized === "hunt.log" || normalized === "logs/hunt.log") return [HUNTER_SESSION_START_RE];
  if (normalized === "logs/overseer.out" || normalized === "logs/overseer.err") return [OVERSEER_SESSION_START_RE];
  return [];
}

function rowsAfterLastSessionStart(rows, patterns) {
  if (!patterns.length) return rows;
  for (let i = rows.length - 1; i >= 0; i--) {
    if (patterns.some((re) => re.test(rows[i]))) return rows.slice(i + 1);
  }
  return rows;
}

function rowsWithoutSuccessfulToolTranscriptContinuations(rows) {
  const kept = [];
  let inSuccessfulTranscript = false;
  for (const row of rows) {
    if (/^\[stderr\]\s+succeeded in \d+(?:\.\d+)?(?:ms|s):?$/i.test(row)) {
      inSuccessfulTranscript = true;
      kept.push(row);
      continue;
    }
    if (inSuccessfulTranscript) {
      // hunt-orchestrator prefixes every chunk from the tool's stderr stream, not
      // just the status header. Keep consuming those prefixed payload chunks
      // until a real runner/control-plane record or a new failed tool header.
      if (/^\[stderr\]\s+failed in \d+(?:\.\d+)?(?:ms|s):?$/i.test(row)) {
        inSuccessfulTranscript = false;
      } else if (/^\[stderr\]\s/i.test(row)) {
        continue;
      } else if (/^\[(?:codex|claude|cycle|hunter|overseer|prompt|provider|resource|runner|yield-plan)\]/i.test(row) || /^\[[A-Za-z][A-Za-z0-9_-]*\]\s+cycle\s+\d+\b/i.test(row)) {
        inSuccessfulTranscript = false;
      } else {
        continue;
      }
    }
    kept.push(row);
  }
  return kept;
}

export function recentLogFileLines(root, rel, limit, nowSec = now()) {
  const p = path.join(root, rel);
  try {
    const st = fs.statSync(p);
    if (nowSec - Math.floor(st.mtimeMs / 1000) > LOG_TELEMETRY_WINDOW_SEC) return [];
  } catch {
    return [];
  }
  // Bounded tail read: grow the window only until the last session-start marker is inside it.
  const patterns = logSessionStartPatterns(rel);
  const tail = readLogTailLines(p, {
    until: patterns.length ? (ls) => ls.some((l) => patterns.some((re) => re.test(l))) : undefined,
  });
  const recentSessionRows = rowsWithoutSuccessfulToolTranscriptContinuations(
    rowsAfterLastSessionStart(tail, patterns),
  );
  return recentSessionRows.slice(-limit);
}

function finiteNumber(v, fallback = 0) {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function parseVmPages(text, label) {
  const re = new RegExp(`${label}:\\s+(\\d+)\\.?`, "i");
  return finiteNumber((String(text || "").match(re) || [])[1]);
}

export function parseOpenDeletedLsof(out) {
  const files = new Map();
  for (const line of lines(out).slice(1)) {
    const parts = line.split(/\s+/);
    const size = finiteNumber(parts[6]);
    const nlink = finiteNumber(parts[7], 1);
    const device = parts[5] || "";
    const node = parts[8] || "";
    if (!size || nlink !== 0 || !device || !node) continue;
    const key = `${device}:${node}`;
    const holderKey = `${parts[1] || ""}`;
    const file = files.get(key) || {
      size,
      name: parts.slice(9).join(" "),
      holders: new Map(),
    };
    file.holders.set(holderKey, {
      command: parts[0] || "",
      pid: parts[1] || "",
    });
    files.set(key, file);
  }
  const rows = [...files.values()].map((file) => {
    const holders = [...file.holders.values()];
    return {
      command: holders[0]?.command || "",
      pid: holders[0]?.pid || "",
      size_gb: +(file.size / 1e9).toFixed(2),
      name: file.name,
      holder_count: holders.length,
      holders,
    };
  });
  rows.sort((a, b) => b.size_gb - a.size_gb);
  const totalGB = rows.reduce((sum, r) => sum + r.size_gb, 0);
  const byExclusiveOwner = new Map();
  for (const row of rows) {
    if (row.holder_count !== 1) continue;
    const owner = row.holders[0];
    const current = byExclusiveOwner.get(owner.pid) || { ...owner, size_gb: 0, file_count: 0 };
    current.size_gb += row.size_gb;
    current.file_count += 1;
    byExclusiveOwner.set(owner.pid, current);
  }
  const reapableTop = [...byExclusiveOwner.values()]
    .map((row) => ({ ...row, size_gb: +row.size_gb.toFixed(2) }))
    .sort((a, b) => b.size_gb - a.size_gb);
  return {
    total_gb: +totalGB.toFixed(2),
    count: rows.length,
    top: rows.slice(0, 5),
    reapable_total_gb: +reapableTop.reduce((sum, row) => sum + row.size_gb, 0).toFixed(2),
    reapable_max_gb: reapableTop[0]?.size_gb || 0,
    reapable_top: reapableTop.slice(0, 5),
  };
}

function openDeletedPressure(root, diskFreeGB) {
  const forced = process.env.APPLEWORM_PIPELINE_LSOF_OPEN_DELETED === "1";
  if (!forced && Number(diskFreeGB || 999) >= 100) return { checked: false, reason: "disk-ok" };
  const out = sh(root, "lsof", ["-nP", "+L1"], { timeout: 15000 });
  return { checked: true, ...parseOpenDeletedLsof(out) };
}

export function runtimeResourcePosture(root, hunter = {}, mlxDetail = "") {
  const ncpu = finiteNumber(sh(root, "sysctl", ["-n", "hw.ncpu"], { timeout: 5000 }), 8);
  const loadRaw = sh(root, "sysctl", ["-n", "vm.loadavg"], { timeout: 5000 });
  const load1 = finiteNumber((loadRaw.replace(/[{}]/g, "").trim().split(/\s+/) || [])[0]);
  const pageSize = finiteNumber(sh(root, "sysctl", ["-n", "hw.pagesize"], { timeout: 5000 }), 16384);
  const vm = sh(root, "vm_stat", [], { timeout: 5000 });
  const freePages = parseVmPages(vm, "Pages free") + parseVmPages(vm, "Pages inactive") + parseVmPages(vm, "Pages speculative");
  const freeGB = (freePages * pageSize) / 1e9;
  const df = sh(root, "df", ["-Pk", root], { timeout: 5000 }).split("\n").filter(Boolean).at(-1) || "";
  const diskFreeGB = finiteNumber(df.trim().split(/\s+/)[3]) / (1024 * 1024);
  const processText = sh(root, "ps", ["-axo", "command="], { timeout: 7000 }).split("\n").slice(0, 1200).join("\n");
  const tartListJSON = sh(root, "tart", ["list", "--format", "json"], { timeout: 7000 });
  const tartListText = tartListJSON || sh(root, "tart", ["list"], { timeout: 7000 });
  const tartRunningVMs = parseTartRunningVMs(tartListText);
  const providers = String(hunter.providers || "");
  const providersDown = /claude:capped/i.test(providers) && /codex:(?:auth-dead|capped)/i.test(providers);
  const posture = resourcePosture(
    { ncpu, load1, freeGB, diskFreeGB },
    {
      processText,
      maxWorkers: finiteNumber(process.env.APPLEWORM_MAX_WORKERS || process.env.MAX_WORKERS, dynamicMaxWorkers(3, 8)),
      providersDown,
      mlxEnabled: process.env.APPLEWORM_LOCAL_LLM === "1" || /mlx:advisory/i.test(providers),
      mlxActive: mlxStatusIsUp(mlxDetail),
      tartRunningVMs,
      tartMaxRunning: tartMaxConcurrent(),
    },
  );
  return {
    ...posture,
    open_deleted: openDeletedPressure(root, diskFreeGB),
    sample: {
      ncpu,
      load1: +load1.toFixed(2),
      freeGB: +freeGB.toFixed(1),
      diskFreeGB: +diskFreeGB.toFixed(1),
    },
  };
}
const VARIANT_REFRESH_TAIL_MATCHES = 200;
function variantRefreshLines(root) {
  // Bounded tail reads: variant-refresh.log reaches 100s of MB; consumers only use the newest matches.
  const keep = (l) => /DONE:|STALLED|IDLE|ERROR|Killed|ABORT|DEFER/i.test(l);
  const tailMatches = (rel) => readLogTailLines(path.join(root, rel), {
    until: (ls) => ls.filter(keep).length >= VARIANT_REFRESH_TAIL_MATCHES,
  }).filter(keep);
  return [...tailMatches("logs/variant-refresh.log"), ...tailMatches("logs/variant-refresh.launchd.out")];
}

function mlxStatusDetail(root) {
  return sh(root, "bash", ["scripts/mlx-server.sh", "status-detail"], { timeout: 20000 }) || "unknown";
}

function mlxStatusIsUp(detail) {
  const s = String(detail || "").trim();
  return /^up\b/i.test(s) || /\bstatus=up\b/i.test(s);
}

function isVariantRefreshMLXRestartFailure(line) {
  return /MLX restart.*failed after variant-refresh/i.test(String(line || ""));
}

export function summarizeVariantRefreshLine(line, mlxDetail = "") {
  const raw = String(line || "").trim();
  if (!raw) return "";
  if (isVariantRefreshMLXRestartFailure(raw) && mlxStatusIsUp(mlxDetail)) {
    return `MLX recovered after variant-refresh; ${clip(String(mlxDetail || "up").replaceAll("mlx-community/", ""), 180)}`;
  }
  return raw;
}

function ipswSearchRoots(platform = "macos") {
  const home = process.env.HOME && fs.existsSync(process.env.HOME) ? process.env.HOME : os.userInfo().homedir;
  const roots = [];
  const add = (root) => {
    if (root) roots.push(root);
  };
  if (platform === "ios") {
    add(process.env.APPLEWORM_IOS_IPSW_ROOT);
    add(path.join(home, "ipsw-ios"));
    return [...new Set(roots.filter(Boolean))];
  }
  if (platform === "ipados") {
    add(process.env.APPLEWORM_IPADOS_IPSW_ROOT);
    add(path.join(home, "ipsw-ipados"));
    return [...new Set(roots.filter(Boolean))];
  }
  add(process.env.APPLEWORM_MACOS_IPSW_ROOT);
  add(path.join(home, "ipsw-macos"));
  try {
    for (const ent of fs.readdirSync(home, { withFileTypes: true })) {
      if (ent.isDirectory() && /^ipsw-macos/i.test(ent.name)) roots.push(path.join(home, ent.name));
    }
  } catch {}
  return [...new Set(roots.filter(Boolean))];
}

function candidateIpswPaths(version, build, glob = `UniversalMac_${version}_${build}_Restore.ipsw`, platform = "macos") {
  const out = [];
  for (const searchRoot of ipswSearchRoots(platform)) {
    out.push(path.join(searchRoot, glob));
    out.push(path.join(searchRoot, version, glob));
    out.push(path.join(searchRoot, build, glob));
  }
  // iOS/iPadOS globs like *_version_build_Restore.ipsw need actual directory expansion;
  // fs.existsSync does not expand wildcards, so without this the metrics never mark inputs usable.
  if (glob.includes("*")) {
    const re = new RegExp("^" + glob.replace(/\./g, "\\.").replace(/\*/g, ".*") + "$");
    for (const searchRoot of ipswSearchRoots(platform)) {
      for (const sub of ["", version, build]) {
        const dir = sub ? path.join(searchRoot, sub) : searchRoot;
        try {
          for (const f of fs.readdirSync(dir)) {
            if (re.test(f)) out.push(path.join(dir, f));
          }
        } catch {}
      }
    }
  }
  return [...new Set(out)];
}

function resolveIpswGlob(version, build, platform) {
  if (platform === "ios") {
    return `iPhone*_${version}_${build}_Restore.ipsw`;
  }
  if (platform === "ipados") {
    return `iPad*_${version}_${build}_Restore.ipsw`;
  }
  return `UniversalMac_${version}_${build}_Restore.ipsw`;
}

function dyldCacheProvenanceMatches(cache, build) {
  if (!cache || !build) return false;
  try {
    const provenance = JSON.parse(fs.readFileSync(`${cache}.appleworm-provenance.json`, "utf8"));
    const actualSha256 = crypto.createHash("sha256").update(fs.readFileSync(cache)).digest("hex");
    return String(provenance.build || "").trim().toLowerCase() === String(build).trim().toLowerCase()
      && String(provenance.cache_sha256 || "").trim().toLowerCase() === actualSha256;
  } catch {
    return false;
  }
}

function findExtractedDyldCache(root, build, platform = "macos") {
  if (!build) return null;
  const workDir = platform === "macos" ? "variant-diff" : `variant-diff-${platform}`;
  for (const side of ["new", "old"]) {
    const sideDir = path.join(root, "work", workDir, side);
    if (!fs.existsSync(sideDir)) continue;
    try {
      for (const entry of fs.readdirSync(sideDir)) {
        if (!entry.startsWith(build)) continue;
        const candidate = path.join(sideDir, entry, "dyld_shared_cache_arm64e");
        if (dyldCacheLooksComplete(candidate) && dyldCacheProvenanceMatches(candidate, build)) {
          return candidate;
        }
      }
    } catch {}
  }
  return null;
}

function dyldCacheLooksComplete(cache) {
  if (!fs.existsSync(cache) || fs.statSync(cache).size <= 0) return false;
  const dir = path.dirname(cache);
  const base = path.basename(cache);
  try {
    const subcaches = fs.readdirSync(dir).filter((name) =>
      name.startsWith(`${base}.`)
      && name !== `${base}.a2s`
      && name !== `${base}.appleworm-provenance.json`
    );
    if (subcaches.length === 0) return true;
    return subcaches.some((name) => name.startsWith(`${base}.01`));
  } catch {
    return false;
  }
}

function variantInput(root, target, liveBuild, platform = "macos") {
  const build = target.build || "";
  const version = target.version || "";
  if (platform === "macos") {
    const hostCache = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e";
    if (build && build === liveBuild && fs.existsSync(hostCache)) {
      return { usable: true, source: "live-cache", path: hostCache };
    }
  }
  const extracted = findExtractedDyldCache(root, build, platform);
  if (extracted) {
    return { usable: true, source: "extracted-cache", path: extracted };
  }
  const glob = resolveIpswGlob(version, build, platform);
  for (const candidate of candidateIpswPaths(version, build, glob, platform)) {
    if (fs.existsSync(candidate)) {
      return { usable: true, source: "ipsw", path: candidate };
    }
  }
  return { usable: false, source: "missing", path: "" };
}

function variantPairCached(root, oldBuild, newBuild, platform = "macos") {
  if (!oldBuild || !newBuild) return false;
  const workDir = platform === "macos" ? "variant-diff" : `variant-diff-${platform}`;
  const leadDir = path.join(root, "work", workDir, "leads");
  const needle = `${oldBuild}__${newBuild}`;
  try {
    if (fs.readdirSync(leadDir).some((f) => f.endsWith(".json") && f.includes(needle))) return true;
  } catch {
  }
  return variantPairCoverageMarked(root, oldBuild, newBuild, platform);
}

function variantPairCoverageMarked(root, oldBuild, newBuild, platform = "macos") {
  const workDir = platform === "macos" ? "variant-diff" : `variant-diff-${platform}`;
  const markerName = `${oldBuild}__${newBuild}.json`;
  const markerPaths = [
    path.join(root, "data", "learning", "variant-pair-coverage", platform, markerName),
    path.join(root, "work", workDir, "coverage", markerName),
  ];
  return markerPaths.some((markerPath) => {
    let marker = null;
    try {
      marker = JSON.parse(fs.readFileSync(markerPath, "utf8"));
    } catch {
      return false;
    }
    if (!marker || typeof marker !== "object") return false;
    return (
      String(marker.platform || "").trim().toLowerCase() === String(platform || "").trim().toLowerCase()
      && String(marker.old_build || "").trim() === String(oldBuild || "").trim()
      && String(marker.new_build || "").trim() === String(newBuild || "").trim()
    );
  });
}

function treeFind(rootDir, pred) {
  const stack = [rootDir];
  while (stack.length) {
    const cur = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        stack.push(full);
      } else if ((ent.isFile() || ent.isSymbolicLink()) && pred(ent.name, full)) {
        return full;
      }
    }
  }
  return "";
}

function treeFindAll(rootDir, pred) {
  const out = [];
  const stack = [rootDir];
  while (stack.length) {
    const cur = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        stack.push(full);
      } else if ((ent.isFile() || ent.isSymbolicLink()) && pred(ent.name, full)) {
        out.push(full);
      }
    }
  }
  return out;
}

function treeHas(rootDir, pred) {
  return Boolean(treeFind(rootDir, pred));
}

function isKernelInputName(name) {
  return /^kernelcache\.release/.test(name) || name.endsWith(".kc") || name === "kernel.live";
}

function kernelVariantDir(platform) {
  return platform === "macos" ? "variant-kernel" : `variant-kernel-${platform}`;
}

function kernelInputPlatformMismatchReason(full, platform = "macos") {
  const normalized = full.split(path.sep).join("/");
  if (platform === "ios" && /__iPad/.test(normalized)) {
    return "platform-mismatch iPad IPSW artifact under ios kernel root";
  }
  if (platform === "ipados" && /__iPhone/.test(normalized)) {
    return "platform-mismatch iPhone IPSW artifact under ipados kernel root";
  }
  if (platform === "macos" && /__(?:iPhone|iPad)/.test(normalized)) {
    return "platform-mismatch mobile IPSW artifact under macos kernel root";
  }
  return "";
}

// A staged kernelcache pair is only COVERED once a differ artifact exists for it.
// `kernel_ready` means both caches are on disk; it says nothing about analysis, which
// is how ten staged macOS builds sat behind an all-green completeness guard with zero
// kernel diffs ever computed. Require the producer's header so a truncated or
// hand-dropped placeholder cannot re-open that gap.
// The producer header proves an artifact exists; the analysis trailers prove the artifact
// contains analysis. A stripped kernelcache (every shipped iOS/iPadOS release cache) yields
// `nm` output with zero symbol rows, so the symbol-keyed differ compares empty sets and
// emits `old=0 new=0 common text funcs` -- byte-identical in shape to a fully analyzed pair
// where nothing changed. Measured on ios 23F84__23G71 and three sibling pairs, that made the
// guard report `kernel_diffed_pairs 4/4 ok` over zero analyzed functions.
//
// There are TWO analysis routes, and only one of them needs symbols. A kernelcache is an
// LC_FILESET_ENTRY container: one embedded Mach-O per kext, so per-kext __TEXT_EXEC.__text
// size deltas are readable from the load commands with no symbol table at all. On that same
// ios 23F84__23G71 pair the fileset route attributes 26 of 302 entries as changed
// (AppleAVE2 +18240, com.apple.kernel +10200, apfs +2836, ...). Treating "stripped" as
// terminal was therefore a methodology gap, not an input property; coverage keys off either
// trailer, and only a pair where BOTH routes came back empty is unanalyzable.
function kernelPairArtifactState(root, oldBuild, newBuild, platform = "macos") {
  const state = {
    present: false,
    symbolized: false,
    symbolization_known: false,
    fileset_analyzed: false,
    fileset_known: false,
    xnu_core: false,
    guard_channel: false,
  };
  if (!oldBuild || !newBuild) return state;
  const artifact = path.join(root, "work", kernelVariantDir(platform), "diff", `${oldBuild}__${newBuild}.txt`);
  let text = "";
  try {
    text = fs.readFileSync(artifact, "utf8");
  } catch {
    return state;
  }
  if (!text.startsWith("# appleworm-kernel-variant-diff")) return state;
  state.present = true;
  const symbolized = /^KERNEL_FUNC_DIFF_SYMBOLIZED=(\d+)/m.exec(text);
  if (symbolized) {
    state.symbolization_known = true;
    state.symbolized = symbolized[1] !== "0";
  }
  const fileset = /^KERNEL_FILESET_ENTRY_DELTA=(\d+)/m.exec(text);
  if (fileset) {
    state.fileset_known = true;
    state.fileset_analyzed = Number(fileset[1]) > 0;
  }
  state.xnu_core = state.symbolized && /^XNU_CORE_(?:CALLSEQ_REGIONS_CHANGED|REGION_GREW_TIGHT|UNRESOLVED_DELTA_REGIONS|FUNC_SEMANTIC|BOUNDS_CHECK_SPLITS|USERCOPY_ANCHORS|GUARD_(?:CANDIDATES|CALLSEQ_BLIND|WRITE_CLASS|READ_CLASS|WRITE_SHAPED|READ_SHAPED|SHRANK_CANDIDATES|SHRANK_CALLSEQ_BLIND))=\d+/m.test(text);
  // The guard channel is the ONLY detector for the "improved bounds checking" fix class --
  // an inserted compare+conditional-branch with no new export and no call-sequence delta,
  // which is the single most common Apple kernel CVE wording. A differ build from before the
  // guard channel existed still emits the other XNU-core channels, so `xnu_core` stays true
  // on a guard-BLIND artifact and silently counts it as coverage for that class. This stricter
  // predicate requires a GUARD line (a guard-aware differ emits it even when the count is 0),
  // so a pair last diffed by an old differ is visibly guard-blind and queued for re-diff
  // instead of masquerading as covered. Keyed on the GUARD family only, never conflated with
  // the generic channels.
  state.guard_channel = state.symbolized && /^XNU_CORE_GUARD_(?:CANDIDATES|CALLSEQ_BLIND|WRITE_CLASS|READ_CLASS|WRITE_SHAPED|READ_SHAPED|SHRANK_CANDIDATES|SHRANK_CALLSEQ_BLIND)=\d+/m.test(text);
  return state;
}

// A pair counts as diffed when the artifact proves EITHER route produced attribution:
// symbols on both sides, or at least one fileset entry whose code section changed size.
// An artifact written before the trailers existed reports both `*_known` flags false and
// is NOT counted: the producer recomputes it on the next pass.
//
// These are pure predicates over an already-read artifact state, and the metric assembly
// below calls them rather than restating the rule. The previous shape -- root/build wrapper
// functions carrying the rule plus an inlined copy at the call site -- let the two drift:
// the fileset route was added to the inline copy only, the wrappers kept the single-route
// rule with nothing calling them, and runner/test-pipeline-metrics-kernel-arch.mjs went red
// because mutating the documented rule changed no metric. One rule, one place.
function kernelStateDiffed(state) {
  return Boolean(state.symbolized || state.fileset_analyzed);
}

// Terminal-but-unanalyzable, and it takes BOTH routes failing to earn that label: no
// symbol table AND no fileset entry that moved. A stripped-but-changed pair is analyzable
// work, so counting it here is what produced the guard tautology (`analyzablePairs` fell to
// zero and `0 >= 0` passed over zero analysis). A pair whose second route was never reported
// is UNKNOWN, not empty: it stays analyzable and the producer recomputes it. The count stays
// separate from `kernel_diffed_pairs` so a genuinely dead pair still cannot masquerade as
// coverage.
function kernelStateUnsymbolized(state) {
  if (!state.present) return false;
  if (!state.symbolization_known || !state.fileset_known) return false;
  return !state.symbolized && !state.fileset_analyzed;
}

function kernelCacheInputInfo(root, build, platform = "macos") {
  if (!build) return { present: false, arch_valid: false, path: "", file_type: "", reason: "missing-build" };
  const candidates = treeFindAll(path.join(root, "work", kernelVariantDir(platform), build), isKernelInputName);
  if (candidates.length === 0) {
    return { present: false, arch_valid: false, path: "", file_type: "", reason: "missing" };
  }
  let firstInvalid = null;
  for (const full of candidates) {
    const mismatchReason = kernelInputPlatformMismatchReason(full, platform);
    if (mismatchReason) {
      firstInvalid ||= { full, fileType: mismatchReason };
      continue;
    }
    const fileType = sh(root, "file", ["-bL", full], { timeout: 5000 });
    const archValid = /Mach-O 64-bit/i.test(fileType) && /\barm64e?\b/i.test(fileType);
    if (archValid) {
      return {
        present: true,
        arch_valid: true,
        path: path.relative(root, full),
        file_type: fileType,
        reason: "ok",
      };
    }
    firstInvalid ||= { full, fileType };
  }
  const full = firstInvalid?.full || candidates[0];
  const fileType = firstInvalid?.fileType || "";
  return {
    present: true,
    arch_valid: false,
    path: path.relative(root, full),
    file_type: fileType,
    reason: `arch-invalid ${clip(fileType, 90)}`,
  };
}

// Apple build strings sort as <darwinMajor><letter><sequence><suffix>: 25G83, 26A5425a, 23F84.
// The manifest is an append-ordered intel file, not a sorted one, so adjacency in the array
// is NOT evidence that the two rows form a diffable variant pair. Derive the ordering from
// the build itself.
//
// Within ONE train (same major + letter) Apple numbers prerelease SEEDS in a reserved 5xxx
// band and ships the release from the low band, so a seed's sequence is numerically LARGER
// than the release that comes AFTER it. Comparing sequences alone inverts every
// seed -> release adjacency. Evidence from the shipped ledger
// data/intel/macos_variant_targets.json (2026-09-17): every 5xxx sequence is served from a
// prerelease `...Seed` CDN train (26A5425a/26A5421a/26A5416b/26A5388g -> 2026SummerSeed)
// and every other sequence from a shipping `...FCS` train (26A428 -> 2026FallFCS,
// 25G83 -> 2026SummerFCS, 25D2140 -> 2026WinterFCS). 25D2140 proves the band is 5xxx
// specifically, not "four or more digits".
//
// Measured 2026-09-17: without the seed rank this scored 26A5425a -> 26A428 -- the 27.0
// seed-to-release pair carrying every fix Apple landed for the GM -- as `inverted-order`,
// dropped it from the readiness denominator, and raised a standing manifest-defect alert
// telling the operator to re-sort the manifest, which would have inverted the real pair.
// scripts/apple_build_order.py is the canonical Python implementation of this same rule.
function appleBuildIsSeedSequence(digits) {
  const seq = String(digits || "");
  return seq.length >= 4 && seq[0] === "5";
}

export function parseAppleBuild(build) {
  const m = /^(\d+)([A-Z])(\d+)([a-z]*)$/.exec(String(build || "").trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    letter: m[2],
    number: Number(m[3]),
    suffix: m[4] || "",
    seed: appleBuildIsSeedSequence(m[3]),
  };
}

export function compareAppleBuild(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.letter !== b.letter) return a.letter < b.letter ? -1 : 1;
  // Seed rank outranks the sequence: a train's seeds precede its shipping build no matter
  // how much larger the seed sequence is.
  if (Boolean(a.seed) !== Boolean(b.seed)) return a.seed ? -1 : 1;
  if (a.number !== b.number) return a.number - b.number;
  if (a.suffix !== b.suffix) return a.suffix < b.suffix ? -1 : 1;
  return 0;
}

// Typed admissibility of one adjacent (older, newer) manifest pair. A variant diff answers
// "what did Apple change between two builds of the SAME train"; a pair that is inverted or
// straddles two trains cannot answer it, and staging its missing side is wasted bandwidth
// whose only product is a diff where every changed leaf is train drift, not a fix.
//
// Measured 2026-09-05 on the live manifest: row 0 was macOS 26.6.2/25G83 (Tahoe) appended
// above the 27.0 betas, minting old=26A5425a -> new=25G83. That pair pinned ready_pairs,
// cached_pairs, kernel_ready_pairs and kernel_diffed_pairs at 3/4 permanently and the only
// action the alerts offered was to download a multi-GB IPSW to complete a diff that must
// never run in that direction.
//
// `defect` separates the two causes: an inverted or unparsable row is a manifest bug the
// operator must fix, while a train boundary inside a rolling five-release window is normal
// and must not raise a standing alert. Both are inadmissible; only the first is loud.
export function variantPairAdmissibility(older = {}, newer = {}) {
  const o = parseAppleBuild(older.build);
  const n = parseAppleBuild(newer.build);
  if (!o || !n) return { admissible: false, reason: "unparsed-build", defect: true };
  if (compareAppleBuild(n, o) <= 0) return { admissible: false, reason: "inverted-order", defect: true };
  if (o.major !== n.major) return { admissible: false, reason: "cross-train", defect: false };
  return { admissible: true, reason: "ok", defect: false };
}

function platformVariantCoverage(root, platform) {
  const manifestPath = `data/intel/${platform}_variant_targets.json`;
  const manifest = parseJson(read(root, manifestPath), []);
  const liveBuild = platform === "macos" ? sh(root, "sw_vers", ["-buildVersion"], { timeout: 5000 }) : "";
  const titleDefault = platform === "ios" ? "iOS" : platform === "ipados" ? "iPadOS" : "macOS";
  const actionabilityTargets = (Array.isArray(manifest) ? manifest : []).map((row) => {
    const input = variantInput(root, row, liveBuild, platform);
    const kernel = kernelCacheInputInfo(root, row.build || "", platform);
    return {
      title: row.title || titleDefault,
      version: row.version || "",
      build: row.build || "",
      device: row.device || "",
      usable: input.usable,
      input_source: input.source,
      input_path: input.path,
      kernel_staged: kernel.arch_valid,
      kernel_input_present: kernel.present,
      kernel_arch_valid: kernel.arch_valid,
      kernel_path: kernel.path,
      kernel_file_type: kernel.file_type,
      kernel_reason: kernel.reason,
    };
  });
  const actionabilityPairs = [];
  for (let i = 0; i < actionabilityTargets.length - 1; i++) {
    const newer = actionabilityTargets[i];
    const older = actionabilityTargets[i + 1];
    const ready = Boolean(older.usable && newer.usable);
    const cacheArtifact = variantPairCached(root, older.build, newer.build, platform);
    const cached = Boolean(ready && cacheArtifact);
    const kernelReady = Boolean(older.kernel_arch_valid && newer.kernel_arch_valid);
    const kernelArtifact = kernelPairArtifactState(root, older.build, newer.build, platform);
    const kernelDiffed = Boolean(kernelReady && kernelStateDiffed(kernelArtifact));
    const kernelUnsymbolized = Boolean(kernelReady && kernelStateUnsymbolized(kernelArtifact));
    const kernelXNUCoreAnalyzed = Boolean(kernelReady && kernelArtifact.xnu_core);
    const kernelGuardChannel = Boolean(kernelReady && kernelArtifact.guard_channel);
    const admissibility = variantPairAdmissibility(older, newer);
    actionabilityPairs.push({
      old_version: older.version,
      old_build: older.build,
      new_version: newer.version,
      new_build: newer.build,
      admissible: admissibility.admissible,
      pair_reason: admissibility.reason,
      pair_defect: admissibility.defect,
      ready,
      cached,
      cache_artifact: cacheArtifact,
      stale_cached: Boolean(cacheArtifact && !ready),
      kernel_ready: kernelReady,
      kernel_diffed: kernelDiffed,
      kernel_symbolized: kernelArtifact.symbolized,
      kernel_unsymbolized: kernelUnsymbolized,
      kernel_xnu_core_analyzed: kernelXNUCoreAnalyzed,
      kernel_guard_channel: kernelGuardChannel,
      missing_inputs: [older, newer].filter((t) => !t.usable).map((t) => `${t.version}(${t.build})`),
      missing_kernel_inputs: [older, newer]
        .filter((t) => !t.kernel_arch_valid)
        .map((t) => `${t.version}(${t.build}):${t.kernel_reason || "missing"}`),
    });
  }
  // Keep the operator dashboard bounded to the latest five releases while
  // preserving every manifest-backed pair for readiness/actionability. Older
  // staged pairs are legitimate CVE inputs and must not be mislabeled missing
  // merely because they fall outside the presentation window.
  const targets = actionabilityTargets.slice(0, 5);
  const windowPairs = actionabilityPairs.slice(0, Math.max(0, targets.length - 1));
  // Readiness is scored over the pairs that are actually diffable. An inadmissible pair is
  // not missing coverage, so it is neither counted in the denominator nor rendered as a gap
  // to close; it stays visible in `inadmissible_pairs` and, when it is a manifest defect,
  // raises its own alert naming the ordering bug instead of demanding an IPSW download.
  const pairs = windowPairs.filter((p) => p.admissible);
  const inadmissiblePairs = windowPairs.filter((p) => !p.admissible);
  const actionableBuilds = new Set(pairs.flatMap((p) => [p.old_build, p.new_build]));
  const actionableWindowTargets = targets.filter((t) => actionableBuilds.has(t.build));
  return {
    target_count: targets.length,
    usable_inputs: targets.filter((t) => t.usable).length,
    kernel_inputs: targets.filter((t) => t.kernel_arch_valid).length,
    kernel_present_inputs: targets.filter((t) => t.kernel_input_present).length,
    kernel_invalid_inputs: targets.filter((t) => t.kernel_input_present && !t.kernel_arch_valid).length,
    actionable_target_count: actionableWindowTargets.length,
    actionable_usable_inputs: actionableWindowTargets.filter((t) => t.usable).length,
    actionable_kernel_inputs: actionableWindowTargets.filter((t) => t.kernel_arch_valid).length,
    expected_pairs: pairs.length,
    ready_pairs: pairs.filter((p) => p.ready).length,
    cached_pairs: pairs.filter((p) => p.cached).length,
    stale_cached_pairs: pairs.filter((p) => p.stale_cached).length,
    kernel_ready_pairs: pairs.filter((p) => p.kernel_ready).length,
    kernel_diffed_pairs: pairs.filter((p) => p.kernel_diffed).length,
    // Symbol-keyed coverage only. XNU-core call-sequence analysis has no symbol-free
    // fallback, so this -- not `kernel_analyzable_pairs` -- is its honest denominator.
    kernel_symbolized_pairs: pairs.filter((p) => p.kernel_symbolized).length,
    // Pairs whose kernelcaches carry no symbols at all. `kernel_analyzable_pairs` is the
    // honest denominator for diff/XNU-core coverage; the raw count stays visible so no
    // summary can present an unanalyzable pair as covered work.
    kernel_unsymbolized_pairs: pairs.filter((p) => p.kernel_unsymbolized).length,
    kernel_analyzable_pairs: Math.max(0, pairs.length - pairs.filter((p) => p.kernel_unsymbolized).length),
    kernel_xnu_core_analyzed_pairs: pairs.filter((p) => p.kernel_xnu_core_analyzed).length,
    // Guard-aware subset of XNU-core coverage: pairs whose diff artifact carries the GUARD
    // channel. A pair that is xnu-core-analyzed but NOT guard-covered was last diffed by a
    // pre-guard differ build and is blind to the "improved bounds checking" CVE class; it
    // must be re-diffed before a kernel bounds-check row can be called covered on it.
    kernel_guard_channel_pairs: pairs.filter((p) => p.kernel_guard_channel).length,
    targets,
    pairs,
    inadmissible_pairs: inadmissiblePairs,
    inadmissible_pair_defects: inadmissiblePairs.filter((p) => p.pair_defect).length,
    actionability_targets: actionabilityTargets,
    actionability_pairs: actionabilityPairs,
  };
}

export function macosVariantCoverage(root) {
  return platformVariantCoverage(root, "macos");
}

export function iosVariantCoverage(root) {
  return platformVariantCoverage(root, "ios");
}

export function ipadosVariantCoverage(root) {
  return platformVariantCoverage(root, "ipados");
}

function parseJson(s, fallback) {
  try {
    const parsed = JSON.parse(s);
    return parsed == null ? fallback : parsed;
  } catch {
    return fallback;
  }
}

function variantFullInstallerBlockedBuilds(root) {
  const doc = parseJson(read(root, "work/variant-full-installer-stage-blocked-macos.json"), {});
  const rows = Array.isArray(doc?.blocked_builds) ? doc.blocked_builds : [];
  return rows
    .filter((row) => variantFullInstallerBlockerActive(row, Number(doc?.generated_unix || 0)))
    .map((row) => ({
      build: String(row?.build || "").trim(),
      version: String(row?.version || "").trim(),
      reason: String(row?.reason || "").trim(),
      phase: String(row?.phase || "").trim(),
      detail: String(row?.detail || "").trim(),
      observed_unix: Number(row?.observed_unix || doc?.generated_unix || 0),
    }))
    .filter((row) => row.build);
}

function variantFullInstallerBlockerActive(row, fallbackUnix = 0, nowUnix = Math.floor(Date.now() / 1000)) {
  const observedUnix = Number(row?.observed_unix || fallbackUnix);
  return observedUnix > 0 && observedUnix <= nowUnix + 60 && nowUnix - observedUnix <= 6 * 3600;
}

function normalizeResearchIntelStatus(status = "") {
  const s = String(status || "").trim().toLowerCase();
  switch (s) {
    case "":
    case "todo":
    case "untried":
      return "new";
    case "active":
    case "in-progress":
    case "in_progress":
      return "researching";
    case "needs-run":
    case "needs_run":
    case "needs-runtime":
    case "needs_runtime":
      return "needs-run";
    case "done":
    case "checked":
      return "covered";
    case "neg":
    case "rejected":
      return "dead";
    default:
      return s;
  }
}

function jsonl(root, rel, maxLines = 20000) {
  // Bounded tail read: ledgers such as data/hunt_events.jsonl reach GBs. Grow the window only until
  // maxLines whole lines are inside it (maxLines <= 0 keeps the legacy whole-file read).
  const ls = maxLines > 0
    ? readLogTailLines(path.join(root, rel), { until: (rows) => rows.length >= maxLines })
    : lines(read(root, rel));
  const slice = maxLines > 0 && ls.length > maxLines ? ls.slice(-maxLines) : ls;
  return slice.map((l) => parseJson(l, null)).filter(Boolean);
}

function countBy(rows, keyFn, limit = 12) {
  const m = {};
  for (const r of rows) {
    const k = String(keyFn(r) || "").trim() || "unknown";
    m[k] = (m[k] || 0) + 1;
  }
  return Object.fromEntries(Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, limit));
}

function recentRows(rows, seconds) {
  const cutoff = now() - seconds;
  return rows.filter((r) => Number(r.unix || 0) >= cutoff);
}

function canonicalFeedbackFailureClass(row = {}) {
  const failure = String(row.failure_class || "").trim();
  if (!failure) return "";
  if (failure !== "loop-health") return failure;
  const lead = String(row.lead || "").trim().toLowerCase();
  if (lead.startsWith("appleworm-issue:package-lint-") || lead.startsWith("appleworm-issue:package-lint:")) return "package-lint";
  if (lead.startsWith("appleworm-issue:pipeline-") || lead.startsWith("appleworm-issue:pipeline:")) return "pipeline-alert";
  if (lead.startsWith("appleworm-issue:doctor-") || lead.startsWith("appleworm-issue:doctor:")) return "doctor-health";
  if (lead.startsWith("appleworm-issue:self-audit-") || lead.startsWith("appleworm-issue:self-audit:")) return "self-audit";
  if (lead.startsWith("appleworm-issue:capability-") || lead.startsWith("appleworm-issue:capability:")) return "capability-health";
  if (lead.startsWith("appleworm-issue:cli-") || lead.startsWith("appleworm-issue:cli:")) return "cli-health";
  if (lead.startsWith("appleworm-issue:overseer-") || lead.startsWith("appleworm-issue:overseer:")) return "overseer-health";
  return failure;
}

function rowUnix(row, fallback = 0) {
  const n = Number(row?.unix || 0);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function rowText(row = {}) {
  return [
    row.lead,
    row.lead_key,
    row.target,
    row.surface,
    row.stage,
    row.next,
    row.next_full,
    row.next_mutation,
    row.why,
    row.required_artifact,
    row.reject_if,
    row.oracle_result,
    row.memory_write,
    row.failure_class,
    row.outcome,
  ].filter(Boolean).join(" ");
}

function verifyVMExpectedHostProof(hay = "", opts = {}, includeBase = true) {
  const text = String(hay || "").toLowerCase();
  const base = String(opts.base || "").toLowerCase();
  const build = String(opts.expected_build || "").trim().toLowerCase();
  const version = String(opts.expected_version || "").trim().toLowerCase();
  if (build) return text.includes(build) || (includeBase && base.includes(build));
  if (version) return text.includes(version) || (includeBase && base.includes(version));
  return true;
}

function verifyVMConcreteBaseNames(hay = "") {
  return new Set(
    [...String(hay || "").toLowerCase().matchAll(/\bmacos-[a-z0-9._-]+-sip(?:on|off)\b/g)]
      .map((m) => m[0])
  );
}

function verifyVMConfiguredBaseProof(hay = "", opts = {}) {
  const candidates = verifyVMBaseSignalOptions(opts);
  if (candidates.length > 1) {
    return candidates.some((candidate) => verifyVMConfiguredBaseProof(hay, { ...candidate, alternate_base_opts: [] }));
  }
  const base = String(opts.base || "").trim().toLowerCase();
  if (!base) return true;
  const text = String(hay || "").toLowerCase();
  const aliases = Array.isArray(opts.base_aliases)
    ? opts.base_aliases.map((alias) => String(alias || "").trim().toLowerCase()).filter(Boolean)
    : [];
  if (text.includes(base)) return verifyVMExpectedHostProof(text, opts, true);
  const concreteBases = verifyVMConcreteBaseNames(text);
  if (concreteBases.size > 0 && !concreteBases.has(base)) return false;
  if (!aliases.some((alias) => text.includes(alias))) return false;
  return verifyVMExpectedHostProof(text, opts, false);
}

function verifyVMBaseSignalOptions(opts = {}) {
  const out = [];
  const add = (candidate = {}) => {
    const base = String(candidate.base || "").trim();
    if (!base) return;
    if (out.some((item) => String(item.base || "").trim() === base)) return;
    out.push(candidate);
  };
  add(opts);
  if (Array.isArray(opts.alternate_base_opts)) {
    for (const candidate of opts.alternate_base_opts) add(candidate || {});
  }
  return out;
}

function verifyVMCapabilityRecovery(row = {}, hay = "", opts = {}) {
  if (String(row?.kind || "").toLowerCase() !== "observation") return false;
  const lead = String(row.lead || row.id || "");
  const scoped = /^capability-opportunity:recurring-feedback-error:.*verify-vm-clone-utimes-eperm\b/.test(lead) ||
    /^overseer-(?:verifyvm|health-capability)\b/.test(lead);
  if (!scoped) return false;
  const failure = String(row.failure_class || "").toLowerCase();
  const explicitControlSuccess = /\b(?:(?:current[- ]runtime|fresh|immediate|sip[- ]on|benign)\s+){0,8}control\s+(?:completed_no_crash|completed|passed)\b|\bcompleted_no_crash\b.*\bsip[- ]?enabled\b/i.test(hay);
  if (failure && failure !== "none" && !explicitControlSuccess) return false;
  const outcome = String(row.outcome || "").toLowerCase();
  if (!/^(?:runnable|completed_no_crash)$/.test(outcome)) return false;
  if (!/\b(?:completed_no_crash|guest control|control completed|smoke completed)\b/i.test(hay)) return false;
  if (opts.require_sip_enabled && !/\b(?:sip[- ]?enabled|sip enabled|csrutil reports enabled|system integrity protection status:\s*enabled)\b/i.test(hay)) return false;
  if (!verifyVMConfiguredBaseProof(hay, opts)) return false;
  return true;
}

function verifyVMStructuredSmokeSignal(row = {}, opts = {}, fallbackUnix = 0, raw = "") {
  if (!row || row.smoke !== true) return null;
  if (String(row.kind || "").toLowerCase() !== "observation") return null;
  if (String(row.action_type || "").toLowerCase() !== "verify") return null;
  const lead = String(row.lead || "").trim().toLowerCase();
  if (!lead.startsWith("verify-vm:")) return null;
  const candidates = verifyVMBaseSignalOptions(opts);
  const matched = candidates.length === 0
    ? opts
    : candidates.find((candidate) => lead === `verify-vm:${String(candidate.base || "").trim().toLowerCase()}`);
  if (!matched) return null;
  const outcome = String(row.outcome || row.status || "").trim().toLowerCase();
  const failureClass = String(row.failure_class || "").trim().toLowerCase();
  if (outcome === "completed_no_crash") {
    if (matched.require_sip_enabled && row.sip_enabled !== true) {
      return { state: "stalled", unix: rowUnix(row, fallbackUnix), line: clip(raw, 320), authoritative_smoke: true };
    }
    return { state: "healthy", unix: rowUnix(row, fallbackUnix), line: clip(raw, 320), authoritative_smoke: true };
  }
  const preTarget = row.pre_target === true || row.pre_target_blocked === true || String(row.pre_target_blocked || "").toLowerCase() === "true";
  const legacyGuestProofPreTarget = matched.require_sip_enabled === true && failureClass === "transient-infra" && /\bguest environment proof incomplete\b/i.test(raw);
  if (preTarget || legacyGuestProofPreTarget) {
    return { state: "deferred", unix: rowUnix(row, fallbackUnix), line: clip(raw, 320), authoritative_smoke: false };
  }
  if (outcome || failureClass === "transient-infra") {
    return { state: "stalled", unix: rowUnix(row, fallbackUnix), line: clip(raw, 320), authoritative_smoke: true };
  }
  return null;
}

function verifyVMSignal(line, opts = {}, fallbackUnix = 0) {
  const raw = String(line || "").trim();
  let row = null;
  try { row = JSON.parse(raw); } catch {}
  const structuredSmoke = verifyVMStructuredSmokeSignal(row || {}, opts, fallbackUnix, raw);
  if (structuredSmoke) return structuredSmoke;
  const hay = `${raw} ${rowText(row || {})}`.toLowerCase();
  const capabilityRecovery = opts.allow_capability_recovery === true && verifyVMCapabilityRecovery(row || {}, hay, opts);
  if (!/verify-vm/i.test(raw) && !capabilityRecovery) return null;
  if (row) {
    if (String(row.kind || "").toLowerCase() === "action") return null;
    if (String(row.action_type || "").toLowerCase() === "meta-evolve" && !capabilityRecovery) return null;
    if ((/^overseer-/.test(String(row.lead || "")) || /^overseer-/.test(String(row.id || ""))) && !capabilityRecovery) return null;
  }
  if (!verifyVMConfiguredBaseProof(hay, opts)) return null;
  if (opts.require && !opts.require.test(hay)) return null;
  if (opts.reject && opts.reject.test(hay)) return null;
  const stalled = String(row?.outcome || "").toLowerCase() === "error" ||
    /(?:clone failed|failed before guest|pre-guest|utimes\(2\)|boot_timeout|build_failed|run_error|no target verdict|cannot prove host-exact|no tart\.bases metadata|status=(?:error|boot_timeout|build_failed|run_error))/i.test(raw);
  const healthy = !stalled && (row?.sip_enabled === true ||
    row?.status === "completed_no_crash" ||
    /"sip_enabled"\s*:\s*true/i.test(raw) ||
    /"status"\s*:\s*"completed_no_crash"/i.test(raw) ||
    capabilityRecovery ||
    /verify-vm (?:completed_no_crash|crashed|status=(?:completed_no_crash|crashed))/i.test(raw) ||
    /system integrity protection status:\s*enabled/i.test(raw) ||
    /(?:tart|verify-vm).*smoke completed/i.test(hay));
  if (!healthy && !stalled) return null;
  return {
    state: healthy ? "healthy" : "stalled",
    unix: rowUnix(row, fallbackUnix),
    line: clip(raw, 320),
  };
}

function capabilityGateDefinitions(ctx) {
  const runtimeCapabilityGateEligible = (row) =>
    !PACKAGE_BLOCKER_KINDS.has(String(row?.kind || "").trim().toLowerCase());
  const baseMeta = (baseName) => (ctx.lab?.tart?.bases || [])
    .find((base) => String(base?.name || "").trim() === String(baseName || "").trim()) || {};
  const smokeAdmission = (baseName, allowProtectedCVEVictim = false) => {
    const name = String(baseName || "").trim();
    const meta = baseMeta(name);
    const version = String(meta?.macos_version || "").trim();
    const build = String(meta?.build || "").trim();
    const hostVersion = String(ctx.host?.version || "").trim();
    const hostBuild = String(ctx.host?.build || "").trim();
    const hostExact = Boolean(name && version && build && version === hostVersion && build === hostBuild);
    const protectedCVEVictim = allowProtectedCVEVictim &&
      String(meta?.role || "").trim().toLowerCase() === "cve-victim" &&
      String(meta?.status || "").trim().toLowerCase() === "protected" &&
      (ctx.lab?.tart?.protected_bases || []).map((v) => String(v || "").trim()).includes(name);
    if (hostExact || protectedCVEVictim) return { admissible: true, blocker: "" };
    const identity = version && build ? `${version}/${build}` : "missing typed metadata";
    return {
      admissible: false,
      blocker: `configured base ${name || "(unset)"} is ${identity}, host is ${hostVersion || "unknown"}/${hostBuild || "unknown"}; route Tart base refresh/provisioning before smoke`,
    };
  };
  const baseSignalOpts = (baseName, extra = {}, preferMeta = false) => {
    const meta = baseMeta(baseName);
    const expectedVersion = preferMeta ? (meta.macos_version || ctx.host?.version) : (ctx.host?.version || meta.macos_version);
    const expectedBuild = preferMeta ? (meta.build || ctx.host?.build) : (ctx.host?.build || meta.build);
    return {
      ...extra,
      base: baseName,
      expected_version: String(expectedVersion || ""),
      expected_build: String(expectedBuild || ""),
    };
  };
  const sipOffFallbackBase = String(ctx.lab?.tart?.sip_off_fallback_base || "").trim();
  const sipOffFallbackSignalOpts = sipOffFallbackBase ? [baseSignalOpts(sipOffFallbackBase, {
    base_aliases: ["sip-off fallback", "sip_off_fallback", "verify-vm", "tart smoke"],
    allow_capability_recovery: true,
  }, true)] : [];
  return [
    {
      key: "sip-on-tart",
      label: "SIP-on Tart",
      required_freshness_sec: CAPABILITY_SMOKE_MAX_AGE_SEC,
      smoke_command: "APPLEWORM_LAB_RESOURCES_CONFIG=config/lab-resources.yaml ./bin/appleworm-mem verify-vm -sip-on -smoke",
      configured: () => String(ctx.lab?.tart?.sip_on_base || ""),
      present: () => Boolean(ctx.lab?.tart?.sip_on_base && ctx.tartNames.has(ctx.lab.tart.sip_on_base)),
      smokeAdmission: () => smokeAdmission(ctx.lab?.tart?.sip_on_base || ""),
      blocks: (row) => {
        if (!runtimeCapabilityGateEligible(row) || row.hardware_gated || row.kind === QUEUE_KIND.HARDWARE_SYNTHESIS) return false;
        const text = rowText(row).toLowerCase();
        if (!/\b(?:sip[- ]?on|sip enabled|sip disabled|csrutil|authenticated root|gatekeeper|quarantine|launchservices|safari\/open session)\b/i.test(text)) return false;
        const physicalOnly = /\b(?:paired (?:iphone|ipad|device)|physical paired|universal control|iphone mirroring|companionlink|handoff|bluetooth|airdrop|awdl)\b/i.test(text);
        const tartUseful = /\b(?:verify-vm|tart|gatekeeper|quarantine|launchservices|safari\/open session|csrutil|sip[- ]?on)\b/i.test(text);
        return !physicalOnly || tartUseful;
      },
      signal: (line, fallbackUnix) => verifyVMSignal(line, baseSignalOpts(ctx.lab?.tart?.sip_on_base || "", {
        base_aliases: ["sip-on", "sip_on", "sip enabled", "system integrity protection status: enabled", "sip-on tart smoke"],
        require: /\b(?:sip[-_ ]?on|sip_enabled|system integrity protection status:\s*enabled|sip-on tart smoke)\b/i,
        allow_capability_recovery: true,
        require_sip_enabled: true,
      }), fallbackUnix),
    },
    {
      key: "verify-vm-tart",
      label: "Tart verify-vm",
      required_freshness_sec: CAPABILITY_SMOKE_MAX_AGE_SEC,
      smoke_command: "APPLEWORM_LAB_RESOURCES_CONFIG=config/lab-resources.yaml ./bin/appleworm-mem verify-vm -sip-off -smoke",
      configured: () => String(ctx.lab?.tart?.sip_off_fallback_base || ctx.lab?.tart?.sip_off_base || ctx.lab?.tart?.sip_on_base || ""),
      present: () => [ctx.lab?.tart?.sip_off_fallback_base, ctx.lab?.tart?.sip_off_base, ctx.lab?.tart?.sip_on_base].filter(Boolean).some((base) => ctx.tartNames.has(base)),
      smokeAdmission: () => smokeAdmission(
        ctx.lab?.tart?.sip_off_fallback_base || ctx.lab?.tart?.sip_off_base || ctx.lab?.tart?.sip_on_base || "",
        true,
      ),
      blocks: (row) => {
        if (!runtimeCapabilityGateEligible(row) || row.hardware_gated || row.kind === QUEUE_KIND.HARDWARE_SYNTHESIS) return false;
        const text = rowText(row).toLowerCase();
        if (/\b(?:sip[- ]?on|sip enabled|csrutil|gatekeeper|quarantine|launchservices|safari\/open session)\b/i.test(text)) return false;
        return /\b(?:verify-vm|tart|throwaway vm|kernel\/panic|panic-class|guest boot|clone failed|pre-guest|utimes\(2\))\b/i.test(text);
      },
      signal: (line, fallbackUnix) => verifyVMSignal(line, baseSignalOpts(ctx.lab?.tart?.sip_off_base || ctx.lab?.tart?.sip_on_base || "", {
        base_aliases: ["sip-off", "sip_off", "verify-vm", "tart smoke", "current-runtime", "current runtime"],
        allow_capability_recovery: true,
        alternate_base_opts: sipOffFallbackSignalOpts,
      }), fallbackUnix),
    },
  ];
}

export function capabilityGateHealth(root, memBin, queue = [], escalationsIn = {}) {
  const lab = labResources(root, memBin);
  const host = hostMacOS(root);
  const tartList = sh(root, "tart", ["list"], { timeout: 7000 });
  const tartNames = new Set();
  for (const line of tartList.split("\n")) {
    for (const tok of line.trim().split(/\s+/)) if (tok) tartNames.add(tok);
  }
  const ctx = { lab, host, tartList, tartNames };
  // A Tart capability is a build+SIP+role SET, not one image. Derive the builds the lab
  // actually serves from the typed inventory intersected with the images that exist, so a
  // green host-exact gate can never be read as proof that an absent historical cve-victim
  // base exists. Nothing here is hardcoded: builds come from config/lab-resources.yaml.
  const servedBuilds = new Set();
  for (const base of (Array.isArray(lab?.tart?.bases) ? lab.tart.bases : [])) {
    const baseName = String(base?.name || "").trim();
    const baseBuild = String(base?.build || "").trim().toLowerCase();
    if (!baseName || !baseBuild || !tartNames.has(baseName)) continue;
    servedBuilds.add(baseBuild);
  }
  const workRows = [...(Array.isArray(queue) ? queue : []), ...(Array.isArray(escalationsIn) ? escalationsIn : [])];
  const feedbackLines = lines(read(root, "data/learning/feedback.jsonl")).slice(-1000);
  const outcomeLines = lines(read(root, "data/learning/outcomes.jsonl")).slice(-300);
  const rows = capabilityGateDefinitions(ctx).map((def) => {
    const blocked = workRows.filter(def.blocks).map((row) => ({
      kind: row.kind || "escalation",
      lead: row.lead || row.lead_key || row.target || "",
      stage: row.stage || "",
      build: String(row.build || "").trim(),
      next: clip(row.next || row.next_mutation || row.why || row.required_artifact || "", 180),
    }));
    // Blocked rows whose typed build the inventory does not serve are demand for a base
    // that does not exist, not blockers on the configured base. Keeping them enumerable is
    // what turns "gate green, N blocked" into a nameable staging action.
    const absentInstanceCounts = new Map();
    for (const row of blocked) {
      const need = row.build.toLowerCase();
      if (!need || servedBuilds.has(need)) continue;
      absentInstanceCounts.set(row.build, (absentInstanceCounts.get(row.build) || 0) + 1);
    }
    const absentInstanceBuilds = [...absentInstanceCounts.entries()]
      .map(([build, count]) => ({ build, blocked_count: count }))
      .sort((a, b) => b.blocked_count - a.blocked_count || a.build.localeCompare(b.build));
    let latest = null;
    let latestHealthy = null;
    let latestDeferred = null;
    let latestAuthoritativeSmoke = null;
    let order = 0;
    for (const line of [...outcomeLines, ...feedbackLines]) {
      order += 1;
      const signal = def.signal(line, order);
      if (!signal) continue;
      if (!latest || signal.unix >= latest.unix) latest = signal;
      if (signal.state === "healthy" && (!latestHealthy || signal.unix >= latestHealthy.unix)) latestHealthy = signal;
      if (signal.state === "deferred" && (!latestDeferred || signal.unix >= latestDeferred.unix)) latestDeferred = signal;
      if (signal.authoritative_smoke && (!latestAuthoritativeSmoke || signal.unix >= latestAuthoritativeSmoke.unix)) {
        latestAuthoritativeSmoke = signal;
      }
    }
    const newerDeferredSmoke = latestDeferred &&
      latestAuthoritativeSmoke &&
      latestDeferred.unix >= latestAuthoritativeSmoke.unix;
    const authoritativeSmokeWins = latestAuthoritativeSmoke &&
      !newerDeferredSmoke &&
      (!latestHealthy || latestAuthoritativeSmoke.unix >= latestHealthy.unix);
    const displaySignal = authoritativeSmokeWins ? latestAuthoritativeSmoke : (latestHealthy || latest);
    const displayAgeSec = displaySignal?.unix && displaySignal.unix > 1000000000 ? now() - displaySignal.unix : null;
    const fresh = displaySignal?.state === "healthy" &&
      displayAgeSec != null &&
      displayAgeSec <= def.required_freshness_sec;
    const smokeAdmission = def.smokeAdmission();
    return {
      key: def.key,
      label: def.label,
      configured: def.configured(),
      present: def.present(),
      blocked_count: blocked.length,
      blocked: blocked.slice(0, 6),
      latest_state: displaySignal?.state || "unknown",
      latest_age_sec: displayAgeSec,
      latest_line: displaySignal?.line || "",
      smoke_max_age_sec: def.required_freshness_sec,
      smoke_command: smokeAdmission.admissible ? def.smoke_command : "",
      smoke_admissible: smokeAdmission.admissible,
      smoke_blocker: smokeAdmission.blocker,
      absent_instance_blocked_count: absentInstanceBuilds.reduce((n, r) => n + r.blocked_count, 0),
      absent_instance_builds: absentInstanceBuilds,
      fresh,
    };
  });
  return {
    rows,
    blocked: rows.filter((r) => Number(r.blocked_count || 0) > 0),
    served_builds: [...servedBuilds].sort(),
  };
}

function interventionEffectVerdicts(effectText, interventions = []) {
  const out = [];
  let idx = 0;
  for (const line of lines(effectText)) {
    const m = line.match(/^-\s+\[([^\]]+)\]\s+(.+?)\s+->\s+(HELPED|HURT|NO-HELP|PENDING)\s+\((.*)\)\s*$/);
    if (!m) continue;
    const iv = interventions[idx] || {};
    const detail = m[4] || "";
    const pending = detail.match(/(\d+)\/(\d+)\s+in-scope/);
    const judged = detail.match(/over\s+(\d+)\s+in-scope/);
    out.push({
      unix: Number(iv.unix || 0),
      tier: String(iv.tier || m[1] || ""),
      scope: String(iv.scope || ""),
      verdict: m[3],
      in_scope: pending ? Number(pending[1] || 0) : judged ? Number(judged[1] || 0) : 0,
      required: pending ? Number(pending[2] || 0) : 0,
      change: clip(iv.change || m[2] || "", 180),
    });
    idx++;
  }
  return out;
}

function recentInterventionEffectSummary(effectText, interventions = [], window = 10) {
  const verdicts = interventionEffectVerdicts(effectText, interventions);
  const recent = verdicts.slice(-window).reverse();
  const bad = recent.filter((r) => r.verdict === "HURT" || r.verdict === "NO-HELP");
  // Exact non-empty scopes are structurally rejected by appleworm-mem intervene once their
  // latest measured change is ineffective. Keep them visible for effectiveness review,
  // but page only on global rows that remain admissible and can actually recur.
  const repeatableBad = bad.filter((r) => !String(r.scope || "").trim());
  return {
    window,
    parsed: verdicts.length,
    recent_checked: recent.length,
    no_help_hurt: bad.length,
    repeatable_no_help_hurt: repeatableBad.length,
    helped: recent.filter((r) => r.verdict === "HELPED").length,
    pending: recent.filter((r) => r.verdict === "PENDING").length,
    latest_bad: bad.slice(0, 5),
    latest: recent.slice(0, 5),
  };
}

// ---- Claude refusal rate -------------------------------------------------------------------
// Every completed hunter cycle emits a provider_call/completed event (data/hunt_events.jsonl, project
// provider_calls) carrying the TYPED fields provider, model, lead_key and failure_class; a Claude refusal
// is failure_class="content-flag". Detection reads ONLY those fields -- never refusal prose. The paging
// threshold lives in scripts/self_audit.py (check_claude_refusal_rate); this is the digest metric plus the
// overseer response (a deduped source request), both fed from the same typed fields.
const CLAUDE_REFUSAL_FAILURE_CLASS = "content-flag";
const CLAUDE_REFUSAL_PROVIDER = "claude";
const CLAUDE_REFUSAL_FINDING_KEY = "claude-refusal-spike";
const CLAUDE_REFUSAL_REQUEST_PREFIX = "claude-refusal-spike-";
const CLAUDE_REFUSAL_EVENT_TYPE = "provider_call/completed";

// Completed Claude hunter provider calls from the event log's bounded tail (oldest first).
export function claudeRefusalCallEvents(root, { window = 20 } = {}) {
  const lines = readLogTailLines(path.join(root, "data", "hunt_events.jsonl"), {
    until: (ls) => ls.reduce((n, l) => n + (l.includes(CLAUDE_REFUSAL_EVENT_TYPE) ? 1 : 0), 0) >= window * 4,
  });
  return lines.filter((l) => l.includes(CLAUDE_REFUSAL_EVENT_TYPE)).map((l) => parseJson(l, null)).filter(Boolean);
}

export function claudeRefusalMetrics(events = [], { window = 20 } = {}) {
  const calls = (Array.isArray(events) ? events : [])
    .filter((e) => e?.type === CLAUDE_REFUSAL_EVENT_TYPE && e.payload?.role === "hunter"
      && String(e.payload.provider || "").trim().toLowerCase() === CLAUDE_REFUSAL_PROVIDER)
    .sort((a, b) => Number(a.unix || 0) - Number(b.unix || 0))
    .slice(-window)
    .map((e) => e.payload);
  const flagged = calls.filter((p) => String(p.failure_class || "").trim() === CLAUDE_REFUSAL_FAILURE_CLASS);
  const byModel = {};
  for (const p of calls) {
    const model = String(p.model || "").trim() || "unknown";
    byModel[model] ||= { refusals: 0, cycles: 0, rate: 0 };
    byModel[model].cycles += 1;
  }
  for (const p of flagged) byModel[String(p.model || "").trim() || "unknown"].refusals += 1;
  for (const s of Object.values(byModel)) s.rate = s.refusals / s.cycles;
  return {
    window,
    window_cycles: calls.length,
    claude_content_flag: flagged.length,
    rate: calls.length ? flagged.length / calls.length : 0,
    by_model: byModel,
    top_leads: Object.entries(countBy(flagged, (p) => p.lead_key || "breadth(no lead)", 5)),
  };
}

export function renderClaudeRefusalLine(m = {}) {
  return `CLAUDE REFUSALS (typed provider_call failure_class=content-flag provider=claude, last ${m.window_cycles || 0}/${m.window || 0} calls): claude_content_flag=${m.claude_content_flag || 0} rate=${((m.rate || 0) * 100).toFixed(0)}% by_model=${JSON.stringify(m.by_model || {})} top_leads=${JSON.stringify(m.top_leads || [])}`;
}

// Pick the self-audit finding (structured self_audit_findings.json rows) that reports a refusal spike.
// Default-open: a WARN with a null rate (ledger unreadable / failure_class absent) is still returned.
export function claudeRefusalSpikeFinding(findings) {
  if (!Array.isArray(findings)) return null;
  return findings.find((f) => f && f.key === CLAUDE_REFUSAL_FINDING_KEY && f.level !== "OK") || null;
}

// File ONE overseer source request per cooldown window for a refusal spike. Does not pause the backend
// and does not touch the refused leads (the lead is fine; the model declined).
export function fileClaudeRefusalSourceRequest(root, finding, { nowMs = Date.now(), cooldownMs = 6 * 3600 * 1000 } = {}) {
  const rate = finding?.rate;
  if (typeof rate !== "number" || !Number.isFinite(rate)) return { filed: false, reason: "no-measured-rate" };
  const dir = path.join(root, ...OVERSEER_SOURCE_REQUEST_DIR_SEGMENTS);
  const names = (d) => { try { return fs.readdirSync(d).filter((n) => n.startsWith(CLAUDE_REFUSAL_REQUEST_PREFIX) && n.endsWith(".md")).map((n) => path.join(d, n)); } catch { return []; } };
  if (names(dir).length) return { filed: false, reason: "open-request-exists" };
  const recent = names(path.join(dir, OVERSEER_SOURCE_REQUEST_RESOLVED_SEGMENT)).some((p) => {
    try { return nowMs - fs.statSync(p).mtimeMs < cooldownMs; } catch { return false; }
  });
  if (recent) return { filed: false, reason: "cooldown" };
  const stamp = new Date(nowMs).toISOString().replace(/[:.]/g, "-");
  const file = path.join(dir, `${CLAUDE_REFUSAL_REQUEST_PREFIX}${stamp}.md`);
  const leads = (finding.top_leads || []).map((l) => (Array.isArray(l) ? `${l[0]} x${l[1]}` : String(l))).join(", ") || "none";
  const models = (finding.models || []).join(", ") || "unknown";
  const body = `# Claude hunt workers are refusing cycles on content grounds
Owner: overseer. Filed by the overseer from the typed self-audit finding ${CLAUDE_REFUSAL_FINDING_KEY}.
Paths: runner/lib/hunt-work-order.mjs (prompt framing), runner/hunt-orchestrator.mjs (content-flag classifier).
Evidence (typed provider_call/completed fields failure_class=content-flag, provider=claude): refusal rate ${(rate * 100).toFixed(0)}% (${finding.claude_content_flag ?? "?"} of the last ${finding.window_cycles ?? "?"} hunt cycles; threshold ${((finding.threshold ?? 0) * 100).toFixed(0)}%). Top refused leads: ${leads}. Models: ${models}.
Root cause to establish: which prompt framing in the work order triggers the refusal, and whether the classifier tags Claude refusals consistently (backend and model on every row, including non-refused cycles so per-model rates have a denominator).
Constraints: do NOT pause the Claude backend (refusals are probabilistic) and do NOT retire or fold the refused leads (the lead is fine; the model declined). A content-flag outcome is a re-lease signal, never lead-quality terminal no-progress.
Verification: node runner/test-hunt-prompt-constraints.mjs (known baseline failure excluded) plus python3 scripts/self_audit.py shows ${CLAUDE_REFUSAL_FINDING_KEY} OK after a window of cycles.
`;
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, body);
  return { filed: true, path: file };
}

export function broadHistory(root, memBin) {
  const outcomes = jsonl(root, "data/learning/outcomes.jsonl");
  const findings = jsonl(root, "data/learning/findings.jsonl");
  const interventions = jsonl(root, "data/learning/interventions.jsonl");
  const feedbackRows = jsonl(root, "data/learning/feedback.jsonl");
  const memorySourceFixPending = memorySourceFixProposals(root, { interventions, feedback: feedbackRows });
  const feedbackWeek = recentRows(feedbackRows, 7 * 86400);
  const feedbackObservationsWeek = feedbackWeek.filter((r) => String(r.kind || "") === "observation");
  const feedbackActionsWeek = feedbackWeek.filter((r) => String(r.kind || "") === "action");
  const day = recentRows(outcomes, 86400);
  const week = recentRows(outcomes, 7 * 86400);
  const recentInterventions = interventions.slice(-10).reverse().map((r) => ({
    unix: r.unix || 0,
    tier: r.tier || "",
    scope: r.scope || "",
    baseline_mean: r.baseline_mean,
    baseline_n: r.baseline_n,
    change: clip(r.change || "", 180),
  }));
  const effectSummary = mem(root, memBin, ["effect"], { timeout: 30000 });
  return {
    outcomes_total: outcomes.length,
    findings_total: findings.length,
    feedback_total: feedbackRows.length,
    interventions_total: interventions.length,
    outcomes_24h: day.length,
    outcomes_7d: week.length,
    by_outcome_24h: countBy(day, (r) => r.outcome),
    by_class_7d: countBy(week, (r) => r.class || r.surface, 16),
    by_method_7d: countBy(week, (r) => r.method, 12),
    reward_7d: {
      positive: week.filter((r) => Number(r.reward || 0) > 0).length,
      zero: week.filter((r) => Number(r.reward || 0) === 0).length,
      negative: week.filter((r) => Number(r.reward || 0) < 0).length,
    },
    feedback_7d: {
      rows: feedbackWeek.length,
      observations: feedbackObservationsWeek.length,
      actions: feedbackActionsWeek.length,
      by_kind: countBy(feedbackWeek, (r) => r.kind),
      by_failure_class: countBy(feedbackObservationsWeek, canonicalFeedbackFailureClass),
      observations_missing_failure_class: feedbackObservationsWeek.filter((r) => !String(r.failure_class || "").trim()).length,
      actions_without_failure_class: feedbackActionsWeek.filter((r) => !String(r.failure_class || "").trim()).length,
    },
    claude_refusal: claudeRefusalMetrics(claudeRefusalCallEvents(root)),
    interventions_by_tier: countBy(interventions, (r) => r.tier),
    recent_interventions: recentInterventions,
    memory_source_fix_pending: memorySourceFixPending.length,
    memory_source_fix_proposals: memorySourceFixPending,
    effect_summary: clip(effectSummary, 5000),
    effect_recent: recentInterventionEffectSummary(effectSummary, interventions, 10),
  };
}

export function researchIntelMetrics(root, memBin, queue = []) {
  const doc = parseJson(read(root, "data/intel/apple_research_intel.json"), {});
  const state = parseJson(read(root, "data/intel/apple_research_state.json"), {});
  const ledger = parseJson(read(root, "data/intel/apple_research_refresh_ledger.json"), {});
  const sources = Array.isArray(doc.sources) ? doc.sources : [];
  const cues = Array.isArray(doc.cues) ? doc.cues : [];
  const stateCues = state?.cues && typeof state.cues === "object" ? state.cues : {};
  const cueStatus = (cue) => {
    const id = String(cue?.id || "").trim();
    return normalizeResearchIntelStatus(stateCues[id]?.status || cue?.status || "");
  };
  const entries = Array.isArray(ledger.entries) ? ledger.entries : [];
  const tagRows = sources.flatMap((s) => Array.isArray(s.tags) ? s.tags.map((tag) => ({ tag })) : []);
  const approvedCueIDs = new Set();
  const machineStructuredCueIDs = new Set();
  for (const entry of entries) {
    const humanApproved = entry?.human_approved === true;
    const machineStructured = entry?.machine_generated === true
      && String(entry?.trust || "").trim().toLowerCase() === "primary-structured";
    if (!humanApproved && !machineStructured) continue;
    for (const id of Array.isArray(entry.extracted_cues) ? entry.extracted_cues : []) {
      const cueID = String(id || "").trim();
      if (!cueID) continue;
      if (humanApproved) approvedCueIDs.add(cueID);
      if (machineStructured) machineStructuredCueIDs.add(cueID);
    }
  }
  const actionableCueIDs = new Set([...approvedCueIDs, ...machineStructuredCueIDs]);
  const queuedCueIDs = new Set((Array.isArray(queue) ? queue : [])
    .map((row) => String(row?.cue_id || "").trim())
    .filter(Boolean));
  const activeApprovedCues = cues
    .filter((cue) => actionableCueIDs.has(String(cue.id || "")))
    .filter((cue) => !["deferred", "dead", "covered"].includes(cueStatus(cue)));
  const highPriorityApprovedCues = activeApprovedCues
    .filter((cue) => Number(cue.priority || 0) >= 90)
    .sort((a, b) => Number(b.priority || 0) - Number(a.priority || 0) || String(a.id || "").localeCompare(String(b.id || "")));
  const unqueuedHighPriority = highPriorityApprovedCues
    .filter((cue) => !queuedCueIDs.has(String(cue.id || "")))
    .slice(0, 8)
    .map((cue) => ({
      id: String(cue.id || ""),
      priority: Number(cue.priority || 0),
      status: cueStatus(cue),
      tags: Array.isArray(cue.tags) ? cue.tags.slice(0, 6) : [],
    }));
  return {
    sources: sources.length,
    manifest_cues: cues.length,
    ledger_entries: entries.length,
    by_type: countBy(sources, (r) => r.type),
    by_trust: countBy(sources, (r) => r.trust),
    by_refresh: countBy(sources, (r) => r.refresh),
    tag_counts: countBy(tagRows, (r) => r.tag, 1000),
    top_tags: countBy(tagRows, (r) => r.tag, 20),
    human_approved_ledger: entries.filter((e) => e.human_approved === true).length,
    machine_structured_ledger: entries.filter((e) => e.machine_generated === true && String(e.trust || "").trim().toLowerCase() === "primary-structured").length,
    extracted_cues: entries.reduce((n, e) => n + (Array.isArray(e.extracted_cues) ? e.extracted_cues.length : 0), 0),
    human_approved_cues: approvedCueIDs.size,
    machine_structured_cues: machineStructuredCueIDs.size,
    approved_cues: actionableCueIDs.size,
    queued_cues: queuedCueIDs.size,
    active_approved_cues: activeApprovedCues.length,
    high_priority_approved_cues: highPriorityApprovedCues.length,
    queued_high_priority_approved_cues: highPriorityApprovedCues.filter((cue) => queuedCueIDs.has(String(cue.id || ""))).length,
    unqueued_high_priority_approved_cues: highPriorityApprovedCues.filter((cue) => !queuedCueIDs.has(String(cue.id || ""))).length,
    unqueued_high_priority_sample: unqueuedHighPriority,
    summary: clip(mem(root, memBin, ["research-intel", "summary"], { timeout: 30000 }), 3000),
  };
}

function tokenUsage(root) {
  const doc = parseJson(read(root, "data/tokens/usage.json"), {});
  const daily = doc.daily_usage && typeof doc.daily_usage === "object" ? doc.daily_usage : {};
  const dates = Object.keys(daily).sort();
  const last = dates.length ? daily[dates[dates.length - 1]] : null;
  const total = doc.total_usage || {};
  const totalTokens = Number(total.total_tokens || 0);
  const totalRtkSavings = Number(total.total_rtk_savings || 0);
  const effortTokens = {};
  let trackedActivityTokens = 0;
  let rtkUsedTokens = 0;
  for (const day of Object.values(daily)) {
    const byActivity = day?.by_activity && typeof day.by_activity === "object" ? day.by_activity : {};
    for (const activity of Object.values(byActivity)) {
      if (!activity || typeof activity !== "object") continue;
      const tokens = Number(activity.total_tokens || 0);
      if (tokens <= 0) continue;
      trackedActivityTokens += tokens;
      const effort = String(activity.effort_level || "unknown").trim().toLowerCase() || "unknown";
      effortTokens[effort] = (effortTokens[effort] || 0) + tokens;
      if (activity.rtk_used) rtkUsedTokens += tokens;
    }
  }
  return {
    days: dates.length,
    total_tokens: totalTokens,
    total_cost_eur: Number(total.total_cost_eur || 0),
    total_rtk_savings: totalRtkSavings,
    rtk_used_tokens: rtkUsedTokens,
    rtk_usage_rate: trackedActivityTokens ? rtkUsedTokens / trackedActivityTokens : 0,
    rtk_savings_rate: totalTokens + totalRtkSavings > 0 ? totalRtkSavings / (totalTokens + totalRtkSavings) : 0,
    effort_tokens: effortTokens,
    top_workflows: total.top_workflows || {},
    top_activities: total.top_activities || {},
    optimization_stats: total.optimization_stats || {},
    last_day: last ? { date: last.date, total_tokens: last.total_tokens, by_workflow: last.by_workflow || {}, by_activity: last.by_activity || {} } : null,
    last_updated: total.last_updated || "",
  };
}

export function tokenEfficiency(root) {
  const rows = jsonl(root, "data/learning/model_cycle_progress.jsonl", 6000);
  const nowUnix = now();
  const byMode = {};
  const byLead = {};
  const byActionNoProgressLead = {};
  const byProviderNoWorkLead = {};
  let tokens24h = 0;
  let noProgressTokens24h = 0;
  let actionNoProgressTokens24h = 0;
  let providerNoWorkTokens24h = 0;
  let rows24h = 0;
  let noProgressRows24h = 0;
  let actionNoProgressRows24h = 0;
  let rows7d = 0;
  let noProgressRows7d = 0;
  for (const row of rows) {
    const unix = Number(row?.unix || 0);
    if (unix > 0 && nowUnix - unix <= 7 * 86400) {
      rows7d++;
      if (!row.had_progress) noProgressRows7d++;
    }
    const lead = String(row.lead_key || "unknown");
    if (!unix || nowUnix - unix > 86400) continue;
    rows24h++;
    const tokens = Number(row.est_tokens || 0);
    const noProgress = !row.had_progress;
    const providerNoWork = Boolean(row.provider_no_work);
    const actionNoProgress = noProgress && !providerNoWork;
    tokens24h += tokens;
    if (noProgress) noProgressRows24h++;
    if (noProgress) noProgressTokens24h += tokens;
    if (actionNoProgress) actionNoProgressRows24h++;
    if (actionNoProgress) actionNoProgressTokens24h += tokens;
    if (providerNoWork) providerNoWorkTokens24h += tokens;
    const mode = String(row.mode || "unknown");
    byMode[mode] ||= { executions: 0, tokens: 0, no_progress: 0, no_progress_tokens: 0, action_no_progress: 0, action_no_progress_tokens: 0, provider_no_work: 0, provider_no_work_tokens: 0 };
    byMode[mode].executions++;
    byMode[mode].tokens += tokens;
    if (noProgress) {
      byMode[mode].no_progress++;
      byMode[mode].no_progress_tokens += tokens;
      byLead[lead] ||= { lead_key: lead, queue_kind: row.queue_kind || "", mode, tokens: 0, no_progress: 0, cooldown_until_unix: 0 };
      byLead[lead].tokens += tokens;
      byLead[lead].no_progress++;
      byLead[lead].cooldown_until_unix = Math.max(byLead[lead].cooldown_until_unix || 0, Number(row.cooldown_until_unix || 0));
    }
    if (actionNoProgress) {
      byMode[mode].action_no_progress++;
      byMode[mode].action_no_progress_tokens += tokens;
      byActionNoProgressLead[lead] ||= { lead_key: lead, queue_kind: row.queue_kind || "", mode, tokens: 0, no_progress: 0, cooldown_until_unix: 0 };
      byActionNoProgressLead[lead].tokens += tokens;
      byActionNoProgressLead[lead].no_progress++;
      byActionNoProgressLead[lead].cooldown_until_unix = Math.max(byActionNoProgressLead[lead].cooldown_until_unix || 0, Number(row.cooldown_until_unix || 0));
    }
    if (providerNoWork) {
      byMode[mode].provider_no_work++;
      byMode[mode].provider_no_work_tokens += tokens;
      byProviderNoWorkLead[lead] ||= { lead_key: lead, queue_kind: row.queue_kind || "", mode, tokens: 0, provider_no_work: 0 };
      byProviderNoWorkLead[lead].tokens += tokens;
      byProviderNoWorkLead[lead].provider_no_work++;
    }
  }
  const topModes = Object.entries(byMode)
    .map(([mode, value]) => ({ mode, ...value, no_progress_rate: value.executions ? value.no_progress / value.executions : 0 }))
    .sort((a, b) => b.no_progress_tokens - a.no_progress_tokens || b.tokens - a.tokens)
    .slice(0, 12);
  const topLeads = Object.values(byLead)
    .sort((a, b) => b.tokens - a.tokens || b.no_progress - a.no_progress)
    .slice(0, 12)
    .map((r) => ({ ...r, lead_key: clip(r.lead_key, 180) }));
  const topActionNoProgressLeads = Object.values(byActionNoProgressLead)
    .sort((a, b) => b.tokens - a.tokens || b.no_progress - a.no_progress)
    .slice(0, 12)
    .map((r) => ({ ...r, lead_key: clip(r.lead_key, 180) }));
  const topProviderNoWorkLeads = Object.values(byProviderNoWorkLead)
    .sort((a, b) => b.tokens - a.tokens || b.provider_no_work - a.provider_no_work)
    .slice(0, 12)
    .map((r) => ({ ...r, lead_key: clip(r.lead_key, 180) }));
  const lossBuckets = [];
  if (actionNoProgressTokens24h > 0) {
    const topActionMode = topModes
      .filter((row) => Number(row.action_no_progress_tokens || 0) > 0)
      .sort((a, b) => b.action_no_progress_tokens - a.action_no_progress_tokens)[0];
    lossBuckets.push({
      kind: "no-progress",
      tokens: actionNoProgressTokens24h,
      rows: actionNoProgressRows24h,
      rate: rows24h ? actionNoProgressRows24h / rows24h : 0,
      mode: topActionMode?.mode || "",
      lead_key: topActionNoProgressLeads[0]?.lead_key || "",
    });
  }
  if (providerNoWorkTokens24h > 0) {
    const topProviderMode = topModes
      .filter((row) => Number(row.provider_no_work_tokens || 0) > 0)
      .sort((a, b) => b.provider_no_work_tokens - a.provider_no_work_tokens)[0];
    lossBuckets.push({
      kind: "provider-no-work",
      tokens: providerNoWorkTokens24h,
      rows: Object.values(byMode).reduce((sum, row) => sum + Number(row.provider_no_work || 0), 0),
      rate: tokens24h ? providerNoWorkTokens24h / tokens24h : 0,
      mode: topProviderMode?.mode || "",
      lead_key: topProviderNoWorkLeads[0]?.lead_key || "",
    });
  }
  lossBuckets.sort((a, b) => b.tokens - a.tokens || String(a.kind).localeCompare(String(b.kind)));
  const cooledSeen = new Set();
  let cooledNow = 0;
  for (let i = rows.length - 1; i >= 0; i--) {
    const row = rows[i] || {};
    const lead = String(row.lead_key || "");
    if (!lead || cooledSeen.has(lead)) continue;
    if (row.provider_no_work) continue;
    cooledSeen.add(lead);
    if (!row.had_progress && Number(row.cooldown_until_unix || 0) > nowUnix) cooledNow++;
  }
  return {
    rows_total: rows.length,
    rows_24h: rows24h,
    rows_7d: rows7d,
    no_progress_rows_24h: noProgressRows24h,
    no_progress_rows_7d: noProgressRows7d,
    tokens_24h: tokens24h,
    no_progress_tokens_24h: noProgressTokens24h,
    action_no_progress_rows_24h: actionNoProgressRows24h,
    action_no_progress_tokens_24h: actionNoProgressTokens24h,
    provider_no_work_tokens_24h: providerNoWorkTokens24h,
    no_progress_rate_24h: rows24h ? noProgressRows24h / rows24h : 0,
    action_no_progress_rate_24h: rows24h ? actionNoProgressRows24h / rows24h : 0,
    provider_no_work_rate_24h: tokens24h ? providerNoWorkTokens24h / tokens24h : 0,
    lost_tokens_24h: actionNoProgressTokens24h + providerNoWorkTokens24h,
    cooled_now: cooledNow,
    by_mode_24h: topModes,
    top_no_progress_leads_24h: topLeads,
    top_action_no_progress_leads_24h: topActionNoProgressLeads,
    top_provider_no_work_leads_24h: topProviderNoWorkLeads,
    loss_buckets_24h: lossBuckets,
  };
}

function commandOK(root, cmd, args = [], opts = {}) {
  try {
    execFileSync(cmd, args, {
      cwd: root,
      encoding: "utf8",
      timeout: opts.timeout || 5000,
      stdio: ["ignore", "ignore", "ignore"],
      env: { ...process.env, ...(opts.env || {}) },
    });
    return true;
  } catch {
    return false;
  }
}

export function patchPathsFromLine(line) {
  const out = [];
  const re = /(?:^|[\s;:=,'"`])((?:\.\/)?(?:work|data|logs|cmd|internal|runner|scripts|skills)\/[^\s;,'"`]+?\.patch)\b/g;
  for (const m of String(line || "").matchAll(re)) out.push(m[1].replace(/^\.\//, ""));
  return [...new Set(out)];
}

function customPatchAppearsLanded(root, rel) {
  const text = read(root, rel);
  if (!text.trim()) return false;
  const byFile = new Map();
  let current = "";
  for (const raw of text.split("\n")) {
    if (raw.startsWith("+++ b/")) {
      current = raw.slice("+++ b/".length).trim();
      if (!byFile.has(current)) byFile.set(current, { add: [], del: [] });
      continue;
    }
    if (!current || raw.startsWith("+++") || raw.startsWith("---") || raw.startsWith("@@")) continue;
    if (raw.startsWith("+")) byFile.get(current).add.push(raw.slice(1));
    else if (raw.startsWith("-")) byFile.get(current).del.push(raw.slice(1));
  }
  let checked = 0;
  let fuzzyAdded = 0;
  let fuzzyPresent = 0;
  for (const [relFile, hunk] of byFile) {
    const body = read(root, relFile);
    if (!body) return false;
    const added = hunk.add.filter((l) => l.trim());
    const removed = hunk.del.filter((l) => l.trim());
    checked += added.length + removed.length;
    if (removed.some((l) => body.includes(l))) return false;
    const substantiveAdded = added.filter((l) => {
      const t = l.trim();
      return t && !t.startsWith("//") && !t.startsWith("#");
    });
    for (const l of substantiveAdded) {
      fuzzyAdded++;
      if (body.includes(l) || normalizedSource(body).includes(normalizedSource(l))) fuzzyPresent++;
    }
    const exactMissing = added.filter((l) => {
      const t = l.trim();
      if (!t || t.startsWith("//") || t.startsWith("#")) return false;
      return !body.includes(l);
    });
    if (exactMissing.length && !substantiveAdded.length) return false;
  }
  if (fuzzyAdded > 0) return fuzzyPresent > 0 && fuzzyPresent >= Math.ceil(fuzzyAdded / 2);
  return checked > 0;
}

function normalizedSource(s) {
  return String(s || "").replace(/\s+/g, "");
}

function patchNeedsSourceLanding(root, rel) {
  if (!fs.existsSync(path.join(root, rel))) return false;
  if (commandOK(root, "git", ["apply", "--reverse", "--check", rel])) return false;
  if (customPatchAppearsLanded(root, rel)) return false;
  return true;
}

export function sourcePatchPendingCount(root, rows) {
  return rows.filter((line) => {
    if (!/FIXED-PENDING-COMMIT|operator commit required|PROVEN\.patch|proven patch/i.test(line)) return false;
    const patches = patchPathsFromLine(line);
    if (!patches.length) return false;
    return patches.some((p) => patchNeedsSourceLanding(root, p));
  }).length;
}

const SOURCE_FIX_PROPOSAL_RE = /\b(?:Proposal:|TODO:|FIXME:|memory-only|source[-_ ]?fix|should (?:add|fix|hash|implement|land|route|truncate)|must (?:add|fix|implement|land|route)|needs? (?:a )?(?:code|implementation|patch|source)|implement(?:ed|ing)? this)/i;
const SOURCE_FIX_LANDED_RE = /\b(?:POST-CHANGE-VALIDATED|committed|source commit|landed|implemented|applied|git:[0-9a-f]{7,40}|commit\s+[`'"]?[0-9a-f]{7,40}|verified clean commit)\b/i;
// The prefix set must track the APPLEWORM SOURCE AUTHORITY list in CLAUDE.md, which includes the
// generated data/skill_index.json catalog and tracked public data/intel/*.json references. Omitting
// `data/` made a correctly-filed
// request that names one of them classify as `unanchored` — "names no tracked path, so no oracle can
// ever retire it" — which is the one bucket the drain is allowed to delete. Measured 2026-09-04:
// 2026-09-03-reachable-parsers-tsv-font-location-misscoped.md names data/reachable_parsers.tsv as its
// only path-to-change and was queued for deterministic drain. Untracked runtime rows under data/ are
// still excluded downstream by the `tracked.has(rel)` filter, so widening the prefix cannot anchor
// generated state.
const SOURCE_PATH_RE = /(?:^|[\s("'`])((?:cmd|internal|runner|scripts|skills|docs|config|campaigns|data)\/[A-Za-z0-9._@%+,:=/-]+)\b/g;
const SOURCE_COMMIT_RE = /\bcommit\s+[`'"]?([0-9a-f]{7,40})\b/ig;

function aliasMemorySourcePaths(text = "", paths = []) {
  const out = new Set(paths);
  const low = String(text || "").toLowerCase();
  if (out.has("runner/hunt-orchestrator.mjs") && (
    low.includes("process probe unavailable") ||
    low.includes("backend worker enumeration") ||
    low.includes("live hunter workers")
  )) {
    out.add("cmd/appleworm-mem/main.go");
  }
  return [...out];
}

// The literal repo paths a piece of prose names, with no ledger-specific aliasing. Split out of
// sourcePathsFromText so the overseer source-request inbox can reuse the exact same extraction
// without inheriting the memory-row alias table, which is tuned for intervention/feedback wording.
function sourcePathsFromTextRaw(text = "") {
  const out = [];
  for (const m of String(text || "").matchAll(SOURCE_PATH_RE)) {
	  const rel = String(m[1] || "")
	      .replace(/:\d+(?:-\d+)?(?::\d+)?$/, "")
	      .replace(/[).,\];]+$/g, "");
    if (!rel || rel.includes("..")) continue;
    if (!/\.(?:go|mjs|js|py|sh|zsh|md|yaml|yml|json|ts|tsx|jsx|txt|tsv)$/.test(rel)) continue;
    out.push(rel);
  }
  return out;
}

function sourcePathsFromText(text = "") {
  return aliasMemorySourcePaths(text, sourcePathsFromTextRaw(text));
}

function memorySourceFixText(row = {}) {
  return [
    row.change,
    row.result,
    row.summary,
    row.detail,
    row.note,
    row.oracle_result,
    row.memory_write,
    row.target,
    row.input,
  ].filter(Boolean).join(" ");
}

function sourcePathsFromCommitRefs(root, text = "") {
  const out = new Set();
  for (const match of String(text || "").matchAll(SOURCE_COMMIT_RE)) {
    try {
      const names = execFileSync("git", ["show", "--pretty=format:", "--name-only", String(match[1])], {
        cwd: root,
        encoding: "utf8",
        maxBuffer: 512 * 1024,
        timeout: 20000,
        stdio: ["ignore", "pipe", "pipe"],
      });
      for (const rel of String(names || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean)) {
        if (SOURCE_PATH_RE.test(` ${rel}`)) out.add(rel);
        SOURCE_PATH_RE.lastIndex = 0;
      }
    } catch {
      // An unavailable commit reference cannot prove implementation.
    }
  }
  return [...out];
}

function memorySourceFixRecords(root, opts = {}) {
  const rows = [
    ...(Array.isArray(opts.interventions) ? opts.interventions.map((row) => ({ row, source: "interventions" })) : jsonl(root, "data/learning/interventions.jsonl", 2000).map((row) => ({ row, source: "interventions" }))),
    ...(Array.isArray(opts.overseerMemory) ? opts.overseerMemory.map((row) => ({ row, source: "overseer-memory" })) : jsonl(root, "data/learning/overseer-memory.jsonl", 400).map((row) => ({ row, source: "overseer-memory" }))),
    ...(Array.isArray(opts.feedback) ? opts.feedback.map((row) => ({ row, source: "feedback" })) : jsonl(root, "data/learning/feedback.jsonl", 4000).map((row) => ({ row, source: "feedback" }))),
  ];
  return rows.map(({ row, source }, index) => {
    const text = memorySourceFixText(row);
    const paths = sourcePathsFromText(text);
    if (SOURCE_FIX_LANDED_RE.test(text) && !/Proposal:/i.test(text)) {
      paths.push(...sourcePathsFromCommitRefs(root, text));
    }
    return {
      row,
      source,
      index,
      unix: rowUnix(row, index + 1),
      text,
      paths: [...new Set(paths)],
    };
  }).filter((r) => {
    if (!r.text || !r.paths.length) return false;
    // Structured issue rows are derivative telemetry generated from doctor,
    // self-audit, and pipeline alerts. Re-ingesting their generic resolver
    // text as a fresh source proposal creates a self-amplifying alert loop.
    if (r.source === "feedback" && String(r.row?.lead || "").startsWith("appleworm-issue:")) return false;
    // A bounded feedback action can name the source files whose already-landed fix it is
    // validating before mutating runtime state (for example, retiring candidate-fixed
    // requests).  `memory_write_kind=none` explicitly says that action is not proposing a
    // durable change.  Do not turn incidental phrases such as "validate source fixes" into a
    // fresh implementation backlog row; retain explicitly labelled proposals so feedback can
    // still originate real source work.
    if (
      r.source === "feedback" &&
      String(r.row?.kind || "") === "action" &&
      String(r.row?.memory_write_kind || "") === "none" &&
      !/(?:\bProposal:|\bTODO:|\bFIXME:|\bmemory-only\b)/i.test(r.text)
    ) return false;
    return true;
  });
}

function sourceFixImplementedLaterByGit(root, path, unix) {
  try {
    const out = execFileSync("git", ["log", "--format=%ct", "--", path], {
      cwd: root,
      encoding: "utf8",
      maxBuffer: 512 * 1024,
      timeout: 20000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    for (const line of String(out || "").split(/\r?\n/)) {
      const ts = Number(line.trim());
      if (Number.isFinite(ts) && ts > unix) return true;
    }
  } catch {
    return false;
  }
  return false;
}

export function memorySourceFixProposals(root, opts = {}) {
  const records = memorySourceFixRecords(root, opts);
  const landed = records.filter((r) => SOURCE_FIX_LANDED_RE.test(r.text) && !/Proposal:/i.test(r.text));
  const seen = new Set();
  const pending = [];
  for (const rec of records) {
    if (!SOURCE_FIX_PROPOSAL_RE.test(rec.text)) continue;
    if (SOURCE_FIX_LANDED_RE.test(rec.text) && !/Proposal:/i.test(rec.text)) continue;
    const implementedLater = landed.some((done) => (
      done.unix >= rec.unix &&
      rec.paths.some((p) => done.paths.includes(p))
    ));
    const gitImplementedLater = !implementedLater && rec.paths.some((p) => sourceFixImplementedLaterByGit(root, p, rec.unix));
    if (implementedLater || gitImplementedLater) continue;
    const fp = clipSignature(`${rec.source}:${rec.paths.join(",")}:${rec.text}`, 140);
    if (seen.has(fp)) continue;
    seen.add(fp);
    pending.push({
      unix: rec.unix,
      source: rec.source,
      paths: rec.paths.slice(0, 4),
      detail: clip(rec.text.replace(/\s+/g, " "), 360),
      fingerprint: fp,
    });
  }
  pending.sort((a, b) => Number(b.unix || 0) - Number(a.unix || 0));
  return pending.slice(0, 12);
}

function normalizeLogEventSignature(text = "") {
  return String(text || "")
    .replace(/0x[0-9a-f]+/ig, "0x#")
    .replace(/\b\d+(?:\.\d+)?(?:ms|s|m|h|gb|%)?\b/ig, "#")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 160);
}

function selfChangeLifecycleKind(line = "") {
  const text = String(line || "").trim();
  if (/^\[overseer\]\s+POST-CHANGE-VALIDATED:/i.test(text)) return "validated";
  if (/^\[overseer\]\s+(?:POST-CHANGE-ROLLBACK|UNCOMMITTED-SELF-CHANGE-REVERTED|VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK):/i.test(text)) return "rollback";
  return "";
}

function selfChangePathKey(line = "") {
  const paths = [...new Set(sourcePathsFromTextRaw(line))].sort();
  return paths.length ? paths.join("\n") : "";
}

function operationalLogEvents(lines = []) {
  const rows = lines.map((line) => ({
    line,
    event: operationalLogEvent(line),
    lifecycle: selfChangeLifecycleKind(line),
    key: selfChangePathKey(line),
  }));
  const laterValidated = new Set();
  const out = [];
  for (let i = rows.length - 1; i >= 0; i -= 1) {
    const row = rows[i];
    if (row.lifecycle === "validated" && row.key) {
      laterValidated.add(row.key);
      continue;
    }
    if (row.event && row.lifecycle === "rollback" && row.key && laterValidated.has(row.key)) continue;
    if (row.event) out.push(row.event);
  }
  return out.reverse();
}

export function operationalLogEvent(line) {
  const text = String(line || "").trim();
  if (!text) return null;
  if (/^\/\//.test(text)) return null;
  if (/^panic\.?$/i.test(text)) return null;

  // Overseer self-change lifecycle records have explicit semantics. Do not
  // infer their health from filenames such as top-recurring-errors.py.
  if (/^\[overseer\]\s+POST-CHANGE-VALIDATED:/i.test(text)) return null;
  if (/^\[overseer\]\s+(?:POST-CHANGE-ROLLBACK|UNCOMMITTED-SELF-CHANGE-REVERTED|VALIDATION-FAILED-SELF-CHANGE-ROLLED-BACK):/i.test(text)) {
    return { type: "error", tags: ["error"], signature: `error:${normalizeLogEventSignature(text)}` };
  }
  if (/^\[overseer\]\s+variant evidence auto-repair:/i.test(text)) return null;
  if (/^\[overseer\]\s+actionable signal\(s\):/i.test(text)) return null;
  // Provider cycle lifecycle summaries carry lead ids, model output, and quoted
  // target diagnostics.  Their payload can legitimately contain words such as
  // "error" (for example an ImageIO guard string), but YIELD/ESCALATE/completed
  // are runner lifecycle shapes. Keep explicit provider error/failure
  // records operational; do not classify successful payload text by keyword.
  if (/^\[[A-Za-z][A-Za-z0-9_-]*\]\s+cycle\s+\d+\s+(?:YIELD\b|ESCALATE\b|completed\b)/i.test(text)) return null;

  // These are structured/prose artifacts that can legitimately contain
  // words like error, timeout, stalled, or Connection invalid without
  // representing live loop health.
  if (/^(?:\*\*)?NO-CHANGE\b/i.test(text)) return null;
  if (/^\[overseer\]\s+Confirms the picture:/i.test(text)) return null;
  if (/^\[overseer\]\s+(?:The\s+)?error profile is unchanged\b/i.test(text)) return null;
  if (/^"(?:XPCErrorDescription|note|next_mutation|surface|evidence)"\s*[:=]/i.test(text)) return null;
  if (/^(?:context=detail=|verify=|Evidence:|Required next conversion:|No victim parser execution\b)/i.test(text)) return null;
  if (/^\s*\[(?:primitive|lead|package|variant|finding)\]\s/i.test(text)) return null;
  if (/^\s*at\s+\S+/i.test(text)) return null;
  if (/^(?:I’m loading|I'm loading|The bootstrap\b|The typed observation\b|Software-substitute attempt completed\b)/i.test(text)) return null;
  if (/^(?:Fresh verify-gate|FRESH re-verify|Exact physical\/session requirements\b|No payload delivered\b|Scope: owned local M2 only\b)/i.test(text)) return null;

  const tags = new Set();
  const operationalPrefix =
    /^\[(?:overseer|hunter|runner|provider|mlx|mlx-ondemand|jackalope|resource|codex|claude)\]/i.test(text) ||
    /^\[[A-Za-z][A-Za-z0-9_-]*\]\s+(?:API Error:|Error:|ERROR\b|FATAL\b)/i.test(text) ||
    /^(?:Error:|ERROR\b|FATAL\b|PANIC:)/i.test(text);
  const explicitRuntimeError =
    operationalPrefix ||
    /\b(?:ENOSPC|EISDIR|EMFILE|ENOMEM|No space left on device|illegal operation on a directory)\b/i.test(text);
  const explicitRuntimeStall =
    (operationalPrefix || /^Error:/i.test(text)) && logStallLine(text);

  if (explicitRuntimeError && LOG_ERROR_RE.test(text)) tags.add("error");
  if (explicitRuntimeStall && logStallLine(text)) tags.add("stall");
  if (operationalPrefix && /usage.?cap|usage limit|capped/i.test(text)) tags.add("cap");
  if (operationalPrefix && /content flag|flagged possible cybersecurity/i.test(text)) tags.add("content_flag");
  const resourceHealthLine =
    /^\[resource\]/i.test(text) ||
    /\b(?:ENOSPC|ENOMEM|No space left on device|disk (?:free|floor|pressure|full|breach)|free disk|low disk|open[_ -]deleted|memory pressure|out of memory|low memory|free memory|memory low|swap|load average|resource posture|resource guard|worker cap)\b/i.test(text);
  if ((operationalPrefix || tags.has("error")) && resourceHealthLine) tags.add("resource");

  if (!tags.size) return null;
  const primary = tags.has("error") ? "error"
    : tags.has("stall") ? "stall"
      : tags.has("cap") ? "cap"
        : tags.has("content_flag") ? "content_flag"
          : "resource";
  return { type: primary, tags: [...tags].sort(), signature: `${primary}:${normalizeLogEventSignature(text)}` };
}

export function logTelemetry(root) {
  const recent = [
    ...recentLogFileLines(root, "hunt.log", 3000),
    ...recentLogFileLines(root, "logs/overseer.out", 1000),
    ...recentLogFileLines(root, "logs/overseer.err", 1000),
  ].filter((l) => actionableLogLine(l) && recentLogLine(l));
  const events = operationalLogEvents(recent);
  const counts = {
    errors: events.filter((e) => e.tags.includes("error")).length,
    stalls: events.filter((e) => e.tags.includes("stall")).length,
    caps: events.filter((e) => e.tags.includes("cap")).length,
    content_flags: events.filter((e) => e.tags.includes("content_flag")).length,
    resource: events.filter((e) => e.tags.includes("resource")).length,
    source_patch_pending: sourcePatchPendingCount(root, recent),
  };
  const signatures = countBy(events.map((e) => ({ sig: e.signature })), (r) => r.sig, 12);
  return { sampled_lines: recent.length, counts, signatures };
}

export function actionableLogLine(line) {
  const text = String(line || "").trim();
  if (!text) return false;
  if (/^\/\//.test(text)) return false;
  if (OVERSEER_SESSION_START_RE.test(text)) return false;
  if (/^\[PASS\]\s/i.test(text)) return false;
  if (/^FEEDBACK LOOP LEDGER\b/i.test(text)) return false;
  if (/^(?:\.\/)?(?:submissions|skills|scripts|cmd|internal|runner)\/[^:\s]+:\d+:/i.test(text)) return false;
  if (/^(?:cmd|internal)\/[^:\s]+_test\.go:\d+:/i.test(text)) return false;
  if (/^\[stderr\]\s+.*(?:\{".*"\}|\[\{.*"\])/i.test(text)) return false;
  if (/^(?:NSError\b|OSLogStore\b|NSLog\(|printf\(|error:&error\];)/.test(text)) return false;
  if (/^(?:\[-\[Sim(?:DiskImageManager|ServiceContext)\b|Unable to locate device set: Error Domain=NSPOSIXErrorDomain\b)/i.test(text)) return false;
  if (/\b(?:CoreSimulatorService connection became invalid|simdiskimaged returned error|SimDiskImageManager services will not be available|Unable to discover any Simulator runtimes|Could not get list of trusted mount directories)\b/i.test(text)) return false;
  if (/^(?:\/bin\/zsh -lc ['"])?python\d*\s+scripts\/top-recurring-errors\.py\b/.test(text)) return false;
  if (/^\/bin\/zsh -lc ['"].*scripts\/top-recurring-errors\.py\b/.test(text)) return false;
  if (/^\d+x\s+\[\d+\s+leads\]\s/i.test(text)) return false;
  if (/^\|.*\|$/.test(text)) return false;
  if (/^[0-9a-f]{7,40}\s+\S/.test(text)) return false;
  if (/^(?:You can run BOTH methods on a parser that has NO dedicated skill\b|The feedback action\/observation, rejected outcome, and reusable fact were recorded\b|Bootstrap is active\. I’m now loading\b)/i.test(text)) return false;
  if (/^(?:The bootstrap confirms the mandatory skill workflow\b|Bootstrap is loaded\. I’m now reading\b|No stock virtual AudioAccessory\/AirPods peer\b|Software-substitute attempt completed\b)/i.test(text)) return false;
  if (/^(?:__block int saw_error\b|saw_error\s*=|return saw_error\b|const char\s*\*?\s*d(?:esc)?\s*=\s*xpc_dictionary_get_string\((?:event|reply|ev), XPC_ERROR_KEY_DESCRIPTION\)|\}\s*else if \(event == XPC_ERROR_CONNECTION_INTERRUPTED\)|withObject:\^\(id recordID, NSError \*err\))/i.test(text)) return false;
  if (/^\/bin\/zsh -lc "rg -n -i /i.test(text)) return false;
  if (/^\s*"LimitLoadToSessionType"\s+=>\s+"Background"/i.test(text)) return false;
  if (/^\|\s+"IOKitDiagnostics"\s+=/i.test(text)) return false;
  if (/^WAIT\s+\d+\s+SAW_ERROR\s+\d+\s*$/i.test(text)) return false;
  if (/^\s*"(?:next_mutation|surface|evidence)":\s+"/i.test(text)) return false;
  if (/^--- evidence \d+ ---$/i.test(text)) return false;
  if (/^(?:The \d+-record aggregate\b|Verification passed for both affected Go packages\b)/i.test(text)) return false;
  if (/^(?:Thus retry-later\/transient-infra\b|`python\d* scripts\/top-recurring-errors\.py\b|The root cause is already structurally addressed\b)/i.test(text)) return false;
  if (/^(?:Score the contract for hidden zeroes\b|For Gatekeeper\/delivery\/red-team material\b|CORRECTION \(evidence:)/i.test(text)) return false;
  if (/^(?:superpowers-codex\b|\*\*In Claude Code:\*\*|\*\*In other environments:\*\*|The twin of GATE \d+\b)/i.test(text)) return false;
  if (/^(?:description: The GENERAL build-your-own-harness playbook\b|Fire the boundary once\b|When the leaf is\b|The confirmed AppleH\d+SW\b|Report plaintext-form body\b|<!-- @inventory\b|submissions\/quarantine\/)/i.test(text)) return false;
  if (/^(?:You are APPLEWORM, autonomous macOS vulnerability researcher\b|The bootstrap requires the systematic-debugging workflow\b|• Run follow-up observation\b)/i.test(text)) return false;
  if (/^\/bin\/zsh -lc ['"].*(?:\.\/bin\/appleworm-mem feedback observation|\.\/bin\/appleworm-mem feedback summary|mkdir -p work\/leads\/yield_feedback-transient-infra)\b/i.test(text)) return false;
  if (/^\s*at\b.*runner\/node_modules\/@anthropic-ai\/claude-agent-sdk\/sdk\.mjs/i.test(text)) return false;
  // Do not let the alert report count its own previous summary as a fresh
  // error/stall signature.
  if (/^\[overseer\] pipeline alerts:/i.test(text)) return false;
  if (/^\[(?:intel|usage)\](?:\s|$)/i.test(text)) return false;
  // The overseer logs usage-cap/fallback context separately. A bare model-wrapper
  // exit line has no root cause and dominated the error metric after recovery.
  if (/^\[overseer\] error: Claude Code process exited with code \d+$/i.test(text)) return false;
  if (/^\[overseer\] Claude usage-capped; running Codex fallback\b/i.test(text)) return false;
  if (/^\[codex\] cycle \d+ on .*Claude usage cap active/i.test(text)) return false;
  if (/^\[provider\] Claude already usage-capped at startup -> codex\b/i.test(text)) return false;
  if (/^denied_baseline path=.*\berrno=\d+\(.*error/i.test(text)) return false;
  if (/^(?:You are APPLEWORM resuming a CONFIRMED lead\.|MAXIMIZE IMPACT\b|MTE\/SIP: this host reports\b)/i.test(text)) return false;
  if (/^(?:You are APPLEWORM, an autonomous macOS vulnerability researcher\.|SURFACE PRIORITY\b|BUILD YOUR OWN HARNESS\b|YIELD PLAN\b|BOUNTY-YIELD RULE:|ESCALATION INTEL RULE:|When you record an attempt with\b|SELF-AUDIT \(health \+ GOAL-DIRECTED methodology state)/i.test(text)) return false;
  if (/^(?:\([a-z]\)\s+[A-Z][A-Z -]+—|LEAD WORKSPACE \/ KNOWLEDGEBASE:|DISK DISCIPLINE\b|HOST SAFETY\b|Bootstrap loaded the mandatory skill protocol\.|STRATEGY MEMORY\b|LEARNED HUNTING KNOWLEDGE\b)/i.test(text)) return false;
  if (/^(?:SXPC:|\[\[NSFileManager defaultManager\]\s+(?:removeItemAtPath|createDirectoryAtPath|createSymbolicLinkAtPath):|\[plist writeToFile:|NSData \*direct = \[NSData dataWithContentsOfFile:)/i.test(text)) return false;
  if (/^\[poc\]\[.*\]\s+proxy error: Error Domain=NSCocoaErrorDomain Code=\d+ .*com\.apple\.BluetoothServices was invalidated/i.test(text)) return false;
  if (/^REACH\([^)]+\): .*ERROR Connection invalid\b/i.test(text)) return false;
  if (/^Sharing\[[^\]]+\]\s+<[^>]+>:\s+.*(?:objc_msgSend|__block_descriptor|errorWithDomain:code:userInfo:|NSError|NSFileHandle)/i.test(text)) return false;
  if (/^\[stderr\]\s+\/\S+(?:\\u0000|\u0000)\s*(?:adrp|add|sub|mov|madd|mul|ldr|ldp|str|stp|cmp|ccmp|b\.[a-z]+|bl|ret)\b/i.test(text)) return false;
  if (/^(?:Hardware note \(capture host\):|FRESH re-verify \d+F\d+ sandboxed:|<!-- No Target Flag section emitted:|next:\s+com\.apple\.BluetoothServices\b)/i.test(text)) return false;
  if (/^\/bin\/zsh -lc ".*\/bin\/appleworm-mem feedback observation\b/i.test(text)) return false;
  if (/^\/bin\/zsh -lc "bin\/appleworm-mem feedback observation\b/i.test(text)) return false;
  if (/^\{"unix":\d+,"id":"[^"]+","kind":"observation","lead":/i.test(text)) return false;
  if (/^\s*"lead_key":\s*"[^"]+",?\s*$/i.test(text)) return false;
  if (/^\[stderr\]\s+✓\s/i.test(text)) return false;
  if (/^\[stderr\]\s+diff --git a\/work\/leads\//i.test(text)) return false;
  if (/EISDIR:.*logs\/claude-debug\b/i.test(text)) return false;
  // Optional-path git probes are noisy when a runtime work artifact is absent; they
  // should not mask real source-control failures or target crash/error signatures.
  if (/^fatal: pathspec '.*' did not match any files$/i.test(text)) return false;
  if (/^ERROR\s+\|\s+core\s+\|\s+FacedancerApp failed to autodetect any Facedancer devices\./i.test(text)) return false;
  if (/^ERROR\s+\|\s+core\s+\|\s+specifying backend with:\s+BACKEND=/i.test(text)) return false;
  if (/^facedancer\.errors\.DeviceNotFoundError:\s+FacedancerApp failed to autodetect any Facedancer devices\./i.test(text)) return false;
  // Hunt logs include prompt text, markdown diffs, and memory excerpts. Those can
  // contain words like panic, timeout, stale, or ERROR without being live process
  // failures. Keep operational bracketed records and stack traces; drop prose.
  if (/^(?:[+#]|-\s|\.system\/|data\/|Use\b|Assume\b|Variant staging\b|Create and scaffold\b|Install Codex\b|verify-vm\b|THUMBNAIL_[A-Z_]+\b|RUNTIME HOST FACT:|Run every on-target PoC\b|COST\/DISK\/HOST-SAFETY:|CURRENT MEMORY\b|\*\*NO-CHANGE:\*\*|NO-CHANGE:|State the trust frame concretely:|Take the minimized trigger\b|This gate applies when\b|Opposite edge:|In the lab, install\b|For overseer changes\b|Canonical rulebook\b|GATE \d+\b|If a report category\b|Load the matching skill\b|Once authorized\b|Read `MEMORY\.md`|Before calling\b|After the oracle\b|memory_write:|description: Use\b|description: Run any kernel\b|The artifact this skill is responsible for\b|Connection success, late-stage error\b|The rulebook is confirmed\b|static void on_alarm\b|kr, mach_error_string\b|When to use it: ANY lead\b|The hunt host is headless\b|What it does \(see cmd\/appleworm-mem\/verifyvm\.go\)|Flags: exactly one\b|Never leave a stray emulation\b|On `kIOReturnNotPrivileged`|Also: a panic in the VM\b|A VM panic is a runtime artifact\b|An IOKit external-method selector\b|The single biggest false-wall\b|✓\s|name:\s+_[a-z0-9_-]+\b|dir:\s+\/var\/db\/|gecos:\s+|\.\/bin\/appleworm-mem feedback observation\b)/i.test(text)) return false;
  if (/^\[overseer\]\s+Confirms the picture:/i.test(text)) return false;
  if (/^\[overseer\]\s+(?:The\s+)?error profile is unchanged\b/i.test(text)) return false;
  if (/^(?:description:\s+Component dossier\b|Source memory:\s+`|-memory-write string\b)/i.test(text)) return false;
  if (/^CONVERSION LEAD \(stage=primitive\):/i.test(text)) return false;
  if (/sysmon request failed (?:with )?error: sysmond service not found/i.test(text)) return false;
  if (/^zsh:\d+:\s+no such file or directory:\s+\/usr\/bin\/timeout\b/i.test(text)) return false;
  if (/^\/usr\/bin\/timeout\s+\d+\s+xcrun\s+devicectl\s+list\s+devices\b/i.test(text)) return false;
  if (/^jetsam memory limit \((?:active|inactive), soft\)\s+=\s+\d+\s+MB\b/i.test(text)) return false;
  if (/^mach_error_string\(kr\)\);$/i.test(text)) return false;
  if (/^(?:Exact physical\/session requirements were recorded\b|No payload was delivered\b|Scope: owned local M\d+\b|The typed observation and reusable fact were recorded\b|Resume condition: attach\b|The bootstrap confirms\b|The memory oracle shows\b|No software substitute available\b|The fresh cycle’s cheap filter\b)/i.test(text)) return false;
  if (/^\s*"(?:root|run_root|tmp_dir|run_tmp_dir|evidence_dir|notes_dir|manifest_path)":\s*"work\/leads\//i.test(text)) return false;
  if (/^\*\*.*(?:do NOT re-(?:grind|derive)|NOW AUDITED|CONFIRMED AGAIN|RUNTIME-CONFIRMED|HOST REGRESSED|FORWARD-SOURCE GATE)/i.test(text)) return false;
  if (/^\[stderr\]\s+→\s+Load the required APPLEWORM\b/i.test(text)) return false;
  if (/^root="\$PWD\/work\/leads\//i.test(text)) return false;
  if (/^find "\$HOME\/Library\/Logs\/DiagnosticReports"\s+\/Library\/Logs\/DiagnosticReports\b/i.test(text)) return false;
  if (/^pkill -x DiskImageMounter\b/i.test(text)) return false;
  if (/^\s*(?:while\s*\(|if\s*\(|uint\d*_t\s+\*|static\s+uint\d*_t\s+\*build_payload|\/\/ default\b|puts\("NO_CRASH_OR_PANIC)/i.test(text)) return false;
  if (/^work\/leads\/[^:\s]+\/evidence\/[^:\s]+\.(?:txt|json|log|plist)$/i.test(text)) return false;
  if (/^\s*(?:score an attempt|pair stale|exit timeout|flagged\|crashed\|leaked\|parsed\|hold\|rejected\|timeout\|infra_error)\b/i.test(text)) return false;
  if (/^work\/[^:\s]+:\d+:/i.test(text)) return false;
  if (/^\s*\}?\s*catch\s*\{.*\berror\b/i.test(text)) return false;
  if (/^\s*(?:\d+\.|#+\.)\s/.test(text)) return false;
  if (/^\s*(?:\*\*WHEN\b|\| \*\*)/.test(text)) return false;
  if (/^\[runner up\]\s+run=.*\bcodex-timeout\/stall=/i.test(text)) return false;
  if (/^\s*\[(?:primitive|flag|V)\]\s/i.test(text)) return false;
  return true;
}

export function recentLogLine(line, nowSec = now()) {
  const text = String(line || "").trim();
  const m = text.match(/^(?:\[)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)(?:\])?/);
  if (!m) return true;
  const ts = Date.parse(m[1]);
  if (!Number.isFinite(ts)) return true;
  return nowSec - Math.floor(ts / 1000) <= LOG_TELEMETRY_WINDOW_SEC;
}

function statusCounts(rows) {
  const out = {};
  for (const r of Array.isArray(rows) ? rows : []) {
    const status = String(r.status || "unknown");
    out[status] = (out[status] || 0) + 1;
  }
  return out;
}

function clip(s, n = 180) {
  s = String(s || "").replace(/\s+/g, " ").trim();
  return s.length > n ? `${s.slice(0, n - 1)}...` : s;
}

function shellQuote(s = "") {
  return `'${String(s || "").replace(/'/g, `'\\''`)}'`;
}

function signatureHash(s = "") {
  let h = 0x811c9dc5;
  for (const ch of String(s || "")) {
    h ^= ch.charCodeAt(0);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

function clipSignature(s, n = 120) {
  const value = String(s || "").replace(/\s+/g, " ").trim();
  if (value.length <= n) return value;
  const suffix = `#${signatureHash(value)}`;
  const headLen = Math.max(1, n - suffix.length);
  const head = value.slice(0, headLen).replace(/[\s:;,_-]+$/g, "");
  return `${head}${suffix}`;
}

// A clipSignature() result longer than its budget is `head#<hash of the
// UNclipped input>`. Two producers that clip the same logical signature from
// differently-widened inputs (error side: normalized message; recovery side:
// the resolution_key text recorded from an earlier, wider render) share the
// identical truncated head but carry different hashes. The head is the only
// canonical identity they share, so compare clipped signatures by head. Heads
// cut at different widths are truncations of one signature, so the shorter
// head must be a prefix of the longer one.
function clippedSignatureHead(sig = "") {
  const m = /^(.+)#[0-9a-f]{8}$/.exec(String(sig || ""));
  return m ? m[1] : "";
}

function clippedSignaturesSameIdentity(a = "", b = "") {
  const ha = clippedSignatureHead(a);
  const hb = clippedSignatureHead(b);
  return Boolean(ha && hb && (ha.startsWith(hb) || hb.startsWith(ha)));
}

function structuredFeedbackToken(value, fallback = "unknown", max = 72) {
  const raw = String(value || "").trim();
  if (!raw) return fallback;
  const normalized = raw
    .slice(0, 500)
    .replace(/0x[0-9a-fA-F]+/g, "0xH")
    .replace(/(^|[\s=:(\["'])\/\S+/g, "$1P")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  const slug = normalized
    .replace(/[^a-z0-9._:+/-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  return clipSignature(slug || fallback, max);
}

const absentHardwareRe = String.raw`(?:no|missing|absent|without|lacks?|not\s+connected|not\s+attached|not\s+present|requires?|needs?|host\s+lacks|cheap-skips?|cheap\s+filter|pre-lease|stop\s+gate)`;

function nearAbsentHardware(text, terms) {
  const re = new RegExp(
    String.raw`\b${absentHardwareRe}\b[\s\S]{0,120}\b(?:${terms})\b|\b(?:${terms})\b[\s\S]{0,120}\b${absentHardwareRe}\b`,
    "i",
  );
  return re.test(text);
}

function explicitPhysicalRequirement(text, terms) {
  const re = new RegExp(
    String.raw`\bphysical\s+paired\b[\s\S]{0,100}\b(?:${terms})\b[\s\S]{0,80}\brequired\b|\b(?:${terms})\b[\s\S]{0,40}\bsession\s+is\s+required\b`,
    "i",
  );
  return re.test(text);
}

function managedDiskImageGate(text) {
	if (!/\b(?:disk\s+image|diskimagemounter|diskimages2|diskimagesiod|hdiutil|applearchive|aea|dmg)\b/i.test(text)) return false;
	if (/\b(?:external\s+volume|removable|physical\s+(?:volume|media)|usb\/sd|sd\s+reader|\.trashes)\b/i.test(text)) return false;
	return /\b(?:device not configured|diskimagesiod absent|managed host|pre-victim gate|normal context|sip-on gui vm)\b/i.test(text);
}

function buildDiffOnlyGate(text) {
  return /\bno re-diff trigger\b/i.test(text) &&
    /\bre-?open only on (?:a\s+)?(?:new\s+)?build bump\b/i.test(text);
}

function tartResourceGate(text) {
  if (!/\b(?:tart|verify-vm|guest boot|pre-guest|clone failed|utimes\(2\)|base vm|vm base|available tart bases|tart_root_writable|zero sip-on)\b/i.test(text)) return false;
  return /\b(?:transient-infra|failed before guest|clone failed|utimes\(2\)|boot_timeout|no target verdict|sip disabled|both bases stopped|no payload delivered|no payload ran|available tart bases|zero sip-on|base drift|tart drift)\b/i.test(text);
}

function guiSessionGate(text) {
  if (!/\b(?:cgssessionscreenislocked|screenislocked|screen locked|locked gui|console unlock|operator unlock|unlocked gui|gui session|screen-sharing|login\.keychain|keychain|errsecinternalcomponent|headless|normal unsandboxed gui|operator session|managed verify-gate|nested sandbox|pgrep\/sysmond|log show exit64)\b/i.test(text)) return false;
  return /\b(?:locked|no unlock|unlock creds|headless|inaccessible|retry only|rerun|blocks?|requires?|needs?|presenting autofill|screen-sharing|errsecinternalcomponent|nested sandbox)\b/i.test(text);
}

export function hardwareGateLabel(row = {}) {
  if (row.hardware_gated && String(row.hardware_label || "").trim()) {
    return String(row.hardware_label || "").trim();
  }
	const text = `${row.lead || row.lead_key || row.target || row.package_dir || ""} ${row.next_mutation || row.next || ""} ${row.surface || ""}`.toLowerCase();
	if (!text) return "";
	if (managedDiskImageGate(text)) return "an unlocked GUI/console session";
	if (buildDiffOnlyGate(text)) return "";
	if (tartResourceGate(text)) return "a healthy SIP-on Tart/verify-vm lane";

	if (
    nearAbsentHardware(text, String.raw`companion|paired\s+(?:iphone|ipad|device)|lockdown`) ||
    explicitPhysicalRequirement(text, String.raw`uc|universal\s+control|iphone[- ]?mirroring|companionlink|companion|iphone|ipad`)
  ) {
    return "a paired companion device (iPhone/iPad via Universal Control/Handoff)";
  }

  if (nearAbsentHardware(text, String.raw`iphone|ios\s+device|mirroring`)) return "a paired iPhone";
  if (nearAbsentHardware(text, String.raw`ipad|sidecar`)) return "a paired iPad";

  if (
    nearAbsentHardware(text, String.raw`bluetooth|bt\s+audio|airpods|audio\s+accessor(?:y|ies)|peripheral|accessory`)
    || (/\bcorebluetooth\b/i.test(text) && /\b(?:no\s+controller|unsupported|no\s+retained\s+capture|accepted\s+injector)\b/i.test(text))
  ) {
    if (/audioaccessor|audio\s+accessor|bt\s+audio|airpods|headset|wx\s+route|smartrouting/i.test(text)) {
      return "a connected Bluetooth audio accessory/peripheral";
    }
    return "a connected Bluetooth/Continuity peer or proximity peripheral";
  }

  if (
    nearAbsentHardware(text, String.raw`external\s+volume|removable|physical\s+(?:volume|media)|usb\/sd|sd\s+reader|\/volumes|\.trashes`)
  ) {
    return "a physical removable volume with non-attacker-planted contents";
  }

  if (
    nearAbsentHardware(text, String.raw`smb|smb\s+(?:server|listener|session)|owned\s+smb|mount_smbfs|netfsmounturlsync|netauth|netauthsysagent|tcp\/445`) ||
    /\b(?:retry only with live owned smb|live owned smb server\/session|no smb mount|no smb listener|no smb mount\/listener|no configured smb service\/listener|tcp\/445 operation not permitted)\b/i.test(text)
  ) {
    return "an SMB/NetAuth producer session";
  }

  if (
    nearAbsentHardware(text, String.raw`usb|usbserial|ftdi|cynthion|apollo|dfu|uasp|dockchannel`)
  ) {
    return "a USB device";
  }

  if (
    nearAbsentHardware(text, String.raw`thunderbolt|drom|spi\s+programmer|thunderspy`)
	) {
		return "Thunderbolt/SPI hardware";
	}

	if (guiSessionGate(text)) return "an unlocked GUI/console session";

	if (
		/\b(?:hardware[- ]hold|hw[- ]hold|blocked\s+on\s+hardware)\b/i.test(text) ||
		nearAbsentHardware(text, String.raw`hardware|peripheral|accessory|\bdevice\b`)
	) {
    return "specific hardware";
  }

  return "";
}

export function hardwareSynthesisPlan(row = {}) {
  if (row.hardware_gated && String(row.hardware_synthesis || "").trim()) {
    return String(row.hardware_synthesis || "").trim();
  }
  const text = `${row.lead || row.lead_key || row.target || row.package_dir || ""} ${row.next_mutation || row.next || ""} ${row.surface || ""}`.toLowerCase();
  const label = hardwareGateLabel(row).toLowerCase();
  if (!label) return "";
  if (/tart|verify-vm|guest boot|pre-guest|clone failed|utimes\(2\)|base vm|vm base|tart_root_writable/.test(text) || /tart|verify-vm/.test(label)) {
    return "resource-gate audit required once: run doctor plus SIP-on/off verify-vm smoke, repair or refresh Tart bases if unhealthy, otherwise keep parked until a fresh SIP-on VM lane exists";
  }
  if (/cgssessionscreenislocked|screenislocked|screen locked|locked gui|console unlock|operator unlock|unlocked gui|gui session|screen-sharing|login\.keychain|keychain|errsecinternalcomponent|headless/.test(text) || /gui|console/.test(label)) {
    return "resource-gate audit required once: record locked/unlocked GUI and keychain state; only resume proof work after an unlocked stock GUI or explicit operator-provided signing/session state exists";
  }
  if (/smb|mount_smbfs|netfsmounturlsync|netauth|tcp\/445/.test(text)) {
    return "synthesis audit required once: try local/VM/container SMB producer and benign NetAuthSysAgent activation controls; final proof needs a real owned SMB session if no faithful substitute exists";
  }
  if (/external\s+volume|removable|physical\s+(?:volume|media)|usb\/sd|sd\s+reader|\/volumes|\.trashes/.test(text)) {
    return "synthetic preflight allowed: disk image/loopback can test plumbing, but final Gate-0 proof needs a physical removable volume with Finder/planted-by-victim unpredictable bytes and denied-baseline provenance";
  }
  if (/companion|paired\s+(?:iphone|ipad|device)|iphone|ipad|mirroring|universal\s+control|handoff|sidecar|lockdown/.test(text)) {
    return "synthesis audit required once: check Simulator/CoreDevice, Mirroring/Universal-Control state, AutoFill endpoint, or local endpoint substitution; final proof needs a real paired companion path if no faithful substitute exists";
  }
  if (/bluetooth|bt\s+audio|airpods|audio\s+accessor|peripheral|proximity|nearbyaction|nearbyinfo|smartrouting|wx\s+route/.test(text)) {
    return "synthesis audit required once: check paired-but-disconnected devices, CoreBluetooth/BLE advertisement replay, virtual HID/audio routes, or protocol-level stubs; final proof needs a connected target peripheral/proximity state if no faithful substitute exists";
  }
  return "synthesis audit required once: determine whether a software harness, virtual device, or protocol replay can exercise the same boundary before parking as physical-only";
}

export function isHardwareGatedEscalation(row = {}) {
  if (row.hardware_gated) return true;
  return hardwareGateLabel(row) !== "";
}

export function submissionLeadPackageName(raw = "") {
  const parts = String(raw || "")
    .trim()
    .replace(/^yield:/, "")
    .replace(/^\.\//, "")
    .split(/[\\/]+/)
    .filter(Boolean);
  const idx = parts.lastIndexOf("submissions");
  if (idx < 0) return "";
  let nameIdx = idx + 1;
  if (parts[nameIdx] === "quarantine") nameIdx += 1;
  return parts[nameIdx] || "";
}

export function partitionHardwareGatedSubmissionQueue(queue = [], escalations = []) {
  const parked = (Array.isArray(escalations) ? escalations : [])
    .filter((r) => r.hardware_gated || isHardwareGatedEscalation(r))
    .map((r) => ({
      ...r,
      package_name: submissionLeadPackageName(r.lead || r.lead_key || r.target || ""),
      hardware_label: r.hardware_label || hardwareGateLabel(r),
    }))
    .filter((r) => r.package_name);
  const parkedNames = new Set(parked.map((r) => r.package_name));
  const normal = [];
  const parkedQueueRows = [];
  for (const row of Array.isArray(queue) ? queue : []) {
    const packageName = submissionLeadPackageName(row.target || row.lead || row.lead_key || row.package_dir || "");
    if (packageName && parkedNames.has(packageName)) parkedQueueRows.push(row);
    else normal.push(row);
  }
  return { queue: normal, hardware_gated: parked, hardware_gated_queue_rows: parkedQueueRows };
}

export function canonicalEscalationHealthKey(row = {}) {
  const lead = String(row.lead || row.lead_key || row.target || row.package_dir || "").trim();
  const packageName = submissionLeadPackageName(lead);
  if (packageName) return `submission:${packageName}`;
  return lead.toLowerCase().replace(/^yield:/, "");
}

function escalationPackageNames(row = {}) {
  const out = new Set();
  for (const raw of [row.lead, row.lead_key, row.target, row.package_dir, row.evidence, row.next, row.next_mutation]) {
    const name = submissionLeadPackageName(raw);
    if (name) out.add(name);
  }
  const lead = String(row.lead || row.lead_key || row.target || "").trim().replace(/^yield:/, "");
  if (lead && !/[\\/:]/.test(lead)) out.add(lead);
  return [...out].filter(Boolean);
}

function packageStatusForSubmissionName(root, name = "") {
  const clean = String(name || "").trim();
  if (!clean) return "";
  for (const base of ["submissions", "submissions/quarantine", "submissions/sent"]) {
    const dir = path.join(root, base, clean);
    try {
      if (!fs.statSync(dir).isDirectory()) continue;
    } catch {
      continue;
    }
    const status = readPackageStatusFromDir(root, dir);
    if (status) return status;
  }
  return "";
}

function escalationPackageStatus(root, row = {}) {
  for (const name of escalationPackageNames(row)) {
    const status = packageStatusForSubmissionName(root, name);
    if (status) return status;
  }
  return "";
}

function escalationSubmittedPackage(row = {}) {
  if (row.impact_tier_change) return false;
  return canonicalPackageStatus(row.package_status || row.packageStatus || "") === "sent";
}

function escalationPreTargetBlocked(row = {}) {
  return row.pre_target_blocked === true || row.preTargetBlocked === true;
}

// escalationStaleCooldownParked: the Go scheduler (StaleCooldownRemaining, enforced by
// lease and NextEscalation) is holding this lead out on its typed no-progress backoff.
// That is a held state with freshness, not a lead still burning cycles, so the
// "escalation stuck" alert must not fire for it. Once the cooldown lapses the row is
// eligible again and the alert resumes if it keeps getting attempted.
export function escalationStaleCooldownParked(row = {}) {
  return Number(row.stale_cooldown_remaining_sec || 0) > 0;
}

function escalationCoveredByCurrentYieldQueue(row = {}, queue = []) {
  const key = canonicalEscalationHealthKey(row);
  if (!key.startsWith("chain-lane-cluster:")) return false;
  return (Array.isArray(queue) ? queue : []).some((item) => (
    String(item?.kind || "") === QUEUE_KIND.CHAIN_LANE_CLUSTER &&
    canonicalEscalationHealthKey(item) === key
  ));
}

export function healthEscalationsForAlerts(escalations = [], queue = []) {
  return dedupeEscalationsForHealth(escalations).filter((row) => (
    !escalationSubmittedPackage(row) &&
    !escalationCoveredByCurrentYieldQueue(row, queue)
  ));
}

function hardwareCoverageIdentityKeys(row = {}) {
  const raw = String(row.lead || row.lead_key || row.target || row.package_dir || "").trim().toLowerCase();
  const base = canonicalEscalationHealthKey(row);
  const out = new Set([base].filter(Boolean));
  const stripped = raw.replace(/^yield:/, "");
  if (stripped) out.add(stripped);
  if (stripped.includes(":")) out.add(stripped.replace(/:/g, "_"));
  if (stripped.includes("_")) out.add(stripped.replace(/_/g, ":"));
  const yieldHardware = stripped.match(/^yield-hardware-synthesis-([a-z0-9._-]+)$/);
  if (yieldHardware) out.add(`hardware-synthesis:${yieldHardware[1]}`);
  const colonHardware = stripped.match(/^hardware-synthesis:([a-z0-9._:-]+)$/);
  if (colonHardware) out.add(`yield-hardware-synthesis-${colonHardware[1].replace(/:/g, "-")}`);
  if (/^combined-vicinity_[a-z0-9._-]+$/.test(stripped)) {
    out.add(`combined-vicinity:${stripped.slice("combined-vicinity_".length).replace(/_/g, ":")}`);
  }
  if (/^combined-vicinity:[a-z0-9._:-]+$/.test(stripped)) {
    out.add(`combined-vicinity_${stripped.slice("combined-vicinity:".length).replace(/:/g, "_")}`);
  }
  return [...out].filter(Boolean);
}

function hardwareSynthesisAdminIdentity(raw = "") {
  const key = String(raw || "").trim().toLowerCase().replace(/^yield:/, "");
  return key.startsWith("hardware-synthesis:") ||
    key.startsWith("hardware-synthesis_") ||
    key.startsWith("yield-hardware-synthesis-") ||
    key.startsWith("capability-opportunity:") ||
    key.startsWith("capability-opportunity_") ||
    key.startsWith("blocker-unlock:") ||
    key.startsWith("blocker-unlock_");
}

function hardwareSynthesisSourceEligible(row = {}) {
  const kind = String(row.kind || "").trim().toLowerCase();
  if (kind === QUEUE_KIND.HARDWARE_SYNTHESIS || kind === QUEUE_KIND.CAPABILITY_OPPORTUNITY || kind === QUEUE_KIND.BLOCKER_UNLOCK) return false;
  if (String(row.status || "").trim().toLowerCase() === "unlock-task") return false;
  return ![
    row.lead,
    row.lead_key,
    row.target,
    row.package_dir,
  ].some(hardwareSynthesisAdminIdentity);
}

function sanitizedHardwareSynthesisRelatedLeadKeys(row = {}) {
  if (!Array.isArray(row?.related_lead_keys)) return row?.related_lead_keys;
  if (String(row?.kind || "") !== QUEUE_KIND.HARDWARE_SYNTHESIS) return [...row.related_lead_keys];
  return row.related_lead_keys
    .map((key) => String(key).trim())
    .filter((key) => key && !hardwareSynthesisAdminIdentity(key));
}

function hardwareCoverageClass(row = {}) {
  const label = String(row.hardware_label || hardwareGateLabel(row) || "").trim().toLowerCase();
  const synthesis = String(row.kind || "") === QUEUE_KIND.HARDWARE_SYNTHESIS
    ? [row.target, row.lead, row.lead_key, row.why, row.required_artifact].filter(Boolean).join(" ").toLowerCase()
    : "";
  const text = `${label} ${synthesis}`.trim();
  if (!text) return "";
  if (/tart|verify-vm|sip[- ]?on|vm lane|hardware-synthesis:tart-vm/.test(text)) return "tart-vm";
  if (/gui|console|unlock|screen|keychain|hardware-synthesis:gui-session/.test(text)) return "gui-session";
  if (/\bbluetooth\b|bt\s+audio|airpods|audio\s+accessor|nearbyaction|nearbyinfo|smartrouting|wx\s+route/.test(text)) return "bluetooth";
  if (/paired\s+companion|paired\s+iphone|paired\s+ipad|iphone[- ]?mirroring|universal\s+control|handoff|sidecar|lockdown|\brti\b|autofill|continuity|hardware-synthesis:companion/.test(text)) return "companion";
  if (/external\s+volume|removable|physical\s+(?:volume|media)|usb\/sd|sd\s+reader|\/volumes|\.trashes|trash-carveout|hardware-synthesis:external-volume/.test(text)) return "external-volume";
  if (/smb|mount_smbfs|netfsmounturlsync|netauth|tcp\/445|hardware-synthesis:smb-netauth/.test(text)) return "smb-netauth";
  if (/usb-device|usb\/dfu|usbserial|ftdi|cynthion|apollo|\bdfu\b|\buasp\b|dockchannel|\ba usb device\b/.test(text)) return "usb-device";
  if (/thunderbolt|\bdrom\b|spi\s+programmer|thunderspy|hardware-synthesis:thunderbolt/.test(text)) return "thunderbolt";
  if (/\bnfc\b|smartcard|smart\s+card|hardware-synthesis:nfc-smartcard/.test(text)) return "nfc-smartcard";
  if (/camera|microphone|hardware-synthesis:av-capture-device/.test(text)) return "av-capture-device";
  if (/hardware-synthesis:specific\b|\bspecific(?:\s+hardware)?(?:\s+blocker)?\b/.test(text)) return "specific";
  return label;
}

function capabilityGateHealthy(capabilityGates = {}, key = "") {
  const rows = Array.isArray(capabilityGates?.rows) ? capabilityGates.rows : [];
  const row = rows.find((r) => String(r.key || "") === key);
  return Boolean(row && row.present && row.fresh && String(row.configured || "").trim() && String(row.latest_state || "").toLowerCase() === "healthy");
}

function tartCapabilityRecovered(capabilityGates = {}) {
  return capabilityGateHealthy(capabilityGates, "sip-on-tart") && capabilityGateHealthy(capabilityGates, "verify-vm-tart");
}

// tartRecoveryServesRow bounds a host-exact Tart recovery to the leads it can speak for.
//
// capabilityGateHealth proves exactly one thing: the CONFIGURED host-exact bases exist and
// pass smoke. config/lab-resources.yaml declares Tart bases as a build+SIP+role set, so a
// lead that names a different typed build needs an image the smoke never touched. Treating
// the class-level green light as instance-level proof re-admitted every lead parked on an
// absent historical cve-victim base, and each re-admission burned a cycle re-deriving the
// same PRE_TARGET transient-infra/tart-vm blocker.
//
// Both sides are typed: row.build comes from the escalation ledger, served_builds from the
// lab inventory intersected with the images that exist. A row with no typed build makes no
// instance claim, and an unreadable inventory cannot refute one; both keep the previous
// class-level behaviour so a genuine host-wide outage still recovers normally.
export function tartRecoveryServesRow(row = {}, capabilityGates = {}) {
  const need = String(row?.build || "").trim().toLowerCase();
  if (!need) return true;
  const served = new Set(
    (Array.isArray(capabilityGates?.served_builds) ? capabilityGates.served_builds : [])
      .map((b) => String(b || "").trim().toLowerCase())
      .filter(Boolean),
  );
  if (!served.size) return true;
  return served.has(need);
}

function recoveredTartHardwareGate(row = {}, capabilityGates = {}) {
  if (!tartCapabilityRecovered(capabilityGates)) return false;
  if (!tartRecoveryServesRow(row, capabilityGates)) return false;
  const text = rowText(row).toLowerCase();
  const label = String(row.hardware_label || hardwareGateLabel(row) || "").toLowerCase();
  const synthesis = String(row.hardware_synthesis || "").toLowerCase();
  return tartResourceGate(text) || /\b(?:tart|verify-vm|sip[- ]?on)\b/.test(`${label} ${synthesis}`);
}

export function resolvedHardwareSynthesisGate(row = {}) {
  if (row.hardware_synthesis_resolved === true) return true;
  const text = rowText(row).toLowerCase().replace(/\s+/g, " ").trim();
  if (!text) return false;
  const hasAny = (...terms) => terms.some((term) => text.includes(term));
  if (text.includes("hardware/state blocker") && text.includes("keep open") && text.includes("parked")) return true;
  if (text.includes("after synthesis audit") && text.includes("keep parked")) return true;
  if (hasAny("fresh synthesis audit", "fresh shared audit", "shared synthesis audit", "shared 25f84 synthesis audit")) return true;
  if (
    text.includes("synthesis audit") &&
    hasAny("no configured smb service/listener", "stock producers stop before netauthsysagent") &&
    hasAny("retry only after an owned smb session", "retry only with an owned smb session")
  ) return true;
  if (text.includes("no new") && text.includes("delta") && hasAny("owned smb/session", "smb session", "smb/server", "endpoint delta")) return true;
  if (text.includes("retry only after") && text.includes("delta") && hasAny("owned smb", "smb/session", "smb session", "endpoint delta")) return true;
  if (text.includes("cgssessionscreenislocked") && hasAny("no operator unlock", "no unlock creds", "locked since")) return true;
  if (hasAny("fresh verify-gate", "pre-parser") && hasAny("controllerinfo nil", "power0", "no distinct peer replay capture")) return true;
  return false;
}

function activeHardwareGatedEscalations(rows = [], capabilityGates = {}) {
  const active = (Array.isArray(rows) ? rows : []).filter((row) => row.hardware_gated && hardwareSynthesisSourceEligible(row) && !recoveredTartHardwareGate(row, capabilityGates));
  const resolvedClasses = hardwareSynthesisResolvedClasses(active);
  return active.filter((row) => !hardwareSynthesisResolvedByClass(row, resolvedClasses));
}

export function hardwareSynthesisQueueCoverage(hardwareGated = [], queue = []) {
  const coveredLeads = new Set();
  const coveredClasses = new Set();
  let queuedClasses = 0;
  for (const row of Array.isArray(queue) ? queue : []) {
    if (row?.kind !== QUEUE_KIND.HARDWARE_SYNTHESIS) continue;
    queuedClasses += 1;
    const cls = hardwareCoverageClass(row);
    if (cls) coveredClasses.add(cls);
    for (const lead of Array.isArray(row.related_lead_keys) ? row.related_lead_keys : []) {
      for (const key of hardwareCoverageIdentityKeys({ lead })) {
        if (key) coveredLeads.add(key);
      }
    }
  }
  const inputRows = (Array.isArray(hardwareGated) ? hardwareGated : []).filter(hardwareSynthesisSourceEligible);
  const resolvedClasses = hardwareSynthesisResolvedClasses(inputRows);
  const rows = inputRows.filter((row) => !hardwareSynthesisResolvedByClass(row, resolvedClasses));
  const uncovered = [];
  const classCoveredLeads = [];
  let covered = 0;
  let exactCovered = 0;
  let classCovered = 0;
  for (const row of rows) {
    const lead = String(row?.lead || row?.lead_key || "").trim();
    const identityKeys = hardwareCoverageIdentityKeys({ lead });
    const cls = hardwareCoverageClass(row);
    if (identityKeys.some((key) => coveredLeads.has(key))) {
      covered += 1;
      exactCovered += 1;
    } else if (cls && coveredClasses.has(cls)) {
      covered += 1;
      classCovered += 1;
      if (lead) classCoveredLeads.push(lead);
    } else if (lead) {
      uncovered.push(lead);
    }
  }
  return {
    queued_classes: queuedClasses,
    total: rows.length,
    covered,
    exact_covered: exactCovered,
    class_covered: classCovered,
    class_covered_leads: classCoveredLeads,
    covered_classes: [...coveredClasses].sort(),
    uncovered,
    fully_covered: rows.length > 0 && covered === rows.length,
  };
}

function hardwareSynthesisResolvedClasses(rows = []) {
  const classes = new Set();
  for (const row of Array.isArray(rows) ? rows : []) {
    if (!resolvedHardwareSynthesisGate(row)) continue;
    const cls = hardwareCoverageClass(row);
    if (cls) classes.add(cls);
  }
  return classes;
}

function hardwareSynthesisResolvedByClass(row = {}, resolvedClasses = new Set()) {
  if (resolvedHardwareSynthesisGate(row)) return true;
  const cls = hardwareCoverageClass(row);
  return Boolean(cls && resolvedClasses.has(cls));
}

function escalationHealthRank(row = {}) {
  const lead = String(row.lead || row.lead_key || "").trim();
  let score = 0;
  if (lead && !lead.startsWith("yield:")) score += 1000000;
  score += Number(row.last_attempt_unix || 0) / 10000000000;
  score -= Number(row.since_progress || row.attempts_since_progress || 0);
  return score;
}

export function dedupeEscalationsForHealth(escalations = []) {
  const byKey = new Map();
  for (const row of Array.isArray(escalations) ? escalations : []) {
    const key = canonicalEscalationHealthKey(row);
    if (!key) continue;
    const prev = byKey.get(key);
    if (!prev || escalationHealthRank(row) > escalationHealthRank(prev)) {
      byKey.set(key, row);
    }
  }
  return [...byKey.values()].sort((a, b) => Number(b.since_progress || 0) - Number(a.since_progress || 0));
}

function normalizeEvidencePath(raw) {
  let p = String(raw || "").trim().replace(/^\.\//, "");
  for (;;) {
    const before = p;
    const ext = p.match(/^(.+?\.(?:txt|md|json|log|ips|crash|panic|plist|zip|sqlite|db|png|jpg|jpeg|heic|mov|mp4|c|m|mm|swift|sh|py|js|go|tsv|csv|out))(?:[:),.;\]}].*)?$/i);
    if (ext) p = ext[1];
    p = p.replace(/[,.;:)\]}]+$/g, "").replace(/\/+$/g, "");
    if (p === before) return p;
  }
}

export function evidencePaths(text) {
  const out = [];
  const re = /(?:^|[\s"'([{=;:,])((?:\.\/)?work\/\S+)/g;
  for (const m of String(text || "").matchAll(re)) {
    // Variant blocker prose commonly compresses absent input sets as
    // `work/variant-diff{old,new}` or `work/variant-kernel={builds}`. These are
    // dependency expressions, not literal artifact paths; treating them as
    // files makes repaired/deferred rows permanently re-alert as evidence loss.
    if (/[{}]/.test(m[1])) continue;
    const p = normalizeEvidencePath(m[1]);
    const alternatives = p.match(/^(.*\/)([^/|]+)\|([^/|]+)(\/.*)$/);
    const paths = alternatives
      ? [`${alternatives[1]}${alternatives[2]}${alternatives[4]}`, `${alternatives[1]}${alternatives[3]}${alternatives[4]}`]
      : [p];
    for (const candidate of paths) {
      if (!out.includes(candidate)) out.push(candidate);
    }
  }
  return out;
}

function gitCommitArtifacts(root, text) {
  const out = [];
  const re = /\b(?:commit(?:ted)?|git|head)\s+([0-9a-f]{7,40})\b/gi;
  for (const m of String(text || "").matchAll(re)) {
    const sha = m[1];
    if (out.includes(`git:${sha}`)) continue;
    if (commandOK(root, "git", ["cat-file", "-e", `${sha}^{commit}`])) out.push(`git:${sha}`);
  }
  return out;
}

// Retiring an overseer source request MOVES the file from
// work/overseer-source-requests/<name>.md into .../resolved/<name>.md. Any row,
// lead note, or feedback observation that cited the pre-move path then reads as
// a broken evidence reference forever, even though the artifact is intact one
// directory down. The Go audit resolves this canonical relocation
// (appleCVERetiredSourceRequestEvidenceRef); this is the same mapping for the
// metrics/alert producer, so both halves of the loop agree instead of the
// dashboard reporting evidence loss the ledger audit already cleared.
//
// Only a single-segment name directly under the request directory is remapped:
// an already-resolved path or a deeper subpath is left alone, so a genuinely
// absent artifact still reports missing.
export function retiredSourceRequestPath(evidencePath) {
  const slash = String(evidencePath || "").trim().replace(/\\/g, "/").replace(/\/+$/, "");
  if (!slash) return "";
  const marker = "work/overseer-source-requests/";
  const idx = slash.startsWith(marker) ? 0 : slash.lastIndexOf(`/${marker}`) + 1;
  if (idx <= 0 && !slash.startsWith(marker)) return "";
  const suffix = slash.slice(idx + marker.length);
  if (!suffix || suffix.includes("/")) return "";
  return `${slash.slice(0, idx + marker.length)}resolved/${suffix}`;
}

function evidenceRefExists(root, evidencePath) {
  if (fs.existsSync(path.join(root, evidencePath))) return true;
  const retired = retiredSourceRequestPath(evidencePath);
  return Boolean(retired) && fs.existsSync(path.join(root, retired));
}

function variantInputDependencyPath(row, evidencePath) {
  const preDiffStatuses = new Set(["unmapped", "mapped", "needs-diff", "deferred"]);
  if (!preDiffStatuses.has(String(row?.status || "").toLowerCase())) return false;
  const p = String(evidencePath || "");
  if (!/^work\/variant-(?:kernel|diff)(?:\/|$)/.test(p)) return false;
  const base = path.basename(p).toLowerCase();
  return !/\.(?:json|md|txt|log|trace|ips|crash|panic|zip)$/i.test(base);
}

function variantGeneratedLeadDependencyPath(row, evidencePath) {
  const preDiffStatuses = new Set(["unmapped", "mapped", "needs-diff", "deferred"]);
  if (!preDiffStatuses.has(String(row?.status || "").trim().toLowerCase())) return false;
  return /^work\/variant-diff\/leads\/[^/]+\.json$/i.test(String(evidencePath || "").trim());
}

const VARIANT_EVIDENCE_REF_PARK_PREFIX = "missing evidence reference replaced by apple-cves audit";

function variantLegacyEvidenceRefParkText(text) {
  return String(text || "").trim().toLowerCase().startsWith(VARIANT_EVIDENCE_REF_PARK_PREFIX);
}

function variantDeferredEvidenceRefMissing(row) {
  if (String(row?.status || "").trim().toLowerCase() !== "deferred") return false;
  if (String(row?.status_substatus || "").trim().toLowerCase() === "evidence-ref-missing") return true;
  return variantLegacyEvidenceRefParkText(row?.status_reason) || variantLegacyEvidenceRefParkText(row?.diff_evidence);
}

export function variantEvidenceAudit(root, rows) {
  const missing = [];
  for (const r of Array.isArray(rows) ? rows : []) {
    if (variantDeferredEvidenceRefMissing(r)) continue;
    for (const p of evidencePaths(r.diff_evidence || "")) {
      if (evidenceRefExists(root, p)) continue;
      // A needs-diff row may name the absent variant input directories that
      // block the diff. Those are resource dependencies, not claimed evidence
      // artifacts; the actionability audit reports them as blocked inputs.
      if (variantInputDependencyPath(r, p)) continue;
      if (variantGeneratedLeadDependencyPath(r, p)) continue;
      missing.push({
        cve: r.cve_id || "",
        product: `${r.product || ""} ${r.version || ""}`.trim(),
        component: r.component || "",
        status: r.status || "",
        priority: Number(r.priority || 0),
        path: p,
      });
    }
  }
  return { missing_count: missing.length, missing: missing.slice(0, 10) };
}

function variantLifecycleAudit(raw = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {
      rows: 0,
      issue_count: 0,
      missing_evidence_refs: 0,
      empty_locations: 0,
      blocked_needs_diff: 0,
      uncertified_diffs: 0,
      stale_substatus: 0,
      samples: [],
    };
  }
  const issues = Array.isArray(raw.issues) ? raw.issues : [];
  return {
    rows: Number(raw.rows || 0),
    issue_count: issues.length,
    missing_evidence_refs: Number(raw.missing_evidence_refs || 0),
    empty_locations: Number(raw.empty_locations || 0),
    blocked_needs_diff: Number(raw.blocked_needs_diff || 0),
    // A row whose `diffed` certification no longer matches its artifact reads as COVERED in
    // every downstream queue while no candidate of its class was ever proposed. That is a
    // silent coverage gap, so it must reach the overseer as its own alert rather than being
    // folded into the generic issue count.
    uncertified_diffs: Number(raw.uncertified_diffs || 0),
    stale_substatus: Number(raw.stale_substatus || 0),
    samples: issues.slice(0, 8).map((issue) => ({
      kind: String(issue.kind || ""),
      severity: String(issue.severity || ""),
      lead_key: String(issue.lead_key || ""),
      cve_id: String(issue.cve_id || ""),
      status: String(issue.status || ""),
      detail: clip(issue.detail || "", 160),
    })),
  };
}

function variantTargetImages(row = {}) {
  return (Array.isArray(row.target_images) ? row.target_images : [])
    .map((p) => String(p || "").trim())
    .filter(Boolean);
}

const variantDiffBlockerPhrases = new Set([
  // Keep in sync with internal/intelligence/apple_cves.go AppleCVEEvidenceBlocksDiff.
  // These are explicit blocker vocabularies; do NOT add broad prose matchers like
  // "not staged" — they false-positive on notes that mention an older/historical
  // pair is not staged while the primary pair IS ready (observed 2026-08-01 on
  // CVE-2025-30435 Siri, which routed as "missing target mappings" despite named
  // /System targets and a ready 25F84->25G72 pair).
  "old/new dirs absent",
  "dirs absent",
  "single-file extraction blocked",
  "extraction blocked",
  "diff blocked",
  "cannot diff",
  "can't diff",
  "blocked on",
  "blocker=",
  "missing input",
  "missing inputs",
  "needs input",
  "need input",
  "absent locally",
  "inputs absent",
  "pair absent",
  "old pair absent",
  "new pair absent",
  "old/new pair absent",
  "missing vulnerable",
  "missing vulnerable predecessor",
  "no vulnerable predecessor",
  "missing fixed",
  "missing predecessor",
  "needs fresh",
  "need fresh",
  "fresh self-contained old/new",
  "self-contained old/new diff",
  "need exact",
  "needs exact",
  "no exact",
  "exact vulnerable",
  "same-arch dyld cache roots",
  "same-arch kernelcache roots",
  "no cached predecessor",
  "no cached",
  "no cached pre-",
  "no cached pre ",
  "no cached kernelcache",
  "referenced file missing",
  "file missing:",
  "cache miss",
]);

function variantDiffEvidenceBlocks(evidence = "") {
  const low = String(evidence || "").toLowerCase();
  if (!low.trim()) return false;
  for (const phrase of variantDiffBlockerPhrases) {
    if (low.includes(phrase)) return true;
  }
  return false;
}

function variantEvidenceWithReferencedFiles(evidence = "") {
  const direct = String(evidence || "");
  const refs = new Set(evidencePaths(direct));
  for (const match of direct.matchAll(/(?:^|[\s"'([{=;:,])((?:\/Users\/|\/tmp\/|\/private\/tmp\/|\/var\/)\S+)/g)) {
    refs.add(normalizeEvidencePath(match[1]));
  }
  const parts = [direct];
  for (const ref of refs) {
    const resolved = path.isAbsolute(ref) ? ref : path.join(DEFAULT_ROOT, ref);
    try {
      const stat = fs.statSync(resolved);
      if (!stat.isFile() || stat.size <= 0 || stat.size > 1 << 20) continue;
      parts.push(fs.readFileSync(resolved, "utf8"));
    } catch {}
  }
  return parts.join("\n");
}

function variantRowHasDiffLocation(row = {}) {
  if (variantTargetImages(row).length > 0) return true;
  const evidence = variantEvidenceWithReferencedFiles(row.diff_evidence || row.evidence || "");
  // Target identity and diff-input readiness are independent facts. A carrier
  // artifact can name a concrete Apple image while also documenting that the
  // historical old/new pair is absent. Preserve that mapping instead of
  // letting blocker prose erase it and emit a false missing-location alert.
  if (/(?:\/System\/|\/usr\/|\.framework(?:\/|\b)|\.dylib\b|\.kext\b|kernelcache|dyld_shared_cache|work\/variant-(?:diff|kernel)\/)/i.test(evidence)) return true;
  if (variantDiffEvidenceBlocks(evidence)) return false;
  if (evidencePaths(evidence).length > 0) return true;
  return false;
}

function variantRowHighValue(row = {}) {
  const text = `${row.component || ""} ${row.category || ""} ${row.vuln_class || ""} ${row.impact || ""} ${row.description || ""}`.toLowerCase();
  return Number(row.priority || 0) >= 80 ||
    /sandbox|kernel|privilege|arbitrary code|sensitive|tcc|memory corruption|out-of-bounds|out of bounds|use-after-free|use after free|type confusion/i.test(text) ||
    // Device-served kernel info-leaks are KASLR-defeat primitives, not low-tier residuals.
    /device-served|usb.*host|billboard|kaslr|kernel.*info.leak|memory disclosure/i.test(text);
}

function variantCoverageVersions(macosCoverage = {}) {
  const targets = Array.isArray(macosCoverage.actionability_targets)
    ? macosCoverage.actionability_targets
    : (Array.isArray(macosCoverage.targets) ? macosCoverage.targets : []);
  return new Set(targets
    .map((t) => String(t.version || "").trim().toLowerCase())
    .filter(Boolean));
}

function variantCoverageHasRelease(coveredVersions, version) {
  const release = String(version || "").trim().toLowerCase();
  if (coveredVersions.has(release)) return true;
  // Apple advisories use a major-only name for the initial .0 release.
  // Keep patch releases exact: a staged 27.0.1 cannot substitute for 27.0.
  return /^\d+$/.test(release) && coveredVersions.has(`${release}.0`);
}

function variantRowEvidenceBuilds(row = {}) {
  const evidence = variantEvidenceWithReferencedFiles(row.diff_evidence || row.evidence || "");
  const builds = new Set();
  for (const m of String(evidence).matchAll(/\b([0-9]{2}[A-Z][0-9]{2,3})\b/g)) {
    builds.add(m[1].toUpperCase());
  }
  return builds;
}

function variantRowDiffPairCovered(row = {}, macosCoverage = {}) {
  const allPairs = Array.isArray(macosCoverage.actionability_pairs)
    ? macosCoverage.actionability_pairs
    : (Array.isArray(macosCoverage.pairs) ? macosCoverage.pairs : []);
  // An inverted or cross-train adjacency is not a diff that could have covered this row.
  // Rows produced before the flag existed carry no `admissible` key and stay credited.
  const pairs = allPairs.filter((p) => p.admissible !== false);
  if (!pairs.length) return false;
  const evidenceBuilds = variantRowEvidenceBuilds(row);
  if (evidenceBuilds.size < 2) return false;
  return pairs.some((p) => {
    const oldBuild = String(p.old_build || "").toUpperCase();
    const newBuild = String(p.new_build || "").toUpperCase();
    return oldBuild && newBuild && evidenceBuilds.has(oldBuild) && evidenceBuilds.has(newBuild);
  });
}

function dedupeVariantRows(rows = []) {
  const seen = new Set();
  const out = [];
  for (const row of Array.isArray(rows) ? rows : []) {
    const key = variantActionabilityKey(row);
    if (key && seen.has(key)) continue;
    if (key) seen.add(key);
    out.push(row);
  }
  return out;
}

function variantActionabilityKey(row = {}) {
  const cve = String(row.cve_id || "").toLowerCase();
  const component = String(row.component || "").toLowerCase();
  const product = String(row.product || "").toLowerCase();
  const version = String(row.version || "").toLowerCase();
  return (cve || component) ? `${cve}|${product}|${version}|${component}` : String(row.lead_key || row.lead || "").toLowerCase();
}

function variantRowHostActionableProduct(row = {}) {
  const text = `${row.product || ""} ${row.release_name || row.releaseName || ""}`.toLowerCase();
  return text.includes("macos");
}

function variantComponentLikelyCrossPlatform(component = "") {
  switch (String(component || "").trim().toLowerCase()) {
  case "webkit":
  case "javascriptcore":
  case "webcore":
  case "libxslt":
  case "libxml2":
  case "icu":
  case "coretext":
  case "imageio":
  case "audiobox":
  case "audiotoolbox":
  case "coreaudio":
  case "coremedia":
  case "coregraphics":
  case "iosurface":
  case "modelio":
  case "scenekit":
  case "spritekit":
  case "quicklook":
  case "thumbnail":
  case "thumbnailsagent":
  case "safari":
  case "safari services":
  case "cfnetwork":
  case "security":
  case "corefoundation":
  case "foundation":
  case "libarchive":
  case "zlib":
  case "curl":
  case "libcurl":
  case "web extensions":
  case "gpu drivers":
  case "iogpufamily":
  case "webrtc":
  case "metal":
  case "coreimage":
  case "corevideo":
  case "gamecontroller":
  case "replaykit":
    return true;
  default:
    return false;
  }
}

export function classifyVariantUnmapped(rows = []) {
  const unmapped = dedupeVariantRows((Array.isArray(rows) ? rows : [])
    .filter((r) => String(r.status || "").toLowerCase() === "unmapped"));
  let hostProduct = 0;
  let crossPlatform = 0;
  let nonActionable = 0;
  let highValue = 0;
  for (const row of unmapped) {
    const productActionable = variantRowHostActionableProduct(row);
    const componentActionable = !productActionable && variantComponentLikelyCrossPlatform(row.component);
    if (!productActionable && !componentActionable) {
      nonActionable++;
      continue;
    }
    if (productActionable) hostProduct++;
    if (componentActionable) crossPlatform++;
    if (variantRowHighValue(row)) highValue++;
  }
  return {
    total: unmapped.length,
    actionable: hostProduct + crossPlatform,
    host_product: hostProduct,
    cross_platform: crossPlatform,
    high_value: highValue,
    non_actionable: nonActionable,
  };
}

// Mirror of intelligence.AppleCVERowUnclassified: a row is unclassified if and
// only if its structured taxonomy fields are unresolved. status_substatus is a
// derived annotation stamped FROM this predicate, so it must never be a
// disjunct here: terminal rows (covered/dead/...) never recompute their status
// context, so a repaired row would stay in the repair queue forever. That drift
// is reported separately as stale_substatus.
function variantRowTaxonomyUnclassified(r) {
  const category = String(r.category || "").trim().toLowerCase();
  const vulnClass = String(r.vuln_class || "").trim().toLowerCase();
  return !category || !vulnClass || category === "other" || vulnClass === "unknown";
}

function variantRowStaleTaxonomySubstatus(r) {
  const substatus = String(r.status_substatus || "").trim().toLowerCase();
  return substatus === "unclassified-taxonomy" && !variantRowTaxonomyUnclassified(r);
}

export function classifyVariantUnclassified(rows = []) {
  const all = Array.isArray(rows) ? rows : [];
  const unclassified = dedupeVariantRows(all.filter(variantRowTaxonomyUnclassified));
  const stale = dedupeVariantRows(all.filter(variantRowStaleTaxonomySubstatus));
  return {
    total: unclassified.length,
    stale_substatus: stale.length,
    stale_substatus_samples: stale.slice(0, 5).map((r) => ({
      cve: r.cve_id || "",
      lead: r.lead_key || "",
      status: r.status || "",
      category: r.category || "",
      vuln_class: r.vuln_class || "",
    })),
    samples: unclassified.slice(0, 5).map((r) => ({
      cve: r.cve_id || "",
      lead: r.lead_key || "",
      product: `${r.product || ""} ${r.version || ""}`.trim(),
      component: r.component || "",
      category: r.category || "",
      vuln_class: r.vuln_class || "",
      status: r.status || "",
      status_substatus: r.status_substatus || "",
      impact: clip(r.impact || "", 160),
    })),
  };
}

export function classifyVariantNeedsDiff(rows = [], emittedLeads = [], macosCoverage = {}) {
  const allRows = Array.isArray(rows) ? rows : [];
  const advancedKeys = new Set(allRows
    .filter((r) => ["covered", "dead", "deferred", "diffed"].includes(String(r.status || "").toLowerCase()))
    .map(variantActionabilityKey)
    .filter(Boolean));
  const needs = dedupeVariantRows(allRows
    .filter((r) => String(r.status || "").toLowerCase() === "needs-diff")
    .filter((r) => !advancedKeys.has(variantActionabilityKey(r))));
  const coveredVersions = variantCoverageVersions(macosCoverage);
  let blockedEvidence = 0;
  let missingLocation = 0;
  let mapped = 0;
  let queueReadyMapped = 0;
  let missingVersionCache = 0;
  let routedMissingVersionCache = 0;
  let lowValueMapped = 0;
  // An alert that reports only a COUNT is not actionable: the next pass has to
  // re-derive this predicate by hand to learn which rows it names, and a
  // mis-derivation silently targets the wrong rows. Carry the structured row
  // identity for the buckets whose alerts demand a per-row repair.
  const missingVersionCacheSamples = [];
  for (const row of needs) {
    if (variantDiffEvidenceBlocks(row.diff_evidence || row.evidence || "")) {
      blockedEvidence++;
    } else if (!variantRowHasDiffLocation(row)) {
      missingLocation++;
    } else {
      mapped++;
      if (!variantRowHighValue(row)) {
        lowValueMapped++;
      } else if (String(row.status_substatus || "").trim().toLowerCase() === "missing-version-cache") {
        routedMissingVersionCache++;
      } else if (String(row.status_substatus || "").trim().toLowerCase() === "queued-diff") {
        // The canonical producer has already admitted exact staged inputs for
        // this row. Do not let the narrower display-version coverage window
        // contradict that typed queue state and manufacture cache debt.
        queueReadyMapped++;
      } else if (coveredVersions.size &&
        !variantCoverageHasRelease(coveredVersions, row.version) &&
        !variantRowDiffPairCovered(row, macosCoverage)) {
        missingVersionCache++;
        if (missingVersionCacheSamples.length < 8) {
          missingVersionCacheSamples.push({
            cve: row.cve_id || "",
            lead: row.lead_key || row.lead || "",
            product: `${row.product || ""} ${row.version || ""}`.trim(),
            version: row.version || "",
            component: row.component || "",
            priority: Number(row.priority || 0),
            status_substatus: row.status_substatus || "",
          });
        }
      } else {
        queueReadyMapped++;
      }
    }
  }
  return {
    total: needs.length,
    emitted_leads: Array.isArray(emittedLeads) ? emittedLeads.length : 0,
    mapped,
    queue_ready_mapped: queueReadyMapped,
    missing_version_cache: missingVersionCache,
    missing_version_cache_samples: missingVersionCacheSamples,
    routed_missing_version_cache: routedMissingVersionCache,
    low_value_mapped: lowValueMapped,
    missing_location: missingLocation,
    blocked_evidence: blockedEvidence,
  };
}

function relAge(unix) {
  if (!unix) return "unknown";
  const sec = Math.max(0, now() - Number(unix));
  if (sec < 120) return `${sec}s`;
  if (sec < 7200) return `${Math.round(sec / 60)}m`;
  if (sec < 172800) return `${Math.round(sec / 3600)}h`;
  return `${Math.round(sec / 86400)}d`;
}

function newestUnixFromLog(linesIn, required = null) {
  for (let i = linesIn.length - 1; i >= 0; i--) {
    if (required && !required.test(linesIn[i])) continue;
    const m = linesIn[i].match(/\[([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.+-]+Z?)\]/);
    if (!m) continue;
    const t = Date.parse(m[1]);
    if (Number.isFinite(t)) return Math.floor(t / 1000);
  }
  return 0;
}

function runnerUpRecord(line, index = -1) {
  const m = String(line || "").match(/^\[runner up\]\s+run=([^\s]+).*?\bcodex-timeout\/stall=(\d+)\/(\d+)ms\b/i);
  if (!m) return null;
  const minStall = String(line || "").match(/\bmin-stall-runtime=(\d+)ms\b/i);
  return {
    run_id: m[1],
    codex_timeout_ms: Number(m[2]),
    codex_stall_ms: Number(m[3]),
    min_stall_runtime_ms: minStall ? Number(minStall[1]) : 0,
    line: clip(line, 260),
    index,
  };
}

function latestRunnerUp(logLines = []) {
  for (let i = logLines.length - 1; i >= 0; i--) {
    const rec = runnerUpRecord(logLines[i], i);
    if (rec) return rec;
  }
  return null;
}

function currentRunLines(logLines = []) {
  const list = Array.isArray(logLines) ? logLines : [];
  const runner = latestRunnerUp(list);
  return { runner, lines: runner ? list.slice(runner.index + 1) : list };
}

function runnerStartUnix(runId = "") {
  const m = String(runId || "").match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/);
  if (!m) return 0;
  const t = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  return Number.isFinite(t) ? Math.floor(t / 1000) : 0;
}

function runnerStartWindowMin(runner = {}, opts = {}) {
  const start = runnerStartUnix(runner?.run_id || "");
  const nowUnix = Number(opts.now_unix ?? now());
  if (!start || !Number.isFinite(nowUnix)) return 0;
  if (nowUnix <= start) return 1;
  return Math.max(1, Math.floor((nowUnix - start) / 60));
}

export function hunterDigest(root) {
  // Bounded tail read: grow the window only until the latest runner-up record is inside it.
  const logLines = readLogTailLines(path.join(root, "hunt.log"), { until: (ls) => latestRunnerUp(ls) !== null });
  const latestRun = latestRunnerUp(logLines);
  // Digest text is also embedded in overseer prompts and serialized pipeline
  // snapshots. Only a runner-authored, line-anchored record is live telemetry;
  // accepting a quoted copy recursively resurrects stale provider state.
  const ds = logLines.filter((l) => /^\[digest\s+/i.test(l));
  const line = ds.at(-1) || "";
  const m = line.match(/^\[digest\s+(\d+)m\s+run=([^\s\]]+)[^\]]*\]\s+(\d+)\s+completed cycles,\s+active=(\d+),\s+launched=(\d+).*?(providers=[^,|]+)/);
  const runId = m ? m[2] : "";
  const latestRunId = latestRun?.run_id || "";
  const digestStale = Boolean(latestRunId && (!runId || runId !== latestRunId));
  return {
    line: clip(line, 260),
    run_id: runId,
    latest_run_id: latestRunId,
    digest_stale: digestStale,
    window_min: m && !digestStale ? Number(m[1]) : 0,
    cycles_window: m && !digestStale ? Number(m[3]) : 0,
    active: m && !digestStale ? Number(m[4]) : 0,
    run_total: m && !digestStale ? Number(m[5]) : 0,
    providers: m && !digestStale ? m[6] : "",
    stale_reason: digestStale ? `latest runner ${latestRunId} has no matching digest yet` : "",
  };
}

function hourlyRate(count, windowMin) {
  const c = Number(count || 0);
  const w = Number(windowMin || 0);
  if (!Number.isFinite(c) || !Number.isFinite(w) || w <= 0) return 0;
  return Math.round((c * 60 / w) * 100) / 100;
}

export function hunterThroughputFromLogLines(logLines = [], hunter = {}, opts = {}) {
  const { runner, lines: scopedLines } = currentRunLines(logLines);
  const staleDigest = Boolean(hunter.digest_stale);
  const fallbackWindowMin = staleDigest ? runnerStartWindowMin(runner, opts) : 0;
  const windowMin = staleDigest ? fallbackWindowMin : Number(hunter.window_min || 0);
  const completed = staleDigest ? 0 : Number(hunter.cycles_window || 0);
  const active = staleDigest ? 0 : Number(hunter.active || 0);
  let runTotal = staleDigest ? 0 : Number(hunter.run_total || 0);
  const services = [];
  for (const line of scopedLines) {
    const cm = String(line).match(/^\[cycle\]\s+===== hunt cycle\s+(\d+)\b/);
    if (cm) runTotal = Math.max(runTotal || 0, Number(cm[1]));
    // Deterministic direct-yield executors are focused queue service too; they log
    // their own start line instead of the model-cycle YIELD line.
    const dm = String(line).match(/^\[direct-yield\]\s+start\s+cycle=(\d+)\b.*?\blead=([^\s]+)(?:.*\bkind=([A-Za-z0-9._/-]+))?/);
    if (dm) {
      services.push({ cycle: Number(dm[1]), mode: "YIELD", lead: dm[2], kind: String(dm[3] || queueKindFromServiceLead(dm[2]) || "") });
      continue;
    }
    const sm = String(line).match(/^\[[A-Za-z][A-Za-z0-9_-]*\]\s+cycle\s+(\d+)\s+(YIELD|ESCALATE)\b.*\blead=([^\s]+)(?:.*\bkind=([A-Za-z0-9._/-]+))?(?:.*\bstage=([A-Za-z0-9._+/-]+))?/i);
    if (!sm) continue;
    services.push({
      cycle: Number(sm[1]),
      mode: sm[2].toUpperCase(),
      lead: sm[3],
      kind: String(sm[4] || queueKindFromServiceLead(sm[3], sm[5]) || ""),
    });
  }
  const spanCycles = Math.max(1, completed + active);
  const minCycle = runTotal > 0 ? Math.max(1, runTotal - spanCycles + 1) : 0;
  const windowServices = staleDigest ? services : services.filter((s) => !minCycle || s.cycle >= minCycle);
  const byKind = {};
  for (const s of windowServices) {
    const kind = s.kind || (s.mode === "ESCALATE" ? "escalation" : "yield");
    byKind[kind] = (byKind[kind] || 0) + 1;
  }
  return {
    window_min: windowMin,
    completed_cycles_window: Number.isFinite(completed) ? completed : 0,
    active_cycles: Number.isFinite(active) ? active : 0,
    completed_cycles_per_hour: hourlyRate(completed, windowMin),
    focused_lead_starts_window: windowServices.length,
    focused_lead_starts_per_hour: hourlyRate(windowServices.length, windowMin),
    yield_starts_window: windowServices.filter((s) => s.mode === "YIELD").length,
    escalation_starts_window: windowServices.filter((s) => s.mode === "ESCALATE").length,
    by_kind: byKind,
    run_id: runner?.run_id || hunter.latest_run_id || hunter.run_id || "",
    digest_stale: staleDigest,
    window_source: staleDigest ? (windowMin > 0 ? "runner-start" : "none") : "digest",
    stale_reason: staleDigest ? (hunter.stale_reason || "latest runner has no matching digest yet") : "",
    diagnostic_only: true,
    quality_guardrail: "Do not optimize speed over evidence quality, novelty, queue health, or conversion rate; use throughput only to detect stalls/scheduling waste.",
  };
}

function hunterThroughputByKind(services = []) {
  const byKind = {};
  for (const s of services) {
    const kind = s.kind || (s.mode === "ESCALATE" ? "escalation" : "yield");
    byKind[kind] = (byKind[kind] || 0) + 1;
  }
  return byKind;
}

export function hunterThroughputFromModelCycleProgress(root, hunter = {}, opts = {}) {
  const runID = String(hunter.run_id || hunter.latest_run_id || "").trim();
  const windowMin = Number(hunter.window_min || 0);
  const nowUnix = Number(opts.now_unix ?? now());
  const cutoff = windowMin > 0 && Number.isFinite(nowUnix) ? nowUnix - (windowMin * 60) - 60 : 0;
  const services = [];
  for (const line of lines(read(root, "data/learning/model_cycle_progress.jsonl")).slice(-1000)) {
    let row = null;
    try { row = JSON.parse(line); } catch { continue; }
    if (runID && String(row.run_id || "").trim() !== runID) continue;
    const rowUnixValue = Number(row.unix || 0);
    if (cutoff > 0 && rowUnixValue > 0 && rowUnixValue < cutoff) continue;
    if (row.provider_no_work === true || row.killed === true) continue;
    if (row.had_progress !== true) continue;
    const modeText = String(row.mode || "").toLowerCase();
    if (!/(?:yield|escalation)/.test(modeText)) continue;
    const mode = /escalation/.test(modeText) ? "ESCALATE" : "YIELD";
    const lead = String(row.lead_key || "").trim();
    const kind = String(row.queue_kind || queueKindFromServiceLead(lead) || "").trim();
    if (!lead && !kind) continue;
    services.push({ mode, lead, kind });
  }
  return { services, by_kind: hunterThroughputByKind(services) };
}

// Last QUEUE_SERVICE_LOG_LINES non-blank hunt.log lines via the bounded tail reader (never the whole file).
function huntLogServiceLines(root) {
  return readLogTailLines(path.join(root, "hunt.log"), { until: (ls) => ls.length >= QUEUE_SERVICE_LOG_LINES })
    .slice(-QUEUE_SERVICE_LOG_LINES);
}

export function hunterThroughput(root, hunter) {
  const fromLog = hunterThroughputFromLogLines(huntLogServiceLines(root), hunter);
  const fromProgress = hunterThroughputFromModelCycleProgress(root, hunter);
  if (fromProgress.services.length <= Number(fromLog.focused_lead_starts_window || 0)) return fromLog;
  return {
    ...fromLog,
    focused_lead_starts_window: fromProgress.services.length,
    focused_lead_starts_per_hour: hourlyRate(fromProgress.services.length, fromLog.window_min),
    yield_starts_window: fromProgress.services.filter((s) => s.mode === "YIELD").length,
    escalation_starts_window: fromProgress.services.filter((s) => s.mode === "ESCALATE").length,
    by_kind: fromProgress.by_kind,
    window_source: `${fromLog.window_source}+model-cycle-progress`,
  };
}

function lastRunnerTimingConfig(logLines = []) {
  const runner = latestRunnerUp(logLines);
  return runner || { codex_timeout_ms: 0, codex_stall_ms: 0, line: "", run_id: "", index: -1 };
}

function parseTimingDetail(raw = "") {
  const out = {};
  for (const m of String(raw || "").matchAll(/\b([a-z_]+)=([^\s,);]+)/gi)) {
    const key = m[1].toLowerCase();
    let value = m[2];
    if (/^-?\d+(?:\.\d+)?(?:ms|s)?$/i.test(value)) {
      const unit = value.match(/[a-z]+$/i)?.[0]?.toLowerCase() || "";
      const num = Number(value.replace(/[a-z]+$/ig, ""));
      if (Number.isFinite(num)) value = unit === "s" ? num : Math.floor(num);
    }
    out[key] = value;
  }
  return out;
}

export function hunterTimeHealthFromLogLines(logLines = [], hunter = {}, opts = {}) {
  const { runner, lines: scopedLines } = currentRunLines(logLines);
  const staleDigest = Boolean(hunter.digest_stale);
  const fallbackWindowMin = staleDigest ? runnerStartWindowMin(runner, opts) : 0;
  const windowMin = staleDigest ? fallbackWindowMin : Number(hunter.window_min || 0);
  const completed = staleDigest ? 0 : Number(hunter.cycles_window || 0);
  const active = staleDigest ? 0 : Number(hunter.active || 0);
  const digestLine = String(hunter.line || "");
  const digestKills = staleDigest ? null : digestLine.match(/,\s+(\d+)\s+killed cycles\s+\((\d+)\s+timeout,\s+(\d+)\s+stall\)/i);
  const oldest = staleDigest ? null : digestLine.match(/oldest-active=(\d+)m(?:\s+([^,]+))?/i);
  const recentKills = [];
  const recentStalls = [];
  const killKeys = new Set();
  for (const line of scopedLines) {
    const killed = String(line).match(/^\[cycle\s+(\d+)\s+killed:\s+SIGKILL after\s+(\d+)ms\s+(timeout|stall)(?:\s+\(([^)]*)\))?(?=\s|$)/i);
    if (killed) {
      const key = `${killed[1]}:${killed[2]}:${killed[3].toLowerCase()}`;
      const detail = parseTimingDetail(killed[4] || "");
      if (!killKeys.has(key)) recentKills.push({
        cycle: Number(killed[1]),
        ms: Number(killed[2]),
        reason: killed[3].toLowerCase(),
        runtime_ms: Number(detail.runtime || 0),
        idle_ms: Number(detail.idle || 0),
        deferrals: Number(detail.deferrals || 0),
        early: String(detail.early || "") === "1" || detail.early === true,
        cpu_seconds: Number(detail.cpu || 0),
      });
      killKeys.add(key);
    }
    const stalled = String(line).match(/^\[cycle\s+(\d+)\s+stalled:\s+no child output(?: for)?\s+(\d+)ms(?:;\s*([^—]+?))?(?:\s+—|\s*$)/i);
    if (stalled) {
      const detail = parseTimingDetail(stalled[3] || "");
      recentStalls.push({
        cycle: Number(stalled[1]),
        stall_ms: Number(stalled[2]),
        runtime_ms: Number(detail.runtime || 0),
        idle_ms: Number(detail.idle || 0),
        reason: String(detail.reason || ""),
        deferred: /deferring kill/i.test(String(line)),
      });
    }
  }
  const timeoutKills = digestKills ? Number(digestKills[2]) : recentKills.filter((r) => r.reason === "timeout").length;
  const stallKills = digestKills ? Number(digestKills[3]) : recentKills.filter((r) => r.reason === "stall").length;
  const killed = digestKills ? Number(digestKills[1]) : timeoutKills + stallKills;
  const timing = lastRunnerTimingConfig(Array.isArray(logLines) ? logLines : []);
  const stallDeferrals = recentStalls.filter((r) => r.deferred).length;
  const earlyKills = recentKills.filter((r) => r.early || (timing.min_stall_runtime_ms > 0 && r.reason === "stall" && r.runtime_ms > 0 && r.runtime_ms < timing.min_stall_runtime_ms)).length;
  const earlyStallKills = recentKills.filter((r) => r.reason === "stall" && (r.early || (timing.min_stall_runtime_ms > 0 && r.runtime_ms > 0 && r.runtime_ms < timing.min_stall_runtime_ms))).length;
  const denominator = Math.max(1, completed + killed);
  const killRate = Math.round((killed / denominator) * 1000) / 1000;
  const thresholdWarnings = [];
  if (timing.codex_timeout_ms > 0 && timing.codex_timeout_ms < 45 * 60 * 1000) thresholdWarnings.push("codex-timeout-under-45m");
  if (timing.codex_stall_ms > 0 && timing.codex_stall_ms < 15 * 60 * 1000) thresholdWarnings.push("codex-stall-under-15m");
  if (timing.min_stall_runtime_ms > 0 && timing.codex_stall_ms > 0 && timing.codex_stall_ms < timing.min_stall_runtime_ms) thresholdWarnings.push("codex-stall-below-min-runtime");
  if (stallDeferrals > 0) thresholdWarnings.push("stall-kill-deferred-for-progress-or-min-runtime");
  if (earlyKills > 0) thresholdWarnings.push("timing-kill-before-min-runtime");
  if (stallKills >= 2 && timing.codex_stall_ms > 0) thresholdWarnings.push("repeated-stall-kills-review-progress-signal");
  if (killed >= 2 && killRate >= 0.25) thresholdWarnings.push("high-kill-rate-review-time-budget");
  return {
    window_min: Number.isFinite(windowMin) ? windowMin : 0,
    completed_cycles_window: Number.isFinite(completed) ? completed : 0,
    active_cycles: Number.isFinite(active) ? active : 0,
    oldest_active_min: oldest ? Number(oldest[1]) : 0,
    oldest_active_label: oldest ? String(oldest[2] || "").trim() : "",
    killed_cycles_window: killed,
    timeout_kills_window: timeoutKills,
    stall_kills_window: stallKills,
    stall_deferrals_window: stallDeferrals,
    early_kills_window: earlyKills,
    early_stall_kills_window: earlyStallKills,
    kill_rate_per_finished_cycle: killRate,
    recent_kills: recentKills.slice(-8),
    recent_stalls: recentStalls.slice(-8),
    codex_timeout_ms: timing.codex_timeout_ms,
    codex_stall_ms: timing.codex_stall_ms,
    min_stall_runtime_ms: timing.min_stall_runtime_ms || 0,
    timing_config_line: timing.line,
  run_id: timing.run_id || hunter.latest_run_id || hunter.run_id || "",
  digest_stale: staleDigest,
  window_source: staleDigest ? (windowMin > 0 ? "runner-start" : "none") : "digest",
  stale_reason: staleDigest ? (hunter.stale_reason || "latest runner has no matching digest yet") : "",
    threshold_warnings: thresholdWarnings,
    diagnostic_only: true,
    quality_guardrail: "Do not shorten or lengthen timeouts mechanically; inspect command progress, artifact quality, resource pressure, and repeated stall signatures first.",
  };
}

export function hunterTimeHealth(root, hunter) {
  return hunterTimeHealthFromLogLines(huntLogServiceLines(root), hunter);
}

// A yield-plan run that times out or dies leaves `sh` returning partial stdout or
// an error string, which parses to nothing. Treating that as "the queue is empty"
// is an ABSENCE CLAIM the collector never observed: every queue-composition alert
// ("... but yield queue has no cve-miss-review") then fires against a queue that
// was never read, and the only rows left in the snapshot are the ones pipeline
// metrics injects locally (capability-opportunity / hardware-synthesis /
// package-upgrade). Observed 2026-08-21: 141/1895 trend snapshots collapsed to
// 8-24 injected-only rows and fired 3-9 phantom alerts each, waking the agentic
// overseer on a queue-coverage problem that did not exist. A VALID empty array is
// a genuinely empty queue and must stay available so real absence alerts fire.
export function parseYieldQueueOutput(raw) {
	const parsed = parseJson(raw, null);
	if (!Array.isArray(parsed)) {
		const detail = clip(String(raw || "").replace(/\s+/g, " ").trim(), 160);
		return {
			rows: [],
			available: false,
			reason: detail ? `yield-plan next -json returned no parsable row array: ${detail}` : "yield-plan next -json returned no output",
		};
	}
	return { rows: parsed, available: true, reason: "" };
}

// A killed-on-deadline producer and a producer that crashed or is missing are
// DIFFERENT failure classes with different repairs (shed host load / serialize the
// collector vs fix the command), but execFileSync collapses both into a string.
// Without this label the snapshot reported the deadline kill as "no parsable row
// array: [yield-plan next] producer apple-cves took 49.67s ...", which reads as a
// malformed-output defect and routes the next repair at the parser instead of at
// contention. Observed 2026-08-29 at load ~107 on runtime-host.example.
export function producerFailureLabel(err, timeoutMs = 0) {
	if (!err) return "";
	const signal = String(err.signal || "");
	const deadlineMs = Math.round(Number(timeoutMs) || 0);
	if (err.killed === true || signal === "SIGTERM" || signal === "SIGKILL" || String(err.code || "") === "ETIMEDOUT") {
		return `producer exceeded the ${deadlineMs}ms deadline${signal ? ` (${signal})` : ""}`;
	}
	if (String(err.code || "") === "ENOENT") return "producer binary missing";
	if (Number.isFinite(Number(err.status)) && Number(err.status) !== 0) return `producer exited ${Number(err.status)}`;
	return "producer failed";
}

function yieldQueueRaw(root, memBin, timeoutMs) {
	let failure = "";
	const producerDeadlineMs = yieldQueueProducerDeadlineMs(timeoutMs, process.env.APPLEWORM_YIELD_NEXT_DEADLINE_MS);
	const raw = mem(root, memBin, ["yield-plan", "next", "-json", "-n", String(PIPELINE_YIELD_QUEUE_N), "-package-root", "submissions", "-autonomous"], {
		timeout: timeoutMs,
		env: { APPLEWORM_YIELD_NEXT_DEADLINE_MS: String(producerDeadlineMs) },
		onError: (e) => { failure = producerFailureLabel(e, timeoutMs); },
	});
	return { raw, failure };
}

function yieldQueueSource(root, memBin) {
	const attempt = yieldQueueRaw(root, memBin, PIPELINE_YIELD_QUEUE_TIMEOUT_MS);
	let source = parseYieldQueueOutput(attempt.raw);
	if (!source.available && attempt.failure) {
		source = { ...source, reason: `${attempt.failure}; ${source.reason}` };
	}
	return { ...source, rows: yieldQueueRows(source.rows) };
}

function yieldQueue(root, memBin) {
	return yieldQueueSource(root, memBin).rows;
}

export function yieldQueueRows(rows) {
	return (Array.isArray(rows) ? rows : []).map((r) => {
		const nextCommand = String(r.next_command || r.next || "").trim();
		const row = {
      kind: r.kind || "",
      priority: Number(r.priority || 0),
      lead_key: r.lead_key || r.package_dir || r.target || "",
      lease_key: r.lease_key || "",
      package_dir: r.package_dir || "",
      target: r.lead_key || r.package_dir || r.target || "",
      cue_id: r.cue_id || "",
      related_lead_keys: Array.isArray(r.related_lead_keys) ? r.related_lead_keys.map((x) => String(x)).filter(Boolean).slice(0, 32) : [],
      vicinity: r.vicinity || "",
      skill: r.skill || "",
      reward_ceiling_usd: Number(r.reward_ceiling_usd || 0),
      expected_value: Number(r.expected_value || 0),
      next: clip(nextCommand, 160),
      next_command: nextCommand,
      // `next` is a clipped DISPLAY string. Consumers that need something runnable must read
      // next_command; this typed flag tells them the display string is a fragment, so a
      // command-shaped `next` is never mistaken for the executable command (structured
      // signal, not a "..." substring test).
      next_truncated: nextCommand.length > 160,
			why: clip(r.why || "", 180),
			required_artifact: clip(r.required_artifact || "", 180),
			reject_if: clip(r.reject_if || "", 180),
			oracle_contract: normalizeQueueOracleContract(r.oracle_contract),
			conversion_contract: normalizeQueueConversionContract(r.conversion_contract),
			status: r.status || "",
			status_substatus: r.status_substatus || "",
			status_note: clip(r.status_note || "", 220),
			stop_rule: clip(r.stop_rule || "", 220),
			loop_kind: clip(r.loop_kind || "", 40),
			loop_trigger: clip(r.loop_trigger || "", 80),
			progress_marker: clip(r.progress_marker || "", 220),
			resource_delta: Boolean(r.resource_delta),
				failure_class: clip(r.failure_class || "", 80),
				failure_subtype: clip(r.failure_subtype || "", 80),
				next_action: clip(r.next_action || "", 80),
				blocker_reason: clip(r.blocker_reason || "", 80),
				blocker_class: clip(r.blocker_class || "", 80),
				blocker_codes: Array.isArray(r.blocker_codes) ? r.blocker_codes.map((x) => clip(String(x), 80)).filter(Boolean).slice(0, 16) : [],
				owner: clip(r.owner || "", 80),
			missing_artifact: clip(r.missing_artifact || "", 220),
			unlock_condition: clip(r.unlock_condition || "", 220),
			last_failed_step: clip(r.last_failed_step || "", 220),
			next_unblock_command: clip(r.next_unblock_command || "", 220),
      hardware_gated: !!r.hardware_gated,
      blockers: Array.isArray(r.blockers) ? r.blockers.map((x) => clip(String(x), 260)).filter(Boolean).slice(0, 12) : [],
    };
    if (PACKAGE_BLOCKER_KINDS.has(row.kind) || activeSubmissionPackageBlocker(row)) {
      row.blocker_reason = packageBlockerReason(row);
    }
    return row;
	});
}

function normalizeQueueOracleContract(contract) {
	if (!contract || typeof contract !== "object") return null;
	const out = {
		kind: clip(contract.kind || "", 80),
		target: clip(contract.target || "", 140),
		required_artifact: clip(contract.required_artifact || "", 220),
		reject_if: clip(contract.reject_if || "", 220),
		oracle: clip(contract.oracle || "", 220),
		metric: clip(contract.metric || "", 220),
	};
	if (Array.isArray(contract.satisfied_by)) {
		out.satisfied_by = contract.satisfied_by.map((x) => clip(String(x), 220)).filter(Boolean).slice(0, 6);
	}
	if (Array.isArray(contract.hard_wall_fields)) {
		out.hard_wall_fields = contract.hard_wall_fields.map((x) => clip(String(x), 80)).filter(Boolean).slice(0, 8);
	}
	return (out.required_artifact || out.reject_if || out.oracle || out.metric) ? out : null;
}

function normalizeQueueConversionContract(contract) {
	if (!contract || typeof contract !== "object") return null;
	const out = {
		changed_leaf: clip(contract.changed_leaf || "", 180),
		pattern_kind: clip(contract.pattern_kind || "", 100),
		trusted_field: clip(contract.trusted_field || "", 220),
		variant_scope: clip(contract.variant_scope || "", 220),
		consumer: clip(contract.consumer || "", 220),
		input_shape: clip(contract.input_shape || "", 220),
		trigger_command: clip(contract.trigger_command || "", 220),
		observer: clip(contract.observer || "", 220),
		reject_if: clip(contract.reject_if || "", 220),
	};
	return (out.changed_leaf || out.pattern_kind || out.trusted_field || out.variant_scope || out.consumer || out.input_shape || out.trigger_command || out.observer || out.reject_if) ? out : null;
}

function escalations(root, memBin) {
  const rows = parseJson(mem(root, memBin, ["escalate-list", "-status", "open"], { timeout: 20000 }), []);
  return (Array.isArray(rows) ? rows : []).map((r) => {
    const packageNames = escalationPackageNames(r);
    return {
      lead: r.lead_key || "",
      surface: r.surface || "",
      stage: r.stage || "",
      attempts: Number(r.attempts || 0),
      since_progress: Number(r.attempts_since_progress || 0),
      last_progress_unix: Number(r.last_progress_unix || 0),
      last_attempt_unix: Number(r.last_attempt_unix || 0),
      next: clip(r.next_mutation || "", 180),
      next_full: r.next_mutation || "",
      package_name: packageNames[0] || "",
      package_status: escalationPackageStatus(root, r),
      impact_tier_change: r.impact_tier_change === true,
      pre_target_blocked: r.pre_target_blocked === true,
      pre_target_blocked_set: r.pre_target_blocked_set === true,
      stale_cooldown_remaining_sec: Math.max(0, Number(r.stale_cooldown_remaining_sec || 0)),
      hardware_gated: Boolean(r.hardware_gated) || isHardwareGatedEscalation(r),
      hardware_label: hardwareGateLabel(r),
      hardware_synthesis: hardwareSynthesisPlan(r),
      hardware_synthesis_resolved: r.hardware_synthesis_resolved === true,
    };
  }).sort((a, b) => b.since_progress - a.since_progress);
}

const QUARANTINE_CAUSE_ENUM = new Set([
  "bijective-evidence-mapping",
  "invalid-provenance",
  "self-harness",
  "contrived-runtime",
  "submitted-duplicate",
  "package-lint-blocker",
  "policy-dead",
  "insufficient-impact",
  "submission-scanner-noise",
  "other",
]);

function normalizeQuarantineCause(cause = "") {
	const key = String(cause || "").trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
	return QUARANTINE_CAUSE_ENUM.has(key) ? key : "";
}

function quarantineCauseRuleKey(meta = {}, cause = "") {
	const rule = String(meta?.trigger_rule || "").trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
	if (!cause || !rule) return "";
	return `${cause}:rule-${rule}`;
}

export function quarantineCauseMetrics(root, opts = {}) {
	const dir = path.join(root, "submissions", "quarantine");
	const sampleLimit = Math.max(1, Number(opts.sampleLimit || 4));
	const out = {
		reason_files: 0,
		meta_files: 0,
		missing_meta: 0,
		invalid_meta: 0,
		cause_counts: {},
		cause_samples: {},
		cause_rule_counts: {},
		cause_rule_samples: {},
	};
	const record = (cause, rel) => {
		out.cause_counts[cause] = Number(out.cause_counts[cause] || 0) + 1;
		const samples = out.cause_samples[cause] || [];
		if (samples.length < sampleLimit) samples.push(rel.split(path.sep).join("/"));
		out.cause_samples[cause] = samples;
	};
	const recordRule = (key, rel) => {
		if (!key) return;
		out.cause_rule_counts[key] = Number(out.cause_rule_counts[key] || 0) + 1;
		const samples = out.cause_rule_samples[key] || [];
		if (samples.length < sampleLimit) samples.push(rel.split(path.sep).join("/"));
		out.cause_rule_samples[key] = samples;
	};
  let entries = [];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const rel = path.join("submissions", "quarantine", entry.name);
    const packageDir = path.join(root, rel);
    const markerNames = ["REPORT.md", "EVIDENCE_MANIFEST.txt", "apple", "evidence", "xcode-poc"];
    let looksLikePackage = markerNames.some((name) => fs.existsSync(path.join(packageDir, name)));
    if (!looksLikePackage) {
      try {
        looksLikePackage = fs.readdirSync(packageDir).some((name) => name.endsWith(".zip"));
      } catch {}
    }
    if (!looksLikePackage) continue;
    const reasonPath = path.join(root, rel, "QUARANTINE_REASON.txt");
    const metaPath = path.join(root, rel, "QUARANTINE_META.json");
    if (fs.existsSync(reasonPath)) out.reason_files += 1;
    let metaText = "";
    try {
      metaText = fs.readFileSync(metaPath, "utf8");
    } catch {
      out.missing_meta += 1;
      record("unstructured-reason", rel);
      continue;
    }
    out.meta_files += 1;
    let meta = null;
    try {
      meta = JSON.parse(metaText);
    } catch {
      out.invalid_meta += 1;
      record("invalid-meta", rel);
      continue;
    }
		const cause = normalizeQuarantineCause(meta?.cause);
		if (!cause) {
			out.invalid_meta += 1;
			record("invalid-meta", rel);
			continue;
		}
		record(cause, rel);
		recordRule(quarantineCauseRuleKey(meta, cause), rel);
	}
	return out;
}

function submissions(root, queue, parked = {}) {
	const subRoot = path.join(root, "submissions");
	let dirs = [];
	try {
		dirs = fs.readdirSync(subRoot, { withFileTypes: true })
			.filter((d) => d.isDirectory() && d.name !== "quarantine")
			.map((d) => d.name);
	} catch {}
	const packageStatusCounts = {};
	const submitReadyPackages = [];
	const outputStatuses = new Set(["submit-ready", "triage-ready", "gated-review", "sent"]);
	let lastOutput = null;
	for (const name of dirs) {
		const fullPath = path.join(subRoot, name);
		const rec = packageStatusRecordFromDir(fullPath);
		const status = canonicalPackageStatus(rec?.status || "");
		if (!status) continue;
		packageStatusCounts[status] = (packageStatusCounts[status] || 0) + 1;
		const updatedUnix = Number(rec?.updated_unix || 0);
		if (outputStatuses.has(status) && Number.isFinite(updatedUnix) && updatedUnix > 0 && (!lastOutput || updatedUnix > lastOutput.updated_unix)) {
			lastOutput = {
				name,
				target: path.join("submissions", name),
				status,
				updated_unix: Math.floor(updatedUnix),
				owner: String(rec?.owner || "").trim(),
				note: clip(rec?.note || rec?.status_reason || "", 180),
			};
		}
		if (status === "submit-ready") {
			submitReadyPackages.push({
				name,
				target: path.join("submissions", name),
				owner: String(rec?.owner || "").trim(),
				note: clip(rec?.note || rec?.status_reason || "", 180),
			});
		}
	}
	let quarantine = 0;
	try {
		quarantine = fs.readdirSync(path.join(subRoot, "quarantine"), { withFileTypes: true }).filter((d) => d.isDirectory()).length;
	} catch {}
	return {
		dirs: dirs.length,
		quarantine,
		quarantine_causes: quarantineCauseMetrics(root),
		package_status_counts: packageStatusCounts,
		submit_ready_status_count: submitReadyPackages.length,
		submit_ready_packages: submitReadyPackages.slice(0, 12),
		last_output_status: lastOutput,
		package_blockers: queue.filter(activeSubmissionPackageBlocker),
		hardware_gated: Array.isArray(parked.hardware_gated) ? parked.hardware_gated : [],
		hardware_gated_queue_rows: Array.isArray(parked.hardware_gated_queue_rows) ? parked.hardware_gated_queue_rows : [],
	};
}

function normalizeSubmissionMetrics(submissions = {}) {
  return {
    package_blockers: [],
    hardware_gated: [],
    hardware_gated_queue_rows: [],
    dirs: 0,
    quarantine: 0,
    quarantine_causes: { reason_files: 0, meta_files: 0, missing_meta: 0, invalid_meta: 0, cause_counts: {}, cause_samples: {}, cause_rule_counts: {}, cause_rule_samples: {} },
    package_status_counts: {},
    submit_ready_status_count: 0,
    submit_ready_packages: [],
    last_output_status: null,
    ...(submissions || {}),
  };
}

function packageBlockerRowsForAlert(rows = []) {
  return (Array.isArray(rows) ? rows : []).filter((row) => {
    const kind = String(row?.kind || "").trim();
    return kind !== QUEUE_KIND.PACKAGE_UPGRADE;
  });
}

export function terminalSiblingDrift(rows) {
  const groups = new Map();
  for (const r of Array.isArray(rows) ? rows : []) {
    const key = [r.cve_id || "", r.product || "", r.component || ""].join("\0");
    let g = groups.get(key);
    if (!g) {
      g = { terminal: [], active: [] };
      groups.set(key, g);
    }
    const status = String(r.status || "").toLowerCase();
    if (["covered", "dead"].includes(status)) g.terminal.push(r);
    if (["diffed", "needs-diff", "unmapped"].includes(status)) g.active.push(r);
  }
  return [...groups.values()]
    .filter((g) => g.terminal.length && g.active.length)
    .map((g) => {
      const first = g.active[0] || {};
      return {
        cve: first.cve_id || "",
        product: first.product || "",
        component: first.component || "",
        terminal: g.terminal.length,
        active: g.active.length,
        first_active: `${first.version || ""}/${first.status || ""}`.replace(/^\/|\/$/g, ""),
        lead: first.lead_key || "",
      };
    })
    .sort((a, b) => `${a.cve} ${a.product} ${a.component}`.localeCompare(`${b.cve} ${b.product} ${b.component}`));
}

export function variantWorkerProcessLine(line) {
  const withoutPid = String(line || "").replace(/^\s*\d+\s+/, "").trim();
  const command = withoutPid.replace(/^(?:(?:\d+-)?\d{1,2}:\d{2}(?::\d{2})?)\s+/, "").trim();
  if (/^(?:\S*\/)?ipsw\s+download(?:\s|$)/.test(command)) return true;
  const script = String.raw`(?:variant-(?:autostage|stage|kernel-stage|refresh)|macos-(?:variant|kernel)-stage)\.sh`;
  if (new RegExp(String.raw`^(?:\S*\/)?(?:bash|zsh|sh)\s+\S*${script}(?:\s|$)`).test(command)) return true;
  return new RegExp(String.raw`^\S*${script}(?:\s|$)`).test(command);
}

function variants(root, memBin, currentMLXDetail = "") {
  const summary = parseJson(mem(root, memBin, ["apple-cves", "summary", "-json"], { timeout: 20000 }), {});
  const macosRows = parseJson(mem(root, memBin, ["apple-cves", "matrix", "-json", "-product", "macOS", "-status", "all", "-n", String(variantMatrixLimit(summary))], { timeout: 30000 }), []);
  const top = (Array.isArray(macosRows) ? macosRows : []).slice(0, 8);
  const allNeedsDiffLeads = parseJson(mem(root, memBin, ["apple-cves", "leads", "-json", "-product", "macOS", "-status", "needs-diff", "-n", "10000", "-include-blocked"], { timeout: 20000 }), []);
  const needsDiffLeads = (Array.isArray(allNeedsDiffLeads) ? allNeedsDiffLeads : []).slice(0, 8);
  const diffedLeads = parseJson(mem(root, memBin, ["apple-cves", "leads", "-json", "-product", "macOS", "-status", "diffed", "-n", "8", "-include-blocked"], { timeout: 20000 }), []);
  const lifecycleAudit = variantLifecycleAudit(parseJson(mem(root, memBin, ["apple-cves", "audit", "-json"], { timeout: 120000 }), {}));
  // Structured, queue-owned stage admission. `ready` counts rows the lifecycle
  // queue may legitimately suppress (typed resource blocker parked for that
  // stage, or an active lease), so only `admissible` may back a "queue has no
  // <kind>" alert. Re-deriving this in JS drifts from the Go predicate and
  // produces alerts no hunter action can clear.
  const queueAdmission = parseJson(mem(root, memBin, ["apple-cves", "queue-admission", "-json"], { timeout: PIPELINE_QUEUE_ADMISSION_TIMEOUT_MS }), null);
  const variantDemand = parseJson(mem(root, memBin, ["apple-cves", "variant-demand", "-json"], { timeout: 120000 }), null);
  const refreshLines = variantRefreshLines(root);
  const rawLastRefreshLine = refreshLines.at(-1) || "";
  const lastRefreshLine = summarizeVariantRefreshLine(rawLastRefreshLine, currentMLXDetail || mlxStatusDetail(root));
  const running = lines(sh(root, "ps", ["ax", "-o", "pid=,etime=,command="], { timeout: 5000 })).filter(variantWorkerProcessLine);
  const lastRefreshUnix = newestUnixFromLog(refreshLines, /DONE:/);
  const statuses = statusCounts(macosRows);
  const missReviewStatuses = summary.miss_review_statuses || {};
  const macosCoverage = macosVariantCoverage(root);
  const iosCoverage = iosVariantCoverage(root);
  const ipadosCoverage = ipadosVariantCoverage(root);
  const fullInstallerBlockedBuilds = variantFullInstallerBlockedBuilds(root);
  const siblingDrift = terminalSiblingDrift(macosRows);
  const variantDemandMetrics = variantDemand && typeof variantDemand === "object" && !Array.isArray(variantDemand)
    ? { ...variantDemand, full_installer_blocked_builds: fullInstallerBlockedBuilds }
    : { full_installer_blocked_builds: fullInstallerBlockedBuilds };
  return {
    rows: Number(summary.rows || 0),
    statuses,
    all_statuses: summary.statuses || {},
    miss_review_statuses: missReviewStatuses,
    miss_review_required: Number(missReviewStatuses.required || 0),
    miss_review_in_progress: Number(missReviewStatuses["in-progress"] || 0),
    products: summary.products || {},
    macos_coverage: macosCoverage,
    ios_coverage: iosCoverage,
    ipados_coverage: ipadosCoverage,
    terminal_sibling_drift: siblingDrift,
    evidence: variantEvidenceAudit(root, macosRows),
    lifecycle_audit: lifecycleAudit,
    unclassified_taxonomy: classifyVariantUnclassified(macosRows),
    queue_admission: queueAdmission && typeof queueAdmission === "object" && !Array.isArray(queueAdmission) ? queueAdmission : null,
    variant_demand: variantDemandMetrics,
    unmapped_actionability: classifyVariantUnmapped(macosRows),
    needs_diff_actionability: classifyVariantNeedsDiff(macosRows, allNeedsDiffLeads, macosCoverage),
    top: (Array.isArray(top) ? top : []).map((r) => ({
      cve: r.cve_id || "",
      product: `${r.product || ""} ${r.version || ""}`.trim(),
      component: r.component || "",
      status: r.status || "",
      priority: Number(r.priority || 0),
      lead: r.lead_key || "",
      impact: clip(r.impact || "", 140),
    })),
    needs_diff_leads: (Array.isArray(needsDiffLeads) ? needsDiffLeads : []).map((r) => ({
      cve: r.cve_id || "",
      product: `${r.product || ""} ${r.version || ""}`.trim(),
      component: r.component || "",
      status: r.status || "",
      priority: Number(r.priority || 0),
      lead: r.lead_key || "",
      impact: clip(r.impact || "", 140),
      target_images: Array.isArray(r.target_images) ? r.target_images : [],
      bugzilla_ids: Array.isArray(r.bugzilla_ids) ? r.bugzilla_ids : [],
    })),
    diffed_leads: (Array.isArray(diffedLeads) ? diffedLeads : []).map((r) => ({
      cve: r.cve_id || "",
      product: `${r.product || ""} ${r.version || ""}`.trim(),
      component: r.component || "",
      status: r.status || "",
      priority: Number(r.priority || 0),
      lead: r.lead_key || "",
      impact: clip(r.impact || "", 140),
      evidence: clip(r.diff_evidence || "", 180),
      target_images: Array.isArray(r.target_images) ? r.target_images : [],
      bugzilla_ids: Array.isArray(r.bugzilla_ids) ? r.bugzilla_ids : [],
    })),
    running,
    last_refresh_line: clip(lastRefreshLine, 260),
    last_refresh_raw_line: clip(rawLastRefreshLine, 260),
    last_refresh_superseded: Boolean(rawLastRefreshLine && lastRefreshLine !== rawLastRefreshLine),
    last_refresh_unix: lastRefreshUnix,
    last_refresh_age: relAge(lastRefreshUnix),
  };
}

function feedback(root, memBin) {
  const text = mem(root, memBin, ["feedback", "summary", "-n", "12"], { timeout: 20000 });
  const n = (re) => Number((text.match(re) || [0, 0])[1]) || 0;
  return {
    summary: clip(text, 700),
    unpaired_actions: n(/unpaired actions\s+(\d+)/i),
    unpaired_observations: n(/unpaired observations\s+(\d+)/i),
    missing_memory_write: n(/missing memory_write\s+(\d+)/i),
    abandoned_actions: n(/abandoned actions\s+(\d+)/i),
    // Actions the stale-action watchdog auto-closed because the cycle died before writing its own
    // observation. The watchdog zeroes unpaired/abandoned AND those rows are excluded from the
    // transient-infra skew rate, so without this field a rising share of lost cycles reads as a
    // fully green pipeline (measured 2026-08-27: 14% of recent actions, every other counter 0).
    reconciled_actions: n(/reconciled actions\s+(\d+)/i),
    actions: n(/,\s*actions\s+(\d+)/i),
  };
}

// Mirrors learning.FeedbackReconciledActionWatchThreshold / FeedbackReconciledActionMinActions so
// the machine-facing pipeline alert and the doctor gate fire on the same measured threshold.
const FEEDBACK_RECONCILED_WARN_RATE = 0.10;
const FEEDBACK_RECONCILED_MIN_ACTIONS = 40;

const FEEDBACK_INFRA_OUTCOMES = new Set(["error", "invalid", "run_error", "boot_timeout", "timeout", "infra_error"]);
const FEEDBACK_RECOVERY_OUTCOMES = new Set(["completed_no_crash", "runnable", "crashed", "crashed_unverified"]);

function normalizeFeedbackErrorSignature(text = "") {
  const normalized = String(text || "")
    .slice(0, 400)
    .replace(/0x[0-9a-fA-F]+/g, "0xH")
    .replace(/\b(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{7,}\b/g, "H")
    .replace(/(^|[\s=:(\["'])\/\S+/g, "$1P")
    .replace(/\b\d+(?:\.\d+)?(?:ms|s|m|h|gb|%)?\b/gi, "N")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  return clipSignature(normalized, 120);
}

function feedbackWatchdogSignature(row = {}, text = "") {
  const originalOracle = (text.match(/\boriginal oracle=([^;]+)/i) || [])[1] || "";
  const action = structuredFeedbackToken(row.action_type || "unknown-action", "unknown-action", 40);
  const target = structuredFeedbackToken(row.target || row.boundary || "", "unknown-target", 72);
  const oracle = structuredFeedbackToken(originalOracle || row.oracle || row.cheap_filter || "", "unknown-oracle", 96);
  return clipSignature(`feedback-watchdog:action=${action}:target=${target}:oracle=${oracle}`, 260);
}

// Blocker-unlock admission gates deliberately record terminal NO_CHANGE observations when the
// host build and admitted stock mediators are unchanged (TARGET_TRIGGER_SENT=0). These are the
// expected artifact of the playbook, not recurring infra errors. Without this guard the overseer
// spins up a capability-opportunity to "fix" a non-bug every cycle.
function blockerUnlockExpectedBuildFrozenObservation(row = {}, text = "") {
  const lead = feedbackLeadKey(row).toLowerCase();
  if (!lead.startsWith("blocker-unlock:")) return false;
  if (String(row.failure_class || "").toLowerCase() !== "transient-infra") return false;
  if (!/\bNO_CHANGE\b/i.test(text)) return false;
  if (!/\bTARGET_TRIGGER_SENT=0\b/i.test(text)) return false;
  return true;
}

function verifyGateMissingWorkSignature(row = {}, text = "") {
  const artifact = (text.match(/fork\/exec\s+(work\/\S+):\s+no such file or directory/i) || [])[1] || "";
  return clipSignature(
    `method-blocker:verify-gate-missing-work-artifact:lead=${structuredFeedbackToken(feedbackLeadKey(row), "unknown-lead", 84)}:artifact=${structuredFeedbackToken(artifact, "unknown-artifact", 96)}`,
    240,
  );
}

function verifyGateVrePreflightSignature(row = {}, text = "") {
  if (!/\b(?:pccvre|vrevm)\b/i.test(text)) return null;
  if (!/\b(?:verify-gate exit|verify-gate rc|stopped before vm|cached release candidates)\b/i.test(text)) return null;
  const missing = [];
  if (/\b(?:vre image=N|matching assets=0|cached release candidates=0|local asset=0)\b/i.test(text)) missing.push("asset");
  if (/\b(?:request constructor=N|callable constructors=0|constructor=0)\b/i.test(text)) missing.push("constructor");
  if (/\b(?:allow-research-guests policy unavailable|bootpolicy rawValue\s*[1-9])\b/i.test(text)) missing.push("bootpolicy");
  if (/\b(?:signature validation unavailable|signature validation .*failed|pccvre signature check=0)\b/i.test(text)) missing.push("signature-check");
  const build = (text.match(/\b(2[0-9][A-Z][A-Z0-9]+)\b/i) || [])[1] || "";
  return clipSignature(
    `method-blocker:verify-gate-vre-preflight:lead=${structuredFeedbackToken(feedbackLeadKey(row), "unknown-lead", 84)}:build=${structuredFeedbackToken(build, "unknown-build", 24)}:missing=${missing.length ? missing.join("+") : "unknown"}`,
    220,
  );
}

function verifyGateManagedLaunchSignature(row = {}, text = "") {
 const low = String(text || "").toLowerCase();
 const lead = structuredFeedbackToken(feedbackLeadKey(row), "unknown-lead", 84);
  if (/\bklsnoexecutableerr\b/i.test(text)) {
    return `method-blocker:launchservices-no-executable-before-app-main:lead=${lead}`;
  }
  const mentionsManagedLaunch = /\b(?:verify-gate|wrapped|direct executable|signed|retained app|managed-host)\b/.test(low);
  const emptyOutput = /\b(?:empty (?:wrapped )?(?:stdout|output|stdout\/stderr)|(?:wrapped )?(?:stdout|output|stdout\/stderr) empty|zero stdout|with no output|no stdout\/stderr)\b/.test(low);
  const beforeTarget = /\b(?:absent result|result absent|result file absent|no result|absent app container|no app container|absent before observable|before (?:observable )?(?:app launch|launch|main|poc|target execution|user-code launch)|managed-host stop gate)\b/.test(low);
  if (mentionsManagedLaunch && emptyOutput && beforeTarget) {
    return `method-blocker:verify-gate-empty-output-before-target:lead=${lead}`;
  }
 return null;
}

function shellHarnessCommandSignature(row = {}, text = "") {
 const raw = String(text || "");
 if (!/\b(?:zsh|bash|sh|awk|print|printf|set -u|unbound variable|expanded)\b/i.test(raw)) return null;
 if (/\bawk\s+\$[0-9A-Za-z_]+\b|\bexpanded awk \$[0-9A-Za-z_]+\b|\bunbound variable:?\s*[A-Za-z_][A-Za-z0-9_]*\b/i.test(raw)) {
  return "method-blocker:shell-harness-quoting:awk-field-expanded-under-shell";
 }
 if (/\b(?:zsh\s+)?print\b/i.test(raw) && /\b(?:parsed option|bad option|unknown option|print separator)\b/i.test(raw)) {
  return "method-blocker:shell-harness-quoting:print-option-parsing";
 }
 if (/\blog\b/i.test(raw) && /\b(?:builtin|too many arguments|too few arguments|resolved log as builtin)\b/i.test(raw)) {
  return "method-blocker:shell-harness-observer-path:bare-log-builtin";
 }
 return null;
}

function hardwareBlockerFeedbackSignature(row = {}, text = "") {
  const lead = structuredFeedbackToken(feedbackLeadKey(row), "unknown-lead", 84);
  const raw = String(text || "");
  const subtype = String(row.failure_subtype || row.failureSubtype || "").trim().toLowerCase();
  const companionLead = /(?:hardware-synthesis[-:]companion|companion|paired\s+(?:iphone|ipad|device)|iphone|ipad|\brti\b|autofill|companionlink|coredevice|idevice_id|devicectl|lockdown)/i.test(`${feedbackLeadKey(row)} ${raw}`);
  const companionAbsent =
    /\bno\s+(?:usb\s+)?(?:iphone|ipad|apple\s+usb\s+device|paired\s+(?:iphone|ipad|device)|companion(?:link)?|device)\b/i.test(raw) ||
    /\b(?:facedancer|cynthion)(?:\/cynthion)?\s+only\b/i.test(raw) ||
    (/\bcoredevice\b/i.test(raw) && /\b(?:unavailable|invalidated|timed?\s*out|timeout|no provider|unable to retrieve device list)\b/i.test(raw)) ||
    (/\bidevice_id\b/i.test(raw) && /\b(?:unavailable|unable to retrieve|enumerated none|empty|no device)\b/i.test(raw)) ||
    (/\b(?:autofill|rti-autofill|companionlink)\b/i.test(raw) && /\b(?:not running|port(?:s)?=n|no live|absent|missing)\b/i.test(raw));
  if (companionLead && companionAbsent && (subtype === "" || subtype === "companion-absent")) {
    return `hardware-blocker:companion-device-unavailable:lead=${lead}`;
  }
  if (/\biomedia\b/i.test(text) && /\bremovable=no\b/i.test(text) && /\bejectable=no\b/i.test(text)) {
    return `hardware-blocker:external-volume-unavailable-iomedia:lead=${lead}`;
  }
  return null;
}

function verifyVmCloneSignature(text = "") {
  const cloneUtimesEPERM = /\bclone\b/i.test(text) && /\butimes(?:\(2\))?\b/i.test(text) && /\boperation not permitted\b/i.test(text);
  if (
    cloneUtimesEPERM &&
    (/\bclone failed\b/i.test(text) || /\b(?:verify-vm|tart|sip-on vm|sip-off vm)\b/i.test(text))
  ) {
    return "method-blocker:verify-vm-clone-utimes-eperm";
  }
  return null;
}

function verifyVmNilEvidenceFeedbackRow(row = {}, text = "") {
  if (!/^verify-vm:/i.test(feedbackLeadKey(row))) return false;
  if (!/\bverify-vm\s+status=run_error\b/i.test(text)) return false;
  return /\bevidence=<nil>/i.test(text);
}

function sipOnGuiProducerLanePrecondition(text = "") {
  const raw = String(text || "");
  if (!/\b(?:sip disabled|system integrity protection status:\s*disabled)\b/i.test(raw)) return null;
  const zeroTarget =
    /\bproducer=0\b/i.test(raw) ||
    /\bdelivery=0\b/i.test(raw) ||
    /\bvictims?=0\b/i.test(raw) ||
    /\btarget execution(?: count)?=0\b/i.test(raw) ||
	/\bzero target execution\b/i.test(raw) ||
	/\bno payload or victim ran\b/i.test(raw) ||
	/\bno runnable clean\s+SIP[- ]on\b/i.test(raw) ||
	/\bno\s+\w+\s+target verdict\b/i.test(raw) ||
	/\bblocked before sandbox app main\b/i.test(raw);
  if (!zeroTarget) return null;
  if (!/\b(?:SIP[- ]on GUI|SIP[- ]on base|clean SIP[- ]on|macos-[a-z0-9._-]+-sipon|configured SIP[- ]on|TART_ROOT_WRITABLE|both Tart bases|sipoff and sipon bases)\b/i.test(raw)) return null;
  const build = (raw.match(/\b(2[0-9][A-Z][A-Z0-9]+)\b/i) || [])[1] || "";
  return `lane-precondition:sip-on-gui-producer-unavailable:build=${structuredFeedbackToken(build, "unknown-build", 24)}`;
}

function sipOnGuiProducerLaneRecovery(text = "") {
  const raw = String(text || "");
  const signature = sipOnGuiProducerLanePrecondition(raw);
  if (!signature) return null;
  if (!/\b(?:control (?:separately )?completed_no_crash|control (?:completed|passed)|verifier works|no SIP[- ]on GUI producer lane exists|clean SIP[- ]on GUI target not runnable)\b/i.test(raw)) return null;
  return signature;
}

function verifyGateSipDisabledSignature(row = {}, text = "") {
  if (!/\b(?:sip disabled|system integrity protection status:\s*disabled)\b/i.test(text)) return null;
  const lanePrecondition = sipOnGuiProducerLanePrecondition(text);
  if (lanePrecondition) return lanePrecondition;
  const build = (text.match(/\b(2[0-9][A-Z][A-Z0-9]+)\b/i) || [])[1] || "";
  return `method-blocker:verify-gate-sip-disabled:lead=${structuredFeedbackToken(feedbackLeadKey(row), "unknown-lead", 84)}:build=${structuredFeedbackToken(build, "unknown-build", 24)}`;
}

function hostUserPreconditionSignature(row = {}, text = "") {
  if (!/\b(?:id\s+testuser=no such user|orphaned uid|dscl inventory)\b/i.test(text)) return null;
  return `method-blocker:host-user-precondition:lead=${structuredFeedbackToken(feedbackLeadKey(row), "unknown-lead", 84)}`;
}

function feedbackTextFallbackSignature(row = {}, text = "") {
  // Parity with scripts/top-recurring-errors.py: a TYPED failure_subtype is the
  // structural blocker identity, so reworded prose must not split one recurring
  // blocker into N distinct 1x signatures. Only untyped/legacy rows, which carry
  // no structured discriminator, fall back to the normalized message.
  const lead = structuredFeedbackToken(feedbackLeadKey(row), "unknown-lead", 84);
  const failure = structuredFeedbackToken(row.failure_class || "unknown-failure", "unknown-failure", 40);
  const outcome = structuredFeedbackToken(row.outcome || "unknown-outcome", "unknown-outcome", 40);
  const action = structuredFeedbackToken(row.action_type || "", "unknown-action", 40);
  const target = structuredFeedbackToken(row.target || row.boundary || "", "unknown-target", 72);
  const head = `feedback-text:lead=${lead}:failure=${failure}:outcome=${outcome}:action=${action}:target=${target}`;
  const subtype = String(row.failure_subtype || "").trim();
  if (subtype) {
    return clipSignature(`${head}:subtype=${structuredFeedbackToken(subtype, "unknown-subtype", 48)}`, 280);
  }
  return clipSignature(`${head}:message=${normalizeFeedbackErrorSignature(text)}`, 280);
}

function feedbackErrorSignature(row = {}) {
  const text = String(row.oracle_result || row.outcome || "");
  if (/\bAPPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED\b/i.test(text)) {
    return "method-blocker:quicklook-managed-host-victim-launch-blocked";
  }
  if (
    /sandbox initialization failed/i.test(text) &&
    /\bpath filter\b/i.test(text)
  ) {
    if (/\b(?:qlmanage|quicklook|qlthumbnail|qlthumbnailgenerator)\b/i.test(text)) {
      return "method-blocker:quicklook-qlmanage-sandbox-init-path-filter";
    }
    return "method-blocker:verify-gate-sandbox-init-path-filter";
  }
  if (/fork\/exec\s+work\/\S+:\s+no such file or directory/i.test(text)) return verifyGateMissingWorkSignature(row, text);
  const vre = verifyGateVrePreflightSignature(row, text);
  if (vre) return vre;
 const managedLaunch = verifyGateManagedLaunchSignature(row, text);
 if (managedLaunch) return managedLaunch;
 const shellHarness = shellHarnessCommandSignature(row, text);
 if (shellHarness) return shellHarness;
 const hardware = hardwareBlockerFeedbackSignature(row, text);
  if (hardware) return hardware;
  const clone = verifyVmCloneSignature(text);
  if (clone) return clone;
  const sipDisabled = verifyGateSipDisabledSignature(row, text);
  if (sipDisabled) return sipDisabled;
  const hostUser = hostUserPreconditionSignature(row, text);
  if (hostUser) return hostUser;
  if (/doctor feedback watchdog:\s*action crossed pairing-debt grace/i.test(text)) return feedbackWatchdogSignature(row, text);
  return feedbackTextFallbackSignature(row, text);
}

function feedbackLeadKey(row = {}) {
  return String(row.lead || row.lead_key || row.target || "").trim();
}

function pairedFeedbackRecord(row = {}, actionsByID = new Map()) {
  if (row?.kind !== "observation") return row;
  const id = String(row.id || "").trim();
  const action = id ? actionsByID.get(id) : null;
  if (!action) return row;
  const observationLead = feedbackLeadKey(row);
  const actionLead = feedbackLeadKey(action);
  if (observationLead && actionLead && observationLead !== actionLead) return row;
  const merged = { ...row };
  for (const field of ["action_type", "target", "boundary"]) {
    if (!String(merged[field] || "").trim() && String(action[field] || "").trim()) {
      merged[field] = action[field];
    }
  }
  return merged;
}

function feedbackWatchdogRow(row = {}) {
 return /doctor feedback watchdog:\s*action crossed pairing-debt grace/i.test(rowText(row));
}

function verifyVmSmokeInfraRow(row = {}) {
 const text = rowText(row);
 const lead = feedbackLeadKey(row).toLowerCase();
 if (!lead.startsWith("verify-vm:")) return false;
 if (String(row.failure_class || "").toLowerCase() !== "transient-infra") return false;
 if (!FEEDBACK_INFRA_OUTCOMES.has(String(row.outcome || "").toLowerCase())) return false;
 return /\bverify-vm\s+status=(?:run_error|boot_timeout|build_failed)\b/i.test(text) &&
  /\bevidence=<nil>/i.test(text);
}

export function feedbackIssuesCurrentlyClean(root, opts = {}) {
 if (typeof opts.feedback_issues_clean === "boolean") return opts.feedback_issues_clean;
 if (typeof opts.feedbackIssuesClean === "boolean") return opts.feedbackIssuesClean;
 const override = String(process.env.APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN || "").trim().toLowerCase();
 if (["1", "true", "yes", "clean"].includes(override)) return true;
 if (["0", "false", "no", "dirty"].includes(override)) return false;
 if (String(process.env[PIPELINE_METRICS_ACTIVE_ENV] || "").trim() === "1") return false;
 const memBin = String(opts.mem_bin || opts.memBin || path.join(root, "bin", "appleworm-mem"));
 if (!fs.existsSync(memBin)) return false;
 try {
  const out = execFileSync(memBin, ["feedback", "issues", "-n", "1"], {
   cwd: root,
   env: process.env,
   encoding: "utf8",
   stdio: ["ignore", "pipe", "ignore"],
   timeout: 45000,
  });
  const first = lines(out)[0] || "";
  return first.toLowerCase().includes("none active");
 } catch {
  return false;
 }
}

// Synthetic smoke / CLI-exercise rows (e.g. `appleworm-mem feedback action -lead mylead -oracle t`) get
// reconciled by the stale-action watchdog as transient-infra `invalid` and would otherwise dominate
// the recurring-error ranking the overseer reads as a phantom `unknown-target` signature it can never
// root-cause. The operator-facing scripts/top-recurring-errors.py already drops these; mirror the same
// typed token sets here so the machine-facing decision producer agrees with the CLI (keep in sync).
const FEEDBACK_SMOKE_LEADS = new Set(["smoke", "testlead", "mylead", "l"]);
const FEEDBACK_SMOKE_TARGETS = new Set(["test", "foo:bar", "foo", "bar", "baz"]);
const FEEDBACK_SMOKE_TOKENS = new Set(["test", "t", "cf", "orc"]);

function syntheticSmokeFeedbackRow(row = {}) {
  const lead = String(row.lead || "").trim().toLowerCase();
  if (FEEDBACK_SMOKE_LEADS.has(lead)) return true;
  const target = String(row.target || row.boundary || "").trim().toLowerCase();
  if (FEEDBACK_SMOKE_TARGETS.has(target)) return true;
  const cheapFilter = String(row.cheap_filter || "").trim().toLowerCase();
  const oracle = String(row.oracle || "").trim().toLowerCase();
  // The watchdog rewrites `oracle` to a reconciler string, so recover the original from the
  // oracle_result tail ("original oracle=<x>") when present, matching the CLI recovery.
  const m = String(row.oracle_result || "").match(/\boriginal oracle=([^;]+)/i);
  const original = m ? m[1].trim().toLowerCase() : oracle;
  if (FEEDBACK_SMOKE_TOKENS.has(cheapFilter) && FEEDBACK_SMOKE_TOKENS.has(original)) return true;
  return false;
}

function feedbackRecoveryObservation(row = {}) {
  if (row?.kind !== "observation") return false;
  const failure = String(row.failure_class || "");
  const outcome = String(row.outcome || "");
  if (failure === "none") return true;
  const text = [row.oracle_result, row.memory_write, row.target, row.input, row.artifact].map((v) => String(v || "")).join(" ");
  if (sipOnGuiProducerLaneRecovery(text)) return true;
  return FEEDBACK_RECOVERY_OUTCOMES.has(outcome);
}

function artifactBackedBlockerTransition(root, row = {}) {
  if (row?.kind !== "observation" || String(row.outcome || "").toLowerCase() !== "parsed") return "";
  const subtype = String(row.failure_subtype || row.failureSubtype || "").trim().toLowerCase();
  const artifact = String(row.artifact || "").trim();
  if (!subtype || !artifact || ["NONE", "N/A", "NULL"].includes(artifact.toUpperCase())) return "";
  const artifactPath = path.isAbsolute(artifact) ? artifact : path.join(root, artifact);
  try {
    return fs.statSync(artifactPath).isFile() ? subtype : "";
  } catch {
    return "";
  }
}

function verifyVmCloneRecoveryObservation(row = {}, text = "") {
  if (!/^verify-vm:/i.test(feedbackLeadKey(row))) return false;
  if (String(row.failure_class || "").toLowerCase() !== "none") return false;
  if (String(row.outcome || "").toLowerCase() !== "completed_no_crash") return false;
  return /\bverify-vm\s+status=completed_no_crash\b|\bstatus=completed_no_crash\b/i.test(text);
}

function feedbackSignatureRecoveries(row = {}) {
  if (!feedbackRecoveryObservation(row)) return [];
  const text = [
    row.lead,
    row.id,
    row.oracle_result,
    row.memory_write,
    row.target,
    row.input,
    row.artifact,
  ].map((v) => String(v || "")).join(" ");
  const out = new Set();
  const resolutionKey = String(row.resolution_key || "").trim();
  const resolvedBy = String(row.resolved_by || "").trim();
  if (resolvedBy && resolutionKey.startsWith("recurring-feedback:")) {
    const signature = resolutionKey.slice("recurring-feedback:".length).trim();
    if (signature) out.add(clipSignature(signature, 280));
  }
  const direct = text.match(/\bmethod-blocker:[a-z0-9._:+/-]+/ig) || [];
  // Preserve internal colons used by scoped signatures, but discard a
  // trailing colon that merely separates the signature from recovery prose.
  for (const sig of direct) out.add(clipSignature(sig.toLowerCase().replace(/:+$/, ""), 220));
  if (verifyVmCloneRecoveryObservation(row, text)) {
    out.add("method-blocker:verify-vm-clone-utimes-eperm");
  }
  if (
    /\butimes(?:\(2\))?\b/i.test(text) &&
    /\b(?:verify-vm|tart|clone)\b/i.test(text) &&
    /\b(?:green|fixed|post-?fix|control(?:-passed|\s+passed)?|completed|root-?cause|regression)\b/i.test(text)
  ) {
    out.add("method-blocker:verify-vm-clone-utimes-eperm");
  }
  if (
    /\bverify-vm\b/i.test(text) &&
    /\bevidence=<nil>/i.test(text) &&
    /\b(?:green|fixed|falls?\s+back|fallback|explicit evidence|optional fields?|contract|regression)\b/i.test(text)
  ) {
    out.add("method-blocker:verify-vm-feedback-nil-evidence");
  }
  const sipOnLane = sipOnGuiProducerLaneRecovery(text);
  if (sipOnLane) out.add(sipOnLane);
  return [...out];
}

function exactSipOnRecoveryBuilds(labHealth = {}) {
  const out = new Set();
  for (const base of Array.isArray(labHealth.configured_bases) ? labHealth.configured_bases : []) {
    if (String(base?.role || "") !== "sip-on") continue;
    if (base?.present !== true || base?.protected !== true) continue;
    if (String(base?.sip || "").trim().toLowerCase() !== "on") continue;
    if (Array.isArray(base?.reasons) && base.reasons.length > 0) continue;
    const build = String(base?.build || "").trim().toLowerCase();
    if (build) out.add(build);
  }
  return out;
}

function sipDisabledSignatureBuild(signature = "") {
  const m = String(signature || "").match(/^method-blocker:verify-gate-sip-disabled:lead=[^:]+:build=([a-z0-9._:-]+)$/i);
  return m ? String(m[1] || "").toLowerCase() : "";
}

function protectedCVEVictimAdmissionUnix(row = {}, text = "", labHealth = {}) {
  if (!/^verify-vm:/i.test(feedbackLeadKey(row))) return 0;
  if (!/\bmetadata\b.*\b(?:build|macos)\b.*(?:!=\s*host|not host-exact)\b/i.test(text)) return 0;
  const baseName = feedbackLeadKey(row).slice("verify-vm:".length).trim().toLowerCase();
  const base = (Array.isArray(labHealth.configured_bases) ? labHealth.configured_bases : []).find((candidate) => (
    String(candidate?.name || "").trim().toLowerCase() === baseName
  ));
  if (!base || String(base.meta_role || "").trim().toLowerCase() !== "cve-victim") return 0;
  if (base.present !== true || base.protected !== true) return 0;
  return Number(labHealth.config_mtime_unix || 0);
}

// Parity with scripts/top-recurring-errors.py: a "recurring error" is a blocker
// that is STILL FIRING. The read window is a raw line count, so a class that was
// gated or fixed a day ago keeps dominating the ranking and the pipeline alert
// until it scrolls out. Rank a signature only when its NEWEST occurrence sits
// inside the recency window, measured against the ledger's own latest row rather
// than wall clock so replays and fixtures stay deterministic. 0 disables it.
const RECURRING_FEEDBACK_MAX_AGE_SEC_DEFAULT = 12 * 3600;

export function recurringFeedbackMaxAgeSec(opts = {}, env = process.env) {
  const raw = opts.max_age_sec ?? opts.maxAgeSec ?? env.APPLEWORM_RECURRING_ERROR_MAX_AGE_SEC;
  if (raw === undefined || raw === null || String(raw).trim() === "") return RECURRING_FEEDBACK_MAX_AGE_SEC_DEFAULT;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0) return RECURRING_FEEDBACK_MAX_AGE_SEC_DEFAULT;
  return parsed;
}

export function recurringFeedbackErrors(root, opts = {}) {
  const maxLines = positiveNumber(opts.max_lines ?? opts.maxLines, 800);
  const minCount = positiveNumber(opts.min_count ?? opts.minCount, 1);
  const maxAgeSec = recurringFeedbackMaxAgeSec(opts);
  const rawRows = jsonl(root, "data/learning/feedback.jsonl", maxLines);
  const actionsByID = new Map();
  const latestObservationByID = new Map();
  for (const row of rawRows) {
    const id = String(row?.id || "").trim();
    if (row?.kind === "action" && id) actionsByID.set(id, row);
    if (row?.kind === "observation" && id) latestObservationByID.set(id, row);
  }
  // Corrected provenance/artifact observations reuse the action id. They
  // replace the earlier observation rather than representing a second attempt.
  const rows = rawRows.filter((row) => {
    const id = String(row?.id || "").trim();
    return row?.kind !== "observation" || !id || latestObservationByID.get(id) === row;
  }).map((row) => pairedFeedbackRecord(row, actionsByID));
  const ledgerNowUnix = rows.reduce((max, row) => Math.max(max, rowUnix(row)), 0);
  const labHealth = opts.lab_health || opts.labHealth || {};
  const exactSipOnRecoveryUnix = Number(opts.exact_sip_on_recovery_unix || labHealth.exact_sip_on_recovery_unix || 0);
 const exactSipOnBuilds = exactSipOnRecoveryBuilds(labHealth);
 const feedbackIssuesClean = feedbackIssuesCurrentlyClean(root, opts);
  const latestRecoveryByLead = new Map();
  const latestRecoveryBySignature = new Map();
  const latestRecoveryBySignaturePrefix = new Map();
  const latestTransitionByLead = new Map();
  for (const row of rows) {
    const transitionSubtype = artifactBackedBlockerTransition(root, row);
    if (transitionSubtype) {
      const lead = feedbackLeadKey(row);
      const previous = latestTransitionByLead.get(lead) || { unix: 0, subtype: "" };
      if (lead && rowUnix(row) >= previous.unix) {
        latestTransitionByLead.set(lead, { unix: rowUnix(row), subtype: transitionSubtype });
      }
    }
    if (!feedbackRecoveryObservation(row)) continue;
    for (const signature of feedbackSignatureRecoveries(row)) {
      latestRecoveryBySignature.set(signature, Math.max(Number(latestRecoveryBySignature.get(signature) || 0), rowUnix(row)));
      latestRecoveryBySignaturePrefix.set(signature, Math.max(Number(latestRecoveryBySignaturePrefix.get(signature) || 0), rowUnix(row)));
    }
    const lead = feedbackLeadKey(row);
    if (!lead) continue;
    latestRecoveryByLead.set(lead, Math.max(Number(latestRecoveryByLead.get(lead) || 0), rowUnix(row)));
  }
  const bySig = new Map();
  let observations = 0;
  let resolved_observations = 0;
  for (const row of rows) {
    if (row?.kind !== "observation") continue;
    if (artifactBackedBlockerTransition(root, row)) {
      resolved_observations += 1;
      continue;
    }
    if (feedbackRecoveryObservation(row)) continue;
 if (syntheticSmokeFeedbackRow(row)) continue;
  if (feedbackIssuesClean && feedbackWatchdogRow(row)) {
   resolved_observations += 1;
   continue;
  }
  if (feedbackIssuesClean && verifyVmSmokeInfraRow(row)) {
   resolved_observations += 1;
   continue;
  }
  const failure = String(row.failure_class || "");
    const outcome = String(row.outcome || "");
    if (failure !== "transient-infra" && !FEEDBACK_INFRA_OUTCOMES.has(outcome)) continue;
    const lead = feedbackLeadKey(row);
    const latestRecovery = Number(latestRecoveryByLead.get(lead) || 0);
    if (latestRecovery > rowUnix(row)) {
      resolved_observations += 1;
      continue;
    }
    const transition = latestTransitionByLead.get(lead);
    const rowSubtype = String(row.failure_subtype || row.failureSubtype || "").trim().toLowerCase();
    if (transition && transition.unix > rowUnix(row) && transition.subtype !== rowSubtype) {
      resolved_observations += 1;
      continue;
    }
    const text = String(row.oracle_result || row.outcome || "");
    if (blockerUnlockExpectedBuildFrozenObservation(row, text)) {
      resolved_observations += 1;
      continue;
    }
    const signature = feedbackErrorSignature(row);
    if (!signature) continue;
    const cveVictimAdmissionUnix = protectedCVEVictimAdmissionUnix(row, text, labHealth);
    if (cveVictimAdmissionUnix > rowUnix(row)) {
      resolved_observations += 1;
      continue;
    }
    if (
      verifyVmNilEvidenceFeedbackRow(row, text) &&
      Number(latestRecoveryBySignature.get("method-blocker:verify-vm-feedback-nil-evidence") || 0) >= rowUnix(row)
    ) {
      resolved_observations += 1;
      continue;
    }
    const sipDisabledBuild = sipDisabledSignatureBuild(signature);
    if (
      sipDisabledBuild &&
      exactSipOnBuilds.has(sipDisabledBuild) &&
      exactSipOnRecoveryUnix > rowUnix(row)
    ) {
      resolved_observations += 1;
      continue;
    }
    const latestSignatureRecovery = Number(latestRecoveryBySignature.get(signature) || 0);
    if (latestSignatureRecovery >= rowUnix(row)) {
      resolved_observations += 1;
      continue;
    }
    let prefixRecovered = false;
    for (const [prefix, recoveryUnix] of latestRecoveryBySignaturePrefix.entries()) {
      if (Number(recoveryUnix || 0) < rowUnix(row)) continue;
      if (signature === prefix || signature.startsWith(prefix + "=") || signature.startsWith(prefix + ":")
        || clippedSignaturesSameIdentity(signature, prefix)) {
        prefixRecovered = true;
        break;
      }
    }
    if (prefixRecovered) {
      resolved_observations += 1;
      continue;
    }
    observations += 1;
    const cur = bySig.get(signature) || { signature, count: 0, leads: new Set(), latest_unix: 0 };
    cur.count += 1;
    if (lead) cur.leads.add(lead);
    cur.latest_unix = Math.max(Number(cur.latest_unix || 0), rowUnix(row));
    bySig.set(signature, cur);
  }
  const isStale = (r) => maxAgeSec > 0
    && ledgerNowUnix > 0
    && Number(r.latest_unix || 0) > 0
    && ledgerNowUnix - Number(r.latest_unix) > maxAgeSec;
  const staleRows = [...bySig.values()].filter(isStale);
  const stale_observations = staleRows.reduce((n, r) => n + Number(r.count || 0), 0);
  observations -= stale_observations;
  const signatures = [...bySig.values()]
    .filter((r) => !isStale(r))
    .filter((r) => r.count >= minCount)
    .sort((a, b) => b.count - a.count || b.leads.size - a.leads.size || b.latest_unix - a.latest_unix)
    .slice(0, positiveNumber(opts.limit, 12))
    .map((r) => ({
      signature: r.signature,
      count: r.count,
      lead_count: r.leads.size,
      sample_leads: [...r.leads].slice(0, 5),
      latest_unix: r.latest_unix,
    }));
  return {
    window: rows.length,
    observations,
    resolved_observations,
    signatures,
    // Stale-but-unclosed blockers stay visible as a typed backlog count instead
    // of being deleted, but they no longer drive the ranking or the alert.
    stale_observations,
    stale_signature_count: staleRows.length,
    max_age_sec: maxAgeSec,
    ledger_now_unix: ledgerNowUnix,
    top_count: Number(signatures[0]?.count || 0),
    top_signature: signatures[0]?.signature || "",
  };
}

// CRASH_VERDICTS_WITHOUT_PRIMITIVE mirrors ips.VerdictProvesNoPrimitive (internal/ips/ips.go).
// Only verdicts whose own §9d reason states there is nothing to steer belong here; oob-read-dos,
// wilderness-dos, mitigation-detected-dos, pac-control-flow-crash, needs-triage, no-far and both
// controlled-* candidates are convertible and must stay out (CLAUDE.md TL;DR #12 and GATE 0c).
const CRASH_VERDICTS_WITHOUT_PRIMITIVE = new Set([
  "launch-abort-dos",
  "null-deref-dos",
  "abort-dos",
  "trap-abort-dos",
]);

// outcomeRowIsUpgradeableArtifact answers the same question the conversion queue's
// crashArtifactIsUpgradeable answers in Go: does this row hold a primitive worth a
// conversion lease? Keys off the typed crash_verdict column, never note prose.
export function outcomeRowIsUpgradeableArtifact(row, root) {
  const evidence = String(row?.evidence || "").trim();
  if (!evidence && !String(row?.artifact || "").trim()) return false;
  const outcome = String(row?.outcome || "").trim().toLowerCase();
  if (outcome === "flagged" || outcome === "leaked") return true;
  if (outcome !== "crashed") return false;
  const verdict = String(row?.crash_verdict || "").trim().toLowerCase();
  if (verdict) return !CRASH_VERDICTS_WITHOUT_PRIMITIVE.has(verdict);
  if (!evidence.toLowerCase().endsWith(".ips")) return true;
  // Legacy .ips rows have no durable structured verdict. The Go queue may parse a surviving
  // file and admit a real primitive, but this typed dashboard metric must not guess before
  // that deterministic classification; doing so recreates the false capability alert.
  return false;
}

function outcomeWindow(root) {
  const rows = [];
  for (const line of lines(read(root, "data/learning/outcomes.jsonl"))) {
    const o = parseJson(line, null);
    if (o) rows.push(o);
  }
  const recent = rows.slice(-250);
  const byOutcome = {};
  let positive = 0;
  let novel = 0;
  let converted = 0;
  let artifacts = 0;
  let upgradeableArtifacts = 0;
  for (const r of recent) {
    const outcome = String(r.outcome || "unknown");
    byOutcome[outcome] = (byOutcome[outcome] || 0) + 1;
    if (Number(r.reward || 0) > 0) positive++;
    if (r.novel) novel++;
    if (r.converted) converted++;
    if (r.evidence || r.artifact) artifacts++;
    if (outcomeRowIsUpgradeableArtifact(r, root)) upgradeableArtifacts++;
  }
  return {
    window: recent.length,
    by_outcome: byOutcome,
    positive,
    novel,
    converted,
    converted_rate: recent.length ? converted / recent.length : 0,
    artifacts,
    upgradeable_artifacts: upgradeableArtifacts,
    positive_rate: recent.length ? positive / recent.length : 0,
    artifact_rate: recent.length ? artifacts / recent.length : 0,
  };
}

function queueBuckets(queue) {
	const byKind = {};
	const expected = [];
	const blockerReasons = {};
	const frontWindow = Math.min(5, queue.length);
	const frontByKind = {};
	for (const r of queue.slice(0, frontWindow)) {
		frontByKind[r.kind] = (frontByKind[r.kind] || 0) + 1;
	}
	for (const r of queue) {
		byKind[r.kind] = (byKind[r.kind] || 0) + 1;
		if (r.required_artifact) expected.push({ target: r.target, kind: r.kind, required_artifact: r.required_artifact, oracle_contract: r.oracle_contract || null, conversion_contract: r.conversion_contract || null, blocker_class: r.blocker_class || "" });
		if (activeSubmissionPackageBlocker(r)) {
			const bucket = packageBlockerReason(r);
			blockerReasons[bucket] = (blockerReasons[bucket] || 0) + 1;
		}
	}
	let leadingStaleStageCount = 0;
	for (const r of queue) {
		if (r.kind !== QUEUE_KIND.STALE_STAGE) break;
		leadingStaleStageCount++;
	}
	const valuableBehindStale = leadingStaleStageCount > 0 ? queue
		.map((r, i) => ({ r, i }))
		.filter(({ r, i }) => i >= leadingStaleStageCount && queueRowIsYieldWork(r))
		.slice(0, 6)
		.map(({ r, i }) => ({ position: i + 1, kind: r.kind, target: r.target || "", priority: Number(r.priority || 0) })) : [];
	const staleStageFrontCount = Number(frontByKind[QUEUE_KIND.STALE_STAGE] || 0);
	return {
		by_kind: byKind,
		front_window: frontWindow,
		front_by_kind: frontByKind,
		stale_stage_front_count: staleStageFrontCount,
		stale_stage_front_limit: 2,
		stale_stage_leading_count: leadingStaleStageCount,
		stale_stage_front_dominant: staleStageFrontCount > 2 && queue.some((r) => r.kind && r.kind !== QUEUE_KIND.STALE_STAGE),
		combined_vicinity_count: Number(byKind[QUEUE_KIND.COMBINED_VICINITY] || 0),
		valuable_behind_stale: valuableBehindStale,
		package_blocker_reasons: blockerReasons,
		expected_artifacts: expected.slice(0, 18),
	};
}

export function packageBlockerReason(row = {}) {
	const blockers = Array.isArray(row.blockers) ? row.blockers.map((x) => String(x || "")) : [];
	const kind = String(row.kind || "");
	const status = String(row.status || "").trim().toLowerCase();
	const explicit = String(row.blocker_reason || "").trim().toLowerCase();
	const blockerClass = String(row.blocker_class || "").trim().toLowerCase();
	if (autonomousPackageRepairStatus(row)) return blockerClass;
	if (autonomousPackageConversionStatus(row)) return blockerClass || explicit || kind;
	if (status === "hold" && explicit && explicit !== "other") return explicit;
	if (packageStatusIsQuiet(status)) return `status-${status}`;
	if (explicit && explicit !== "other") return explicit;
	if (kind === QUEUE_KIND.TARGET_FLAG_UPGRADE) return "target-flag";
	if (kind === QUEUE_KIND.PACKAGE_UPGRADE) return "upgrade-review";
	if (status === "triage-ready" || status === "gated-review") return `status-${status}`;
	const hay = [
		row.kind || "",
		row.status || "",
		row.why || "",
		row.required_artifact || "",
		row.reject_if || "",
		...blockers,
	].join(" ").toLowerCase();
	if (/\bdo not package\b|\bchain[- ]only\b|\bchain component\b/.test(hay)) return "chain-only";
	if (/\bmissing root submission zip\b|\bpackage zip\b|\.zip\b/.test(hay)) return "missing-zip";
	if (/\btarget[- ]?flag\b|flag_not_captured/.test(hay)) return "target-flag";
	if (/\bapple\/report\.md\b[\s\S]{0,120}\b(?:placeholder|edit)\b/.test(hay)) return "report-template-placeholder";
	if (/\bplaceholder\b|\bedit marker\b|\bedit placeholder\b|\bedit\b/.test(hay)) return "placeholder";
		if (/\bprotected bytes\b|\bprotected data\b|\bpixels\b|\blocation\b|\bcredentials\b|\btcc\.db\b|\bmetadata\/path\/history\b|\bbest reward tier\b|\bmore proof\/impact\b/.test(hay)) return QUEUE_KIND.IMPACT_UPGRADE;
	if (/\bgate-0\b|\bruntime artifact\b|\bevidence\b|\bpoc\b|\bsource\b|\breferenced file missing\b/.test(hay)) return "evidence";
	if (status) return `status-${status}`;
	return "other";
}

function queueRowLead(row = {}) {
	return String(row.lead_key || row.target || row.lead || row.id || "").trim();
}

function canonicalTacticForQueueRow(row = {}, index = 0) {
	const lead = queueRowLead(row);
	const nextCommand = String(row.next_command || row.next || "").trim();
	const next = String(row.next || nextCommand).trim();
	const hay = huntActionabilityHaystack(row);
	let tactic = "compose producer, trigger, observer, denied baseline, distinct Apple victim into one Gate-0 experiment";
	let blocker_to_clear = "missing runtime artifact or exact shared blocker";
	const urgency = huntActionabilityUrgency(row);

	if (urgency === "near-term conversion") {
		if (/quicklook|qlthumbnail|thumbnail/.test(hay) && /\bfda\b|file-read|protected|thumbnail/.test(hay)) {
			tactic = "rerun shared signed QuickLook producer in a SIP-on GUI VM, then compare denied direct read with QLThumbnailGenerator protected-target observer";
			blocker_to_clear = "stale Tart/lock-root blocker versus current SIP-on VM capability; if runnable, capture protected bytes or exact QuickLook victim-side miss";
		} else if (/device.served|usb|thunderbolt|iokit|ioreg|kernel|oob read|out.of.bounds read|memory disclosure|kaslr/.test(hay)) {
			tactic = "run the current-build device/parser conversion path with a real producer, benign control, and userspace-visible leak or exact kernel-side miss artifact";
			blocker_to_clear = "missing producer, current-build parser reach, non-attacker-supplied leaked bytes, or exact no-exfil sink proof";
		} else {
			tactic = "run the current-build producer/boundary conversion path with benign control, distinct Apple victim evidence, and one mutation tied to the primitive";
			blocker_to_clear = "missing producer, boundary reach, observable side effect, or exact conversion blocker";
		}
	} else if (urgency === "target-flag-conversion") {
		tactic = "run yield-plan flags, mutate the real PoC path toward FLAG_CAPTURED, or record FLAG_NOT_CAPTURED=hard_wall with primitive, target, failed step, alternate shaping, root cause";
		blocker_to_clear = "Target Flag capture or complete hard-wall conversion log; do not package-polish this as submit-ready first";
	} else if (urgency === "protected-data-conversion") {
		tactic = "run the sandbox/TCC denied-baseline differential, then capture protected bytes or privileged side effect in a distinct Apple consumer";
		blocker_to_clear = "missing denied baseline, protected-data readback, or distinct-victim confused-deputy boundary proof";
	} else if (urgency === "boundary-conversion") {
		tactic = "bind primitive to stock SIP-on victim or kernel/userclient observer, with benign control and one mutation that crosses the real boundary";
		blocker_to_clear = "transient infra and self-harness artifacts must not be learned as negative vuln verdicts";
	} else if (urgency === "leaf-attribution") {
		tactic = "derive the exact CVE-specific binary:function, N-1/N semantic delta, trusted field, and stock-consumer reach plan before any runtime mutation";
		blocker_to_clear = "changed leaf and trusted field are unresolved; Target Flag conversion before attribution would be blind";
	} else if (urgency === "component-mapping") {
		tactic = "map the advisory component to a concrete Apple carrier, verify the image path, and persist needs-diff evidence before any runtime conversion";
		blocker_to_clear = "concrete target image, binary, framework, daemon, or kext is unresolved; impact prose alone cannot select a runtime tactic";
	} else if (urgency === "candidate-derivation") {
		tactic = "derive 2-4 concrete candidates in the bounded scout packet, each with an Apple victim, attacker-controlled field, delivery boundary, and deterministic next oracle";
		blocker_to_clear = "candidate packet is absent or generic; do not route cue prose directly into a runtime verdict or package decision";
	} else if (urgency === "safe-upgrade") {
		tactic = "use only local VRE or safe mock proof before any production interaction, then upgrade the hold artifact or record exact local blocker";
		blocker_to_clear = "no production probing and no packaging of the same low-tier artifact";
	} else if (urgency === "high ceiling, producer-gated") {
		tactic = "first obtain a current-build stock Safari/WebContent producer and build-matched sender, then run one broker/WebContent boundary conversion";
		blocker_to_clear = "no current stock WebContent producer or bootable matching base; do not spend exploit cycles until producer exists";
	} else if (urgency === "producer-gated") {
		if (String(row.status || "").trim().toLowerCase() === "missing-version-cache") {
			tactic = "materialize the exact staged old/new inputs with the typed userspace or kernel producer, then rerun repair-cache before any runtime experiment";
			blocker_to_clear = "missing exact release-pair cache provenance; do not substitute a denied-baseline or post-fix host experiment";
		} else {
			tactic = "prove the stock consumer path with disk-image/removable-volume synthesis before treating an external-volume requirement as hardware";
			blocker_to_clear = "invalid stock launch/helper failures need tool repair, not negative lead status";
		}
	} else if (urgency === "session-gated") {
		tactic = "prove a live owned companion, Mirroring, Universal Control, AirDrop, or presenting AutoFill session delta before sending the mutation";
		blocker_to_clear = "payload_sent=0 style pre-delivery blocker; named endpoints alone are not a boundary";
	} else if (urgency === "hardware-synthesis") {
		if (/bluetooth|audioaccessory|\bble\b|corebluetooth/.test(hay)) {
			tactic = "run one Bluetooth synthesis audit: controller plus owned peer, CoreBluetooth virtual route, replay, or exact physical-only requirement";
			blocker_to_clear = "empty controller/peripheral provenance must not become a permanent hardware wall without synthesis evidence";
		} else if (/smb|netauth/.test(hay)) {
			tactic = "try a local VM/container SMB producer that reaches NetAuthSysAgent with benign control before accepting external-session wall";
			blocker_to_clear = "missing producer-session oracle";
		} else {
			tactic = "run one companion synthesis audit: Simulator/CoreDevice/lockdown/Mirroring/UC substitute, or prove exact physical paired-device requirement";
			blocker_to_clear = "paired-device wall needs a software-substitute attempt and typed observation against related leads";
		}
	}

	if (urgency === "package-hygiene") {
		tactic = "repair package-lint only after higher-ranked Gate-0/protected-data conversion rows are not leaseable";
		blocker_to_clear = "package polish must not preempt active vulnerability conversion work";
	}

	return {
		raw_queue_rank: rawQueueRank(row, index),
    lead,
    kind: row.kind || "",
    priority: row.priority ?? "",
    status: row.status || "",
    status_note: row.status_note || "",
    failure_class: row.failure_class || "",
    failure_subtype: row.failure_subtype || "",
    next_action: row.next_action || "",
    blocker_class: row.blocker_class || "",
    missing_artifact: row.missing_artifact || "",
    unlock_condition: row.unlock_condition || "",
    last_failed_step: row.last_failed_step || "",
    hardware_gated: !!row.hardware_gated,
    urgency,
    reward_ceiling_usd: row.reward_ceiling_usd ?? "",
		expected_value: row.expected_value ?? row.ev ?? row.score ?? "",
		tactic,
		blocker_to_clear,
		next,
		next_command: nextCommand,
		required_artifact: row.required_artifact || "",
		reject_if: row.reject_if || "",
		why: row.why || "",
	};
}

function locallyHeldTactic(row, root) {
	const lead = String(row?.lead_key || row?.target || "").replace(/^yield:/, "");
	if (!lead) return false;
	const slug = lead.replace(/[^A-Za-z0-9._-]+/g, "_");
	try {
		const manifest = JSON.parse(fs.readFileSync(path.join(root, "work", "leads", slug, "manifest.json"), "utf8"));
		return leadManifestBlocksLease(manifest);
	} catch {
		return false;
	}
}

const PIPELINE_PRETARGET_RESOURCE_BLOCKER_SUBTYPES = RESOURCE_ABSENCE_SUBTYPES;

const PIPELINE_INTENT_NOT_RUNNABLE_COOLDOWN_SEC = (() => {
	const raw = Number(process.env.APPLEWORM_INTENT_NOT_RUNNABLE_COOLDOWN_SEC);
	return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 6 * 3600;
})();

const PIPELINE_TERMINAL_NO_PROGRESS_FAILURE_CLASSES = new Set([
	"format-gate",
	"legality-wall",
	"reachability-wall",
	"no-distinct-victim",
	"self-boundary",
	"sip-artifact",
	"target-flag-provenance",
	"public-api-differential",
	"not-apple",
	"submitted-duplicate",
]);

function pipelineStructuredBool(value) {
	if (value === true || value === 1) return true;
	const raw = String(value || "").trim().toLowerCase();
	return raw === "true" || raw === "1" || raw === "yes";
}

function pipelineRowHasResourceDelta(row = {}) {
	for (const key of ["resource_delta", "resource_delta_id", "resource_delta_key", "resource_delta_at"]) {
		const value = row?.[key];
		if (value === true || value === 1) return true;
		const raw = String(value || "").trim().toLowerCase();
		if (raw && raw !== "false" && raw !== "0" && raw !== "none" && raw !== "null") return true;
	}
	return false;
}

function pipelineRowLeaseKey(row = {}) {
	return queueIdentityKey(row?.lease_key || "") || queueRowIdentity(row);
}

function pipelineFeedbackRowMatchesLead(row = {}, leadKey = "") {
	const target = queueIdentityKey(leadKey);
	if (!target) return false;
	return [feedbackLeadKey(row), row.lead_key, row.target, row.package_dir, row.id]
		.map(queueIdentityKey)
		.filter(Boolean)
		.includes(target);
}

function pipelineFeedbackObservationProgress(row = {}) {
	if (String(row.kind || "") !== "observation") return false;
	if (pipelineRowHasResourceDelta(row)) return true;
	const outcome = String(row.outcome || "").trim().toLowerCase();
	const failureClass = String(row.failure_class || "").trim().toLowerCase();
	if (failureClass === "none" && outcome && outcome !== "hold") return true;
	return ["parsed", "crashed", "leaked", "flagged", "converted", "completed_no_crash", "verified"].includes(outcome);
}

function pipelineFeedbackNestedSandboxSeatHostPolicy(row = {}) {
	if (String(row.failure_subtype || "").trim().toLowerCase() !== "host-policy") return false;
	return String(row.host_env?.nested_sandbox_exec || "").trim().toLowerCase() === "unavailable";
}

function pipelineFeedbackPreTargetResourceBlocker(row = {}) {
	if (String(row.kind || "") !== "observation") return false;
	if (pipelineRowHasResourceDelta(row)) return false;
	const nextAction = String(row.next_action || "").trim().toLowerCase();
	if (nextAction !== "retry-later") return false;
	const failureClass = String(row.failure_class || "").trim().toLowerCase();
	if (failureClass === "stale-evidence") return true;
	if (!pipelineStructuredBool(row.pre_target_blocked)) return false;
	if (failureClass !== "transient-infra" && failureClass !== "reachability-wall") return false;
	if (pipelineFeedbackNestedSandboxSeatHostPolicy(row)) return false;
	return PIPELINE_PRETARGET_RESOURCE_BLOCKER_SUBTYPES.has(String(row.failure_subtype || "").trim().toLowerCase());
}

function pipelineFeedbackNestedSandboxSeatBlocker(row = {}, nowUnix = now()) {
	if (String(row.kind || "") !== "observation") return false;
	if (pipelineRowHasResourceDelta(row)) return false;
	if (!pipelineFeedbackNestedSandboxSeatHostPolicy(row)) return false;
	const unix = Number(row.unix || 0);
	return Number.isFinite(unix) && unix > 0 && nowUnix - unix < PIPELINE_INTENT_NOT_RUNNABLE_COOLDOWN_SEC;
}

function pipelineFeedbackIntentNotRunnableBlocker(row = {}, nowUnix = now()) {
	if (String(row.kind || "") !== "observation") return false;
	if (pipelineRowHasResourceDelta(row)) return false;
	if (String(row.failure_subtype || "").trim().toLowerCase() !== "intent-not-runnable") return false;
	if (!pipelineStructuredBool(row.pre_target_blocked)) return false;
	const unix = Number(row.unix || 0);
	return Number.isFinite(unix) && unix > 0 && nowUnix - unix < PIPELINE_INTENT_NOT_RUNNABLE_COOLDOWN_SEC;
}

function pipelineFeedbackInvalidCommandBlocker(row = {}) {
	if (String(row.kind || "") !== "observation") return false;
	if (pipelineRowHasResourceDelta(row)) return false;
	if (String(row.failure_class || "").trim().toLowerCase() !== "invalid-command") return false;
	const nextAction = String(row.next_action || "").trim().toLowerCase();
	if (!["modify", "repair", "retry-later"].includes(nextAction)) return false;
	return pipelineStructuredBool(row.pre_target_blocked) || nextAction === "modify" || nextAction === "repair";
}

function pipelineFeedbackTerminalNoProgressBlocker(row = {}) {
	if (String(row.kind || "") !== "observation") return false;
	if (pipelineRowHasResourceDelta(row)) return false;
	const failureClass = String(row.failure_class || "").trim().toLowerCase();
	if (!PIPELINE_TERMINAL_NO_PROGRESS_FAILURE_CLASSES.has(failureClass)) return false;
	const nextAction = String(row.next_action || "").trim().toLowerCase();
	if (["pivot", "suppress", "retire", "park", "defer"].includes(nextAction)) return true;
	const outcome = String(row.outcome || "").trim().toLowerCase();
	return ["rejected", "wall", "illegal", "quarantined", "dead", "suppressed"].includes(outcome)
		&& !["modify", "repair", "retry-later"].includes(nextAction);
}

function pipelineFeedbackBlocksLease(row = {}, root = DEFAULT_ROOT, nowUnix = now()) {
	if (pipelineRowHasResourceDelta(row)) return null;
	const target = pipelineRowLeaseKey(row);
	if (!target) return null;
	const rows = jsonl(root, "data/learning/feedback.jsonl", 4000);
	for (let i = rows.length - 1; i >= 0; i--) {
		const feedbackRow = rows[i] || {};
		if (!pipelineFeedbackRowMatchesLead(feedbackRow, target)) continue;
		if (pipelineFeedbackObservationProgress(feedbackRow)) return null;
		if (pipelineFeedbackPreTargetResourceBlocker(feedbackRow)) return feedbackRow;
		if (pipelineFeedbackInvalidCommandBlocker(feedbackRow)) return feedbackRow;
		if (pipelineFeedbackIntentNotRunnableBlocker(feedbackRow, nowUnix)) return feedbackRow;
		if (pipelineFeedbackNestedSandboxSeatBlocker(feedbackRow, nowUnix)) return feedbackRow;
		if (pipelineFeedbackTerminalNoProgressBlocker(feedbackRow)) return feedbackRow;
	}
	return null;
}

function pipelineRowBlocksLease(row = {}, root = DEFAULT_ROOT) {
	return locallyHeldTactic(row, root) || Boolean(pipelineFeedbackBlocksLease(row, root));
}

export function huntTactics(metrics = {}, limit = 6, opts = {}) {
	const queue = Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [];
	const root = opts.root || DEFAULT_ROOT;
	const rawRankedQueue = queue.map((row, index) => ({
		...row,
		raw_queue_rank: rawQueueRank(row, index),
	}));
	return topHuntQueueRows(rawRankedQueue).filter((row) => !pipelineRowBlocksLease(row, root))
		.map(canonicalTacticForQueueRow)
		.map((t) => ({ ...t, actionability_score: huntActionabilityScore(t, t.raw_queue_rank) }))
		.sort((a, b) => Number(b.actionability_score || 0) - Number(a.actionability_score || 0) || Number(b.expected_value || 0) - Number(a.expected_value || 0) || Number(a.raw_queue_rank || 0) - Number(b.raw_queue_rank || 0))
		.slice(0, limit)
		.map((t, i) => ({ ...t, rank: i + 1 }));
}

function huntRecommendationText(tactic = {}) {
	const urgency = String(tactic.urgency || "");
	if (urgency === "near-term conversion") return "Prioritize the end-to-end producer/boundary conversion; collect SIP-on victim-side evidence or the exact conversion blocker.";
	if (urgency === "protected-data-conversion") return "Drive the protected-data primitive to a denied-baseline plus observable side effect; do not let package hygiene displace it.";
	if (urgency === "boundary-conversion") return "Spend the next focused cycle on real boundary reachability and a victim-side crash/log/side-effect artifact.";
	if (urgency === "leaf-attribution") return "Attribute the exact changed leaf and trusted field first; only then route the row to a stock-victim conversion experiment.";
	if (urgency === "component-mapping") return "Map the advisory component to a concrete Apple carrier before selecting any runtime conversion strategy.";
	if (urgency === "candidate-derivation") return "Produce the bounded candidate packet first; promote only a candidate with a concrete victim, boundary, field, and oracle.";
	if (urgency === "high ceiling, producer-gated") return "Clear the stock producer path first, then feed the existing primitive; record producer absence as the blocker, not a negative verdict.";
	if (urgency === "hardware-synthesis") return "Brainstorm and stage a synthetic/local producer for the hardware blocker, linked back to every related gated lead.";
	if (urgency === "session-gated") return "Create or schedule the live session producer, then retry the primitive before parking the lead.";
	if (urgency === "producer-gated") return "Build the missing producer or import path before spending more cycles on the leaf primitive.";
	if (urgency === "package-hygiene") return "Handle only if it blocks a ready submission or no higher-EV conversion row is available.";
	if (urgency === "safe-upgrade") return "Turn the safe-upgrade lane into a concrete chain or exact blocker, then re-score.";
	return "Work the highest-actionability lead until it produces an artifact, a concrete blocker, or a typed pivot.";
}

function huntRecommendationArtifact(tactic = {}) {
	if (tactic.required_artifact) return tactic.required_artifact;
	const urgency = String(tactic.urgency || "");
	if (urgency === "near-term conversion") return "SIP-on victim-side Gate-0 artifact or exact conversion blocker";
	if (urgency === "protected-data-conversion") return "denied baseline plus protected-data side-effect evidence";
	if (urgency === "boundary-conversion") return "real-boundary crash/log/side-effect artifact";
	if (urgency === "leaf-attribution") return "exact binary:function semantic diff, trusted field, and stock-consumer reach plan";
	if (urgency === "component-mapping") return "verified concrete target image and persisted needs-diff mapping evidence";
	if (urgency === "candidate-derivation") return "bounded scout candidate packet with concrete victim, boundary, attacker field, and next oracle";
	if (urgency === "high ceiling, producer-gated") return "stock producer reachability artifact";
	if (urgency === "hardware-synthesis") return "synthetic producer plan with related_lead_keys coverage";
	if (urgency === "package-hygiene") return "lint-clean package or typed package blocker";
	return "required artifact or exact blocker";
}

function huntRecommendationWhyNow(tactic = {}) {
	return [
    tactic.urgency ? `urgency=${tactic.urgency}` : "",
    Number.isFinite(Number(tactic.actionability_score)) ? `actionability_score=${tactic.actionability_score}` : "",
    Number.isFinite(Number(tactic.raw_queue_rank)) ? `raw_queue_rank=${tactic.raw_queue_rank}` : "",
    tactic.status ? `status=${tactic.status}` : "",
    Number(tactic.reward_ceiling_usd || 0) > 0 ? `reward_ceiling_usd=${tactic.reward_ceiling_usd}` : "",
		tactic.why ? clip(tactic.why, 140) : "",
	].filter(Boolean).join("; ");
}

function normalizeHuntRecommendation(tactic = {}, rank = 1) {
	const lead = String(tactic.lead || tactic.lead_key || tactic.target || "").trim();
	const nextCommand = String(tactic.next_command || tactic.next || tactic.tactic || "").trim();
	const next = String(tactic.next || nextCommand).trim();
	const requiredArtifact = huntRecommendationArtifact(tactic);
	return {
		rank,
		kind: tactic.kind || "",
		priority: tactic.priority ?? "",
		lead,
		lead_key: lead,
		target: lead,
    urgency: tactic.urgency || "",
    actionability_score: tactic.actionability_score ?? "",
    raw_queue_rank: tactic.raw_queue_rank ?? "",
    status: tactic.status || "",
    status_note: tactic.status_note || "",
    hardware_gated: !!tactic.hardware_gated,
    reward_ceiling_usd: tactic.reward_ceiling_usd ?? "",
		expected_value: tactic.expected_value ?? "",
		recommendation: huntRecommendationText(tactic),
		next_hunt_step: nextCommand,
		next,
		next_command: nextCommand,
		artifact_to_get: requiredArtifact,
		required_artifact: requiredArtifact,
		blocker_to_clear: tactic.blocker_to_clear || "",
		reject_if: tactic.reject_if || "",
		why: tactic.why || "",
		why_now: huntRecommendationWhyNow(tactic),
	};
}

export function huntRecommendations(metrics = {}, limit = 6) {
	const tactics = Array.isArray(metrics?.hunt_tactics) && metrics.hunt_tactics.length ? metrics.hunt_tactics : huntTactics(metrics, limit);
	return tactics.slice(0, limit).map((tactic, i) => normalizeHuntRecommendation(tactic, i + 1));
}

const CAPABILITY_QUEUE_MIN_PRIORITY = 75;
const PIPELINE_INACTIVE_QUEUE_STATUS_RE = /^(?:blocked|cooled|routed|suppressed|quarantined|known-wall)/;

function capabilityOpportunityQueued(kind, priority) {
	if (!String(kind || "").trim()) return false;
	if (Number(priority || 0) >= CAPABILITY_QUEUE_MIN_PRIORITY) return true;
	return CAPABILITY_QUEUE_STRUCTURAL_KINDS.has(String(kind || "").trim());
}

function pipelineActionableHuntRow(row = {}, root = "") {
	const kind = String(row?.kind || "");
	if (!PIPELINE_ACTIONABLE_HUNT_KINDS.has(kind) || row?.hardware_gated) return false;
	if (root && pipelineRowBlocksLease(row, root)) return false;
	const rawStatus = normalizedStatusToken(row?.status);
	const rawSubstatus = normalizedStatusToken(row?.status_substatus);
	const status = canonicalPackageStatus(rawStatus);
	const substatus = canonicalPackageStatus(rawSubstatus);
	if (queueRowDeferred(row)) return false;
	if (kind === QUEUE_KIND.VARIANT_NEEDS_DIFF && (rawStatus === "missing-version-cache" || rawSubstatus === "missing-version-cache")) return false;
	if (
		PIPELINE_INACTIVE_QUEUE_STATUS_RE.test(rawStatus) ||
		PIPELINE_INACTIVE_QUEUE_STATUS_RE.test(rawSubstatus) ||
		PIPELINE_INACTIVE_QUEUE_STATUS_RE.test(status) ||
		PIPELINE_INACTIVE_QUEUE_STATUS_RE.test(substatus)
	) return false;
	return Boolean(String(row?.next || row?.next_command || row?.required_artifact || row?.why || "").trim());
}

function pipelineRunnableHuntRow(row = {}, root = "") {
	if (!pipelineActionableHuntRow(row, root)) return false;
	return Boolean(String(row?.next_command || row?.next || "").trim());
}

function pipelineActionableHuntRowsAvailable(metrics = {}, opts = {}) {
  const queue = Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [];
  const root = opts.root || metrics.root || "";
  return queue.some((row) => pipelineActionableHuntRow(row, root));
}

function pipelineRunnableHuntRowsAvailable(metrics = {}, opts = {}) {
  const queue = Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [];
  const root = opts.root || metrics.root || "";
  return queue.some((row) => pipelineRunnableHuntRow(row, root));
}

export function variantDemandCapabilityOpportunities(metrics = {}) {
  const missing = Array.isArray(metrics?.variants?.variant_demand?.missing_builds)
    ? metrics.variants.variant_demand.missing_builds
    : [];
  const blockedBuilds = new Set(
    (Array.isArray(metrics?.variants?.variant_demand?.full_installer_blocked_builds)
      ? metrics.variants.variant_demand.full_installer_blocked_builds
      : [])
      .filter((row) => !row || typeof row !== "object" || !row.observed_unix || variantFullInstallerBlockerActive(row))
      .map((row) => String(row?.build || row || "").trim())
      .filter(Boolean),
  );
  const fullInstaller = missing.filter((row) => String(row?.source_kind || "") === "full-installer" && !blockedBuilds.has(String(row?.build || "").trim()));
	if (!fullInstaller.length) return [];
	const rowsBlocked = fullInstaller.reduce((sum, row) => sum + Number(row?.rows || 0), 0);
	const maxPriority = fullInstaller.reduce((max, row) => Math.max(max, Number(row?.max_priority || 0)), 0);
	const top = fullInstaller
		.slice(0, 4)
		.map((row) => `${row.version || "?"}/${row.build || "?"} rows=${row.rows || 0} p=${row.max_priority || 0}`)
		.join(", ");
	return [{
		id: "variant-full-installer-staging",
		kind: "variant-full-installer-staging",
		priority: Math.max(135, Math.min(220, maxPriority + 25)),
		why: `${fullInstaller.length} full-installer variant demand build(s) block ${rowsBlocked} CVE row(s)${top ? `: ${top}` : ""}`,
		experiment: "Run ./bin/appleworm-mem variant-full-installer-stage --platform macos to materialize source_type=full-installer variant target rows, then rerun variant refresh/cache repair.",
		oracle: "./bin/appleworm-mem apple-cves variant-demand -json reports no source_kind=full-installer missing_builds, or work/variant-full-installer-stage-blocked-macos.json names the exact resource/source blocker.",
		metric: "variant_demand.full_installer_missing_builds",
	}];
}

function capabilityOpportunityAlert(topOpportunity, metrics = {}, opts = {}) {
  if (!topOpportunity || Number(topOpportunity.priority || 0) < 90) return "";
  const kind = String(topOpportunity.kind || "").trim();
  const root = opts.root || metrics.root || "";
  const localDisabled = Boolean(metrics.local_disabled || metrics.runtime?.local_disabled);
  if (localDisabled && CAPABILITY_ALERT_LOCAL_RUNTIME_KINDS.has(kind)) return "";
  if (pipelineActionableHuntRowsAvailable(metrics, { root }) && CAPABILITY_ALERT_ADVISORY_WHEN_HUNT_READY.has(kind)) return "";
  return `capability opportunity ${kind} p${topOpportunity.priority}`;
}

export function capabilityOpportunityQueueRows(opportunities = [], limit = 6, opts = {}) {
  const deferAdvisory = Boolean(opts.deferAdvisoryWhenHuntReady || opts.actionableHuntRowsAvailable);
  const seen = new Set();
  return (Array.isArray(opportunities) ? opportunities : [])
    .filter((opp) => capabilityOpportunityQueued(opp?.kind, opp?.priority))
    .filter((opp) => !(deferAdvisory && CAPABILITY_ALERT_ADVISORY_WHEN_HUNT_READY.has(String(opp?.kind || "").trim())))
    .filter((opp) => {
      const kind = String(opp.kind || "").trim();
      const id = capabilityOpportunityId(kind, opp);
      if (seen.has(id)) return false;
      seen.add(id);
      return true;
    })
    .slice(0, Math.max(0, limit))
    .map((opp) => {
      const kind = String(opp.kind || "").trim();
      const id = capabilityOpportunityId(kind, opp);
      const next = String(opp.experiment || "run measured capability experiment and record outcome");
      return {
        kind: QUEUE_KIND.CAPABILITY_OPPORTUNITY,
        capability_kind: kind,
        priority: Number(opp.priority || 0),
        target: `capability-opportunity:${id}`,
        lead_key: `capability-opportunity:${id}`,
        skill: "meta-evolve",
        next,
        next_command: next,
        why: String(opp.why || "measured APPLEWORM capability gap"),
        required_artifact: `oracle: ${String(opp.oracle || "external/checkable oracle")}; metric: ${String(opp.metric || "capability metric moves")}`,
        reject_if: "change lacks paired feedback/model_task_outcomes row, external oracle, or follow-up metric movement",
      };
    });
}

function capabilityOpportunityId(kind = "", opp = {}) {
  const raw = String(opp.id || kind || "unknown").trim();
  const normalized = raw
    .toLowerCase()
    .replace(/[^a-z0-9._:+/-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  return clipSignature(normalized || "unknown", 140);
}

function capabilityQueueInsertPosition(queue = [], insertAfter = 8, opts = {}) {
  const rawPos = Math.min(Math.max(0, insertAfter), queue.length);
  if (!opts.afterActionableHuntRows) return rawPos;
  let actionable = 0;
  for (let i = 0; i < queue.length; i += 1) {
    if (pipelineActionableHuntRow(queue[i])) actionable += 1;
    if (actionable >= insertAfter) return i + 1;
  }
  return queue.length;
}

export function injectCapabilityOpportunityQueueRows(queue = [], capabilityRows = [], insertAfter = 8, opts = {}) {
  const out = Array.isArray(queue) ? [...queue] : [];
  const existing = new Set(out.flatMap((row) => [row?.target, row?.lead_key, row?.lead].filter(Boolean).map(String)));
  const rows = (Array.isArray(capabilityRows) ? capabilityRows : []).filter((row) => {
    const key = String(row?.target || row?.lead_key || "").trim();
    return key && !existing.has(key);
  });
  if (!rows.length) return out;
  const pos = capabilityQueueInsertPosition(out, insertAfter, opts);
  out.splice(pos, 0, ...rows);
  return out;
}

function promptCapabilityOpportunities(metrics = {}, opts = {}) {
  const rows = Array.isArray(metrics.capability_opportunities) ? metrics.capability_opportunities : [];
  const root = opts.root || metrics.root || "";
  const deferAdvisory = pipelineActionableHuntRowsAvailable(metrics, { root });
  if (!deferAdvisory) return { rows, deferred: [] };
  const deferred = [];
  const visible = [];
  for (const row of rows) {
    if (CAPABILITY_ALERT_ADVISORY_WHEN_HUNT_READY.has(String(row?.kind || "").trim())) deferred.push(row);
    else visible.push(row);
  }
  return { rows: visible, deferred };
}

function renderPromptCapabilityOpportunities(metrics = {}) {
  const { rows, deferred } = promptCapabilityOpportunities(metrics);
  const rendered = renderCapabilityOpportunities(rows);
  if (!deferred.length) return rendered;
  const byKind = deferred.reduce((acc, row) => {
    const kind = String(row?.kind || "unknown");
    acc[kind] = (acc[kind] || 0) + 1;
    return acc;
  }, {});
  return [
    rendered,
    `Deferred advisory capability opportunities while concrete hunt rows are executable: count=${deferred.length} by_kind=${JSON.stringify(byKind)}; deterministic overseer auto-work may still service these.`,
  ].join("\n");
}

export function injectHardwareSynthesisQueueRows(queue = [], escalations = [], capabilityGates = {}) {
  const active = activeHardwareGatedEscalations(escalations, capabilityGates);
  const out = Array.isArray(queue)
    ? queue.map((row) => ({
        ...row,
        related_lead_keys: sanitizedHardwareSynthesisRelatedLeadKeys(row),
      }))
    : [];
  if (!active.length) return out;

  // Class coverage avoids duplicate synthesis work, but it is not durable
  // lead-level routing. Reconcile every class-only match onto the existing row.
  const initialCoverage = hardwareSynthesisQueueCoverage(active, out);
  for (const lead of initialCoverage.class_covered_leads || []) {
    const source = active.find((row) => String(row?.lead || row?.lead_key || "").trim() === lead);
    const cls = hardwareCoverageClass(source);
    if (!cls) continue;
    const target = out.find((row) => row?.kind === QUEUE_KIND.HARDWARE_SYNTHESIS && hardwareCoverageClass(row) === cls);
    if (!target) continue;
    const related = new Set(Array.isArray(target.related_lead_keys) ? target.related_lead_keys.map(String).filter(Boolean) : []);
    related.add(lead);
    target.related_lead_keys = [...related];
  }

  const cov = hardwareSynthesisQueueCoverage(active, out);
  if (cov.fully_covered) return out;
  const existingTargets = new Set(out.map((r) => String(r.target || r.lead_key || "").trim().toLowerCase()));

  // Map every active lead back to its row so we can group by class.
  const leadToRow = new Map();
  for (const row of active) {
    const lead = String(row.lead || row.lead_key || "").trim();
    if (lead) leadToRow.set(lead, row);
  }

  // Group uncovered leads by hardware class. One synthesis row per class covers
  // every related lead, instead of minting a numbered row per escalation.
  const byClass = new Map();
  for (const lead of cov.uncovered || []) {
    const row = leadToRow.get(lead);
    if (!row) continue;
    const cls = hardwareCoverageClass(row);
    const classKey = cls
      ? cls
      : `uncategorized-${lead.replace(/^yield:/, "").replace(/[^a-z0-9._:-]+/gi, "-").replace(/-+/g, "-").replace(/^-|-$/g, "").slice(0, 80) || "unknown"}`;
    if (!byClass.has(classKey)) {
      byClass.set(classKey, { cls, rows: [], identityKeys: new Set(), leads: new Set() });
    }
    const entry = byClass.get(classKey);
    entry.rows.push(row);
    entry.leads.add(lead);
    for (const key of hardwareCoverageIdentityKeys({ lead })) {
      if (key) entry.identityKeys.add(key);
    }
  }

  let inserted = 0;
  for (const [classKey, entry] of byClass) {
    const slug = `hardware-synthesis:${classKey}`;
    // If any target for this class already exists in the queue (including numbered
    // duplicates from prior runs), do not add another.
    const alreadyQueued = [...existingTargets].some((t) => t === slug.toLowerCase() || t.startsWith(`${slug.toLowerCase()}:`));
    if (alreadyQueued) continue;

    const target = slug;
    existingTargets.add(target.toLowerCase());
    const leads = [...entry.leads];
    const synthesisPlan = String(
      entry.rows[0]?.hardware_synthesis || hardwareSynthesisPlan(entry.rows[0]) || "synthesis audit required once: determine whether a software harness, virtual device, or protocol replay can exercise the same boundary before parking as physical-only"
    );
    const synthesisSearch = entry.cls || classKey;
    const nextCommand = `./bin/appleworm-mem workspace -search ${shellQuote(synthesisSearch)} && ./bin/appleworm-mem escalate-list -status open`;
			out.splice(8 + inserted, 0, {
				kind: QUEUE_KIND.HARDWARE_SYNTHESIS,
      priority: 105,
      target,
      lead_key: target,
      related_lead_keys: [...entry.identityKeys],
      why: `${leads.length} hardware-gated escalation(s) share class '${classKey}' and lack synthesis queue coverage; ${synthesisPlan}`,
      next: `run one synthesis audit for ${classKey} covering all ${leads.length} related lead(s), record a typed observation, or park the class as physical-only`,
      next_command: nextCommand,
      required_artifact: `synthetic/local producer plan with related_lead_keys coverage for ${leads.join(", ")}`,
      reject_if: "no typed observation recorded and no related_lead_keys link",
      hardware_gated: true,
      blockers: [`hardware=${entry.cls || classKey}`],
    });
    inserted++;
  }
  return out;
}


export function injectNeedsAuditPackageUpgradeRows(queue = [], root = DEFAULT_ROOT) {
  const rows = jsonl(root, "data/learning/needs_audit.jsonl");
  const terminalDuplicateFeedback = (target) => {
    const relative = path.relative(root, target);
    const lead = relative && !relative.startsWith("..") && !path.isAbsolute(relative) ? relative : target;
    const blocker = pipelineFeedbackBlocksLease({ target: lead }, root)
      || (lead !== target ? pipelineFeedbackBlocksLease({ target }, root) : null);
    return String(blocker?.failure_class || "").toLowerCase() === "submitted-duplicate"
      && String(blocker?.next_action || "").toLowerCase() === "suppress";
  };
  const out = Array.isArray(queue)
    ? queue.filter((row) => {
        const lead = String(row?.lead_key || row?.lead || "");
        if (String(row?.kind || "") !== QUEUE_KIND.PACKAGE_UPGRADE && !lead.startsWith("package-upgrade:needs-audit:")) return true;
        const rawTarget = String(row?.target || "").trim();
        if (!rawTarget) return true;
        const fullTarget = path.isAbsolute(rawTarget) ? rawTarget : path.join(root, rawTarget);
        if (terminalDuplicateFeedback(fullTarget)) return false;
        return !lead.startsWith("package-upgrade:needs-audit:") || !needsAuditPackageStatusIsQuiet(fullTarget);
      })
    : [];
  const newRows = [];
  const existing = new Set(
    out.flatMap((row) => [row?.target, row?.lead_key, row?.lead].filter(Boolean).map(String))
  );
  const unfixableRe = /\b(?:public|patched|cve|duplicate|chain[- ]?only|chain component|submitted[- ]?duplicate)\b/i;
  const evidenceIntegrityRefutedRe = /\brefuted\b[\s\S]*\b(?:loopback|attacker[- ]supplied|invalid[- ]provenance)\b/i;

  const slugify = (s) =>
    String(s || "")
      .toLowerCase()
      .replace(/[^a-z0-9._:-]+/g, "-")
      .replace(/-+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 120) || "unknown";

  for (const row of rows) {
    const reward = Number(row?.reward || 0);
    if (reward < 2) continue;

    const rawPath = String(row?.path || "").trim();
    if (!rawPath) continue;
    const fullPath = path.isAbsolute(rawPath) ? rawPath : path.join(root, rawPath);
    const quarantinedPath = path.join(root, "submissions", "quarantine", path.basename(fullPath));
    if (fs.existsSync(quarantinedPath)) continue;

    const note = [row?.reason, row?.note].filter(Boolean).map(String).join("\n");
    if (unfixableRe.test(note)) continue;
    // A package whose own re-challenge refutes evidence provenance is not
    // repair/upgrade work. It belongs to evidence-integrity quarantine; do not
    // emit a second actionable lane that asks the hunter to polish it.
    if (evidenceIntegrityRefutedRe.test(note)) continue;

    const statusRecord = packageStatusRecordFromDir(fullPath);
    const status = canonicalPackageStatus(statusRecord?.status || "");
    if (needsAuditPackageStatusIsQuiet(fullPath)) continue;
    if (terminalDuplicateFeedback(fullPath)) continue;

    const surface = slugify(row.surface);
    const strategy = slugify(row.strategy);

    // needs_audit is a review ledger, not a package producer. Only packages
    // already materialized by an evidence-producing workflow are eligible for
    // upgrade; otherwise telemetry invents evidence-empty submission blockers.
    if (!packageHasMaterializedEvidence(fullPath)) continue;

    const lead_key = `package-upgrade:needs-audit:${surface}:${strategy}`;
    const target = rawPath;

    if (existing.has(lead_key) || existing.has(target)) continue;
    existing.add(lead_key);
    existing.add(target);

    const holdExpired = status === "hold" && packageHoldExpired(statusRecord);
    const why = `Routed from needs_audit (${surface}/${strategy}, reward=${reward}) for package repair/upgrade`;
		newRows.push({
			kind: QUEUE_KIND.PACKAGE_UPGRADE,
      priority: 100 + Math.min(reward * 10, 80),
      target,
      lead_key,
      why,
      required_artifact: "package-lint clean and PACKAGE_STATUS moved to submit-ready or explicit hold with blocker",
      reject_if: "package-lint remains unfixable after repair pass; then mark suppressed or quarantine",
      blockers: [String(statusRecord?.reason || row.reason || "needs_audit package blocker").slice(0, 260)],
      blocker_reason: holdExpired ? "stale-package-hold" : "upgrade-review",
      reason: String(statusRecord?.reason || "").trim(),
      blocker_class: String(statusRecord?.blocker_class || "").trim(),
      owner: String(statusRecord?.owner || "").trim(),
      next_action: String(statusRecord?.next_action || "").trim(),
      // Never fabricate a status: report the package's own canonical
      // PACKAGE_STATUS so downstream blocker accounting sees on-disk truth.
      status: status || "draft",
      hold_expired: holdExpired,
      status_note: "AUTO: routed from needs_audit for package repair/upgrade",
    });
  }

  // A stale hold is itself a typed lifecycle signal. It must not depend on a
  // second needs_audit row to regain an actuator: otherwise self-audit warns
  // forever while the queue continues to suppress the package as quiet.
  const submissionsDir = path.join(root, "submissions");
  let packageDirs = [];
  try {
    packageDirs = fs.readdirSync(submissionsDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && entry.name !== "quarantine")
      .map((entry) => path.join(submissionsDir, entry.name));
  } catch {}
	for (const fullPath of packageDirs) {
		const statusRecord = packageStatusRecordFromDir(fullPath);
		if (needsAuditPackageStatusIsQuiet(fullPath) || !packageHoldExpired(statusRecord) || !packageHasMaterializedEvidence(fullPath)) continue;
		const target = fullPath;
    if (existing.has(target)) continue;
    const name = path.basename(fullPath);
    const lead_key = `package-upgrade:stale-hold:${slugify(name)}`;
    if (existing.has(lead_key)) continue;
    existing.add(target);
    existing.add(lead_key);
    newRows.push({
			kind: QUEUE_KIND.PACKAGE_UPGRADE,
      priority: 170,
      target,
      lead_key,
      why: `PACKAGE_STATUS hold exceeded ${PACKAGE_HOLD_TIMEOUT_DAYS}d and requires completion or explicit closure`,
      required_artifact: "package completed to submit-ready, closed with a terminal status, or refreshed hold with an exact current blocker",
      reject_if: "PACKAGE_STATUS is terminal or the hold timestamp is inside the timeout window",
      blockers: [String(statusRecord?.reason || statusRecord?.note || "stale package hold").slice(0, 260)],
      blocker_reason: "stale-package-hold",
      reason: String(statusRecord?.reason || "").trim(),
      blocker_class: String(statusRecord?.blocker_class || "").trim(),
      owner: String(statusRecord?.owner || "").trim(),
      next_action: String(statusRecord?.next_action || "").trim(),
      status: "hold",
      hold_expired: true,
      status_note: "AUTO: stale typed hold reopened for bounded package completion/closure",
    });
  }

  if (!newRows.length) return out;
  const insertAfter = 8;
  const pos = Math.min(Math.max(0, insertAfter), out.length);
  out.splice(pos, 0, ...newRows);
  return out;
}
export function chainQueueConsistency(root) {
  const graph = parseJson(read(root, "data/learning/chain_graph.json"), {});
  const escalationsRaw = parseJson(read(root, "data/learning/escalations.json"), {});
  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
  const escalations = Object.values(escalationsRaw || {});
  const walled = escalations.filter((e) => String(e?.status || "").toLowerCase() === "walled");
  const missingEvidence = [];
  const walledOpen = [];
  const possibleWalledOpen = [];
  for (const node of nodes) {
    if (String(node?.status || "").toLowerCase() !== "open") continue;
    const evidence = String(node?.evidence || "").trim();
    if (evidence && !evidence.startsWith("<<ccr:") && !pathExists(root, evidence)) {
      missingEvidence.push(chainConsistencySample(node, { evidence }));
    }
    const matched = firstChainEscalationMatchJS(node, walled);
    if (matched) {
      walledOpen.push(chainConsistencySample(node, {
        escalation: matched.escalation.lead_key || "",
        match: matched.match,
        reason: clip(matched.escalation.wall_reason || "matched walled escalation", 220),
      }));
    }
  }
  return {
    open_nodes: nodes.filter((n) => String(n?.status || "").toLowerCase() === "open").length,
    missing_evidence_count: missingEvidence.length,
    walled_open_count: walledOpen.length,
    possible_walled_open_count: possibleWalledOpen.length,
    missing_evidence: missingEvidence.slice(0, 8),
    walled_open: walledOpen.slice(0, 8),
    possible_walled_open: possibleWalledOpen.slice(0, 8),
  };
}

function chainConsistencySample(node, extra = {}) {
  return {
    lead: node?.lead_key || "",
    surface: node?.surface || "",
    strategy: node?.strategy || "",
    stage: node?.stage || "",
    evidence: node?.evidence || "",
    updated_at: node?.updated_at || "",
    ...extra,
  };
}

function pathExists(root, evidence) {
  const p = path.isAbsolute(evidence) ? evidence : path.join(root, evidence);
  return fs.existsSync(p);
}

function firstChainEscalationMatchJS(node, escalations) {
  for (const escalation of escalations) {
    const match = chainNodeEscalationMatchJS(node, escalation);
    if (match) return { escalation, match };
  }
  return null;
}

function chainNodeEscalationMatchJS(node, esc) {
  const nodeLead = String(node?.lead_key || "").trim().toLowerCase();
  const escLead = String(esc?.lead_key || "").trim().toLowerCase();
  if (nodeLead && nodeLead === escLead) return "lead";
  const nodeKey = canonicalChainLeadKeyJS(nodeLead);
  const escKey = canonicalChainLeadKeyJS(escLead);
  if (nodeKey && escKey && nodeKey === escKey) return "lead-canonical";
  const nodeSurface = String(node?.surface || "").trim().toLowerCase();
  const escSurface = String(esc?.surface || "").trim().toLowerCase();
  if (!nodeSurface || nodeSurface !== escSurface) return "";
  const nodeFAR = String(node?.far || "").trim().toLowerCase();
  const escFAR = String(esc?.far || "").trim().toLowerCase();
  if (nodeFAR && escFAR && nodeFAR === escFAR) return "surface+far";
  const nodeEvidence = String(node?.evidence || "").trim().toLowerCase();
  const escEvidence = String(esc?.evidence || "").trim().toLowerCase();
  if (nodeEvidence && escEvidence && nodeEvidence === escEvidence) return "surface+evidence";
  return "";
}

function canonicalChainLeadKeyJS(s) {
  return String(s || "")
    .toLowerCase()
    .replace(/^yield:/, "")
    .replace(/^yield[/:_-]/, "")
    .replace(/[\\/]+/g, ":")
    .replace(/[_\s]+/g, ":")
    .replace(/:+/g, ":")
    .replace(/^:+|:+$/g, "");
}

function queueRowIsChainOnlyPackageWork(row) {
	const kind = String(row?.kind || "");
	if (kind !== QUEUE_KIND.PACKAGE_BLOCKER && kind !== QUEUE_KIND.CHAIN_COMPONENT) return false;
	const low = `${row?.why || ""} ${row?.required_artifact || ""}`.toLowerCase();
	return low.includes("do not package") || low.includes("chain component");
}

function queueRowIsYieldWork(row) {
	const kind = String(row?.kind || "");
	return QUEUE_SERVICE_YIELD_WORK_KINDS.has(kind);
}

function positiveNumber(value, fallback) {
	const n = Number(value);
	return Number.isFinite(n) && n > 0 ? n : fallback;
}

const QUEUE_STARVATION_CYCLES = positiveNumber(process.env.APPLEWORM_QUEUE_STARVATION_CYCLES, 6);
const QUEUE_SERVICE_LOG_LINES = positiveNumber(process.env.APPLEWORM_QUEUE_SERVICE_LOG_LINES, 12000);
const QUEUE_FEEDBACK_SERVICE_WINDOW_SEC = positiveNumber(process.env.APPLEWORM_QUEUE_FEEDBACK_SERVICE_WINDOW_SEC, LOG_TELEMETRY_WINDOW_SEC);

function queueServiceKindMap(queueRows = []) {
  const out = new Map();
  if (!Array.isArray(queueRows)) return out;
  for (const row of queueRows) {
		const kind = String(row?.kind || "").trim();
		if (!kind) continue;
    for (const key of queueRowIdentityCandidates(row)) out.set(key, kind);
  }
  return out;
}

// Attribution precedence, most specific evidence first:
//   1. the queue row this exact lead is currently listed as (identity),
//   2. a NAMESPACED lead key or a TYPED stage, which name their lane structurally,
//   3. the row's TYPED action_type enum,
//   4. the legacy product-prefix guess.
//
// Step 3 exists because step 4 silently defaults every unqueued `apple-cve-*` lead to
// `variant-map`. Measured 2026-09-05: lead apple-cve-cve-2026-28995-macos-26-5-app-intents
// carried a paired action_type=diff feedback row, left the queue before the snapshot, and was
// credited to variant-map. The variant-diff lane therefore reported 19 cycles of starvation
// while diff work ran every cycle, which raised a starvation alert on the rank-1 row, minted a
// `capability-opportunity:starved-lane:variant-diff:*` row, and steered focus rotation at a
// lane that was never starved. Typed evidence of the work performed outranks a name guess.
function queueKindForServiceLead(lead = "", stage = "", queueKindByIdentity = new Map(), actionType = "") {
  for (const key of queueServiceIdentityCandidates(lead)) {
    const kind = queueKindByIdentity.get(key);
    if (kind) return kind;
  }
  const namespaced = queueKindFromServiceLeadNamespace(lead, stage);
  if (namespaced) return namespaced;
  const typed = queueKindFromFeedbackActionType(actionType);
  if (typed) return typed;
  return queueKindFromServiceLeadPrefixGuess(lead);
}

// Feedback rows never carry queue_kind, so the name guess in queueKindForServiceLead credits every
// apple-cve lead to variant-map. The explicit `kind=` on this run's YIELD line for the same lead is
// the exact lane it was leased under and outranks the guess. Absent that line, behaviour is legacy.
function feedbackServiceKind(feedback, serviceLead, queueKindByIdentity, yieldKindByIdentity) {
  const { observation, action } = feedback;
  const explicit = observation.queue_kind || action.queue_kind;
  if (explicit) return String(explicit);
  for (const key of queueServiceIdentityCandidates(serviceLead)) {
    const leased = yieldKindByIdentity.get(key);
    if (leased) return leased;
  }
  return String(queueKindForServiceLead(serviceLead, observation.stage || action.stage, queueKindByIdentity, observation.action_type || action.action_type) || "");
}

function queueKindFromServiceLead(lead = "", stage = "") {
  return queueKindFromServiceLeadNamespace(lead, stage) || queueKindFromServiceLeadPrefixGuess(lead);
}

// Unambiguous lane derivation: a synthetic `<kind>:` / `<kind>_` lead namespace the queue
// itself mints, or a typed stage value. Never a guess.
function queueKindFromServiceLeadNamespace(lead = "", stage = "") {
  return queueKindFromLeadNamespace(lead, stage);
}

// Legacy last resort: infer a lane from the lead's PRODUCT prefix alone. There is no evidence
// of which lane was served here, so anything typed must be consulted before this runs.
function queueKindFromServiceLeadPrefixGuess(lead = "") {
  return queueKindFromLeadPrefixGuess(lead);
}

function concreteOverseerCapabilityService(line = "") {
  const text = String(line || "").trim();
  if (!text) return false;
  if (/^\[overseer\]\s+pipeline alerts:/i.test(text)) return false;
  if (/queue starvation:\s+capability-opportunity\b/i.test(text)) return false;
  const capabilityId = /\bcapability-opportunity[_:-][A-Za-z0-9._:+/-]+|\bcapability\/[A-Za-z0-9._:+/-]+/i.test(text);
  if (!capabilityId) return false;
  if (/\bMEMORY-ONLY-CHANGE-REJECTED\b/i.test(text)) return false;
  const implemented = /\b(?:AUTO-COMMIT-OK|POST-CHANGE-VALIDATED|AUTO-REPAIR|durable artifact|artifact=|artifact:|model_task_outcomes\.jsonl|queue-kind eval auto-measure|package status auto-triage|package upgrade-review auto-finalize|package legacy layout migration|package zip-only auto-repair)\b/i.test(text);
  const noChangeResolved = /\bNO-CHANGE:/i.test(text)
    && /\b(?:guarded|already implemented|already covered|functioning correctly|no new source change needed|no source change needed)\b/i.test(text)
    && /\b(?:oracle|artifact|test|verified|guard|source|metric)\b/i.test(text);
  const exactExternalBlocker = /\b(?:EXTERNAL-BLOCKER|HARDWARE-BLOCKER|SETUP-BLOCKER|remains externally blocked)\b/i.test(text)
    && /\b(?:no [A-Za-z0-9_.-]+|missing|required|requires|blocked by|evidence|next(?: action)?=)\b/i.test(text);
  return implemented || noChangeResolved || exactExternalBlocker;
}

function recentOverseerCapabilityService(root) {
  return readLogTailLines(path.join(root, "logs/overseer.out"), { until: (ls) => ls.length >= OVERSEER_SERVICE_LOG_LINES })
    .slice(-OVERSEER_SERVICE_LOG_LINES)
    .filter(concreteOverseerCapabilityService)
    .map((line) => clip(line, 240));
}

export function recentQueueService(root, queueRows = []) {
  const allLines = huntLogServiceLines(root);
  const { runner, lines: recent } = currentRunLines(allLines);
  const runStartUnix = runnerStartUnix(runner?.run_id || "");
  const cycleEvents = jsonl(root, "data/hunt_events.jsonl", 50000)
    .filter((event) => event.type === "cycle/started" && Number(event.unix || 0) >= now() - LOG_TELEMETRY_WINDOW_SEC);
  const latestRunID = String(cycleEvents.at(-1)?.payload?.run_id || "");
  const eventCycles = new Set(cycleEvents
    .filter((event) => String(event.payload?.run_id || "") === latestRunID)
    .map((event) => Number(event.payload?.cycle || 0))
    .filter((cycle) => cycle > 0)).size;
  const queueKindByIdentity = queueServiceKindMap(queueRows);
  // Index combined-vicinity rows by every related lead key plus the parent target,
  // so that servicing any member of the cluster also marks the parent cluster served.
  const combinedVicinityIndex = new Map();
  for (const row of Array.isArray(queueRows) ? queueRows : []) {
		if (String(row?.kind || "") !== QUEUE_KIND.COMBINED_VICINITY) continue;
    const parentTarget = queueRowIdentity(row);
    if (!parentTarget) continue;
    const related = Array.isArray(row.related_lead_keys) ? row.related_lead_keys : [];
    for (const raw of [...related, parentTarget]) {
      const key = queueIdentityKey(raw);
      if (!key) continue;
      const list = combinedVicinityIndex.get(key) || [];
			list.push({ target: parentTarget, kind: QUEUE_KIND.COMBINED_VICINITY, related_key: key });
      combinedVicinityIndex.set(key, list);
    }
  }
  const feedbackByID = new Map();
  for (const row of jsonl(root, "data/learning/feedback.jsonl", 4000)) {
    const id = String(row?.id || "").trim();
    if (!id) continue;
    const state = feedbackByID.get(id) || {};
    if (row.kind === "action") state.action = row;
    if (row.kind === "observation") state.observation = row;
    feedbackByID.set(id, state);
  }
  let cycles = 0;
  const byKind = {};
  const byTarget = {};
  const recorded = new Set();
  // Lane each lead was actually leased under this run, read from explicit `kind=` on YIELD/ESCALATE lines.
  const yieldKindByIdentity = new Map();
  const recordService = (kind, serviceLead, cycle = cycles, extra = {}) => {
    const target = queueIdentityKey(serviceLead);
    if (!kind || !target) return;
    const identity = `${cycle}\u0000${kind}\u0000${target}`;
    if (recorded.has(identity)) return;
    recorded.add(identity);
    updateQueueServiceRecord(byKind, kind, cycle, extra);
    updateQueueServiceRecord(byTarget, target, cycle, { kind, ...extra });
    // If this lead is a member of a combined-vicinity cluster, mark the parent cluster served too.
    for (const cluster of combinedVicinityIndex.get(target) || []) {
      const clusterIdentity = `${cycle}\u0000${cluster.kind}\u0000${cluster.target}`;
      if (recorded.has(clusterIdentity)) continue;
      recorded.add(clusterIdentity);
      updateQueueServiceRecord(byKind, cluster.kind, cycle, { ...extra, via_related_lead: cluster.related_key });
      updateQueueServiceRecord(byTarget, cluster.target, cycle, { kind: cluster.kind, via_related_lead: cluster.related_key, ...extra });
    }
  };
  for (const line of recent) {
    if (/^\[cycle\]\s+===== hunt cycle\b/.test(line)) cycles++;
    const m = line.match(/^\[[A-Za-z][A-Za-z0-9_-]*\]\s+cycle\s+\d+\s+(?:YIELD|ESCALATE|breadth-forced)\b.*\blead=([^\s]+)(?:.*\bkind=([A-Za-z0-9._/-]+))?(?:.*\bstage=([A-Za-z0-9._+/-]+))?/i);
    if (m) {
      const structuredLead = line.match(/\blead_json=("(?:\\.|[^"\\])*")/i);
      let serviceLead = m[1];
      if (structuredLead) {
        try {
          serviceLead = JSON.parse(structuredLead[1]);
        } catch {
          // Preserve legacy telemetry rather than dropping the whole service row.
        }
      }
      if (m[2]) {
        for (const key of queueServiceIdentityCandidates(serviceLead)) yieldKindByIdentity.set(key, String(m[2]));
      }
      const kind = String(m[2] || queueKindForServiceLead(serviceLead, m[3], queueKindByIdentity) || "");
      if (!kind) continue;
      for (const target of queueServiceIdentityCandidates(serviceLead)) {
        recordService(kind, target);
      }
    }
    const direct = line.match(/^\[direct-yield\]\s+completed\b.*\blead=([^\s]+)(?:.*\bkind=([A-Za-z0-9._/-]+))?/i);
    if (direct) {
      const structuredLead = line.match(/\blead_json=("(?:\\.|[^"\\])*")/i);
      let serviceLead = direct[1];
      if (structuredLead) {
        try {
          serviceLead = JSON.parse(structuredLead[1]);
        } catch {
          // Preserve legacy telemetry rather than dropping the direct service row.
        }
      }
      const kind = String(direct[2] || queueKindForServiceLead(serviceLead, "", queueKindByIdentity) || "");
      if (kind) {
        for (const target of queueServiceIdentityCandidates(serviceLead)) {
          recordService(kind, target, cycles, { source: "direct-yield" });
        }
      }
    }
    // A deliberate, logged yield-queue park is positive service evidence, not starvation: the
    // lease loop in hunt-orchestrator.mjs (nextYieldQueueItem) reached this exact queue row and made a
    // typed admission decision before moving on — a local build/anchor-replay HOLD
    // ("skip locally held"), a re-parked apple-cve ("skip re-parked apple-cve"), a classified
    // variant-miss-review ("skip classified variant-miss-review"), or a token cooldown
    // ("skip cooled yield"). The row was routed to and evaluated this cycle, which is the OPPOSITE
    // of starvation. Counting it as "no service" falsely starves a row the queue is actively
    // reaching and parking (e.g. the rank-1 apple-cve variant-triage row parked pending an
    // exact-build leaf/field replay), which — per the documented action_type and aggregate-variant
    // fixes above — mints bogus capability-opportunity:starved-lane rows and misdirects focus
    // rotation / the "variant lane STALLED, restage IPSWs" remediation at a lane that is not
    // starved. Scoped to the yield-queue park tags only; the escalation-queue cooldown
    // ("[token-guard] skip cooled escalation") is a different lane and is excluded.
    const park = line.match(/^\[(?:yield-cache|token-guard)\]\s+skip\b(.*)$/i);
    if (park && !/\bescalation\b/i.test(park[1])) {
      const rest = park[1];
      const leadMatch = rest.match(/\blead=([^\s;]+)/);
      if (leadMatch) {
        const serviceLead = leadMatch[1];
        const kindMatch = rest.match(/\bkind=([A-Za-z0-9._/-]+)/);
        const parkKind = String(kindMatch?.[1] || queueKindForServiceLead(serviceLead, "", queueKindByIdentity) || "");
        const source = /\bre-parked apple-cve\b/i.test(rest) ? "lifecycle-deferred" : "deliberate-park";
        const cooldownUntil = /^\[token-guard\]/i.test(line) ? Number(rest.match(/\buntil=(\d+)\b/)?.[1] || 0) : 0;
        if (parkKind) {
          for (const target of queueServiceIdentityCandidates(serviceLead)) {
            recordService(parkKind, target, cycles, { source, cooldown_until_unix: cooldownUntil });
          }
        }
      }
    }
    const completed = line.match(/^recorded feedback observation id=(\S+)\s*$/i);
    if (completed) {
      const feedback = feedbackByID.get(completed[1]);
      if (!feedback?.action || !feedback?.observation) continue;
      const serviceLead = String(feedback.observation.lead || feedback.action.lead || "");
      const kind = feedbackServiceKind(feedback, serviceLead, queueKindByIdentity, yieldKindByIdentity);
      recordService(kind, serviceLead, cycles, { source: "feedback-log", latest_id: completed[1] });
    }
  }
  cycles = Math.max(cycles, eventCycles);
  const feedbackCutoff = now() - QUEUE_FEEDBACK_SERVICE_WINDOW_SEC;
  for (const [id, feedback] of feedbackByID) {
    if (!feedback?.action || !feedback?.observation) continue;
    const observedUnix = Number(feedback.observation.unix || feedback.action.unix || 0);
    if (observedUnix > 0 && observedUnix < feedbackCutoff) continue;
    if (runStartUnix && (!observedUnix || observedUnix < runStartUnix)) continue;
    const serviceLead = String(feedback.observation.lead || feedback.action.lead || "");
    const kind = feedbackServiceKind(feedback, serviceLead, queueKindByIdentity, yieldKindByIdentity);
    recordService(kind, serviceLead, cycles, { source: "feedback-ledger", latest_id: id });
  }
  for (const kind of Object.keys(byKind)) {
    byKind[kind].cycles_since = byKind[kind].last_cycle >= 0 ? cycles - byKind[kind].last_cycle : cycles;
  }
  for (const target of Object.keys(byTarget)) {
    byTarget[target].cycles_since = byTarget[target].last_cycle >= 0 ? cycles - byTarget[target].last_cycle : cycles;
  }
  const overseerCapability = recentOverseerCapabilityService(root);
  if (overseerCapability.length > 0) {
		updateQueueServiceRecord(byKind, QUEUE_KIND.CAPABILITY_OPPORTUNITY, cycles, {
      count_increment: overseerCapability.length,
      overseer_count: overseerCapability.length,
      source: "overseer",
      latest: overseerCapability.at(-1),
    });
    for (const line of overseerCapability) {
      for (const target of overseerCapabilityTargetCandidates(line)) {
        updateQueueServiceRecord(byTarget, target, cycles, {
					kind: QUEUE_KIND.CAPABILITY_OPPORTUNITY,
          source: "overseer",
          latest: line,
        });
      }
    }
  }
  return {
    cycles_observed: cycles,
    starvation_cycles: QUEUE_STARVATION_CYCLES,
    by_kind: byKind,
    by_target: byTarget,
  };
}

function updateQueueServiceRecord(bucket, key, cycle, extra = {}) {
  const cleanKey = queueIdentityKey(key);
  if (!cleanKey) return;
  const { count_increment: countIncrementRaw, ...rest } = extra;
  const countIncrement = Math.max(1, Number(countIncrementRaw || 1));
  const prev = bucket[cleanKey] || { count: 0, last_cycle: -1, cycles_since: cycle };
  const isPark = ["deliberate-park", "lifecycle-deferred"].includes(String(rest.source || ""));
  const progressIncrement = isPark ? 0 : countIncrement;
  const parkIncrement = isPark ? countIncrement : 0;
  const progressLastCycle = progressIncrement > 0 ? cycle : Number(prev.progress_last_cycle ?? -1);
  const parkLastCycle = parkIncrement > 0 ? cycle : Number(prev.park_last_cycle ?? -1);
  bucket[cleanKey] = {
    ...prev,
    ...rest,
    count: prev.count + countIncrement,
    progress_count: Number(prev.progress_count || 0) + progressIncrement,
    park_count: Number(prev.park_count || 0) + parkIncrement,
    last_cycle: cycle,
    progress_last_cycle: progressLastCycle,
    park_last_cycle: parkLastCycle,
    cycles_since: 0,
    cycles_since_progress: progressLastCycle >= 0 ? cycle - progressLastCycle : cycle,
    cycles_since_park: parkLastCycle >= 0 ? cycle - parkLastCycle : cycle,
    overseer_count: Number(prev.overseer_count || 0) + Number(rest.overseer_count || 0),
  };
}

function queueIdentityKey(value = "") {
  return String(value || "").replace(/^yield:/, "").replace(/\s+/g, " ").trim();
}

function queueServiceIdentityCandidates(value = "") {
  const key = queueIdentityKey(value);
  return key ? [key] : [];
}

function overseerCapabilityTargetCandidates(line = "") {
  const out = [];
  const text = String(line || "");
  for (const m of text.matchAll(/\bcapability-opportunity[_:-]([A-Za-z0-9._:+/-]+)/g)) {
    out.push(`capability-opportunity:${m[1]}`);
  }
  for (const m of text.matchAll(/\bcapability\/([A-Za-z0-9._:+/-]+)/g)) {
    out.push(`capability-opportunity:${m[1]}`);
  }
  return [...new Set(out.map(queueIdentityKey).filter(Boolean))];
}

// The aggregate variant-lane starvation signal. `cycles_since_variant` is the MIN over every
// variant lane, so omitting one lane cannot under-report starvation — it can only invent it, and
// the fallback when NO listed lane is seen is the maximal `cycles_observed` ("never serviced").
//
// The kind list was hardcoded as ["variant-triage", "variant-diff"] and omitted `variant-map`,
// which is a first-class variant queue kind everywhere else in this module
// (PIPELINE_ACTIONABLE_HUNT_KINDS, the starved-lane check at `queueKindStarved("variant-map")`,
// and the queue itself: `yield-plan next -n 40` emits it). Measured 2026-09-06 in
// data/learning/pipeline_latest.json: queue_service.by_kind["variant-map"] = {count: 2,
// last_cycle: 5, cycles_since: 0} — the variant lane was serviced on the newest cycle — while
// variant_service reported {cycles_observed: 5, cycles_since_variant: 5}, the never-serviced
// fallback. That false maximum feeds adaptive-control's `queue.variant_cycles_since` (and its
// `queue_variant_cycles_since` delta), steering focus rotation at a lane that was never starved,
// and it matches the overseer's documented "variant-diff STALLED/IDLE" remediation — restage
// IPSWs and launch the RAM-heavy detached variant-refresh — for a lane that is already running.
// This is the same false-starvation class the typed action_type attribution fix above cured for
// per-kind lanes; this was the remaining aggregate site.
//
// Derived, not hardcoded: the lane set is the `variant-` queue-kind namespace as it appears in
// the module's canonical actionable-kind set UNION the kinds the queue service actually observed.
// A new variant lane is picked up the moment it is emitted or registered, and a non-variant kind
// can never enter, because admission is the structured queue-kind namespace, not prose matching.
const VARIANT_QUEUE_KIND_RE = /^variant-[a-z0-9-]+$/;

export function variantLaneKinds(queueService = {}) {
  const kinds = new Set();
  for (const kind of PIPELINE_ACTIONABLE_HUNT_KINDS) {
    if (VARIANT_QUEUE_KIND_RE.test(kind)) kinds.add(kind);
  }
  for (const kind of Object.keys(queueService?.by_kind || {})) {
    if (VARIANT_QUEUE_KIND_RE.test(kind)) kinds.add(kind);
  }
  return [...kinds].sort();
}

export function variantServiceFromQueueService(queueService) {
  const service = queueService || {};
  const byKind = service.by_kind || {};
  const seen = variantLaneKinds(service).map((kind) => byKind[kind]).filter(Boolean);
  return {
    cycles_observed: Number(service.cycles_observed || 0),
    cycles_since_variant: seen.length ? Math.min(...seen.map((s) => Number(s.cycles_since || 0))) : Number(service.cycles_observed || 0),
  };
}

function countQueueKinds(queue = [], kinds = new Set()) {
  const counts = {};
  for (const row of Array.isArray(queue) ? queue : []) {
    const kind = String(row?.kind || "").trim();
    if (!kinds.has(kind)) continue;
    counts[kind] = Number(counts[kind] || 0) + 1;
  }
  return counts;
}

function countQueueKindMetrics(metrics = {}, kinds = new Set()) {
  const rows = Array.isArray(metrics?.yield_queue) ? metrics.yield_queue : [];
  const counts = countQueueKinds(rows, kinds);
  if (rows.length || !metrics?.queue_metrics?.by_kind) return counts;
  for (const [kind, count] of Object.entries(metrics.queue_metrics.by_kind || {})) {
    if (!kinds.has(kind)) continue;
    counts[kind] = Number(count || 0);
  }
  return counts;
}

function sumDemandRows(rows = []) {
  return (Array.isArray(rows) ? rows : []).reduce((sum, row) => sum + Number(row?.rows || 0), 0);
}

export function patchBypassHealth(metrics = {}) {
  const patchQueueByKind = countQueueKindMetrics(metrics, PATCH_BYPASS_QUEUE_KINDS);
  const learningQueueByKind = countQueueKindMetrics(metrics, CVE_PATCH_LEARNING_QUEUE_KINDS);
  const missingBuilds = Array.isArray(metrics?.variants?.variant_demand?.missing_builds)
    ? metrics.variants.variant_demand.missing_builds
    : [];
  const statuses = metrics?.variants?.statuses || {};
  const variantService = metrics?.variant_service || variantServiceFromQueueService(metrics?.queue_service || {});
  const queueCount = Object.values(patchQueueByKind).reduce((sum, n) => sum + Number(n || 0), 0);
  const learningQueueCount = Object.values(learningQueueByKind).reduce((sum, n) => sum + Number(n || 0), 0);
  const needsDiff = Number(statuses["needs-diff"] || 0);
  const diffed = Number(statuses.diffed || 0);
  const missReviewRequired = Number(metrics?.variants?.miss_review_required || 0);
  return {
    active: Boolean(queueCount || learningQueueCount || missingBuilds.length || needsDiff || diffed || missReviewRequired),
    queue_count: queueCount,
    queue_by_kind: patchQueueByKind,
    learning_queue_count: learningQueueCount,
    learning_queue_by_kind: learningQueueByKind,
    service_cycles_since: Number(variantService.cycles_since_variant || 0),
    service_cycles_observed: Number(variantService.cycles_observed || 0),
    missing_builds: missingBuilds.length,
    blocked_cve_rows: sumDemandRows(missingBuilds),
    needs_diff: needsDiff,
    diffed,
    miss_review_required: missReviewRequired,
  };
}

function queueRowIdentity(row = {}) {
  return queueIdentityKey(row.target || row.lead_key || row.lead || row.id || "");
}
const QUEUE_DEFERRED_STATUSES = new Set(["blocked", "hold", "triage-ready", "gated-review", "not-ready", "external-admission-blocked", "missing-version-cache", "routed-no-progress", "routed-lane-cluster", "cooled-no-progress", "cooldown", "build-frozen-wall", "precondition-missing", "prerequisite-gated", "verification-lab-blocked", "producer-materialization-required", "quarantined", "follow-up-evidence", "addendum-ready", "sent", "suppressed"]);
function queueRowDeferredStatus(status = "") {
  const rawStatus = normalizedStatusToken(status);
  const canonicalStatus = canonicalPackageStatus(rawStatus);
  return QUEUE_DEFERRED_STATUSES.has(rawStatus) || QUEUE_DEFERRED_STATUSES.has(canonicalStatus) || TERMINAL_PACKAGE_STATUSES.has(canonicalStatus);
}

function queueRowDeferred(row = {}) {
  const statusDeferred = queueRowDeferredStatus(row.status);
  return (statusDeferred && !conversionRepairOverridesDeferredStatus(row)) || queueRowDeferredSubstatus(row) || submitReadyHumanPackageHandoffRow(row);
}

function queueRowDeferredSubstatus(row = {}) {
  const substatus = canonicalPackageStatus(row.status_substatus);
  if (!substatus) return false;
  if (TERMINAL_PACKAGE_STATUSES.has(substatus) || LIFECYCLE_QUIET_PACKAGE_STATUSES.has(substatus) || substatus === "quarantined") return true;
  return queueRowDeferredStatus(row.status_substatus) && !conversionRepairOverridesDeferredStatus(row, row.status_substatus);
}

function queueRowIdentityCandidates(row = {}) {
  const out = [];
  for (const value of [row.target, row.lead_key, row.lead, row.id]) {
    const key = queueIdentityKey(value);
    if (key) out.push(key);
  }
  return [...new Set(out)];
}

function queueServiceForRow(service = {}, row = {}, kind = "") {
  const byTarget = service.by_target || {};
  const kindRecord = (service.by_kind || {})[kind] || {};
  const candidates = queueRowIdentityCandidates(row);
  for (const key of candidates) {
    if (byTarget[key]) return { record: byTarget[key], scope: "target", key };
  }
  // Absence of target-scoped telemetry is NOT evidence that this target is starved.
  // The queue holds far more rows than any window can service, so scoring every unseen
  // row at cycles_observed can mark most of the queue as maximally starved forever.
  // Starvation alerts are emitted at most once per kind, so the lane record is the
  // correct measure when the row itself has no service history; a target record is only
  // a refinement used when it exists. A lane with no record at all still falls through
  // to the caller's cycles_observed fallback.
  return { record: kindRecord, scope: "kind", key: kind, target_missing: candidates.length > 0 };
}

function queueStarvationThreshold(kind = "", index = 0, baseThreshold = QUEUE_STARVATION_CYCLES) {
  const base = positiveNumber(baseThreshold, QUEUE_STARVATION_CYCLES);
  const pos = Math.max(1, Number(index || 0) + 1);
  // A cycle can service at most one selected queue row. A deep row cannot be
  // called starved before enough cycles have elapsed to reach its position.
  // Keep the existing class-specific grace periods below.
  const reachableWindow = Math.max(base, pos);
  if (kind === QUEUE_KIND.STALE_STAGE && pos > 8) return Math.max(reachableWindow, base * 3);
  if (kind === QUEUE_KIND.PACKAGE_BLOCKER && pos > 8) return Math.max(reachableWindow, base * 2);
  return reachableWindow;
}

// An ORDERING or STARVATION claim about the queue requires having OBSERVED the
// queue. When the yield-plan producer returns no parsable row array,
// `m.yield_queue` holds only the rows pipeline metrics injects locally
// (capability-opportunity / hardware-synthesis / package-upgrade), so both the
// position ("queued #8 behind capability-opportunity/hardware-synthesis") and the
// "nothing ahead of it was serviced" premise are fabricated from a queue that was
// never read. Observed 2026-08-29 in data/learning/pipeline_latest.json: with
// source_available=false the snapshot still fired a package-upgrade starvation
// alert naming a position derived from 2 injected rows out of a ~300-row queue.
// pipelineAlerts already reports the producer failure once; ordering claims stay
// silent until the queue is actually observed. A genuinely empty but PARSED queue
// keeps source_available=true and still alerts.
export function queueSourceIsObserved(m) {
	return m?.queue_metrics?.source_available !== false;
}

export function queueStarvationAlerts(m, opts = {}) {
  const queue = Array.isArray(m?.yield_queue) ? m.yield_queue : [];
  if (!queue.length) return [];
  if (!queueSourceIsObserved(m)) return [];
	const root = opts.root || m.root || "";
	const service = m?.queue_service || {};
	const cycles = Number(service.cycles_observed || 0);
	const threshold = effectiveQueueStarvationThreshold(m, opts);
	const alerts = queueShapeAlerts(m, { ...opts, threshold_cycles: threshold });
	if (cycles < threshold) return alerts.slice(0, 6);
	const emitted = new Set(alerts.some((a) => a.includes("combined-vicinity available")) ? ["kind:combined-vicinity"] : []);
	for (let i = 0; i < queue.length; i++) {
		const row = queue[i] || {};
		const kind = String(row.kind || "");
    if (!kind) continue;
    if (QUEUE_STARVATION_ADMIN_KINDS.has(kind)) continue;
    // NOTE: capability-opportunity is INTENTIONALLY a starvation subject here even though
    // topHuntQueueRows() excludes it from hunt work — an unserviced capability backlog row is a
    // real signal the overseer must see (test-pipeline-metrics-starvation.mjs `capabilityUnserviced`
    // asserts it fires). Do NOT add a `kind === "capability-opportunity"` skip: that suppresses a
    // by-design advisory alert, not noise.
    if (queueRowIsStarvationDerived(row)) continue;
    if (row.hardware_gated) continue;
    if (queueRowDeferred(row)) continue;
    if (root && pipelineRowBlocksLease(row, root)) continue;
    const identity = queueRowIdentity(row);
    const emittedKey = identity ? `target:${identity}` : `kind:${kind}`;
    if (emitted.has(`kind:${kind}`)) continue;
    if (emitted.has(emittedKey)) continue;
    emitted.add(emittedKey);
    emitted.add(`kind:${kind}`);

    const serviceMatch = queueServiceForRow(service, row, kind);
    const serviceRecord = serviceMatch.record || {};
    if (queueServiceLifecycleDeferred(serviceRecord)) continue;
    if (serviceRecord.source === "deliberate-park" && Number(serviceRecord.cooldown_until_unix || 0) > now()) continue;
    if (queueServiceParkChurn(serviceRecord, cycles, threshold)) {
      const identityText = identity ? ` target=${JSON.stringify(identity)}` : "";
      const parkCount = Number(serviceRecord.park_count || 0);
      const cyclesSinceProgress = Number.isFinite(Number(serviceRecord.cycles_since_progress)) ? Number(serviceRecord.cycles_since_progress) : cycles;
      alerts.push(`queue park churn: ${kind}${identityText} reached and deliberately parked ${parkCount} time(s) with no progress service in ${cyclesSinceProgress} observed cycles`);
      continue;
    }
    const cyclesSince = Number.isFinite(Number(serviceRecord.cycles_since)) ? Number(serviceRecord.cycles_since) : cycles;
    const effectiveThreshold = queueStarvationThreshold(kind, i, threshold);
    if (cyclesSince < effectiveThreshold) continue;

    const ahead = queue.slice(0, i);
    const aheadKinds = [...new Set(ahead.map((r) => String(r.kind || "")).filter(Boolean))].filter((k) => k !== kind);
    let position = "at top of yield queue";
    if (i > 0) {
      const allAheadChainOnly = ahead.length > 0 && ahead.every(queueRowIsChainOnlyPackageWork);
      const blockers = allAheadChainOnly ? "chain-only package work" : aheadKinds.slice(0, 3).join("/");
      position = `queued #${i + 1} behind ${blockers || "higher-priority work"}`;
    }
    const lastCycle = Number(serviceRecord.last_cycle);
    const serviceText = Number.isFinite(lastCycle) && lastCycle >= 0
      ? `last ${serviceMatch.scope === "target" ? "target " : ""}service ${cyclesSince} cycles ago`
      : `no service in ${cycles} observed cycles`;
    const identityText = identity ? ` target=${JSON.stringify(identity)}` : "";
    alerts.push(`queue starvation: ${kind}${identityText} ${position}; ${serviceText}`);
  }
	return alerts.slice(0, 6);
}

function queueServiceParkChurn(record = {}, cycles = 0, threshold = QUEUE_STARVATION_CYCLES) {
  const parkCount = Number(record.park_count || 0);
  if (!Number.isFinite(parkCount) || parkCount < threshold) return false;
  const progressCount = Number(record.progress_count || 0);
  if (Number.isFinite(progressCount) && progressCount > 0) return false;
  const cyclesSinceProgress = Number(record.cycles_since_progress);
  if (Number.isFinite(cyclesSinceProgress)) return cyclesSinceProgress >= threshold;
  return Number(cycles || 0) >= threshold;
}

function queueServiceLifecycleDeferred(record = {}) {
  return String(record?.source || "") === "lifecycle-deferred";
}

function effectiveQueueStarvationThreshold(m, opts = {}) {
	const queue = Array.isArray(m?.yield_queue) ? m.yield_queue : [];
	const service = m?.queue_service || {};
	let threshold = positiveNumber(opts.threshold_cycles ?? service.starvation_cycles, QUEUE_STARVATION_CYCLES);
	// Scale the starvation window with queue breadth and live concurrency: a broad queue
	// with few runnable workers naturally takes more cycles to rotate through each kind.
	// Tests pass explicit threshold_cycles and are unaffected.
	if (!Number.isFinite(Number(opts.threshold_cycles)) && Number.isFinite(Number(m?.resource_posture?.worker_cap))) {
		const workerCap = Math.max(1, Number(m.resource_posture.worker_cap));
		const runnableRows = queue.filter((r) => !r.hardware_gated && !queueRowDeferred(r) && String(r.kind || "")).length;
		const runnableKinds = new Set(queue.filter((r) => !r.hardware_gated && !queueRowDeferred(r) && String(r.kind || "")).map((r) => String(r.kind || ""))).size;
		const byKind = Math.ceil((runnableKinds / workerCap) * 2);
		const byRows = Math.ceil((runnableRows / workerCap) * 0.4);
		threshold = Math.max(threshold, byKind, byRows);
	}
	return threshold;
}

export function queueShapeAlerts(m, opts = {}) {
	const queue = Array.isArray(m?.yield_queue) ? m.yield_queue : [];
	if (!queue.length) return [];
	if (!queueSourceIsObserved(m)) return [];
	const metrics = { ...queueBuckets(queue), ...(m?.queue_metrics || {}) };
	const service = m?.queue_service || {};
	const cycles = Number(service.cycles_observed || 0);
	const threshold = effectiveQueueStarvationThreshold(m, opts);
	const frontWindow = Number(metrics.front_window || Math.min(5, queue.length));
	const staleFront = Number(metrics.stale_stage_front_count || 0);
	const staleLeading = Number(metrics.stale_stage_leading_count || 0);
	const staleLimit = positiveNumber(opts.stale_front_limit ?? metrics.stale_stage_front_limit, 2);
	const alerts = [];
	if (staleFront > staleLimit && queue.some((r) => r.kind && r.kind !== QUEUE_KIND.STALE_STAGE)) {
		alerts.push(`queue stale-stage dominance: ${staleFront}/${frontWindow} front rows; cap stale-stage or promote chain-upgrade/high-reward/combined-vicinity work`);
	}
	const staleBarrierActive = staleLeading > 0 || staleFront > staleLimit;
	const valuableBehindStale = (Array.isArray(metrics.valuable_behind_stale) ? metrics.valuable_behind_stale : []).filter((r) => {
		if (!staleBarrierActive) return false;
		const queuedRow = queue[Number(r.position || 0) - 1] || r;
		if (queueRowDeferred(queuedRow)) return false;
		const svc = queueServiceForRow(service, r, String(r.kind || "")).record || {};
		const cyclesSince = Number(svc.cycles_since);
		return !(Number.isFinite(cyclesSince) && cyclesSince < threshold);
	});
	if (valuableBehindStale.length) {
		const sample = valuableBehindStale.slice(0, 3).map((r) => `#${r.position} ${r.kind}`).join(", ");
		alerts.push(`queue valuable work behind stale-stage: ${sample}`);
	}
	const combinedRows = queue.filter((r) => r.kind === QUEUE_KIND.COMBINED_VICINITY);
	if (combinedRows.length && cycles >= threshold) {
		const svc = (service.by_kind || {})[QUEUE_KIND.COMBINED_VICINITY] || {};
		const cyclesSince = Number.isFinite(Number(svc.cycles_since)) ? Number(svc.cycles_since) : cycles;
		if (cyclesSince >= threshold) {
			const related = combinedRows.reduce((n, r) => n + (Array.isArray(r.related_lead_keys) ? r.related_lead_keys.length : 0), 0);
			const suffix = related ? ` across ${related} related leads` : "";
			alerts.push(`queue starvation: combined-vicinity available ${combinedRows.length}${suffix}; no service in ${cycles} observed cycles`);
		}
	}
	return alerts;
}

function mlx(root, currentMLXDetail = "") {
  const detail = currentMLXDetail || mlxStatusDetail(root);
  const out = readLogTailLines(path.join(root, "logs/mlx-ondemand.out"), { maxBytes: 8 * 1024 * 1024 });
  const recent = out.filter((l) => {
    const m = l.match(/\[mlx-ondemand\]\s+([0-9T:.-]+Z)/);
    if (!m) return false;
    const t = Date.parse(m[1]);
    return Number.isFinite(t) && (Date.now() - t) <= 60 * 60 * 1000;
  });
  const dir = path.join(root, "data", "learning", "mlx-recon");
  const notes = [];
  try {
    for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".jsonl"))) {
      for (const line of lines(fs.readFileSync(path.join(dir, f), "utf8"))) {
        const o = parseJson(line, null);
        if (!o || !o.unix || now() - Number(o.unix) > 3600) continue;
        if (!String(o.summary || "").trim() && !o.escalation) continue;
        notes.push({ class: o.class || f.replace(/\.jsonl$/, ""), status: o.status || "", profile: o.profile || "" });
      }
    }
  } catch {}
  return {
    detail,
    attempts_1h: recent.filter((l) => /recon class=|recon note:|recon note skipped:/.test(l)).length,
    useful_notes_1h: notes.length,
    errors_1h: recent.filter((l) => / -> error|tick error|server .*error/i.test(l)).length,
  };
}

function movedItemKey(row = {}) {
 return String(row.lead || row.lead_key || row.target || row.package_dir || row.surface || row.id || "").trim();
}

function movedItemUnixFromPath(p) {
  try {
    return Math.floor(fs.statSync(p).mtimeMs / 1000);
  } catch {
    return 0;
  }
}

function combinedVicinitySuffix(text = "") {
  const raw = String(text || "");
  const direct = raw.match(/(?:^|:)combined-vicinity:([^/\s]+)/i);
  if (direct) return direct[1].replace(/[),.;\]}]+$/g, "").toLowerCase();
  const yielded = raw.match(/^yield:combined-vicinity:([^/\s]+)/i);
  if (yielded) return yielded[1].replace(/[),.;\]}]+$/g, "").toLowerCase();
  const pathish = raw.match(/(?:^|[/_-])(?:yield[_-])?combined-vicinity[_-]([^/\s]+)/i);
  if (!pathish) return "";
  return pathish[1].replace(/[),.;\]}]+$/g, "").replace(/_/g, ":").toLowerCase();
}

function movedItemVerifierParentLead(item = {}) {
  const key = String(item.key || "").trim().toLowerCase();
  if (!key.startsWith("verify-vm:")) return "";
  const text = [
    item.artifact,
    item.input,
    item.target,
    item.summary,
    item.oracle_result,
    item.memory_write,
  ].filter(Boolean).join(" ");
  const match = text.match(/(?:^|[\s"'=:(])(?:\/[^ \t\n"'()]+\/)?work\/leads\/([A-Za-z0-9._-]+)/i);
  return match ? match[1].toLowerCase() : "";
}

function movedItemGroupKey(item = {}, root = "") {
  const key = String(item.key || "");
  const artifact = String(item.artifact || "");
  const verifierParent = movedItemVerifierParentLead(item);
  if (verifierParent) return verifierParent;
  const highRewardRecovery = highRewardRecoveryMovedGroupKey(key);
  if (highRewardRecovery) return highRewardRecovery;
  const combined = combinedVicinitySuffix(key) || combinedVicinitySuffix(artifact);
  if (combined) return `combined-vicinity:${combined}`;
  const hardware = key.match(/(?:^|:)hardware-synthesis[:_/-]([^/\s:]+)/i);
  if (hardware) return `hardware-synthesis:${hardware[1].toLowerCase()}`;
  const packageName = submissionLeadPackageName(key) || submissionLeadPackageName(artifact);
  if (packageName) return `submission:${packageName}`;
  if (root && key && !/[\\/:]/.test(key)) {
    try {
      if (fs.statSync(path.join(root, "submissions", key)).isDirectory()) return `submission:${key.toLowerCase()}`;
    } catch {}
  }
  return canonicalEscalationHealthKey({ lead: key }) || key.replace(/^yield:/, "").replace(/[\\/]/g, ":").split(":").slice(0, 2).join(":").toLowerCase() || "unknown";
}

function highRewardRecoveryMovedGroupKey(raw = "") {
  const key = String(raw || "").trim().replace(/^yield:/i, "").toLowerCase();
  if (!key) return "";
  if (/(?:^|[-_:])v\d+(?:$|[-_:])/.test(key)) return "";
  const compact = compactMovedIdentity(key);
  if (!compact.startsWith("highrewardrecovery")) return "";
  const categories = [
    ["ownedpeersessionadmission", "owned-peer-session-admission"],
    ["victimcandidateadmission", "victim-candidate-admission"],
    ["buildormediatoradmission", "build-or-mediator-admission"],
    ["admissiondeltarequired", "admission-delta-required"],
    ["blockedbounty", "blocked-bounty"],
  ];
  for (const [needle, canonical] of categories) {
    if (compact.includes(needle)) return `high-reward-recovery:${canonical}`;
  }
  return "";
}

function compactMovedIdentity(raw = "") {
  return String(raw || "").toLowerCase().replace(/[^a-z0-9]+/g, "");
}

function invalidCommandRepairParentKey(item = {}) {
  const prefix = "capability-opportunity:harness-invalid-command-repair:";
  let key = String(item.key || "").trim().toLowerCase();
  if (!key.startsWith(prefix)) return "";
  key = key.slice(prefix.length);
  if (key.startsWith("group:")) {
    key = key.slice("group:".length);
    const sampleAt = key.indexOf(":sample:");
    if (sampleAt >= 0) key = key.slice(0, sampleAt);
  }
  return highRewardRecoveryMovedGroupKey(key) || compactMovedIdentity(key);
}

function movedItemArtifact(value) {
  const artifact = String(value || "").trim();
  return artifact && !/^none$/i.test(artifact) ? artifact : "";
}

function leadWorkspaceSafeName(value = "") {
  const raw = String(value || "").trim().toLowerCase();
  let out = "";
  for (const ch of raw) {
    out += /[a-z0-9_-]/.test(ch) ? ch : "_";
  }
  return out || "unknown";
}

function movedItemWorkspaceManifestKeys(key = "") {
  const raw = String(key || "").trim();
  if (!raw) return [];
  const keys = [];
  if (!raw.includes("/") && !raw.includes("..")) keys.push(raw);
  const safe = leadWorkspaceSafeName(raw);
  if (safe && safe !== "unknown") keys.push(safe);
  return [...new Set(keys)];
}

function movedItemWorkspaceManifestArtifact(root, key, outcome = "") {
  key = String(key || "").trim();
  if (!key) return "";
  const safeKey = leadWorkspaceSafeName(key);
  for (const candidate of movedItemWorkspaceManifestKeys(key)) {
    const rel = path.join("work", "leads", candidate, "manifest.json");
    const full = path.join(root, rel);
    if (!fs.existsSync(full)) continue;
    try {
      const manifest = JSON.parse(fs.readFileSync(full, "utf8"));
      const manifestLead = String(manifest.lead_key || "").trim();
      if (manifestLead && manifestLead !== key && manifestLead !== safeKey && manifestLead !== candidate) continue;
      const lastOutcome = String(manifest.last_outcome || "").toLowerCase();
      if (outcome && lastOutcome && lastOutcome !== String(outcome || "").toLowerCase()) continue;
      if (!String(manifest.last_note || "").trim() && !manifest.outcome_counts) continue;
      return rel.split(path.sep).join("/");
    } catch {
      continue;
    }
  }
  return "";
}

function recentQuarantineMoves(root) {
 const dir = path.join(root, "submissions", "quarantine");
 let entries = [];
 try {
  entries = fs.readdirSync(dir, { withFileTypes: true });
 } catch {
  return [];
 }
 return entries.filter((d) => d.isDirectory()).map((d) => {
  const rel = path.join("submissions", "quarantine", d.name);
  const reason = read(root, path.join(rel, "QUARANTINE_REASON.txt"));
  return {
   type: "package-quarantine",
   key: d.name,
   unix: movedItemUnixFromPath(path.join(root, rel)),
   artifact: rel,
   summary: reason ? clip(reason.replace(/\s+/g, " "), 220) : "missing QUARANTINE_REASON.txt",
   severity: reason ? "info" : "warn",
  };
 });
}

function workspaceManifestHasProvenance(root, rel) {
 const manifest = parseJson(read(root, path.join(rel, "manifest.json")), {});
 if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) return false;
 const leadKey = String(manifest.lead_key || manifest.lead || "").trim();
 if (!leadKey) return false;
 const hasPaths = manifest.paths && typeof manifest.paths === "object" && Object.keys(manifest.paths).length > 0;
 const hasFacts = Array.isArray(manifest.facts) && manifest.facts.length > 0;
 const hasRelated = Array.isArray(manifest.related_leads) && manifest.related_leads.length > 0;
 return hasPaths || hasFacts || hasRelated;
}

function recentWorkspaceTransfers(root) {
 const dir = path.join(root, "work", "leads");
 let entries = [];
 try {
  entries = fs.readdirSync(dir, { withFileTypes: true });
 } catch {
  return [];
 }
 return entries.filter((d) => d.isDirectory() && /(?:^|[_-])(?:transfer|moved|import)(?:[_-]|$)/i.test(d.name)).map((d) => {
  const rel = path.join("work", "leads", d.name);
  let files = [];
  try {
   files = fs.readdirSync(path.join(root, rel));
  } catch {}
  const hasReadme = files.some((f) => /^readme(?:\.|$)/i.test(f));
  const hasLedger = files.some((f) => /ledger|extract|manifest/i.test(f));
  const hasManifestProvenance = workspaceManifestHasProvenance(root, rel);
  const yieldSiblingRel = path.join("work", "leads", `yield_${d.name}`);
  const coveredByYieldSibling = !d.name.startsWith("yield_") && workspaceManifestHasProvenance(root, yieldSiblingRel);
  const reviewed = (hasReadme && hasLedger) || hasManifestProvenance || coveredByYieldSibling;
  return {
   type: "workspace-transfer",
   key: d.name,
   unix: movedItemUnixFromPath(path.join(root, rel)),
   artifact: rel,
   summary: `provenance readme=${hasReadme} ledger=${hasLedger} manifest=${hasManifestProvenance} yield_sibling=${coveredByYieldSibling}`,
   severity: reviewed ? "info" : "warn",
  };
 });
}

function movedItemFromFeedback(row = {}, root = DEFAULT_ROOT, ledgerOrder = -1) {
  const key = movedItemKey(row);
  if (!key || String(row.kind || "") === "action") return null;
  const action = String(row.action_type || "");
  const summary = String(row.oracle_result || row.oracle || row.memory_write || "");
  const artifactText = [
    row.artifact,
    row.oracle_result,
    row.oracle,
    row.memory_write,
    row.input,
    row.expected_artifact,
    row.target,
  ].filter(Boolean).join(" ");
  return {
    type: key.startsWith("appleworm-issue:") || action === "meta-evolve" ? "control-plane-outcome" : "lead-outcome",
    key,
    unix: rowUnix(row),
    outcome: String(row.outcome || ""),
    failure_class: String(row.failure_class || ""),
    failure_subtype: String(row.failure_subtype || ""),
    next_action: String(row.next_action || ""),
    artifact: movedItemArtifact(row.artifact) || evidencePaths(artifactText)[0] || gitCommitArtifacts(root, artifactText)[0] || "",
    summary: clip(summary, 220),
    input: String(row.input || ""),
    target: String(row.target || ""),
    oracle_result: String(row.oracle_result || ""),
    memory_write: String(row.memory_write || ""),
    ledger_order: ledgerOrder,
    severity: "info",
  };
}

function movedItemFromFeedbackAction(row = {}, ledgerOrder = -1) {
  const key = movedItemKey(row);
  if (!key || String(row.kind || "") !== "action") return null;
  return {
    type: "feedback-action",
    key,
    unix: rowUnix(row),
    action_type: String(row.action_type || ""),
    artifact: "",
    summary: clip(String(row.oracle || row.expected_artifact || row.input || row.target || ""), 220),
    ledger_order: ledgerOrder,
    severity: "info",
  };
}

function movedItemFromOutcome(row = {}, root = DEFAULT_ROOT) {
  const key = movedItemKey(row);
  if (!key) return null;
  const summary = String(row.note || row.location || row.strategy || "");
  const outcome = String(row.outcome || "");
  return {
    type: "outcome-ledger",
    key,
    unix: rowUnix(row),
    outcome,
    failure_class: String(row.failure_class || ""),
    next_action: String(row.next_action || ""),
    artifact: movedItemArtifact(row.evidence) || movedItemArtifact(row.artifact) || evidencePaths(summary)[0] || movedItemWorkspaceManifestArtifact(root, key, outcome) || "",
    summary: clip(summary, 220),
    severity: "info",
  };
}

function typedPackageLintBlocker(item = {}, outcome = "", next = "", artifact = "", summary = "") {
  const key = String(item.key || "");
  if (!/^yield:submissions[/:]/i.test(key)) return false;
  if (artifact && !/^none$/i.test(artifact)) return false;
  if (!/^(?:rejected|hold|invalid)$/.test(outcome) && next !== "suppress") return false;
  if (!/^package-lint exit 1:/i.test(summary)) return false;
  return /\b(?:edit placeholder|do not package|chain-only|reject-before-triage|target flag|package-lint)\b/i.test(summary);
}

function movedItemFromQueueRow(row = {}, index = 0) {
  const key = movedItemKey(row);
  if (!key) return null;
 const required = String(row.required_artifact || "");
 const rejectIf = String(row.reject_if || "");
 return {
  type: "active-queue-row",
  key,
  unix: 0,
  outcome: String(row.kind || ""),
  artifact: "",
  summary: clip(`rank=${index + 1} kind=${row.kind || ""} required_artifact=${required || "missing"} reject_if=${rejectIf || "missing"}`, 220),
  severity: required && rejectIf ? "info" : "warn",
 };
}

function movedItemArtifactSnippet(root, artifact = "", limit = 12000) {
  const raw = String(artifact || "").trim();
  if (!raw || /^none$/i.test(raw) || /^git:/i.test(raw) || raw.includes("\0")) return "";
  const full = path.isAbsolute(raw) ? raw : path.join(root || DEFAULT_ROOT, raw);
  const resolved = path.resolve(full);
  const rootResolved = path.resolve(root || DEFAULT_ROOT);
  if (resolved !== rootResolved && !resolved.startsWith(rootResolved + path.sep)) return "";
  try {
    const st = fs.statSync(resolved);
    if (!st.isFile() || st.size <= 0) return "";
    const fd = fs.openSync(resolved, "r");
    try {
      const buf = Buffer.alloc(Math.min(limit, st.size));
      const n = fs.readSync(fd, buf, 0, buf.length, 0);
      return buf.subarray(0, n).toString("utf8");
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return "";
  }
}

function movedItemLeadManifestClosure(root, key = "") {
  const safeKey = leadWorkspaceSafeName(key);
  for (const candidate of movedItemWorkspaceManifestKeys(key)) {
    const full = path.join(root || DEFAULT_ROOT, "work", "leads", candidate, "manifest.json");
    try {
      const manifest = JSON.parse(fs.readFileSync(full, "utf8"));
      const manifestLead = String(manifest.lead_key || "").trim();
      if (manifestLead && manifestLead !== key && manifestLead !== safeKey && manifestLead !== candidate) continue;
      if (String(manifest.status || "").toLowerCase() !== "closed") continue;
      return String(manifest.close_reason || "");
    } catch {
      // Missing or malformed manifests cannot satisfy a terminal contract.
    }
  }
  return "";
}

function movedItemRequiresHardWallContract(item = {}) {
  const key = String(item.key || "").toLowerCase();
  const failure = String(item.failure_class || "").toLowerCase();
  const outcome = String(item.outcome || "").toLowerCase();
  const next = String(item.next_action || "").toLowerCase();
  const terminal = (/^(?:wall|suppressed|dead)$/.test(outcome) && next !== "retry-later") || next === "suppress";
  if (!terminal || failure === "transient-infra") return false;
  if (key.startsWith("yield:high-reward-retackle:") || key.startsWith("high-reward-retackle:")) return true;
  return /(?:^|[-_:])(?:target[-_]?flag|pac|pc)(?:[-_:]|$)/.test(key);
}

function hardWallContractComplete(text = "") {
  const t = String(text || "").toLowerCase().replace(
    /\bhard_wall:\s*(?!primitive\s*=)/,
    "hard_wall:primitive=",
  );
  if (!/(?:hard[_ -]?wall|flag_not_captured=hard_wall|pac_hard_wall|pc_hard_wall)/.test(t)) return false;
  return /\bprimitive\s*[:=]/.test(t) &&
    /\b(?:target|flag)\s*[:=]/.test(t) &&
    /\bfailed(?:[_ -]?(?:step|conversion(?:[_ -]?step)?))?\s*[:=]/.test(t) &&
    /\balternate(?:[_ -]?shaping)?\s*[:=]/.test(t) &&
    /\broot[_ -]?cause\s*[:=]/.test(t);
}

function movedItemHardWallContractText(root, item = {}) {
  return [
    item.summary,
    item.oracle_result,
    item.memory_write,
    movedItemArtifactSnippet(root, item.artifact),
    movedItemLeadManifestClosure(root, item.key),
  ].filter(Boolean).join("\n");
}

function movedItemFromHardwareGate(row = {}) {
  const key = movedItemKey(row);
  if (!key) return null;
  return {
  type: "hardware-gated",
  key,
  unix: Number(row.last_attempt_unix || row.last_progress_unix || 0),
  artifact: String(row.evidence || ""),
  summary: clip(`hardware=${row.hardware_label || "unknown"} synthesis=${row.hardware_synthesis || "missing"} next=${row.next || ""}`, 220),
    severity: row.hardware_synthesis ? "info" : "warn",
  };
}

function canonicalMovedIdentity(raw = "") {
  let s = String(raw || "").trim().replace(/^\.\//, "").toLowerCase();
  const leadDir = s.match(/(?:^|\/)work\/leads\/([^/]+)/);
  if (leadDir) s = leadDir[1];
  return s
    .replace(/^yield:/, "")
    .replace(/^yield[/:_-]/, "")
    .replace(/[\\/]+/g, ":")
    .replace(/[_\s]+/g, ":")
    .replace(/:+/g, ":")
    .replace(/^:+|:+$/g, "");
}

function movedArtifactSupportsItem(item = {}, row = {}) {
  if (movedArtifactExactLeadMatch(item, row)) return true;

  const itemGroup = String(item.group_key || movedItemGroupKey(item) || "");
  const rowGroup = String(row.group_key || movedItemGroupKey(row) || "");
  return itemGroup && itemGroup === rowGroup && itemGroup.startsWith("combined-vicinity:");
}

function movedArtifactExactLeadMatch(item = {}, row = {}) {
  const itemKey = canonicalMovedIdentity(item.key || "");
  const rowKey = canonicalMovedIdentity(row.key || "");
  if (itemKey && rowKey && itemKey === rowKey) return true;

  const artifactKey = canonicalMovedIdentity(row.artifact || "");
  if (itemKey && artifactKey && itemKey === artifactKey) return true;
  return false;
}

function openEscalationKeySet(escalations = []) {
  const keys = new Set();
  for (const row of Array.isArray(escalations) ? escalations : []) {
    const status = String(row?.status || "").toLowerCase();
    if (status && status !== "open") continue;
    const key = canonicalMovedIdentity(row?.lead_key || row?.lead || row?.target || "");
    if (key) keys.add(key);
  }
  return keys;
}

function movedItemSymptoms(items = [], groups = [], supportItems = items, opts = {}) {
  const symptoms = [];
  const openEscalations = openEscalationKeySet(opts.escalations);
  const symptomKeys = new Set();
  const add = (item, code, detail, severity = "warn") => {
    const groupKey = item.group_key || movedItemGroupKey(item);
    const cleanDetail = clip(detail, 240);
    const dedupeKey = `${code}\0${groupKey}\0${item.key || ""}\0${cleanDetail}`;
    if (symptomKeys.has(dedupeKey)) return;
    symptomKeys.add(dedupeKey);
    symptoms.push({
      code,
      severity,
      group_key: groupKey,
      item_type: item.type,
      key: item.key,
      artifact: item.artifact || "",
      detail: cleanDetail,
    });
  };
	const durableArtifacts = new Map();
  for (const item of Array.isArray(supportItems) ? supportItems : items) {
    const artifact = String(item.artifact || "").trim();
    if (!artifact || /^none$/i.test(artifact)) continue;
    const groupKey = item.group_key || movedItemGroupKey(item);
    const rows = durableArtifacts.get(groupKey) || [];
    rows.push({ unix: Number(item.unix || 0), artifact, key: item.key || "", group_key: groupKey, type: item.type || "" });
		durableArtifacts.set(groupKey, rows);
	}
	const invalidCommandForItem = (item) => {
		const outcome = String(item.outcome || "").toLowerCase();
		const failure = String(item.failure_class || "").toLowerCase();
		const subtype = String(item.failure_subtype || item.failureSubtype || "").trim().toLowerCase();
		const summary = String(item.summary || "");
		if (/(?:doctor feedback watchdog|pairing-debt grace|without matching observation)/i.test(summary)) return false;
		if (RESOURCE_ABSENCE_SUBTYPES.has(subtype)) return false;
		const unresolvedInvalidOutcome = outcome === "invalid" || outcome === "hold" || !outcome;
		return (failure === "invalid-command" && unresolvedInvalidOutcome) || (outcome === "invalid" && /\b(?:clang|swiftc|compile|build|sdk|api|expects?\s+\d+\s+arguments?|too\s+(?:few|many)\s+arguments?|undeclared|undefined\s+symbol|header|linker|command\s+not\s+found|no\s+such\s+file)\b/i.test(summary));
	};
	const concreteNonToolFailures = new Set([
		"format-gate",
		"no-distinct-victim",
		"reachability-wall",
		"self-boundary",
		"sip-artifact",
		"target-flag-provenance",
		"public-api-differential",
		"submitted-duplicate",
		"not-apple",
		"none",
		"",
	]);
	const invalidCommandRecovered = (item, groupKey) => {
		const itemUnix = Number(item.unix || 0);
		const compactGroupKey = compactMovedIdentity(groupKey);
		return supportItems.some((candidate) => {
			const candidateGroup = candidate.group_key || movedItemGroupKey(candidate);
			const repairedParent = invalidCommandRepairParentKey(candidate);
      if (candidateGroup !== groupKey && (!repairedParent || (repairedParent !== groupKey && repairedParent !== compactGroupKey))) return false;
			const candidateUnix = Number(candidate.unix || 0);
			if (candidateUnix < itemUnix) return false;
			if (candidate.type === "feedback-action") {
				if (candidateUnix - itemUnix > MOVED_ITEM_PENDING_REPAIR_ACTION_SEC) return false;
				if (candidateUnix > itemUnix) return true;
				return candidateUnix === itemUnix &&
					Number(candidate.ledger_order ?? -1) > Number(item.ledger_order ?? -1);
			}
			if (candidateUnix === itemUnix && candidate.type !== "outcome-ledger") return false;
			if (invalidCommandForItem(candidate)) return false;
			const outcome = String(candidate.outcome || "").toLowerCase();
			const failure = String(candidate.failure_class || "").toLowerCase();
			const artifact = String(candidate.artifact || "").trim();
			if (artifact && !/^none$/i.test(artifact)) return true;
			if (concreteNonToolFailures.has(failure) && ["parsed", "rejected", "hold", "wall", "completed_no_crash"].includes(outcome)) return true;
			return ["runnable", "completed_no_crash", "crashed", "crashed_unverified"].includes(outcome) && (!failure || failure === "none");
		});
	};
	const transientInfraRecovered = (item, groupKey) => {
		const itemUnix = Number(item.unix || 0);
		return items.some((candidate) => {
			if ((candidate.group_key || movedItemGroupKey(candidate)) !== groupKey) return false;
			const candidateUnix = Number(candidate.unix || 0);
			if (candidateUnix < itemUnix) return false;
			if (candidateUnix === itemUnix && candidate.type !== "outcome-ledger") return false;
			const outcome = String(candidate.outcome || "").toLowerCase();
			const failure = String(candidate.failure_class || "").toLowerCase();
			const next = String(candidate.next_action || "").toLowerCase();
			const artifact = String(candidate.artifact || "").trim();
			const hasArtifact = artifact && !/^none$/i.test(artifact);
			if (failure === "transient-infra") return next === "retry-later" && hasArtifact;
			if (hasArtifact && ["parsed", "rejected", "hold", "wall", "completed_no_crash"].includes(outcome)) return true;
			return false;
		});
	};
	for (const item of items) {
		const outcome = String(item.outcome || "").toLowerCase();
		const failure = String(item.failure_class || "").toLowerCase();
    const next = String(item.next_action || "").toLowerCase();
    const artifact = String(item.artifact || "").trim();
    const summary = String(item.summary || "");
    const invalidCommand = invalidCommandForItem(item);
    const groupKey = item.group_key || movedItemGroupKey(item);
    const pairedArtifact = (durableArtifacts.get(groupKey) || []).some((row) => {
      const itemUnix = Number(item.unix || 0);
      const exact = movedArtifactExactLeadMatch({ ...item, group_key: groupKey }, row);
      const maxAge = exact ? MOVED_ITEM_EXACT_ARTIFACT_SEC : MOVED_ITEM_NEAR_ARTIFACT_SEC;
      if (itemUnix && row.unix && Math.abs(row.unix - itemUnix) > maxAge) return false;
      return exact || movedArtifactSupportsItem({ ...item, group_key: groupKey }, row);
    });
    const exactPairedOutcomeArtifact = (durableArtifacts.get(groupKey) || []).some((row) => {
      const itemUnix = Number(item.unix || 0);
      if (itemUnix && row.unix && Math.abs(row.unix - itemUnix) > MOVED_ITEM_EXACT_ARTIFACT_SEC) return false;
      return row.type === "outcome-ledger" && movedArtifactExactLeadMatch({ ...item, group_key: groupKey }, row);
    });
    const exactPairedOutcomeNote = item.type !== "outcome-ledger" && items.some((candidate) => {
      if (candidate.type !== "outcome-ledger") return false;
      if ((candidate.group_key || movedItemGroupKey(candidate)) !== groupKey) return false;
      const itemUnix = Number(item.unix || 0);
      const candidateUnix = Number(candidate.unix || 0);
      if (itemUnix && candidateUnix && candidateUnix < itemUnix) return false;
      if (itemUnix && candidateUnix && candidateUnix - itemUnix > MOVED_ITEM_EXACT_ARTIFACT_SEC) return false;
      const itemKey = canonicalMovedIdentity(item.key || "");
      const candidateKey = canonicalMovedIdentity(candidate.key || "");
      if (!itemKey || !candidateKey || itemKey !== candidateKey) return false;
      if (!String(candidate.summary || "").trim()) return false;
      return ["parsed", "rejected", "hold", "wall", "completed_no_crash", "runnable"].includes(String(candidate.outcome || "").toLowerCase());
    });
    const exactPairedRetryableHold = item.type === "outcome-ledger" && supportItems.some((candidate) => {
      if (!candidate.type?.endsWith("-outcome") || candidate.type === "outcome-ledger") return false;
      if (!movedArtifactExactLeadMatch({ ...item, group_key: groupKey }, candidate)) return false;
      const itemUnix = Number(item.unix || 0);
      const candidateUnix = Number(candidate.unix || 0);
      if (itemUnix && candidateUnix && Math.abs(candidateUnix - itemUnix) > MOVED_ITEM_EXACT_ARTIFACT_SEC) return false;
      const candidateFailure = String(candidate.failure_class || "").toLowerCase();
      const candidateOutcome = String(candidate.outcome || "").toLowerCase();
      // Key on the STRUCTURED retry signal (typed failure_class + next_action), not on the
      // paired observation's own outcome enum: the feedback row records how far the probe got
      // (parsed/runnable/hold) while the durable ledger row records that the lead is parked.
      if (!candidateOutcome || MOVED_ITEM_TERMINAL_NEGATIVE_OUTCOME_RE.test(candidateOutcome)) return false;
      return String(candidate.next_action || "").toLowerCase() === "retry-later" &&
        MOVED_ITEM_RETRYABLE_FAILURE_CLASSES.has(candidateFailure);
    });
    const terminalish = /^(?:wall|rejected|quarantined|illegal|invalid|suppressed|dead|hold)$/.test(outcome) || next === "suppress";
    const transientInfraTerminal = failure === "transient-infra" && /^(?:wall|rejected|invalid|illegal|quarantined)$/.test(outcome);
    const retryableStaleEvidenceHold = outcome === "hold" && failure === "stale-evidence" && next === "retry-later";
    const retryableTransientInfraHold = outcome === "hold" && failure === "transient-infra" && next === "retry-later";
    const retryableTransientWithArtifact = transientInfraTerminal && next === "retry-later" && ((artifact && !/^none$/i.test(artifact)) || exactPairedOutcomeArtifact);
    const suppressedTransientWithArtifact = transientInfraTerminal && next === "suppress" && pairedArtifact;
    const pairingWatchdogVerdict = /(?:doctor feedback watchdog|pairing-debt grace|without matching observation)/i.test(summary);
    const correctiveRetryLaterMemory = transientInfraTerminal && next === "retry-later" && /\bappleworm-mem\s+observe\b/i.test(item.memory_write || "") && /(?:^|\s)-outcome\s+(?:parsed|hold|invalid|infra_error)\b/i.test(item.memory_write || "");
    const managedHostQuickLookBlocker = transientInfraTerminal && artifact && !/^none$/i.test(artifact) && /(?:quicklook-managed-host-victim-launch-blocked|APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED)/i.test(summary);
    const packageLintBlocker = typedPackageLintBlocker(item, outcome, next, artifact, summary);
    const openEscalation = openEscalations.has(canonicalMovedIdentity(item.key || ""));
    const leaseRevokeOnly = transientInfraTerminal && next === "revoke" && openEscalation && artifact && !/^none$/i.test(artifact);
    const openModifyResteer = transientInfraTerminal && next === "modify" && openEscalation;
    if (item.severity === "warn" && item.type === "package-quarantine") add(item, "quarantine-reason-missing", `quarantine ${item.key} moved without QUARANTINE_REASON.txt`);
    if (item.severity === "warn" && item.type === "workspace-transfer") add(item, "transfer-provenance-missing", `workspace transfer ${item.key} lacks README/ledger provenance`);
    if (item.severity === "warn" && item.type === "active-queue-row") add(item, "queue-contract-weak", `queue row ${item.key} missing required_artifact or reject_if`);
    if (item.severity === "warn" && item.type === "hardware-gated") add(item, "hardware-synthesis-missing", `hardware-gated item ${item.key} lacks synthesis plan`);
		if (invalidCommand && !invalidCommandRecovered(item, groupKey)) add(item, "invalid-command-repair-needed", `${item.key} failed before target due invalid command/build/API mismatch; repair shared harness or tool contract`);
    const hardWallContractNeeded = movedItemRequiresHardWallContract(item);
    if (terminalish && !invalidCommand && !transientInfraTerminal && !retryableStaleEvidenceHold && !retryableTransientInfraHold && !exactPairedRetryableHold && !packageLintBlocker && (!artifact || /^none$/i.test(artifact)) && !pairedArtifact && !exactPairedOutcomeNote) add(item, "terminal-move-without-artifact", `${item.type} ${item.key} outcome=${outcome || "unknown"} lacks durable artifact`);
    if (hardWallContractNeeded && artifact && !/^none$/i.test(artifact) && !hardWallContractComplete(movedItemHardWallContractText(opts.root, item))) add(item, "terminal-hardwall-contract-weak", `${item.key} terminal ${outcome || "unknown"} artifact lacks complete hard_wall primitive/target/failed/alternate/root_cause fields`);
    if (transientInfraTerminal && !pairingWatchdogVerdict && !retryableTransientWithArtifact && !suppressedTransientWithArtifact && !correctiveRetryLaterMemory && !managedHostQuickLookBlocker && !leaseRevokeOnly && !openModifyResteer && !transientInfraRecovered(item, groupKey)) add(item, "infra-verdict-needs-review", `${item.key} moved as ${outcome} on transient-infra; ensure retry/resteer not negative verdict`);
    if (next === "suppress" && !packageLintBlocker && (!artifact || /^none$/i.test(artifact)) && !pairedArtifact) add(item, "suppress-without-artifact", `${item.key} suppress action lacks duplicate/closed-cell artifact`);
  }
  for (const group of groups) {
    const groupSymptomRows = symptoms.filter((s) => s.group_key === group.group_key);
    const groupSymptoms = groupSymptomRows.length;
    const onlyInvalidCommandRepair = groupSymptomRows.length > 0 && groupSymptomRows.every((s) => s.code === "invalid-command-repair-needed");
    if (group.count >= 2 && groupSymptoms > 0 && !onlyInvalidCommandRepair) {
      add(group.latest || group, "overlap-group-needs-single-steer", `${group.group_key} has ${group.count} recent moved items and ${groupSymptoms} symptom(s); steer as one shared blocker/action`);
    }
	}
 return symptoms.slice(0, 16);
}

function compactMovedItem(item = {}) {
	return {
		type: item.type || "",
		key: item.key || "",
		unix: item.unix || 0,
		outcome: item.outcome || "",
		failure_class: item.failure_class || "",
		failure_subtype: item.failure_subtype || "",
		next_action: item.next_action || "",
		artifact: clip(item.artifact || "", 420),
		summary: clip(item.summary || item.detail || "", 420),
		detail: clip(item.detail || "", 320),
		input: clip(item.input || "", 260),
		target: clip(item.target || "", 220),
		oracle_result: clip(item.oracle_result || "", 420),
		memory_write: clip(item.memory_write || "", 360),
		ledger_order: item.ledger_order ?? "",
		severity: item.severity || "",
		group_key: item.group_key || "",
	};
}

function compactMovedGroup(group = {}) {
	return {
		group_key: group.group_key || "",
		count: group.count || 0,
		warn_count: group.warn_count || 0,
		item_types: group.item_types || {},
		latest: compactMovedItem(group.latest || {}),
	};
}

function compactMovedSymptom(symptom = {}) {
	return {
		code: symptom.code || "",
		group_key: symptom.group_key || "",
		key: symptom.key || "",
		detail: clip(symptom.detail || "", 520),
	};
}

export function recentMovedItems(root, opts = {}) {
	const limit = positiveNumber(opts.limit, RECENT_MOVED_ITEM_LIMIT);
	const rawFeedbackRows = jsonl(root, "data/learning/feedback.jsonl", 1500);
	const feedbackRows = rawFeedbackRows.map((r, index) => movedItemFromFeedback(r, root, index)).filter(Boolean);
	const feedbackActionRows = rawFeedbackRows.map((r, index) => movedItemFromFeedbackAction(r, index)).filter(Boolean);
	const outcomeRows = jsonl(root, "data/learning/outcomes.jsonl", 1500).map((r) => movedItemFromOutcome(r, root)).filter(Boolean);
 const transferRows = recentWorkspaceTransfers(root);
 const quarantineRows = recentQuarantineMoves(root);
 const hardwareRows = (Array.isArray(opts.escalations) ? opts.escalations : []).filter((r) => r.hardware_gated).map(movedItemFromHardwareGate).filter(Boolean);
 const queueRows = (Array.isArray(opts.queue) ? opts.queue : []).slice(0, Math.max(limit, 10)).map(movedItemFromQueueRow).filter(Boolean);
 const candidates = [...feedbackRows, ...outcomeRows, ...quarantineRows, ...transferRows, ...hardwareRows, ...queueRows].filter((r) => r.key || r.artifact);
 candidates.sort((a, b) => Number(b.unix || 0) - Number(a.unix || 0));
 const reviewed = candidates.slice(0, limit).map((r) => ({ ...r, group_key: movedItemGroupKey(r, root) }));
 const byGroup = new Map();
 for (const item of reviewed) {
  const key = item.group_key;
  const cur = byGroup.get(key) || { group_key: key, count: 0, warn_count: 0, item_types: {}, latest: item };
  cur.count++;
  cur.warn_count += item.severity === "warn" ? 1 : 0;
  cur.item_types[item.type] = (cur.item_types[item.type] || 0) + 1;
  if (Number(item.unix || 0) > Number(cur.latest?.unix || 0)) cur.latest = item;
  byGroup.set(key, cur);
 }
 const groups = [...byGroup.values()].sort((a, b) => b.count - a.count || b.warn_count - a.warn_count).slice(0, limit);
	const supportItems = [...candidates, ...feedbackActionRows].map((r) => ({ ...r, group_key: movedItemGroupKey(r, root) }));
  const symptoms = movedItemSymptoms(reviewed, groups, supportItems, { escalations: opts.escalations, root });
 return {
  limit,
  candidates: candidates.length,
  reviewed: reviewed.map(compactMovedItem),
  groups: groups.map(compactMovedGroup),
  symptoms: symptoms.map(compactMovedSymptom),
  by_type: countBy(reviewed, (r) => r.type, 20),
 };
}

function companionRecurringFeedbackLead(signature = "") {
  const match = String(signature || "").match(/^hardware-blocker:companion-device-unavailable:lead=([^:\s]+)/i);
  return match ? match[1] : "";
}

const RECURRING_FEEDBACK_RESOURCE_ABSENCE_SUBTYPES = RESOURCE_ABSENCE_SUBTYPES;

function recurringFeedbackSignatureField(signature = "", field = "") {
  const name = String(field || "").replace(/[^a-z0-9_-]/gi, "");
  if (!name) return "";
  const re = new RegExp(`(?:^|:)${name}=([\\s\\S]*?)(?=:(?:lead|failure|outcome|action|target|subtype|message|build)=|$)`, "i");
  const match = String(signature || "").match(re);
  return match ? String(match[1] || "").trim() : "";
}

function recurringFeedbackResourceAbsence(signature = "") {
  const subtype = recurringFeedbackSignatureField(signature, "subtype").toLowerCase();
  if (!RECURRING_FEEDBACK_RESOURCE_ABSENCE_SUBTYPES.has(subtype)) return null;
  return {
    subtype,
    lead: recurringFeedbackSignatureField(signature, "lead") || "unknown-lead",
  };
}

function recurringFeedbackOpportunityId(parts = []) {
  const idPart = (v, max = 64) => String(v || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._:+/-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, max);
  return parts.map((p) => idPart(p)).filter(Boolean).join(":").slice(0, 220);
}

function recurringFeedbackResourceAbsenceCooldownId(info = {}) {
  return recurringFeedbackOpportunityId(["recurring-feedback-error", "resource-absence", info.subtype, info.lead]);
}

function recurringFeedbackDurableResourceBlocker(latest = "") {
  const text = String(latest || "");
  if (!/\b(?:EXTERNAL-BLOCKER|HARDWARE-BLOCKER|SETUP-BLOCKER|remains externally blocked)\b/i.test(text)) return false;
  return /\b(?:no [A-Za-z0-9_.-]+|missing|required|requires|absent|blocked by|evidence|next(?: action)?=|next_action=|sha256|producer-materializ|physical[- ]only)\b/i.test(text);
}

const LEAD_WORKSPACE_DIR_COMPONENT_MAX = 180;

function leadWorkspaceDirComponent(key = "") {
  const safe = String(key || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "_") || "unknown";
  if (safe.length <= LEAD_WORKSPACE_DIR_COMPONENT_MAX) return safe;
  const suffix = `--${crypto.createHash("sha256").update(String(key || "").trim()).digest("hex").slice(0, 16)}`;
  const prefixMax = Math.max(8, LEAD_WORKSPACE_DIR_COMPONENT_MAX - suffix.length);
  const prefix = safe.slice(0, prefixMax).replace(/^[_-]+|[_-]+$/g, "") || "lead";
  return `${prefix}${suffix}`;
}

function recurringFeedbackLeadCandidates(topFeedbackError = {}) {
  const out = [];
  const add = (value) => {
    let lead = String(value || "").trim();
    if (!lead) return;
    while (lead.startsWith("yield:yield:")) lead = lead.slice("yield:".length);
    for (const candidate of [lead, lead.startsWith("yield:") ? lead.slice("yield:".length) : `yield:${lead}`]) {
      if (candidate && !out.includes(candidate)) out.push(candidate);
    }
  };
  for (const raw of Array.isArray(topFeedbackError.sample_leads) ? topFeedbackError.sample_leads : []) add(raw);
  add(recurringFeedbackSignatureField(topFeedbackError.signature, "lead"));
  return out;
}

function readLeadWorkspaceManifest(root = "", lead = "") {
  if (!root || !lead) return null;
  const manifestPath = path.join(root, "work", "leads", leadWorkspaceDirComponent(lead), "manifest.json");
  try {
    return { manifest: JSON.parse(fs.readFileSync(manifestPath, "utf8")), manifest_path: path.relative(root, manifestPath) };
  } catch {
    return null;
  }
}

function recurringFeedbackWorkspaceCooldown(root = "", topFeedbackError = {}) {
  for (const lead of recurringFeedbackLeadCandidates(topFeedbackError)) {
    const row = readLeadWorkspaceManifest(root, lead);
    const manifest = row?.manifest || {};
    const status = String(manifest.status || "").trim().toLowerCase();
    if (status !== "cooled-no-progress" && status !== "cooldown") continue;
    return {
      suppressed_reason: "recurring feedback lead workspace is cooled-no-progress",
      suppressed_cycles_since: 0,
      suppressed_latest: `lead ${lead} workspace ${status}: ${manifest.cool_reason || manifest.next_mutation || manifest.last_note || row.manifest_path || ""}`.slice(0, 220),
    };
  }
  return null;
}

function annotateRecurringFeedbackWorkspaceCooldowns(m = {}, root = "") {
  for (const row of (m.feedback?.recurring_errors?.signatures || [])) {
    const cooldown = recurringFeedbackWorkspaceCooldown(root, row);
    if (cooldown) row.workspace_cooldown = cooldown;
  }
}

function recurringFeedbackAlertSuppressed(m, topFeedbackError) {
  const routed = recurringFeedbackRoutedByYieldQueue(topFeedbackError, m?.yield_queue || []);
  if (routed) return true;
  const workspaceCooldown = topFeedbackError?.workspace_cooldown || recurringFeedbackWorkspaceCooldown(m?.runtime_root || m?.root || "", topFeedbackError);
  if (workspaceCooldown) {
    topFeedbackError.workspace_cooldown = workspaceCooldown;
    return true;
  }
  if (tartRefreshBlocksFeedback(m, topFeedbackError)) return true;
  const resourceAbsence = recurringFeedbackResourceAbsence(topFeedbackError?.signature);
  if (resourceAbsence) {
    const expectedId = recurringFeedbackResourceAbsenceCooldownId(resourceAbsence);
    const cooldowns = Array.isArray(m?.capability_opportunity_cooldowns) ? m.capability_opportunity_cooldowns : [];
    return cooldowns.some((row) => {
      if (row?.kind !== "recurring-feedback-error") return false;
      if (String(row.id || "") !== expectedId) return false;
      const cycles = Number(row.suppressed_cycles_since);
      if (Number.isFinite(cycles) && cycles > 6) return false;
      return recurringFeedbackDurableResourceBlocker(row.suppressed_latest || "");
    });
  }
  const lead = companionRecurringFeedbackLead(topFeedbackError?.signature);
  if (!lead) return false;
  const expectedId = `recurring-feedback-error:companion-device-unavailable:${lead}`;
  const cooldowns = Array.isArray(m?.capability_opportunity_cooldowns) ? m.capability_opportunity_cooldowns : [];
  return cooldowns.some((row) => {
    if (row?.kind !== "recurring-feedback-error") return false;
    if (String(row.id || "") !== expectedId) return false;
    if (!/shared-lane blocker service/i.test(String(row.suppressed_reason || ""))) return false;
    const cycles = Number(row.suppressed_cycles_since);
    if (Number.isFinite(cycles) && cycles > 6) return false;
    const latest = String(row.suppressed_latest || "");
    return /(?:NO-CHANGE|externally blocked)/i.test(latest) && /(?:CoreDevice|companion-device|faithful substitute|Simulator)/i.test(latest);
  });
}

function explorationRecoveryAlert(m = {}) {
  const row = (Array.isArray(m?.yield_queue) ? m.yield_queue : [])
    .find((item) => item?.kind === "exploration-recovery" && String(item?.lead_key || "") === "self-audit:coverage-flat");
  if (!row) return "";
  if (String(row.status || "") !== "interrupt" && Number(row.priority || 0) < 185) return "";
  const why = clip(String(row.why || row.required_artifact || "coverage cells flat"), 110);
  return `exploration coverage-flat: self-audit recovery queued priority=${Number(row.priority || 0)}; ${why}`;
}

function authoritativeHunterProvidersUnavailable(providerSummary = "") {
  const states = new Map(
    [...String(providerSummary).matchAll(/\b(venice|claude|codex|k3):([^/\s,|]+)/gi)]
      .map((match) => [match[1].toLowerCase(), match[2].toLowerCase()]),
  );
  const authoritative = ["claude", "codex", "k3"];
  if (!authoritative.every((provider) => states.has(provider))) return false;
  return authoritative.every((provider) => !["ok", "up", "usable", "ready"].includes(states.get(provider)));
}

// The drain hint must name a bucket that actually holds rows. Hardcoding
// "--state unanchored" handed the overseer a provable no-op on every pass whose
// only non-empty bucket was candidate-fixed (observed 2026-08-30: unanchored=0,
// candidate_fixed=159, dry run "would retire 0 request(s)"). Derive the states
// from the counts so the suggestion can never point at an empty bucket, and keep
// candidate-fixed behind an explicit confirm step because a commit touching the
// named path is corroboration, not proof the defect is gone.
export function sourceRequestDrainHint(unanchored = 0, candidateFixed = 0, unfixed = 0, ledgerSatisfied = 0) {
	const un = Number(unanchored) || 0;
	const cf = Number(candidateFixed) || 0;
	const uf = Number(unfixed) || 0;
	const ls = Number(ledgerSatisfied) || 0;
	// Keep this short: the same hint is copied into every overseer prompt while the backlog is open.
	const declare = "; close fixed unfixed rows with 'Closes-source-request: <file>.md'";
	const enumerate = uf > 0
		? "; list unfixed filenames: 'node runner/overseer-source-request-drain.mjs --list --state unfixed --match <anchor-or-file> --literal'"
		: "";
	if (un <= 0 && cf <= 0 && uf <= 0 && ls <= 0) return "";
	const tail = " (retirable buckets only; writes receipt)";
	const ledger = ls > 0
		? `; ${ls} ledger-satisfied (typed row answered via asked status or status_substatus/status_reason); retire: 'node runner/overseer-source-request-drain.mjs --state ledger-satisfied --apply'${tail}`
		: "";
	if (un <= 0 && cf <= 0) return `${ledger}${enumerate}${declare}`;
	if (un > 0) {
		const extra = cf > 0 ? " (add --state candidate-fixed --match <cluster> once confirmed)" : "";
		return `; drain ${un} unanchored: 'node runner/overseer-source-request-drain.mjs --state unanchored --apply'${extra}${tail}${ledger}${enumerate}${declare}`;
	}
	return `; candidate-fixed=${cf}; confirm with 'node runner/overseer-source-request-drain.mjs --state candidate-fixed --match <cluster>' then rerun --apply${tail}${ledger}${enumerate}${declare}`;
}

export function pipelineAlerts(m, opts = {}) {
  const out = [];
  const root = opts.root || m.root || "";
  const localDisabled = Boolean(m.local_disabled || m.runtime?.local_disabled);
  if (m.appleworm_mem && m.appleworm_mem.ok === false) {
    out.push(`appleworm-mem binary/source drift: ${clip(m.appleworm_mem.detail || "rebuild required", 180)}`);
  }
  // A CRIT/FAIL self-audit finding is the doctor verdict on whether the loop can still produce
  // evidence at all (victim launch environment, capture host, ledgers). It ranks above every
  // downstream stage alert, so it is emitted first and keyed off the structured level+key.
  const selfAudit = m.self_audit;
  if (selfAudit) {
    if (selfAudit.available === false) {
      out.push(`self-audit summary unavailable: ${clip(selfAudit.unavailable_reason || "summary unreadable", 200)}`);
    } else {
      const blocking = selfAudit.blocking || [];
      const warnings = selfAudit.warnings || [];
      for (const row of blocking.slice(0, 6)) {
        out.push(`self-audit ${row.level} [${row.key}]: ${clip(row.detail || "no detail", 220)}`);
      }
      if (blocking.length > 6) {
        out.push(`self-audit blocking overflow: ${blocking.length - 6} additional CRIT/FAIL finding(s) in data/self_audit_summary.json`);
      }
      for (const row of warnings.slice(0, 6)) {
        out.push(`self-audit WARN [${row.key}]: ${clip(row.detail || "no detail", 220)}`);
      }
      if (warnings.length > 6) {
        out.push(`self-audit warning overflow: ${warnings.length - 6} additional WARN finding(s) in data/self_audit_summary.json`);
      }
      if (selfAudit.stale) {
        out.push(`self-audit summary stale: ${Math.floor(Number(selfAudit.age_sec || 0) / 60)}m old, budget ${Math.floor(Number(selfAudit.stale_after_sec || 0) / 60)}m; health verdict is unproven`);
      }
    }
  }
  // A hunter cannot fix APPLEWORM source, so its only escape hatch is a maintenance request in the
  // overseer inbox. Surface that backlog next to the self-audit verdict: an unread request is a
  // hunt lead parked on "overseer retry-later" forever.
  const sourceRequests = m.overseer_source_requests;
  if (sourceRequests) {
    if (sourceRequests.available === false) {
      out.push(`overseer source-request inbox unreadable: ${clip(sourceRequests.unavailable_reason || "directory unreadable", 200)}`);
    } else if (Number(sourceRequests.open || 0) > 0) {
      const render = (rows, limit = OVERSEER_SOURCE_REQUEST_ALERT_SAMPLES) => {
        const list = (rows || [])
          .slice(0, limit)
          .map((r) => `${r.file} (${r.age_days}d)${r.title ? `: ${clip(r.title, OVERSEER_SOURCE_REQUEST_ALERT_TITLE_BYTES)}` : ""}`)
          .join(" | ");
        const omitted = Math.max(0, (rows || []).length - limit);
        return omitted ? `${list}${list ? " " : ""}(+${omitted} more)` : list;
      };
      const samples = render(sourceRequests.samples);
      // The tail is the part that rots. Naming the oldest unresolved requests (and how many have
      // passed the stale budget) makes the backlog drainable instead of a count that only grows.
      const oldest = render(sourceRequests.oldest_samples);
      const stale = Number(sourceRequests.stale_open || 0);
      const autos = Number(sourceRequests.auto_revert_notices || 0);
      // Rank the backlog by root cause. Six filenames per pass never drains a four-figure inbox;
      // naming the biggest derived subsystem groups tells the overseer which single fix closes the
      // most requests.
      // The key is the tracked repo path when the structured anchor route placed the group, so the
      // operator reads a file to open. `[class]` carries the defect description the title route used
      // to be the only source of, and is omitted when it would just repeat the key.
      const clusters = (sourceRequests.clusters || [])
        .map((c) => `${c.token}${c.class && c.class !== c.token ? `[${c.class}]` : ""}=${c.open}${c.stale ? `/${c.stale} stale` : ""}${c.oldest_age_days ? ` oldest ${c.oldest_age_days}d` : ""}`)
        .join(", ");
      // Everything the ranked list does NOT name, printed next to it. Without this the alert shows a
      // top-4 worklist and silently omits the remainder, so a clustering route that explains a
      // quarter of the backlog reads exactly like one that explains all of it.
      const unclusteredOpen = Number(sourceRequests.unclustered || 0);
      // Split the count by the git retirement oracle. Without it the operator is handed one number
      // that is ~90% requests whose named path was already fixed and committed, so the handful that
      // nobody has touched never gets worked. Each bucket names a DIFFERENT action.
      const anchored = sourceRequests.repo_anchored === true;
      const actionable = Number(sourceRequests.actionable_open || 0);
      const candidateFixed = Number(sourceRequests.candidate_fixed_open || 0);
      const unanchored = Number(sourceRequests.unanchored_open || 0);
      const ledgerSatisfied = Number(sourceRequests.ledger_satisfied_open || 0);
      // A derived anchor classifies a request from the tool it names, not a path it wrote. Say so,
      // so "candidate-fixed" is never read as "the request itself pointed at that committed file".
      const derived = Number(sourceRequests.derived_anchor_open || 0);
      const declaredClosed = Number(sourceRequests.declared_closed_open || 0);
      // Ranked BEFORE the root-cause clusters: those read as "re-implement this", and the cheapest
      // correct action on a landed-but-undeclared fix is to verify the pass condition and declare it.
      const testLanded = Number(sourceRequests.regression_test_landed_open || 0);
      const testLandedSamples = (sourceRequests.regression_test_landed_samples || [])
        .slice(0, OVERSEER_SOURCE_REQUEST_ALERT_SAMPLES)
        .map((r) => `${r.file} (${r.age_days}d, test moved: ${(r.tests || []).slice(0, 2).join(", ")})`)
        .join(" | ");
      const testLandedOmitted = Math.max(0, (sourceRequests.regression_test_landed_samples || []).length - OVERSEER_SOURCE_REQUEST_ALERT_SAMPLES);
      const testLandedClause = testLanded
        ? `; ${testLanded} unfixed request(s) had their OWN named regression test committed after filing; verify and close with 'Closes-source-request:'${testLandedSamples ? `: ${testLandedSamples}${testLandedOmitted ? ` (+${testLandedOmitted} more)` : ""}` : ""}; list: 'node runner/overseer-source-request-drain.mjs --list --state unfixed --regression-test-landed'`
        : "";
      const split = anchored
        ? `; ${actionable} unfixed (no commit since filing names this request's defect)${candidateFixed ? `, ${candidateFixed} candidate-fixed (a commit naming this defect touched the named path — confirm and retire)${declaredClosed ? ` of which ${declaredClosed} declared closed by a Closes-source-request commit trailer` : ""}` : ""}${ledgerSatisfied ? `, ${ledgerSatisfied} ledger-satisfied (the typed row the request names answers it — asked status, or a different one with a typed status_substatus/status_reason)` : ""}${unanchored ? `, ${unanchored} unanchored (names no tracked path; HUNTER_SOURCE_MAINTENANCE_CONTRACT requires the path)` : ""}${derived ? `, ${derived} anchored by named subsystem rather than an explicit path` : ""}`
        : "; git retirement oracle unavailable, every request treated as unfixed";
      out.push(clip(`overseer source-request inbox: ${sourceRequests.open} open hunter maintenance request(s), ${sourceRequests.open_recent} in the last ${sourceRequests.recent_days}d, ${sourceRequests.resolved} resolved${autos ? `, ${autos} auto revert receipt(s)` : ""}${split}; unfixed oldest ${sourceRequests.oldest_open_age_days}d${stale ? `, ${stale} past the ${sourceRequests.stale_days}d stale budget` : ""}${testLandedClause}${clusters ? `; top unfixed root causes: ${clusters}${unclusteredOpen ? `, +${unclusteredOpen} unclustered` : ""}` : ""}${samples ? `; newest unfixed: ${samples}` : ""}${oldest ? `; oldest unfixed: ${oldest}` : ""}; fix or close each by moving the file into ${sourceRequests.resolved_dir}/${sourceRequestDrainHint(unanchored, candidateFixed, actionable, ledgerSatisfied)}`, OVERSEER_SOURCE_REQUEST_ALERT_BYTES));
    }
  }
  const s = m.variants.statuses || {};
  const macos = m.variants.macos_coverage || {};
  const evidence = m.variants.evidence || {};
  const unclassified = m.variants.unclassified_taxonomy || {};
  const unmapped = m.variants.unmapped_actionability || {};
  const needs = m.variants.needs_diff_actionability || {};
  // m.yield_queue is a bounded, priority-sorted operator display. Capability,
  // hardware-synthesis, and package-review rows can displace lower-ranked
  // producer rows without making those producers unavailable. Absence alerts
  // must therefore consult the pre-injection producer coverage when present.
  // ...and m.queue_metrics itself is a BOUNDED observation: the snapshot reads the
  // composed queue with `yield-plan next -n PIPELINE_YIELD_QUEUE_N` (20). A lane that
  // ranks below that window reads as "never queued" even though the producer emitted
  // it, so a purely display-derived absence test is not an absence oracle. Observed
  // 2026-08-31 on 26A5421a: `-n 20` -> variant-map 0, `-n 40` -> variant-map 3, while
  // variants.queue_admission.stages["variant-map"] reported {ready:3, queued:3,
  // parked:0, leased:0}; the snapshot alerted "variant actionable unmapped not queued 3"
  // every pass against rows the producer had in fact queued at ranks 21-40.
  // The Apple-CVE producer publishes a STRUCTURED per-stage `queued` count over its own
  // full output (not the display window) precisely so absence can be decided on a typed
  // field. Take the max of the structured count and the observed window counts: any
  // positive production evidence clears the starvation alert, and a lane with zero on
  // BOTH (or with no structured record at all) still alerts.
  const structuredStageQueuedCount = (kind) => {
    const queued = Number(m.variants?.queue_admission?.stages?.[kind]?.queued);
    return Number.isFinite(queued) ? queued : 0;
  };
  const queuedKindCount = (kind) => Math.max(
    structuredStageQueuedCount(kind),
    Number(
      m.queue_metrics?.source_by_kind?.[kind]
      ?? m.queue_metrics?.by_kind?.[kind]
      ?? 0
    ),
  );
  // An absence claim about the queue requires having OBSERVED the queue. When the
  // yield-plan producer did not return a parsable row array, the snapshot holds
  // only locally injected rows, so "queue has no <kind>" is unprovable. Report the
  // producer failure once instead of emitting phantom coverage alerts. A genuinely
  // empty (but parsed) queue keeps source_available=true and still alerts.
  const queueSourceObserved = queueSourceIsObserved(m);
  const queueKindMissing = (kind) => queueSourceObserved && !queuedKindCount(kind);
  // A stage whose ready rows are ALL parked on a typed resource blocker (or
  // leased) is not a queue defect: the queue deliberately suppressed them and no
  // hunter action can clear the alert. Gate the "not queued" alerts on the
  // queue's own structured admissible count, and fail OPEN (alert) whenever the
  // producer is unavailable so a genuine backlog is never hidden.
  const stageAdmissible = (stage) => {
    const admission = m.variants?.queue_admission?.stages?.[stage];
    if (!admission || !Number.isFinite(Number(admission.admissible))) return true;
    return Number(admission.admissible) > 0;
  };
  const queueKindStarved = (kind) => queueKindMissing(kind) && stageAdmissible(kind);
  if (!queueSourceObserved) {
    out.push(`yield-plan queue source unavailable: ${clip(m.queue_metrics?.source_unavailable_reason || "producer returned no parsable row array", 200)}`);
    const submitReadyStatusCount = Number(m.submissions?.submit_ready_status_count || 0);
    if (submitReadyStatusCount > 0) {
      const sample = (Array.isArray(m.submissions?.submit_ready_packages) ? m.submissions.submit_ready_packages : [])
        .slice(0, 3)
        .map((row) => row.target || row.name)
        .filter(Boolean)
        .join(", ");
      out.push(`submit-ready package visibility degraded: ${submitReadyStatusCount} PACKAGE_STATUS submit-ready package(s) exist but package handoff queue is unavailable${sample ? `; sample=${sample}` : ""}`);
    }
  }
	const lastOutputUnix = Number(m.submissions?.last_output_status?.updated_unix || 0);
	if (lastOutputUnix > 0 && CRITICAL_OUTPUT_STALE_SEC > 0) {
		const outputAgeSec = now() - lastOutputUnix;
		const activeOutputStatuses = Number(m.submissions?.submit_ready_status_count || 0) +
			Number(m.submissions?.package_status_counts?.["triage-ready"] || 0) +
			Number(m.submissions?.package_status_counts?.["gated-review"] || 0);
		if (outputAgeSec >= CRITICAL_OUTPUT_STALE_SEC && activeOutputStatuses === 0) {
			const days = Math.floor(outputAgeSec / 86400);
			const last = m.submissions.last_output_status;
			out.push(`critical-output stale: no submit-ready/triage-ready/sent package transition for ${days}d; last=${last.status || "unknown"} ${last.target || last.name || "unknown"}; prioritize Gate-0 conversion over broad scouting`);
		}
	}
  const invalidKernelInputs = (macos.targets || [])
    .filter((t) => t.kernel_input_present && !t.kernel_arch_valid)
    .map((t) => `${t.version}(${t.build}) ${t.kernel_reason || "arch-invalid"}`);
  if (!localDisabled) {
    for (const [platform, coverage] of Object.entries({ ios: m.variants.ios_coverage || {}, ipados: m.variants.ipados_coverage || {} })) {
      const missing = (coverage.pairs || [])
        .flatMap((p) => (p.cached ? [] : p.missing_inputs || []))
        .filter((v, i, a) => a.indexOf(v) === i);
      if (missing.length) out.push(`${platform} variant missing inputs: ${missing.join(", ")}`);
      const missingKernel = (coverage.pairs || [])
        .flatMap((p) => (p.kernel_ready ? [] : p.missing_kernel_inputs || []))
        .filter((v, i, a) => a.indexOf(v) === i);
      if (missingKernel.length) out.push(`${platform} variant missing kernel inputs: ${missingKernel.join(", ")}`);
    }
  }
  if (Number(unclassified.total || 0) > 0) out.push(`variant unclassified taxonomy ${unclassified.total}: overseer LLM must update Apple CVE structured taxonomy or target mapping`);
  if (Number(unclassified.stale_substatus || 0) > 0) out.push(`variant stale taxonomy substatus ${unclassified.stale_substatus}: rows carry unclassified-taxonomy after taxonomy was resolved; run ./bin/appleworm-mem apple-cves audit -fix-substatus`);
  const missingDemandBuilds = Array.isArray(m.variants.variant_demand?.missing_builds) ? m.variants.variant_demand.missing_builds : [];
  const variantWorkerActive = Array.isArray(m.variants.running) && m.variants.running.length > 0;
  if (missingDemandBuilds.length > 0 && !variantWorkerActive) {
    const restoreDemand = missingDemandBuilds.filter((row) => String(row?.source_kind || "") !== "full-installer");
    const fullInstallerDemand = missingDemandBuilds.filter((row) => String(row?.source_kind || "") === "full-installer");
    const top = missingDemandBuilds
      .slice(0, 5)
      .map((row) => `${row.version || "?"}/${row.build || "?"} rows=${row.rows || 0} p=${row.max_priority || 0} source=${row.source_kind || "ipsw"}`)
      .join(", ");
    const action = restoreDemand.length
      ? "run bash scripts/variant-autostage.sh --force"
      : "run ./bin/appleworm-mem variant-full-installer-stage --platform macos; do not mark producer-absent";
    out.push(`variant demand missing ${missingDemandBuilds.length} staged build(s), restore_ipsw=${restoreDemand.length} full_installer=${fullInstallerDemand.length}: ${top}; ${action}`);
  }
	if (Number(unmapped.actionable || 0) > 0 && queueKindStarved(QUEUE_KIND.VARIANT_MAP)) out.push(`variant actionable unmapped not queued ${unmapped.actionable}`);
  if (Number(m.variants.miss_review_required || 0) > 0 && queueKindMissing("cve-miss-review")) out.push(`Apple CVE miss-review required ${m.variants.miss_review_required} but yield queue has no cve-miss-review`);
	if (Number(needs.queue_ready_mapped || 0) > 0 && queueKindStarved(QUEUE_KIND.VARIANT_DIFF)) out.push(`variant high-value mapped needs-diff not queued ${needs.queue_ready_mapped}`);
  if (Number(needs.missing_version_cache || 0) > 0) {
    const rows = (needs.missing_version_cache_samples || [])
      .map((r) => `${r.lead || r.cve || "?"}(${r.version || "?"}${r.status_substatus ? `/${r.status_substatus}` : ""})`)
      .join(", ");
    out.push(`variant high-value needs-diff missing version cache ${needs.missing_version_cache}${rows ? `: ${rows}` : ""}`);
  }
  if (Number(needs.missing_location || 0) > 0) out.push(`variant needs-diff missing target mappings ${needs.missing_location}`);
  if (Number(needs.blocked_evidence || 0) > 0) out.push(`variant needs-diff blocked by evidence ${needs.blocked_evidence}`);
  if (Number(m.variants.lifecycle_audit?.uncertified_diffs || 0) > 0) out.push(`variant audit uncertified diffed rows ${m.variants.lifecycle_audit.uncertified_diffs}: status=diffed no longer backed by its artifact (stale analyzer identity or missing kernel-level section); these read as COVERED while their bug class was never diffed — run ./bin/appleworm-mem apple-cves audit -fix-uncertified then re-diff the pairs`);
  if (Number(m.variants.lifecycle_audit?.blocked_needs_diff || 0) > 0) out.push(`variant audit blocked needs-diff ${m.variants.lifecycle_audit.blocked_needs_diff}`);
  if (Number(m.variants.lifecycle_audit?.empty_locations || 0) > 0) out.push(`variant audit empty target/evidence locations ${m.variants.lifecycle_audit.empty_locations}`);
  if (Number(s["needs-diff"] || 0) > 0 && m.variants.needs_diff_leads.length === 0) out.push("variant needs-diff count has no emitted leads");
  if (Number(s["diffed"] || 0) > 0 && m.variants.diffed_leads.length === 0) out.push("variant diffed count has no emitted triage leads");
	if (m.variants.diffed_leads.length > 0 && queueKindStarved(QUEUE_KIND.VARIANT_TRIAGE)) out.push(`variant diffed artifacts awaiting triage ${m.variants.diffed_leads.length} but yield queue has no variant-triage`);
  if ((m.variants.terminal_sibling_drift || []).length) out.push(`variant terminal sibling drift ${(m.variants.terminal_sibling_drift || []).length}`);
  if (Number(evidence.missing_count || 0) > 0) out.push(`variant evidence refs missing ${evidence.missing_count}`);
  if (Number(m.queue_consistency?.walled_open_count || 0) > 0) out.push(`queue consistency walled-open chain rows ${m.queue_consistency.walled_open_count}`);
  if (Number(m.queue_consistency?.missing_evidence_count || 0) > 0) out.push(`queue consistency missing chain evidence ${m.queue_consistency.missing_evidence_count}`);
  out.push(...queueStarvationAlerts(m, { root }));
  const explorationAlert = explorationRecoveryAlert(m);
  if (explorationAlert) out.push(explorationAlert);
  for (const symptom of (m.recent_moved_items?.symptoms || []).slice(0, 6)) {
    out.push(`recent moved-item review ${symptom.code}: ${symptom.group_key} ${symptom.detail}`);
  }
  if (!localDisabled) {
    for (const cap of (m.capability_gates?.blocked || [])) {
      const sample = (Array.isArray(cap.blocked) ? cap.blocked : []).slice(0, 2).map((r) => r.lead || r.kind).filter(Boolean).join(", ");
      const suffix = sample ? ` sample=${sample}` : "";
      if (!cap.configured) out.push(`capability gate ${cap.key}: ${cap.blocked_count} blocker(s); inventory config missing${suffix}`);
      else if (!cap.present) out.push(`capability gate ${cap.key}: ${cap.blocked_count} blocker(s); configured asset missing (${cap.configured})${suffix}`);
      else if (cap.smoke_admissible === false) out.push(`capability gate ${cap.key}: ${cap.blocked_count} blocker(s); ${cap.smoke_blocker || "configured base is not admissible for smoke"}${suffix}`);
      else if (cap.latest_state === "stalled") out.push(`capability gate ${cap.key}: ${cap.blocked_count} blocker(s); latest smoke stalled${suffix}`);
      else if (!cap.fresh) out.push(`capability gate ${cap.key}: ${cap.blocked_count} blocker(s); run fresh smoke before accepting blocker${suffix}`);
      else if (Number(cap.absent_instance_blocked_count || 0) > 0) {
        const demand = (Array.isArray(cap.absent_instance_builds) ? cap.absent_instance_builds : [])
          .slice(0, 5)
          .map((r) => `${r.build}=${r.blocked_count}`)
          .join(", ");
        out.push(`capability gate ${cap.key}: ${cap.absent_instance_blocked_count} blocker(s) need a lab base the inventory does not serve (${demand}); stage/register those builds before re-serving the leads${suffix}`);
      }
    }
  }
  if (Number(macos.target_count || 0) < 5) out.push(`macOS last-five target manifest incomplete ${macos.target_count || 0}/5`);
  const macosPairDefects = (macos.inadmissible_pairs || []).filter((p) => p.pair_defect);
  if (macosPairDefects.length > 0) {
    const detail = macosPairDefects
      .slice(0, 3)
      .map((p) => `${p.old_version || "?"}(${p.old_build || "?"})->${p.new_version || "?"}(${p.new_build || "?"}):${p.pair_reason}`)
      .join("; ");
    out.push(`macOS variant manifest pair order defect ${macosPairDefects.length}: ${detail}; sort data/intel/macos_variant_targets.json newest-build-first instead of staging the missing side`);
  }
  if (!localDisabled) {
    const actionableTargetCount = Number(macos.actionable_target_count ?? macos.target_count ?? 0);
    const actionableUsableInputs = Number(macos.actionable_usable_inputs ?? macos.usable_inputs ?? 0);
    const actionableKernelInputs = Number(macos.actionable_kernel_inputs ?? macos.kernel_inputs ?? 0);
    if (Number(macos.target_count || 0) >= 5 && actionableUsableInputs < actionableTargetCount) out.push(`macOS last-five inputs staged ${actionableUsableInputs}/${actionableTargetCount}`);
    if (Number(macos.expected_pairs || 0) > 0 && Number(macos.ready_pairs || 0) < Number(macos.expected_pairs || 0)) out.push(`macOS last-five ready pairs ${macos.ready_pairs || 0}/${macos.expected_pairs || 0}`);
    if (Number(macos.expected_pairs || 0) > 0 && Number(macos.cached_pairs || 0) < Number(macos.expected_pairs || 0)) out.push(`macOS last-five diff coverage ${macos.cached_pairs || 0}/${macos.expected_pairs || 0} cached`);
    if (Number(macos.target_count || 0) >= 5 && actionableKernelInputs < actionableTargetCount) out.push(`macOS kernelcache inputs staged ${actionableKernelInputs}/${actionableTargetCount}`);
    if (invalidKernelInputs.length > 0) out.push(`macOS kernelcache arch-invalid inputs ${invalidKernelInputs.join("; ")}`);
    if (Number(macos.expected_pairs || 0) > 0 && Number(macos.kernel_ready_pairs || 0) < Number(macos.expected_pairs || 0)) out.push(`macOS kernelcache ready pairs ${macos.kernel_ready_pairs || 0}/${macos.expected_pairs || 0}`);
    if (Number(macos.expected_pairs || 0) > 0 && Number(macos.kernel_diffed_pairs || 0) < Number(macos.expected_pairs || 0)) out.push(`macOS kernelcache diffed pairs ${macos.kernel_diffed_pairs || 0}/${macos.expected_pairs || 0}`);
    if (!m.variants.running.length) {
      if (!m.variants.last_refresh_unix) out.push("variant-refresh has no timestamped completion");
      else if (now() - m.variants.last_refresh_unix > 7 * 86400) out.push(`variant-refresh stale ${m.variants.last_refresh_age}`);
    }
  }
  const packageBlockerAlerts = packageBlockerRowsForAlert(m.submissions.package_blockers);
  if (packageBlockerAlerts.length > 0) out.push(`submission package blockers ${packageBlockerAlerts.length}`);
  const parkedHardwareSubmissions = m.submissions.hardware_gated || [];
  const parkedHardwareMissingSynthesis = parkedHardwareSubmissions.filter((row) => !String(row.hardware_synthesis || "").trim());
  const healthEscalations = healthEscalationsForAlerts(m.escalations, m.yield_queue);
  const stuckSoftware = healthEscalations.find((r) => !r.hardware_gated && !escalationPreTargetBlocked(r) && !escalationStaleCooldownParked(r) && r.since_progress >= 100);
  const hardwareGated = activeHardwareGatedEscalations(healthEscalations, m.capability_gates);
  if (stuckSoftware) out.push(`escalation stuck ${stuckSoftware.lead} attempts=${stuckSoftware.since_progress}`);
  if (parkedHardwareMissingSynthesis.length) out.push(`hardware-gated submissions parked ${parkedHardwareMissingSynthesis.length}; missing synthesis plan`);
  if (hardwareGated.length) {
    const cov = hardwareSynthesisQueueCoverage(hardwareGated, m.yield_queue);
    const coverageDetail = `exact ${cov.exact_covered || 0} + class ${cov.class_covered || 0}`;
    const classSample = (cov.class_covered_leads || []).slice(0, 3).join(", ");
    const uncoveredSample = (cov.uncovered || []).slice(0, 3).join(", ");
    if (Number(cov.class_covered || 0) > 0) {
      const sample = classSample ? ` sample=${classSample}` : "";
      out.push(`hardware-gated escalations ${hardwareGated.length}; class-only synthesis coverage ${cov.class_covered}/${hardwareGated.length}${sample}; add exact related_lead_keys`);
    } else if (cov.fully_covered) {
      // Covered hardware synthesis is reported in the queue snapshot; keep alerts for gaps.
    } else if (cov.covered > 0) {
      const missing = uncoveredSample ? ` missing=${uncoveredSample}` : "";
      out.push(`hardware-gated escalations ${hardwareGated.length}; synthesis queued ${cov.queued_classes} covering ${cov.covered}/${hardwareGated.length} (${coverageDetail})${missing}`);
    }
    else out.push(`hardware-gated escalations ${hardwareGated.length}; no synthesis queue coverage`);
  }
  if (m.feedback.unpaired_actions || m.feedback.unpaired_observations || m.feedback.missing_memory_write) {
    out.push(`feedback ledger debt actions=${m.feedback.unpaired_actions} obs=${m.feedback.unpaired_observations} missing_write=${m.feedback.missing_memory_write}`);
  }
  const reconciledActions = Number(m.feedback?.reconciled_actions || 0);
  const feedbackActions = Number(m.feedback?.actions || 0);
  if (feedbackActions >= FEEDBACK_RECONCILED_MIN_ACTIONS && reconciledActions / feedbackActions >= FEEDBACK_RECONCILED_WARN_RATE) {
    out.push(`abandoned hunt cycles ${reconciledActions}/${feedbackActions} actions auto-closed by the stale-action watchdog (${Math.round((reconciledActions / feedbackActions) * 100)}%); treat affected lead walls as suspect and fix the cycle timeout/stall path`);
  }
  const topFeedbackError = Array.isArray(m.feedback?.recurring_errors?.signatures) ? m.feedback.recurring_errors.signatures[0] : null;
  if (topFeedbackError && Number(topFeedbackError.count || 0) >= 5 && !recurringFeedbackAlertSuppressed(m, topFeedbackError)) {
    out.push(`recurring feedback error ${topFeedbackError.count}x/${topFeedbackError.lead_count || 0} leads: ${clip(topFeedbackError.signature, 90)}`);
  }
  const timeHealth = m.hunter_time_health || {};
  const hunter = m.hunter || {};
  const hunterDigestStale = Boolean(m.hunter?.digest_stale || timeHealth.digest_stale || m.hunter_throughput?.digest_stale);
  const providersUnavailable = authoritativeHunterProvidersUnavailable(hunter.providers);
  if (!localDisabled && !hunterDigestStale && Number(hunter.window_min) > 0 && !providersUnavailable && hunter.cycles_window === 0 && hunter.active === 0) out.push(`hunter idle: 0 cycles/${hunter.window_min}m and no active child`);
  if (!localDisabled && !hunterDigestStale && Number(hunter.cycles_window || 0) > 0 && Number(m.hunter_throughput?.focused_lead_starts_window || 0) === 0 && pipelineRunnableHuntRowsAvailable(m, { root })) {
    const rankedRows = rankedTopHuntQueueRows(m.yield_queue || []);
    const top = rankedRows.find((row) => pipelineRunnableHuntRow(row, root)) || (Array.isArray(m.yield_queue) ? m.yield_queue.find((row) => pipelineRunnableHuntRow(row, root)) : null) || {};
    const target = top.target || top.lead_key || top.lead || top.id || "top actionable queue row";
    out.push(`hunter unfocused: ${hunter.cycles_window} completed cycle(s) but 0 focused yield/escalation starts; force top actionable row ${top.kind || "hunt"} ${clip(target, 120)}`);
  }
  if (Number(timeHealth.killed_cycles_window || 0) >= 2 && Number(timeHealth.kill_rate_per_finished_cycle || 0) >= 0.25) {
    out.push(`hunter kill rate high ${timeHealth.killed_cycles_window}/${timeHealth.completed_cycles_window || 0} cycles; review timeout/stall policy before treating leads as walls`);
  }
  if (Number(timeHealth.early_kills_window || 0) > 0) {
    out.push(`hunter timing kills before minimum runtime ${timeHealth.early_kills_window}; treat affected lead walls as suspect`);
  }
  if (Number(timeHealth.stall_deferrals_window || 0) > 0) {
    out.push(`hunter stall kill deferrals ${timeHealth.stall_deferrals_window}; verify silent progress and threshold fit`);
  }
  if (Number(timeHealth.stall_kills_window || 0) >= 2) {
    out.push(`hunter stall kills ${timeHealth.stall_kills_window}; inspect no-progress commands and stall threshold`);
  }
  for (const warning of (Array.isArray(timeHealth.threshold_warnings) ? timeHealth.threshold_warnings : [])) {
    if (/under-/.test(warning)) out.push(`hunter timing threshold warning ${warning}`);
  }
  if (m.mlx.attempts_1h > 0 && m.mlx.useful_notes_1h === 0) out.push(`MLX attempts without useful notes ${m.mlx.attempts_1h}/1h`);
  if (m.mlx.errors_1h > m.mlx.useful_notes_1h) out.push(`MLX errors exceed useful notes ${m.mlx.errors_1h}/${m.mlx.useful_notes_1h}`);
  if (m.model_capability && m.model_capability.review_required > 0) out.push(`model capability review-required combos ${m.model_capability.review_required}`);
  if (m.model_benchmark && Number(m.model_benchmark.review_required || 0) > 0) out.push(`model benchmark review-required combos ${m.model_benchmark.review_required}`);
  if (m.model_benchmark && Number(m.model_benchmark.repeated_tool_call_rate || 0) >= 0.2 && Number(m.model_benchmark.rows || 0) >= 3) out.push(`model benchmark repeated tool-call rate ${(Number(m.model_benchmark.repeated_tool_call_rate || 0) * 100).toFixed(1)}%`);
  if (m.model_benchmark && Number(m.model_benchmark.rows || 0) > 0 && Number(m.model_benchmark.pass_at_3_avg || 0) < 0.34) out.push(`model benchmark low pass@3 ${m.model_benchmark.pass_at_3_avg}`);
  if (m.research_intel && m.research_intel.sources === 0) out.push("research-intel source inventory empty");
  // Scoped ineffective interventions remain visible in the capability backlog, but admission
  // already blocks their exact recurrence. Page only when repeatable global rows form a streak.
  if (m.history && Number(m.history.effect_recent?.repeatable_no_help_hurt || 0) >= 2 && Number(m.history.effect_recent?.helped || 0) === 0) out.push(`recent intervention history has repeatable NO-HELP/HURT ${m.history.effect_recent.repeatable_no_help_hurt}/${m.history.effect_recent.recent_checked || m.history.effect_recent.window || 0}`);
  if (m.history && Number(m.history.memory_source_fix_pending || 0) > 0) out.push(`memory source-fix proposals pending implementation ${m.history.memory_source_fix_pending}`);
  if (m.log_telemetry && Number(m.log_telemetry.counts?.errors || 0) > 10) out.push(`recent log error signatures ${m.log_telemetry.counts.errors}`);
  if (m.log_telemetry && Number(m.log_telemetry.counts?.stalls || 0) > 5) out.push(`recent log stall/timeout signatures ${m.log_telemetry.counts.stalls}`);
  const capabilityAlert = (Array.isArray(m.capability_opportunities) ? m.capability_opportunities : [])
    .map((row) => capabilityOpportunityAlert(row, m, { root }))
    .find(Boolean);
  if (capabilityAlert) out.push(capabilityAlert);
  if (m.conversion.window >= 50 && m.conversion.converted === 0 && m.conversion.novel === 0) out.push(`outcome conversion stalled: no recorded novel findings or stage/impact advances in ${m.conversion.window} outcomes; positive rewards ${Number(m.conversion.positive || 0)} are not boundary proof or package output; package lifecycle is tracked separately`);
  if (m.conversion.window >= 50 && m.conversion.positive_rate < 0.02) out.push(`low positive reward ${(m.conversion.positive_rate * 100).toFixed(1)}%/${m.conversion.window}`);
  return out;
}

function normalizeAlertFingerprintPart(text = "") {
  return String(text || "")
    .toLowerCase()
    .replace(/0x[0-9a-f]+/g, "0xh")
    .replace(/\b(?=[0-9a-f]*\d)[0-9a-f]{7,}\b/g, "h")
    .replace(/(^|[\s=:(\["'])\/\S+/g, "$1P")
    .replace(/#\d+/g, "#n")
    .replace(/\b\d+(?:\.\d+)?(?:x|ms|s|m|h|gb|%)?\b/g, "N")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 160);
}

function parseJsonStringToken(token = "") {
  const raw = String(token || "").trim();
  if (!raw) return "";
  if (!raw.startsWith("\"")) return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return raw.replace(/^"|"$/g, "");
  }
}

export function pipelineAlertFeedbackFingerprint(alert = "") {
  const text = String(alert || "").replace(/\s+/g, " ").trim();
  if (!text) return "";
  let m = text.match(/^capability gate ([^:]+):/i);
  if (m) return `capability-gate:${m[1].trim().toLowerCase()}`;
  m = text.match(/^capability opportunity ([A-Za-z0-9._/-]+)\b/i);
  if (m) return `capability-opportunity:${m[1].trim().toLowerCase()}`;
  m = text.match(/^recurring feedback error \d+x\/\d+\s+leads:\s*(.+)$/i);
  if (m) return `recurring-feedback-error:${normalizeAlertFingerprintPart(m[1])}`;
  m = text.match(/^queue starvation:\s*([A-Za-z0-9._/-]+)(?:\s+target=("(?:\\.|[^"\\])*"|[^\s;]+))?/i);
  if (m) {
    const kind = m[1].trim().toLowerCase();
    const target = parseJsonStringToken(m[2] || "").trim().toLowerCase();
    if (target) return `queue-starvation:${kind}:target:${target}`;
    const behind = text.match(/\bbehind\s+([^;]+)/i);
    if (behind) return `queue-starvation:${kind}:behind:${behind[1].trim().toLowerCase()}`;
    if (/\bat top of yield queue\b/i.test(text)) return `queue-starvation:${kind}:top`;
    if (/\bavailable\b/i.test(text)) return `queue-starvation:${kind}:available`;
    return `queue-starvation:${kind}`;
  }
  m = text.match(/^self-audit (?:WARN|CRIT|FAIL) \[([^\]]+)\]:/i);
  // Same fingerprint the overseer's structured self-audit issue loop uses, so one health condition
  // stays one feedback issue instead of forking into a duplicate pipeline row.
  if (m) return `self-audit:${m[1].trim()}`;
  if (/^self-audit summary (?:unavailable|stale)\b/i.test(text)) return "self-audit:summary-producer";
  m = text.match(/^recent moved-item review\s+([^:]+):/i);
  if (m) return `recent-moved-item:${normalizeAlertFingerprintPart(m[1])}`;
  if (/^recent log error signatures\b/i.test(text)) return "recent-log-error-signatures";
  if (/^exploration coverage-flat\b/i.test(text)) return "exploration:coverage-flat";
  if (/^queue stale-stage dominance\b/i.test(text)) return "queue:stale-stage-dominance";
  if (/^queue valuable work behind stale-stage\b/i.test(text)) return "queue:valuable-behind-stale";
  if (/^critical-output stale\b/i.test(text)) return "critical-output:stale";
  if (/^outcome conversion stalled\b/i.test(text)) return "conversion:stalled";
  if (/^variant actionable unmapped not queued\b/i.test(text)) return "variant:actionable-unmapped-not-queued";
  if (/^variant needs-diff backlog\b/i.test(text)) return "variant:needs-diff-backlog";
  if (/^missing variant evidence\b/i.test(text)) return "variant:missing-evidence";
  if (/^missing hunter digest\b/i.test(text)) return "hunter:missing-digest";
  if (/^hunter active cycle stale\b/i.test(text)) return "hunter:active-cycle-stale";
  if (/^hunter unfocused\b/i.test(text)) return "hunter:unfocused";
  if (/^appleworm-mem binary\/source drift\b/i.test(text)) return "appleworm-mem:binary-source-drift";
  return normalizeAlertFingerprintPart(text);
}

export function collectPipelineMetrics(opts = {}) {
  const root = opts.root || DEFAULT_ROOT;
  const memBin = opts.mem || DEFAULT_MEM;
  const applewormMem = applewormMemBinaryMetrics(root, memBin);
  const selfAudit = selfAuditHealth(root);
  const queueSource = yieldQueueSource(root, memBin);
  const rawQueue = queueSource.rows;
  const rawEscalationRows = dedupeEscalationsForHealth(escalations(root, memBin));
  const escalationRows = healthEscalationsForAlerts(rawEscalationRows, rawQueue);
  const partitionedQueue = partitionHardwareGatedSubmissionQueue(rawQueue, rawEscalationRows);
  const queue = partitionedQueue.queue;
	const queueMetrics = queueBuckets(queue);
	queueMetrics.source_by_kind = { ...queueMetrics.by_kind };
	// Structured provenance for every later queue_metrics rebuild: the injected
	// rows below must never make an unobserved queue look observed.
	const queueSourceMeta = {
		source_by_kind: queueMetrics.source_by_kind,
		source_available: queueSource.available,
		source_unavailable_reason: queueSource.available ? "" : queueSource.reason,
	};
	Object.assign(queueMetrics, queueSourceMeta);
	const queueConsistency = chainQueueConsistency(root);
  const queueService = recentQueueService(root, queue);
	const hunter = hunterDigest(root);
	const hunterThroughputMetrics = hunterThroughput(root, hunter);
	const hunterTimeMetrics = hunterTimeHealth(root, hunter);
  const currentMLXDetail = mlxStatusDetail(root);
  const capabilityGates = capabilityGateHealth(root, memBin, queue, rawEscalationRows);
  const labHealth = tartLabHealth(root, memBin);
  const feedbackIssuesClean = feedbackIssuesCurrentlyClean(root, { memBin });
	  const m = {
			generated_at: new Date().toISOString(),
			runtime_root: root,
			local_disabled: localLaunchDisabled(root),
			appleworm_mem: applewormMem,
		self_audit: selfAudit,
		overseer_source_requests: overseerSourceRequests(root),
		hunter,
		hunter_throughput: hunterThroughputMetrics,
		hunter_time_health: hunterTimeMetrics,
			resource_posture: runtimeResourcePosture(root, hunter, currentMLXDetail),
			yield_queue: queue,
			hunt_tactics: [],
			hunt_recommendations: [],
		queue_metrics: queueMetrics,
		queue_consistency: queueConsistency,
    capability_gates: capabilityGates,
    escalations: escalationRows,
    submissions: submissions(root, queue, partitionedQueue),
    variants: variants(root, memBin, currentMLXDetail),
    queue_service: queueService,
    variant_service: variantServiceFromQueueService(queueService),
    feedback: {
      ...feedback(root, memBin),
      issues_clean: feedbackIssuesClean,
      recurring_errors: recurringFeedbackErrors(root, { lab_health: labHealth, feedback_issues_clean: feedbackIssuesClean }),
    },
    mlx: mlx(root, currentMLXDetail),
    model_capability: collectModelCapabilityMetrics(root),
    model_benchmark: collectModelBenchmarkMetrics(root),
    history: broadHistory(root, memBin),
    research_intel: researchIntelMetrics(root, memBin, queue),
    token_usage: tokenUsage(root),
    token_efficiency: tokenEfficiency(root),
    log_telemetry: logTelemetry(root),
    conversion: outcomeWindow(root),
    lab_health: labHealth,
  };
	  m.pipeline_trend = pipelineTrend(root);
	  m.recent_moved_items = recentMovedItems(root, { limit: RECENT_MOVED_ITEM_LIMIT, queue: m.yield_queue, escalations: m.escalations });
	  annotateRecurringFeedbackWorkspaceCooldowns(m, root);
		const capabilityOpportunityRows = capabilityOpportunities(m, { includeSuppressed: true });
	const variantDemandOpportunities = variantDemandCapabilityOpportunities(m);
	m.capability_opportunities = [...variantDemandOpportunities, ...capabilityOpportunityRows.active];
	m.capability_opportunity_cooldowns = capabilityOpportunityRows.suppressed;
	m.capability_backlog = m.capability_opportunities.length;
  const capabilityRows = capabilityOpportunityQueueRows(m.capability_opportunities, 6, {
    deferAdvisoryWhenHuntReady: pipelineActionableHuntRowsAvailable(m, { root }),
  });
  if (capabilityRows.length) {
    m.yield_queue = injectCapabilityOpportunityQueueRows(m.yield_queue, capabilityRows, 8, { afterActionableHuntRows: true });
    m.queue_metrics = { ...queueBuckets(m.yield_queue), ...queueSourceMeta };
    m.submissions = submissions(root, m.yield_queue, partitionedQueue);
    m.recent_moved_items = recentMovedItems(root, { limit: RECENT_MOVED_ITEM_LIMIT, queue: m.yield_queue, escalations: m.escalations });
  }
  const hwSynthesisQueue = injectHardwareSynthesisQueueRows(m.yield_queue, rawEscalationRows, capabilityGates);
  if (hwSynthesisQueue.length > m.yield_queue.length) {
    m.yield_queue = hwSynthesisQueue;
    m.queue_metrics = { ...queueBuckets(m.yield_queue), ...queueSourceMeta };
    m.submissions = submissions(root, m.yield_queue, partitionedQueue);
    m.recent_moved_items = recentMovedItems(root, { limit: RECENT_MOVED_ITEM_LIMIT, queue: m.yield_queue, escalations: m.escalations });
  }
	  const needsAuditQueue = injectNeedsAuditPackageUpgradeRows(m.yield_queue, root);
	  if (needsAuditQueue.length > m.yield_queue.length) {
	    m.yield_queue = needsAuditQueue;
    m.queue_metrics = { ...queueBuckets(m.yield_queue), ...queueSourceMeta };
    m.submissions = submissions(root, m.yield_queue, partitionedQueue);
	    m.recent_moved_items = recentMovedItems(root, { limit: RECENT_MOVED_ITEM_LIMIT, queue: m.yield_queue, escalations: m.escalations });
	  }
	  const fullDisplayQueueForTactics = displayYieldQueueRows(m);
	  Object.assign(m, queueDisplayMetrics(m));
	  m.patch_bypass = patchBypassHealth(m);
	  m.hunt_tactics = huntTactics({ yield_queue: fullDisplayQueueForTactics }, 6, { root });
	  m.hunt_recommendations = huntRecommendations({ yield_queue: fullDisplayQueueForTactics, hunt_tactics: m.hunt_tactics });
	  m.alerts = pipelineAlerts(m, { root });
	  return m;
	}

function capabilityGateSummary(gates = {}) {
  const rows = Array.isArray(gates.rows) ? gates.rows : [];
  if (!rows.length) return "none";
  return rows.map((r) => {
    const status = Number(r.blocked_count || 0) > 0
      ? (!r.configured ? "missing-config" : !r.present ? "missing-asset" : r.latest_state === "stalled" ? "stalled" : r.fresh ? "fresh" : "needs-smoke")
      : "no-blockers";
    return `${r.key}:${status}/${r.blocked_count || 0}`;
	}).join(", ");
	}

export function pipelineQueueRowCount(m = {}) {
	const explicit = Number(m?.yield_queue_full_count ?? m?.yield_queue_raw_count);
	if (Number.isFinite(explicit) && explicit >= 0) return Math.floor(explicit);
	return Array.isArray(m?.yield_queue) ? m.yield_queue.length : 0;
}

export function renderPipelineSlack(m) {
  m = {
    yield_queue: [],
    hunt_tactics: [],
    submissions: {},
    escalations: [],
    mlx: {},
    queue_metrics: {},
    conversion: {},
    model_capability: {},
    history: {},
    research_intel: {},
    token_usage: {},
    token_efficiency: {},
		log_telemetry: {},
		pipeline_trend: {},
		hunter_throughput: {},
		hunter_time_health: {},
		capability_opportunities: [],
		hunt_recommendations: [],
		...m,
    variants: {
      statuses: {},
      macos_coverage: {},
      ios_coverage: {},
      ipados_coverage: {},
      evidence: {},
      unclassified_taxonomy: {},
      unmapped_actionability: {},
      queue_admission: null,
      variant_demand: null,
      top: [],
      needs_diff_leads: [],
      diffed_leads: [],
      ...(m?.variants || {}),
    },
	};
	if (!Array.isArray(m.hunt_tactics) || !m.hunt_tactics.length) m.hunt_tactics = huntTactics(m, 3);
	if (!Array.isArray(m.hunt_recommendations) || !m.hunt_recommendations.length) m.hunt_recommendations = huntRecommendations(m, 3);
	m.submissions = normalizeSubmissionMetrics(m.submissions);
	m.queue_metrics = {
		by_kind: {},
		front_window: 0,
		front_by_kind: {},
		stale_stage_front_count: 0,
		stale_stage_front_limit: 2,
		stale_stage_front_dominant: false,
		combined_vicinity_count: 0,
		valuable_behind_stale: [],
		package_blocker_reasons: {},
		...m.queue_metrics,
	};
  m.queue_consistency = { open_nodes: 0, missing_evidence_count: 0, walled_open_count: 0, missing_evidence: [], walled_open: [], ...m.queue_consistency };
  m.capability_gates = { rows: [], blocked: [], ...m.capability_gates };
  m.conversion = { positive: 0, window: 0, novel: 0, artifacts: 0, by_outcome: {}, ...m.conversion };
  m.model_capability = { rows: 0, candidate: 0, review_required: 0, useful_unverified: 0, ...m.model_capability };
  m.model_benchmark = { rows: 0, review_required: 0, false_negatives: 0, overclaims: 0, repeated_tool_call_rate: 0, pass_at_3_avg: 0, cost_usd_est: 0, groups: [], ...m.model_benchmark };
  m.history = { outcomes_24h: 0, outcomes_7d: 0, findings_total: 0, interventions_total: 0, reward_7d: {}, ...m.history };
  m.feedback = { recurring_errors: { observations: 0, signatures: [], top_count: 0, top_signature: "" }, ...m.feedback };
  m.research_intel = { sources: 0, ledger_entries: 0, extracted_cues: 0, top_tags: {}, ...m.research_intel };
  m.token_usage = { total_tokens: 0, top_workflows: {}, ...m.token_usage };
  m.token_efficiency = { rows_24h: 0, no_progress_rows_24h: 0, no_progress_tokens_24h: 0, provider_no_work_tokens_24h: 0, provider_no_work_rate_24h: 0, lost_tokens_24h: 0, cooled_now: 0, by_mode_24h: [], top_no_progress_leads_24h: [], top_provider_no_work_leads_24h: [], loss_buckets_24h: [], ...m.token_efficiency };
  m.log_telemetry = { counts: {}, ...m.log_telemetry };
  m.lab_health = { refresh_needed: false, configured_bases: [], ...m.lab_health };
  m.pipeline_trend = { rows: 0, deltas: {}, ...m.pipeline_trend };
 m.recent_moved_items = { limit: RECENT_MOVED_ITEM_LIMIT, candidates: 0, reviewed: [], groups: [], symptoms: [], by_type: {}, ...m.recent_moved_items };
  m.hunter_throughput = { completed_cycles_per_hour: 0, focused_lead_starts_per_hour: 0, focused_lead_starts_window: 0, diagnostic_only: true, by_kind: {}, ...m.hunter_throughput };
  m.hunter_time_health = { killed_cycles_window: 0, timeout_kills_window: 0, stall_kills_window: 0, kill_rate_per_finished_cycle: 0, threshold_warnings: [], codex_timeout_ms: 0, codex_stall_ms: 0, diagnostic_only: true, ...m.hunter_time_health };
  m.capability_opportunities = Array.isArray(m.capability_opportunities) ? m.capability_opportunities : [];
  m.mlx = { attempts_1h: 0, useful_notes_1h: 0, errors_1h: 0, detail: "", ...m.mlx };
	const queueRowCount = pipelineQueueRowCount(m);
	const s = m.variants.statuses || {};
  const macos = m.variants.macos_coverage || {};
  const evidence = m.variants.evidence || {};
  const missingMacos = (macos.pairs || [])
    .filter((p) => !p.ready)
    .slice(0, 2)
    .map((p) => `${p.old_version}->${p.new_version}: ${p.missing_inputs.join(",")}`)
    .join("; ");
  const invalidKernelMacos = (macos.targets || [])
    .filter((t) => t.kernel_input_present && !t.kernel_arch_valid)
    .slice(0, 2)
    .map((t) => `${t.version}(${t.build}) ${t.kernel_reason || "arch-invalid"}`)
    .join("; ");
  const topVariant = m.variants.top.slice(0, 3).map((r, i) => `${i + 1}. ${r.cve || r.lead} ${r.product} ${r.component} ${r.status} p${r.priority}`).join("\n") || "none";
  const topNeedsDiff = m.variants.needs_diff_leads.slice(0, 3).map((r, i) => `${i + 1}. ${r.cve || r.lead} ${r.product} ${r.component} p${r.priority}`).join("\n") || "none";
  const topDiffed = m.variants.diffed_leads.slice(0, 3).map((r, i) => `${i + 1}. ${r.cve || r.lead} ${r.product} ${r.component} p${r.priority} evidence=${clip(r.evidence, 80)}`).join("\n") || "none";
  const unclassified = m.variants.unclassified_taxonomy || {};
  const topUnclassified = (unclassified.samples || []).slice(0, 3).map((r, i) => `${i + 1}. ${r.cve || r.lead} ${r.product || ""} ${r.component || ""} ${r.status || ""}/${r.status_substatus || ""}`).join("\n") || "none";
  const topEsc = m.escalations.slice(0, 2).map((r, i) => `${i + 1}. ${clip(r.lead, 60)} attempts=${r.since_progress}${r.hardware_gated ? " hardware-gated" : ""}`).join("\n") || "none";
	const expected = m.queue_metrics.expected_artifacts.slice(0, 3).map((r, i) => `${i + 1}. ${clip(r.target, 60)} => ${clip(r.required_artifact, 90)}`).join("\n") || "none";
	const displayQueue = Array.isArray(m.yield_queue_display) ? m.yield_queue_display : displayYieldQueueRows(m);
	const topQueue = displayQueue.slice(0, 3).map((r, i) => `${i + 1}. ${r.kind} p${r.priority} ${clip(r.target, 70)}`).join("\n") || "none";
	const topHuntRecommendations = m.hunt_recommendations.slice(0, 3).map((r, i) => `${i + 1}. score=${r.actionability_score ?? "?"} raw=${r.raw_queue_rank ?? "?"} ${clip(r.lead, 60)} -> ${clip(r.recommendation, 110)} next=${clip(r.next || r.next_hunt_step || "", 90)} artifact=${clip(r.required_artifact || r.artifact_to_get, 80)}`).join("\n") || "none";
	const topHuntTactics = m.hunt_tactics.slice(0, 3).map((r, i) => `${i + 1}. score=${r.actionability_score ?? "?"} raw=${r.raw_queue_rank ?? "?"} ${clip(r.lead, 60)} ${r.urgency}: ${clip(r.tactic, 100)}`).join("\n") || "none";
	const topHuntQueueRows = Array.isArray(m.top_hunt_queue) && m.top_hunt_queue.length ? m.top_hunt_queue : rankedTopHuntQueueRows(displayQueue);
	const topHuntQueue = topHuntQueueRows.slice(0, 3).map((r, i) => `${i + 1}. score=${r.actionability_score ?? "?"} raw=${r.raw_queue_rank ?? "?"} ${r.kind} p${r.priority ?? ""} ${clip(r.target || r.lead_key || r.lead || "", 70)}`).join("\n") || "none";
	const capabilityCooldowns = Array.isArray(m.capability_opportunity_cooldowns) ? m.capability_opportunity_cooldowns : [];
	const capabilityCooldownSummary = capabilityCooldowns.slice(0, 3).map((r) => `${r.kind}: ${clip(r.suppressed_reason || "", 80)}`).join("; ") || "none";
	const topFeedbackError = (m.feedback.recurring_errors.signatures || [])[0];
  return [
    `Variants: rows=${m.variants.rows} macOS unmapped=${s["unmapped"] || 0} needs-diff=${s["needs-diff"] || 0} diffed=${s["diffed"] || 0} covered=${s["covered"] || 0}; miss_review_required=${m.variants.miss_review_required || 0} in_progress=${m.variants.miss_review_in_progress || 0}; evidence_missing=${evidence.missing_count || 0}; refresh=${m.variants.running.length ? "running" : m.variants.last_refresh_age}`,
    `Variant unclassified taxonomy: total=${unclassified.total || 0}; repair_command=./bin/appleworm-mem research-intel leads -tag unclassified-taxonomy -status needs-run -n 20; samples=\n${topUnclassified}`,
    `Hunter timing: cycles_per_hour=${m.hunter_throughput.completed_cycles_per_hour} focused_leads_per_hour=${m.hunter_throughput.focused_lead_starts_per_hour} focused_window=${m.hunter_throughput.focused_lead_starts_window} window_source=${m.hunter_throughput.window_source || "unknown"}; kills=${m.hunter_time_health.killed_cycles_window} (${m.hunter_time_health.timeout_kills_window} timeout/${m.hunter_time_health.stall_kills_window} stall) kill_rate=${m.hunter_time_health.kill_rate_per_finished_cycle}; codex_timeout_stall_ms=${m.hunter_time_health.codex_timeout_ms}/${m.hunter_time_health.codex_stall_ms}; diagnostic_only_quality_first`,
`macOS5: targets=${macos.target_count || 0} inputs=${macos.usable_inputs || 0}/${macos.target_count || 0} ready_pairs=${macos.ready_pairs || 0}/${macos.expected_pairs || 0} cached_pairs=${macos.cached_pairs || 0}/${macos.expected_pairs || 0} kernel_inputs=${macos.kernel_inputs || 0}/${macos.target_count || 0} kernel_pairs=${macos.kernel_ready_pairs || 0}/${macos.expected_pairs || 0} kernel_diffed=${macos.kernel_diffed_pairs || 0}/${macos.expected_pairs || 0} guard_channel=${macos.kernel_guard_channel_pairs || 0}/${macos.expected_pairs || 0}${missingMacos ? `; missing=${clip(missingMacos, 150)}` : ""}${invalidKernelMacos ? `; kernel_invalid=${clip(invalidKernelMacos, 150)}` : ""}`,
    ...["ios", "ipados"].map((platform) => {
      const cov = m.variants[`${platform}_coverage`] || {};
      const missing = (cov.pairs || []).filter((p) => !p.ready).slice(0, 2).map((p) => `${p.old_version}->${p.new_version}: ${p.missing_inputs.join(",")}`).join("; ");
      return `${platform}: targets=${cov.target_count || 0} inputs=${cov.usable_inputs || 0}/${cov.target_count || 0} cached_pairs=${cov.cached_pairs || 0}/${cov.expected_pairs || 0} kernel_pairs=${cov.kernel_ready_pairs || 0}/${cov.expected_pairs || 0} kernel_diffed=${cov.kernel_diffed_pairs || 0}/${cov.expected_pairs || 0}${missing ? `; missing=${clip(missing, 120)}` : ""}`;
    }),
    `Queue: rows=${queueRowCount} package-blockers=${m.submissions.package_blockers.length}; hardware-parked=${m.submissions.hardware_gated.length}; submissions=${m.submissions.dirs} quarantine=${m.submissions.quarantine}`,
		`Queue buckets: ${JSON.stringify(m.queue_metrics.by_kind)}; front=${JSON.stringify(m.queue_metrics.front_by_kind)} stale_front=${m.queue_metrics.stale_stage_front_count}/${m.queue_metrics.front_window} combined_vicinity=${m.queue_metrics.combined_vicinity_count}; package blocker reasons=${JSON.stringify(m.queue_metrics.package_blocker_reasons)}`,
 `Queue consistency: open_nodes=${m.queue_consistency.open_nodes} walled_open=${m.queue_consistency.walled_open_count} missing_evidence=${m.queue_consistency.missing_evidence_count}; samples=${JSON.stringify({ walled_open: m.queue_consistency.walled_open.slice(0, 3), missing_evidence: m.queue_consistency.missing_evidence.slice(0, 3) })}`,
 `Recent moved items: reviewed=${m.recent_moved_items.reviewed.length}/${m.recent_moved_items.candidates} groups=${m.recent_moved_items.groups.length} symptoms=${m.recent_moved_items.symptoms.length}; top_groups=${JSON.stringify(m.recent_moved_items.groups.slice(0, 4))}`,
 `Capability gates: ${capabilityGateSummary(m.capability_gates)}`,
    `Resource posture: mode=${m.resource_posture?.mode || "unknown"} cap=${m.resource_posture?.worker_cap ?? "?"} pause=${m.resource_posture?.pause ? "yes" : "no"} counts=${JSON.stringify(m.resource_posture?.counts || {})} sample=${JSON.stringify(m.resource_posture?.sample || {})} reasons=${(m.resource_posture?.reasons || []).join(";") || "none"}`,
    `Conversion: positive=${m.conversion.positive}/${m.conversion.window}; novel=${m.conversion.novel}; artifacts=${m.conversion.artifacts}; outcomes=${JSON.stringify(m.conversion.by_outcome)}`,
    `Escalation: open=${m.escalations.length}; worst=${topEsc}`,
    `MLX: attempts=${m.mlx.attempts_1h}/1h useful=${m.mlx.useful_notes_1h} errors=${m.mlx.errors_1h}; ${clip(m.mlx.detail, 120)}`,
    `Model capability: rows=${m.model_capability.rows} candidate=${m.model_capability.candidate} review_required=${m.model_capability.review_required} useful_unverified=${m.model_capability.useful_unverified}`,
    `Model benchmark: rows=${m.model_benchmark.rows} review_required=${m.model_benchmark.review_required} pass_at_3_avg=${m.model_benchmark.pass_at_3_avg} repeated_tools=${m.model_benchmark.repeated_tool_call_rate} fn=${m.model_benchmark.false_negatives} overclaims=${m.model_benchmark.overclaims} cost_usd=${m.model_benchmark.cost_usd_est}`,
    `History: outcomes_24h=${m.history.outcomes_24h} outcomes_7d=${m.history.outcomes_7d} findings_total=${m.history.findings_total} interventions=${m.history.interventions_total} reward7d=${JSON.stringify(m.history.reward_7d)}`,
    `Research intel: sources=${m.research_intel.sources} ledger=${m.research_intel.ledger_entries} cues=${m.research_intel.extracted_cues} tags=${JSON.stringify(m.research_intel.top_tags)}`,
    `Feedback recurrence: observations=${m.feedback.recurring_errors.observations || 0} top=${topFeedbackError ? `${topFeedbackError.count}x/${topFeedbackError.lead_count} ${clip(topFeedbackError.signature, 90)}` : "none"}`,
    `Token/log telemetry: tokens=${m.token_usage.total_tokens} top=${JSON.stringify(m.token_usage.top_workflows)} no_progress_24h=${m.token_efficiency.no_progress_tokens_24h}/${m.token_efficiency.rows_24h} provider_no_work_24h=${m.token_efficiency.provider_no_work_tokens_24h} cooled=${m.token_efficiency.cooled_now} losses=${JSON.stringify((m.token_efficiency.loss_buckets_24h || []).slice(0, 3))} logs=${JSON.stringify(m.log_telemetry.counts)}`,
		`Trend: rows=${m.pipeline_trend.rows} deltas=${JSON.stringify(m.pipeline_trend.deltas)}`,
	`Capability opportunities: ${m.capability_opportunities.slice(0, 3).map((r) => `${r.kind}:p${r.priority}`).join(", ") || "none"}; cooldowns=${capabilityCooldowns.length} ${capabilityCooldownSummary}`,
	`Lead recommendations:\n${topHuntRecommendations}`,
	`Top hunt tactics:\n${topHuntTactics}`,
	`Top hunt queue:\n${topHuntQueue}`,
	`Top queue:\n${topQueue}`,
    `Top CVE/variant backlog:\n${topVariant}`,
    `Top needs-diff leads:\n${topNeedsDiff}`,
    `Top diffed artifacts needing triage:\n${topDiffed}`,
    `Next expected artifacts:\n${expected}`,
    m.alerts.length ? `Alerts:\n${m.alerts.slice(0, 8).map((a) => `- ${a}`).join("\n")}` : "Alerts: none",
  ].join("\n");
}

export function renderPipelinePrompt(m) {
	m.submissions = normalizeSubmissionMetrics(m.submissions);
	if (!Array.isArray(m.hunt_tactics) || !m.hunt_tactics.length) m.hunt_tactics = huntTactics(m, 6);
	if (!Array.isArray(m.hunt_recommendations) || !m.hunt_recommendations.length) m.hunt_recommendations = huntRecommendations(m, 6);
 const s = m.variants.statuses || {};
  const macos = m.variants.macos_coverage || {};
  const evidence = m.variants.evidence || {};
  const unmapped = m.variants.unmapped_actionability || {};
  const macosPairs = (macos.pairs || []).map((p) =>
    `- ${p.old_version}(${p.old_build})->${p.new_version}(${p.new_build}) ready=${p.ready} cached=${p.cached} kernel_ready=${p.kernel_ready} kernel_diffed=${p.kernel_diffed} missing=${p.missing_inputs.join(",") || "none"} missing_kernel=${(p.missing_kernel_inputs || []).join(",") || "none"}`
  ).join("\n") || "- none";
  const missingEvidence = (evidence.missing || []).slice(0, 8).map((r) =>
    `- ${r.cve || "unknown"} ${r.product || ""} ${r.component || ""} status=${r.status || ""} p${r.priority || 0} missing=${r.path || ""}`
  ).join("\n") || "- none";
  const unclassified = m.variants.unclassified_taxonomy || {};
  const unclassifiedSamples = (unclassified.samples || []).slice(0, 8).map((r) =>
    `- ${r.cve || r.lead || "unknown"} ${r.product || ""} ${r.component || ""} status=${r.status || ""}/${r.status_substatus || ""} category=${r.category || "unset"} vuln_class=${r.vuln_class || "unset"} impact=${r.impact || ""}`
  ).join("\n") || "- none";
  const topVariant = m.variants.top.slice(0, 8).map((r) =>
    `- ${r.cve || r.lead} ${r.product} ${r.component} status=${r.status} priority=${r.priority} impact=${r.impact}`
  ).join("\n") || "- none";
  const needsDiff = m.variants.needs_diff_leads.slice(0, 8).map((r) =>
    `- ${r.cve || r.lead} ${r.product} ${r.component} priority=${r.priority} targets=${r.target_images.join(",") || "unknown"} bugs=${r.bugzilla_ids.join(",") || "none"} impact=${r.impact}`
  ).join("\n") || "- none";
  const diffed = m.variants.diffed_leads.slice(0, 8).map((r) =>
    `- ${r.cve || r.lead} ${r.product} ${r.component} priority=${r.priority} evidence=${r.evidence || "unknown"} bugs=${r.bugzilla_ids.join(",") || "none"} impact=${r.impact}`
  ).join("\n") || "- none";
  const topEsc = m.escalations.slice(0, 6).map((r) =>
    `- ${r.lead} stage=${r.stage} attempts_since_progress=${r.since_progress} last_progress=${relAge(r.last_progress_unix)} last_attempt=${relAge(r.last_attempt_unix)} hardware_gated=${r.hardware_gated}${r.hardware_label ? ` hardware=${r.hardware_label}` : ""}${r.hardware_synthesis ? ` synthesis=${r.hardware_synthesis}` : ""} next=${r.next}`
  ).join("\n") || "- none";
	const renderQueueRow = (r) => [
		`- ${r.kind} priority=${r.priority} target=${r.target}`,
r.vicinity ? `vicinity=${r.vicinity}` : "",
r.skill ? `skill=${r.skill}` : "",
Number(r.reward_ceiling_usd || 0) ? `reward_ceiling_usd=${r.reward_ceiling_usd}` : "",
Number(r.expected_value || 0) ? `expected_value=${r.expected_value}` : "",
		r.next ? `next=${r.next}` : "",
		r.why ? `why=${r.why}` : "",
		r.status ? `status=${r.status}` : "",
		r.status_note ? `status_note=${r.status_note}` : "",
		r.stop_rule ? `stop_rule=${r.stop_rule}` : "",
		r.loop_kind ? `loop_kind=${r.loop_kind}` : "",
		r.loop_trigger ? `loop_trigger=${r.loop_trigger}` : "",
		r.progress_marker ? `progress_marker=${r.progress_marker}` : "",
		r.resource_delta ? `resource_delta=${r.resource_delta}` : "",
		r.failure_class ? `failure_class=${r.failure_class}` : "",
		r.failure_subtype ? `failure_subtype=${r.failure_subtype}` : "",
		r.next_action ? `next_action=${r.next_action}` : "",
		r.blocker_class ? `blocker_class=${r.blocker_class}` : "",
		r.missing_artifact ? `missing_artifact=${r.missing_artifact}` : "",
		r.unlock_condition ? `unlock_condition=${r.unlock_condition}` : "",
		r.last_failed_step ? `last_failed_step=${r.last_failed_step}` : "",
		r.next_unblock_command ? `next_unblock_command=${r.next_unblock_command}` : "",
		Array.isArray(r.blockers) && r.blockers.length ? `blockers=${JSON.stringify(r.blockers.slice(0, 8))}` : "",
		r.required_artifact ? `required_artifact=${r.required_artifact}` : "",
		r.reject_if ? `reject_if=${r.reject_if}` : "",
	].filter(Boolean).join(" ");
	const displayQueue = Array.isArray(m.yield_queue_display) ? m.yield_queue_display : displayYieldQueueRows(m);
	const displayQueueTotal = Number.isFinite(Number(m.yield_queue_display_total)) ? Number(m.yield_queue_display_total) : displayQueue.length;
	const displayQueueOmitted = Number.isFinite(Number(m.yield_queue_display_omitted)) ? Number(m.yield_queue_display_omitted) : Math.max(0, displayQueueTotal - displayQueue.length);
	const queueRowCount = pipelineQueueRowCount(m);
	const hiddenLocalRuntimeRows = Number.isFinite(Number(m.local_disabled_runtime_rows_hidden))
		? Number(m.local_disabled_runtime_rows_hidden)
		: Math.max(0, queueRowCount - displayQueueTotal);
	const displayQueueSummary = displayQueue.slice(0, 5).map((r) => `${r.kind} p${r.priority} ${clip(r.target, 90)}`).join(" | ") || "none";
	const topQueue = displayQueue.slice(0, 8).map(renderQueueRow).join("\n") || "- none";
	const packageBlockerDetails = (m.submissions.package_blockers || []).slice(0, 12).map(renderQueueRow).join("\n") || "- none";
	const huntQueueRows = Array.isArray(m.top_hunt_queue) && m.top_hunt_queue.length
		? m.top_hunt_queue
		: topHuntQueueRows(displayQueue);
	const topHuntQueue = huntQueueRows
		.slice(0, 6)
		.map(renderQueueRow)
		.join("\n") || "- none";
	const topHuntRecommendations = m.hunt_recommendations.slice(0, 6).map((r) => [
		`- rank=${r.rank} lead=${r.lead}`,
		Number.isFinite(Number(r.actionability_score)) ? `actionability_score=${r.actionability_score}` : "",
		Number.isFinite(Number(r.raw_queue_rank)) ? `raw_queue_rank=${r.raw_queue_rank}` : "",
		r.urgency ? `urgency=${r.urgency}` : "",
		r.recommendation ? `recommendation=${r.recommendation}` : "",
		r.next_hunt_step ? `next_hunt_step=${r.next_hunt_step}` : "",
		r.artifact_to_get ? `artifact_to_get=${r.artifact_to_get}` : "",
		r.blocker_to_clear ? `blocker_to_clear=${r.blocker_to_clear}` : "",
		r.reject_if ? `reject_if=${r.reject_if}` : "",
		r.why_now ? `why_now=${r.why_now}` : "",
	].filter(Boolean).join(" ")).join("\n") || "- none";
	const topHuntTactics = m.hunt_tactics.slice(0, 6).map((r) => [
`- rank=${r.rank} lead=${r.lead}`,
Number.isFinite(Number(r.actionability_score)) ? `actionability_score=${r.actionability_score}` : "",
Number.isFinite(Number(r.raw_queue_rank)) ? `raw_queue_rank=${r.raw_queue_rank}` : "",
r.urgency ? `urgency=${r.urgency}` : "",
r.tactic ? `tactic=${r.tactic}` : "",
r.blocker_to_clear ? `blocker_to_clear=${r.blocker_to_clear}` : "",
r.next ? `next=${r.next}` : "",
r.required_artifact ? `required_artifact=${r.required_artifact}` : "",
r.reject_if ? `reject_if=${r.reject_if}` : "",
].filter(Boolean).join(" ")).join("\n") || "- none";
const moved = m.recent_moved_items || { reviewed: [], groups: [], symptoms: [], candidates: 0, limit: RECENT_MOVED_ITEM_LIMIT };
const movedGroups = (moved.groups || []).slice(0, 6).map((g) =>
`- ${g.group_key} count=${g.count} warn=${g.warn_count} types=${JSON.stringify(g.item_types)} latest=${g.latest?.key || ""}`
).join("\n") || "- none";
  const movedSymptoms = (moved.symptoms || []).slice(0, 8).map((s) =>
    `- ${s.code} group=${s.group_key} key=${s.key} detail=${s.detail}`
  ).join("\n") || "- none";
  const capabilityCooldowns = Array.isArray(m.capability_opportunity_cooldowns) ? m.capability_opportunity_cooldowns : [];
  const capabilityCooldownRows = capabilityCooldowns.slice(0, 8).map((r) =>
    `- ${r.kind} id=${r.id || r.kind} priority=${r.priority} reason=${r.suppressed_reason || ""} latest=${clip(r.suppressed_latest || "", 180)}`
  ).join("\n") || "- none";
  const topFeedbackError = (m.feedback?.recurring_errors?.signatures || [])[0];
  const promptText = [
  "PIPELINE METRICS / WASTE RADAR (deterministic, no model calls):",
		`Queue display summary: raw_rows=${queueRowCount} display_rows=${displayQueue.length}/${displayQueueTotal} display_omitted=${displayQueueOmitted} local_disabled_runtime_rows_hidden=${hiddenLocalRuntimeRows} top=${displayQueueSummary}`,
  `Lead recommendations:\n${topHuntRecommendations}`,
  `Top hunt tactics:\n${topHuntTactics}`,
  `Top hunt steering rows:\n${topHuntQueue}`,
		`Yield queue/submissions: queue_rows=${queueRowCount} display_rows=${displayQueue.length}/${displayQueueTotal} display_omitted=${displayQueueOmitted}${hiddenLocalRuntimeRows > 0 ? ` local_disabled_runtime_rows_hidden=${hiddenLocalRuntimeRows}` : ""} by_kind=${JSON.stringify(m.queue_metrics.by_kind)} submission_dirs=${m.submissions.dirs} quarantine=${m.submissions.quarantine} package_blockers=${m.submissions.package_blockers.length} hardware_parked=${m.submissions.hardware_gated.length} package_blocker_reasons=${JSON.stringify(m.queue_metrics.package_blocker_reasons)}\n${topQueue}`,
  `Hunter: cycles_window=${m.hunter.cycles_window}/${m.hunter.window_min || "?"}m run_total=${m.hunter.run_total || 0} active=${m.hunter.active || 0} ${m.hunter.providers || ""}`,
    `Hunter timing diagnostics: completed_cycles_per_hour=${m.hunter_throughput?.completed_cycles_per_hour || 0}; focused_lead_starts_per_hour=${m.hunter_throughput?.focused_lead_starts_per_hour || 0}; focused_window=${m.hunter_throughput?.focused_lead_starts_window || 0}; window_source=${m.hunter_throughput?.window_source || "unknown"}/${m.hunter_time_health?.window_source || "unknown"}; active_oldest=${m.hunter_time_health?.oldest_active_min || 0}m ${m.hunter_time_health?.oldest_active_label || ""}; kills_window=${m.hunter_time_health?.killed_cycles_window || 0} timeout=${m.hunter_time_health?.timeout_kills_window || 0} stall=${m.hunter_time_health?.stall_kills_window || 0} early=${m.hunter_time_health?.early_kills_window || 0} deferrals=${m.hunter_time_health?.stall_deferrals_window || 0} kill_rate=${m.hunter_time_health?.kill_rate_per_finished_cycle || 0}; codex_timeout_stall_min_ms=${m.hunter_time_health?.codex_timeout_ms || 0}/${m.hunter_time_health?.codex_stall_ms || 0}/${m.hunter_time_health?.min_stall_runtime_ms || 0}; warnings=${JSON.stringify(m.hunter_time_health?.threshold_warnings || [])}. Diagnostic only: do not optimize speed over evidence quality, novelty, queue health, or conversion rate; timeout/stall changes require inspecting command progress and artifact quality first.`,
  `Variants/CVEs: rows=${m.variants.rows} macOS_statuses=${JSON.stringify(s)} miss_review=${JSON.stringify(m.variants.miss_review_statuses || {})} products=${JSON.stringify(m.variants.products)} evidence_missing=${evidence.missing_count || 0} refresh=${m.variants.running.length ? "running" : m.variants.last_refresh_age} last="${m.variants.last_refresh_line || "none"}"`,
    `Variant unmapped actionability=${JSON.stringify(unmapped)}; queued-map=${m.queue_metrics?.by_kind?.["variant-map"] || 0}`,
    `Variant unclassified taxonomy=${unclassified.total || 0}; overseer LLM repair queue: ./bin/appleworm-mem research-intel leads -tag unclassified-taxonomy -status needs-run -n 20\n${unclassifiedSamples}`,
    `Variant missing evidence refs:\n${missingEvidence}`,
    `macOS last-five binary coverage: targets=${macos.target_count || 0} usable_inputs=${macos.usable_inputs || 0}/${macos.target_count || 0} ready_pairs=${macos.ready_pairs || 0}/${macos.expected_pairs || 0} cached_pairs=${macos.cached_pairs || 0}/${macos.expected_pairs || 0}\n${macosPairs}`,
    ...["ios", "ipados"].map((platform) => {
      const cov = m.variants[`${platform}_coverage`] || {};
      const pairs = (cov.pairs || []).map((p) => `- ${p.old_version}(${p.old_build})->${p.new_version}(${p.new_build}) ready=${p.ready} cached=${p.cached} kernel_ready=${p.kernel_ready} kernel_diffed=${p.kernel_diffed} missing=${p.missing_inputs.join(",") || "none"}`).join("\n");
      return `${platform} last-five binary coverage: targets=${cov.target_count || 0} usable_inputs=${cov.usable_inputs || 0}/${cov.target_count || 0} ready_pairs=${cov.ready_pairs || 0}/${cov.expected_pairs || 0} cached_pairs=${cov.cached_pairs || 0}/${cov.expected_pairs || 0} kernel_pairs=${cov.kernel_ready_pairs || 0}/${cov.expected_pairs || 0}${pairs ? "\n" + pairs : ""}`;
    }),
    `Variant needs-diff actionability=${JSON.stringify(m.variants.needs_diff_actionability || {})}; emitted needs-diff leads=${m.variants.needs_diff_leads.length}; top mapped needs-diff leads:\n${needsDiff}`,
  `Variant diffed artifacts awaiting triage=${m.variants.diffed_leads.length} (queue-admissible=${m.variants.queue_admission?.stages?.["variant-triage"]?.admissible ?? "unknown"} parked=${m.variants.queue_admission?.stages?.["variant-triage"]?.parked ?? "unknown"}); top diffed artifacts:\n${diffed}`,
  `Top overall CVE/variant backlog:\n${topVariant}`,
		`Package blocker details:\n${packageBlockerDetails}`,
 `Recent moved-item review: reviewed=${(moved.reviewed || []).length}/${moved.candidates || 0} limit=${moved.limit || RECENT_MOVED_ITEM_LIMIT}. Overlapping groups should be handled as one shared steer/retry/suppress/resubmit decision, not separate churn.\nGroups:\n${movedGroups}\nSymptoms:\n${movedSymptoms}`,
 `Yield queue service: cycles_observed=${m.queue_service?.cycles_observed || 0} starvation_threshold=${m.queue_service?.starvation_cycles || QUEUE_STARVATION_CYCLES} by_kind=${JSON.stringify(m.queue_service?.by_kind || {})}`,
    `Next expected artifacts:\n${m.queue_metrics.expected_artifacts.map((r) => `- ${r.kind} ${r.target}: ${r.required_artifact}`).join("\n") || "- none"}`,
    `Escalation debt: open=${m.escalations.length}\n${topEsc}`,
    `Recorded outcomes last ${m.conversion.window}: positive_rewards=${m.conversion.positive} (${(m.conversion.positive_rate * 100).toFixed(1)}%) novel=${m.conversion.novel} stage_impact_advances=${m.conversion.converted} artifacts=${m.conversion.artifacts} outcomes=${JSON.stringify(m.conversion.by_outcome)}; package lifecycle is tracked separately`,
    `Feedback ledger: unpaired_actions=${m.feedback.unpaired_actions} unpaired_observations=${m.feedback.unpaired_observations} missing_memory_write=${m.feedback.missing_memory_write} abandoned_actions=${m.feedback.abandoned_actions} reconciled_actions=${m.feedback.reconciled_actions}/${m.feedback.actions}; recurring_errors=${m.feedback.recurring_errors?.observations || 0} resolved_errors=${m.feedback.recurring_errors?.resolved_observations || 0} top=${topFeedbackError ? `${topFeedbackError.count}x/${topFeedbackError.lead_count} ${clip(topFeedbackError.signature, 120)}` : "none"}; ${m.feedback.summary}`,
    `RESOURCE POSTURE: mode=${m.resource_posture?.mode || "unknown"} pause=${m.resource_posture?.pause ? "yes" : "no"} worker_cap=${m.resource_posture?.worker_cap ?? "?"} heavy_counts=${JSON.stringify(m.resource_posture?.counts || {})} sample=${JSON.stringify(m.resource_posture?.sample || {})} reasons=${(m.resource_posture?.reasons || []).join(";") || "none"}`,
    `MLX advisory: ${m.mlx.detail}; attempts_1h=${m.mlx.attempts_1h} useful_notes_1h=${m.mlx.useful_notes_1h} errors_1h=${m.mlx.errors_1h}`,
    renderModelCapabilityPrompt(m.model_capability),
    `MODEL BENCHMARK OUTCOMES: rows=${m.model_benchmark?.rows || 0} review_required=${m.model_benchmark?.review_required || 0} pass_at_3_avg=${m.model_benchmark?.pass_at_3_avg || 0} repeated_tool_call_rate=${m.model_benchmark?.repeated_tool_call_rate || 0} false_negatives=${m.model_benchmark?.false_negatives || 0} overclaims=${m.model_benchmark?.overclaims || 0} cost_usd=${m.model_benchmark?.cost_usd_est || 0} groups=${JSON.stringify((m.model_benchmark?.groups || []).slice(0, 8))}`,
    renderClaudeRefusalLine(m.history.claude_refusal),
    `HISTORIC EFFECT / CHANGE VIEW:
outcomes_total=${m.history.outcomes_total} findings_total=${m.history.findings_total} feedback_total=${m.history.feedback_total}
outcomes_24h=${m.history.outcomes_24h} by_outcome_24h=${JSON.stringify(m.history.by_outcome_24h)}
outcomes_7d=${m.history.outcomes_7d} by_class_7d=${JSON.stringify(m.history.by_class_7d)} by_method_7d=${JSON.stringify(m.history.by_method_7d)} reward_7d=${JSON.stringify(m.history.reward_7d)}
interventions_total=${m.history.interventions_total} by_tier=${JSON.stringify(m.history.interventions_by_tier)}
recent_interventions=${JSON.stringify(m.history.recent_interventions)}
effect_summary:
${m.history.effect_summary}`,
    `EXTERNAL META / INSPIRATION INTAKE:
research_sources=${m.research_intel.sources} ledger_entries=${m.research_intel.ledger_entries} extracted_cues=${m.research_intel.extracted_cues} human_approved=${m.research_intel.human_approved_ledger}
by_type=${JSON.stringify(m.research_intel.by_type)} by_trust=${JSON.stringify(m.research_intel.by_trust)} by_refresh=${JSON.stringify(m.research_intel.by_refresh)} top_tags=${JSON.stringify(m.research_intel.top_tags)}
summary:
${m.research_intel.summary}
Rule: public/external sources may inspire capability ideas, skills, and lead-shaping only; they are never evidence and never weaken Gate-0/Target-Flag/runtime-boundary requirements.`,
    `TOKEN / LOG TELEMETRY:
token_usage=${JSON.stringify(m.token_usage)}
log_counts=${JSON.stringify(m.log_telemetry.counts)}
top_log_signatures=${JSON.stringify(m.log_telemetry.signatures)}
Use this for resource steering, prompt/cost optimization, and recurring-error fixes; do not mark leads negative because infra or provider failures occurred.`,
    `PIPELINE HISTORY TREND:
rows=${m.pipeline_trend.rows} window_sec=${m.pipeline_trend.window_sec || 0} deltas=${JSON.stringify(m.pipeline_trend.deltas || {})}
	latest=${JSON.stringify(m.pipeline_trend.latest || {})}`,
		renderPromptCapabilityOpportunities(m),
	`CAPABILITY/R&D COOLDOWNS (recently serviced, suppressed from active opportunity queue): count=${capabilityCooldowns.length}\n${capabilityCooldownRows}`,
	m.alerts.length ? `Pipeline alerts:\n${m.alerts.map((a) => `- ${a}`).join("\n")}` : "Pipeline alerts: none",
    "Improvement-loop rule: treat Pipeline alerts, model-capability false negatives, recurring log signatures, stale research-intel coverage, bad token posture, and NO-HELP/HURT intervention streaks as first-class loop defects. Pick the highest-EV bottleneck, record an action/observation/intervene pair, and make the metric move. Do not leave variant/backlog/queue/MLX/submission/history debt invisible.",
    "Capability R&D rule: the overseer may brainstorm, prototype, and skill-ize new capabilities from measured gaps or external research cues, but every promotion needs a cheap filter, external oracle, typed feedback row, and follow-up metric. Record model/backend/task/combo experiments in data/learning/model_task_outcomes.jsonl so APPLEWORM learns what can be combined where and how without hardcoding static trust.",
  ].join("\n");
  // Keep the prompt bounded so the overseer does not hit model context limits.
  // Preserve the head (metrics) and tail (rules/alerts); truncate the middle if needed.
  return clipMiddle(promptText, 26000);
}

function clipMiddle(s, n) {
  s = String(s || "");
  if (s.length <= n) return s;
  const keep = Math.max(0, Math.floor(n / 2) - 30);
  return s.slice(0, keep) + "\n…(truncated middle; " + (s.length - n) + " chars omitted)…\n" + s.slice(-keep);
}

export function renderPipelineHtml(m, esc = (x) => String(x ?? "")) {
  m.submissions = normalizeSubmissionMetrics(m.submissions);
  const queueRowCount = pipelineQueueRowCount(m);
  const s = m.variants.statuses || {};
  const macos = m.variants.macos_coverage || {};
  const evidence = m.variants.evidence || {};
  const list = (rows, fn) => rows.length ? `<ol>${rows.map((r) => `<li>${fn(r)}</li>`).join("")}</ol>` : "<p>none</p>";
  return [
    `<p>Variants: rows ${m.variants.rows}; macOS unmapped ${s["unmapped"] || 0}; needs-diff ${s["needs-diff"] || 0}; diffed ${s["diffed"] || 0}; covered ${s["covered"] || 0}; miss-review required ${m.variants.miss_review_required || 0}; in-progress ${m.variants.miss_review_in_progress || 0}; evidence missing ${evidence.missing_count || 0}; refresh ${esc(m.variants.running.length ? "running" : m.variants.last_refresh_age)}</p>`,
    `<p>macOS5: targets ${macos.target_count || 0}; inputs ${macos.usable_inputs || 0}/${macos.target_count || 0}; ready pairs ${macos.ready_pairs || 0}/${macos.expected_pairs || 0}; cached pairs ${macos.cached_pairs || 0}/${macos.expected_pairs || 0}; kernel inputs ${macos.kernel_inputs || 0}/${macos.target_count || 0} valid (${macos.kernel_present_inputs || 0} present, ${macos.kernel_invalid_inputs || 0} invalid); kernel pairs ${macos.kernel_ready_pairs || 0}/${macos.expected_pairs || 0}; kernel diffed ${macos.kernel_diffed_pairs || 0}/${macos.expected_pairs || 0}</p>`,
    ...["ios", "ipados"].map((platform) => {
      const cov = m.variants[`${platform}_coverage`] || {};
      return `<p>${platform}: targets ${cov.target_count || 0}; inputs ${cov.usable_inputs || 0}/${cov.target_count || 0}; ready pairs ${cov.ready_pairs || 0}/${cov.expected_pairs || 0}; cached pairs ${cov.cached_pairs || 0}/${cov.expected_pairs || 0}; kernel pairs ${cov.kernel_ready_pairs || 0}/${cov.expected_pairs || 0}; kernel diffed ${cov.kernel_diffed_pairs || 0}/${cov.expected_pairs || 0}</p>`;
    }),
    `<p>Queue rows ${queueRowCount}; package blockers ${m.submissions.package_blockers.length}; hardware-parked submissions ${m.submissions.hardware_gated.length}; escalations ${m.escalations.length}; MLX ${m.mlx.useful_notes_1h}/${m.mlx.attempts_1h} useful notes/attempts in 1h.</p>`,
		`<p>Queue buckets ${esc(JSON.stringify(m.queue_metrics.by_kind))}; front ${esc(JSON.stringify(m.queue_metrics.front_by_kind || {}))}; stale front ${esc(`${m.queue_metrics.stale_stage_front_count || 0}/${m.queue_metrics.front_window || 0}`)}; combined vicinity ${esc(m.queue_metrics.combined_vicinity_count || 0)}; blocker reasons ${esc(JSON.stringify(m.queue_metrics.package_blocker_reasons))}</p>`,
    `<p>Recorded outcomes last ${m.conversion.window}: stage/impact advances ${m.conversion.converted}, positive rewards ${m.conversion.positive}, novel ${m.conversion.novel}, artifacts ${m.conversion.artifacts}; package lifecycle is tracked separately</p>`,
    `<h3>Alerts</h3>${list(m.alerts, (a) => esc(a))}`,
    `<h3>Missing Evidence Refs</h3>${list((evidence.missing || []).slice(0, 6), (r) => `${esc(r.cve)} ${esc(r.component)} <span class=muted>${esc(r.status)} ${esc(r.path)}</span>`)}`,
    `<h3>Top CVE/Variant Backlog</h3>${list(m.variants.top.slice(0, 6), (r) => `${esc(r.cve || r.lead)} ${esc(r.product)} ${esc(r.component)} <span class=muted>${esc(r.status)} p${r.priority}</span>`)}`,
    `<h3>Top Needs-Diff Leads</h3>${list(m.variants.needs_diff_leads.slice(0, 6), (r) => `${esc(r.cve || r.lead)} ${esc(r.product)} ${esc(r.component)} <span class=muted>p${r.priority}</span>`)}`,
  ].join("");
}

export function isDirectEntrypoint(moduleURL, argv1 = process.argv[1], cwd = process.cwd()) {
  if (!argv1) return false;
  return moduleURL === pathToFileURL(path.resolve(cwd, argv1)).href;
}

if (isDirectEntrypoint(import.meta.url)) {
  const m = await collectPipelineMetrics();
  if (process.argv.includes("--json")) console.log(JSON.stringify(m, null, 2));
  else if (process.argv.includes("--prompt")) console.log(renderPipelinePrompt(m));
  else console.log(renderPipelineSlack(m));
}

#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { PACKAGE_CONVERSION_REPAIR_KINDS, PACKAGE_READY_BLOCKING_KINDS, QUEUE_KIND } from "./queue-kinds.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = fs.readFileSync(path.join(root, "runner", "status-digest.mjs"), "utf8");
const hunter = fs.readFileSync(path.join(root, "runner", "hunt-orchestrator.mjs"), "utf8");
globalThis.__APPLEWORM_TEST_QUEUE_KINDS = { PACKAGE_CONVERSION_REPAIR_KINDS, PACKAGE_READY_BLOCKING_KINDS, QUEUE_KIND };

const inboxStart = source.indexOf("function submissionInbox(");
const inboxEnd = source.indexOf("function variantStatus(", inboxStart);
assert.ok(inboxStart >= 0 && inboxEnd > inboxStart, "could not locate submissionInbox");
const inbox = source.slice(inboxStart, inboxEnd);
const variantStatusStart = source.indexOf("function variantStatus(");
const variantStatusEnd = source.indexOf("function mlxStatus(", variantStatusStart);
assert.ok(variantStatusStart >= 0 && variantStatusEnd > variantStatusStart, "could not locate variantStatus");
const variantStatusSource = source.slice(variantStatusStart, variantStatusEnd);
assert.ok(source.includes("variantWorkerProcessLine"), "status digest must share robust variant worker process parser");
assert.ok(variantStatusSource.includes('"ps", ["ax", "-o", "pid=,etime=,command="]'), "status digest variant worker probe must inspect concrete command starts");
assert.ok(variantStatusSource.includes(".filter(variantWorkerProcessLine)"), "status digest must filter variant worker probe through robust parser");
assert.ok(!variantStatusSource.includes("pgrep"), "status digest must not broad-match monitor command payload text with pgrep");

assert.ok(source.includes("function packageLintOK("), "status digest must validate submit-ready packages package-lint");
assert.ok(inbox.includes(`r.kind === QUEUE_KIND.PACKAGE_READY && packageLintOK(packageQueueDir(r))`), "queue package-ready rows must also pass package-lint before Slack reminders");
assert.ok(source.includes("PACKAGE_READY_BLOCKING_KINDS"), "package-ready Slack cards must know queue kinds block submission");
assert.ok(source.includes("function packageRowHasSubmissionPath("), "status digest submission blockers must require package-provenanced rows");
assert.ok(source.includes("const TERMINAL_PACKAGE_STATUSES = new Set"), "status digest must share the terminal package status family");
assert.ok(source.includes("function packageStatusIsQuiet("), "status digest must centralize quiet package status routing");
assert.ok(source.includes("function packageRowHasQuietStatus(row = {})"), "status digest must centralize row-level quiet package status/substatus routing");
assert.ok(source.includes("TERMINAL_PACKAGE_STATUSES.has(canonicalPackageStatus(row.status))"), "autonomous package repair metadata must not reopen terminal packages");
assert.ok(source.includes("packageRowHasQuietStatus(row)"), "terminal package statuses and substatuses must not block package-ready Slack cards unless they are typed autonomous repairs/conversions");
assert.equal(QUEUE_KIND.TARGET_FLAG_UPGRADE, "target-flag-upgrade", "target-flag conversion rows must block package-ready Slack cards through the registry");
assert.ok(source.includes("PACKAGE_READY_BLOCKING_KINDS.has"), "digest submission blockers must use the same kind set as package-ready suppression");
assert.ok(inbox.includes("handoffQueue.filter(activeDigestPackageBlocker)"), "submission inbox blockers must use the structured package blocker classifier");
assert.ok(source.includes("function packageQueuePath(row = {})"), "status digest must centralize queue package path selection");
assert.ok(source.includes("row.package_dir || row.target || row.lead_key"), "package_dir must outrank lead_key when detecting quarantined package rows");
assert.ok(source.includes("!packagePathInQuarantine(packageQueuePath(row))"), "digest package blocker classifier must suppress quarantined package_dir rows");
assert.ok(source.includes("&& !packageRowHasQuietStatus(row)"), "terminal package statuses and substatuses must not count as active Slack package blockers unless they are typed autonomous repairs/conversions");
assert.ok(PACKAGE_CONVERSION_REPAIR_KINDS.has("impact-upgrade"), "impact conversion rows must block package-ready Slack cards");
assert.ok(source.includes("autonomousPackageConversionStatus"), "status digest must keep autonomous conversion holds visible while operator holds stay quiet");
assert.ok(PACKAGE_READY_BLOCKING_KINDS.has("chain-upgrade"), "same-identity chain upgrade rows must block package-ready Slack cards");
assert.ok(PACKAGE_READY_BLOCKING_KINDS.has("chain-lane-cluster"), "lane-cluster rows must be treated as active queue work for package-ready Slack cards");
assert.ok(PACKAGE_READY_BLOCKING_KINDS.has("conversion-pressure"), "same-identity conversion queue rows must block package-ready Slack cards");
assert.ok(source.includes("EVIDENCE_MANIFEST.txt"), "package-ready gate must use structured package identity from evidence manifests");
assert.ok(source.includes("function packageIdentityExactMatches("), "package-ready gate must have exact package identity matcher");
assert.ok(source.includes("packageIdentityExactMatches(readyIdentity, packageIdentityFromRow(row))"), "package-ready gate must require exact same-package blockers");
assert.ok(!source.includes("packageIdentityMatches(readyIdentity, packageIdentityFromRow(row))"), "package-ready gate must not block on broad token overlap");
assert.ok(inbox.includes("!packageReadyBlockedByQueue(r, handoffQueue)"), "queue package-ready rows must not notify while same package has active full-queue work");
assert.ok(inbox.includes("packageReadyBlockedByQueue(row, handoffQueue)"), "PACKAGE_STATUS-derived ready rows must not notify while same package has active full-queue work");
assert.ok(inbox.includes("!OPERATOR_READY_PACKAGE_STATUSES.has(row.status)"), "status digest must derive ready rows from PACKAGE_STATUS submit-ready (and addendum-ready) via the shared operator-ready status set");
assert.ok(inbox.includes("source=PACKAGE_STATUS.json"), "status-derived ready rows should identify PACKAGE_STATUS source");
assert.ok(inbox.includes("const ready = [...queueReady, ...statusReady]"), "status digest must not depend only on yield-plan package-ready rows");
assert.ok(source.includes("function packageNeedsHumanAction("), "status digest must centralize human-action package status routing");
assert.ok(source.includes("const status = canonicalPackageStatus(row.status);"), "human-action Slack cards must use canonical package statuses");
assert.ok(source.includes('["triage-ready", "gated-review"].includes(status)'), "human-action Slack cards must page only review/upload states by default");
assert.ok(source.includes('if (status === "hold") return !hasStructuredHoldReason(row);'), "explicit hold packages with a reason must be quiet");
assert.ok(!inbox.includes('"quarantined"].includes(row.status)'), "quarantined packages must not emit portal-upload human-action reminders");
assert.ok(inbox.includes("if (!packageNeedsHumanAction(row)) continue;"), "submission inbox must use the quiet-hold human-action classifier");
assert.ok(source.includes("operatorGatedReview"), "operator-owned gated-review rows must be classified separately from autonomous package blockers");

assert.ok(source.includes("yieldQueueSnapshot({ autonomous = false"), "status digest must expose queue collection success/failure metadata");
assert.ok(source.includes("YIELD_QUEUE_TIMEOUT_MS"), "status digest queue collection must use an explicit bounded timeout");
assert.ok(source.includes("STATUS_DISPLAY_QUEUE_TIMEOUT_MS"), "status digest stale dashboard queue fallback must have a shorter display-specific timeout");
assert.ok(source.includes("STATUS_DISPLAY_QUEUE_TIMEOUT_MS || 30000"), "status digest display fallback default must allow loaded M2 yield-plan producers to return partial rows");
assert.ok(source.includes("timeout: STATUS_DISPLAY_QUEUE_TIMEOUT_MS"), "stale pipeline display fallback must not inherit the long yield queue producer timeout");
assert.ok(source.includes("APPLEWORM_YIELD_NEXT_DEADLINE_MS"), "status digest live fallback must ask yield-plan to return completed producers before the outer process timeout");
assert.ok(source.includes("Number(timeout) - 10000"), "status digest must leave process-exit slack after yield-plan's internal producer deadline");
assert.ok(source.includes('source: "pipeline.yield_queue_display.stale"'), "stale pipeline display rows must remain visible when live yield-plan fallback times out");
assert.ok(source.includes("function displayQueueSnapshotFromPipeline("), "status digest must reuse pipeline display queue rows before launching a fallback planner");
assert.ok(source.includes("function statusDisplayQueueSnapshot("), "status digest must centralize embedded display vs fallback queue selection");
assert.ok(source.includes("PIPELINE_LATEST_FILE"), "status digest must know the overseer-written pipeline latest snapshot path");
assert.ok(source.includes("function latestPipelineSnapshot("), "status digest must prefer a fresh overseer pipeline snapshot before collecting deep metrics");
assert.ok(source.includes("function stalePipelineSnapshot("), "status digest must keep stale-safe fallback if deep metrics refresh fails");
assert.ok(source.includes("function writePipelineLatestSnapshot(metrics)"), "status digest must be able to refresh the shared pipeline snapshot");
assert.ok(source.includes("function refreshedPipelineSnapshot("), "status digest must centralize stale snapshot refresh");
assert.ok(source.includes("function pipelineSnapshotForStatus("), "status digest must centralize fresh/stale snapshot selection");
assert.ok(source.includes("STATUS_PIPELINE_INLINE_REFRESH"), "status digest deep refresh must be opt-in for operator probes");
assert.ok(source.includes("function refreshStalePipelineSnapshotAsync("), "stale status digest must queue a non-blocking snapshot refresh");
assert.ok(source.includes("APPLEWORM_STATUS_PIPELINE_ASYNC_REFRESH"), "stale snapshot refresh must be explicitly disableable for recursive/background runs");
assert.ok(source.includes("fs.writeSync(fd, JSON.stringify("), "refresh lock rewrite must reset the fd offset after truncate");
assert.ok(source.includes('APPLEWORM_STATUS_PIPELINE_INLINE_REFRESH: "1"'), "async refresh child must run the deep inline refresh path");
assert.ok(source.includes('APPLEWORM_STATUS_PIPELINE_ASYNC_REFRESH: "0"'), "async refresh child must not recursively queue refresh children");
assert.ok(source.includes("const metrics = collectPipelineMetrics({ root: ROOT, mem: MEM });"), "stale status digest path must collect fresh pipeline metrics");
assert.ok(source.includes("const snapshot = writePipelineLatestSnapshot(metrics);"), "stale status digest path must write refreshed pipeline_latest.json");
assert.ok(source.includes("const pipeline = pipelineSnapshotForStatus();"), "status digest must render bounded stale snapshots instead of blocking on deep refresh");
assert.ok(source.includes("pipeline snapshot refresh skipped inline"), "status digest must label skipped inline refreshes");
assert.ok(source.includes("STATUS_PIPELINE_STALE_MAX_AGE_SEC"), "status digest must cap stale snapshot reuse");
assert.ok(source.includes("const snapshotHead = String(payload.head || \"\").trim();"), "status digest must read pipeline snapshot git head");
assert.ok(source.includes("const currentHead = gitHeadFull();"), "status digest must compare pipeline snapshot head to live git head");
assert.ok(source.includes("headStale"), "status digest must mark same-age different-head pipeline snapshots stale");
assert.ok(source.includes("status_snapshot_stale: stale"), "status digest must label reused stale pipeline snapshots stale");
assert.ok(source.includes("status_snapshot_stale_reason: staleReason"), "status digest must expose why cached pipeline metrics are stale");
assert.ok(source.includes("staleSafePipelineAlerts("), "status digest must not replay stale self-audit alerts as fresh pipeline issues");
assert.ok(source.includes("function liveHunterProcessState("), "status digest must derive live hunter state when hunt.log digest lines are stale or absent");
assert.ok(source.includes("function providerStateFromHuntLog("), "status digest must reuse recent provider-state lines when digest lines are absent");

{
  const start = source.indexOf("function providerStateFromHuntLog(");
  const end = source.indexOf("const YIELD_QUEUE_TIMEOUT_MS", start);
  assert.ok(start >= 0 && end > start, "could not locate hunter fallback helpers");
  const { lastDigest } = new Function(
    "lines",
    "readLogTailLines",
    "path",
    "ROOT",
    "sh",
    "clip",
    `${source.slice(start, end)}\nreturn { lastDigest };`,
  )(
    (s) => String(s || "").split("\n").map((l) => l.trim()).filter(Boolean),
    () => ["[provider-state] allDown=false providers=claude:capped/k3:cooldown/codex:ok/mlx:not-ready"],
    path,
    "/nonexistent",
    () => "18555 59:40 node runner/hunt-orchestrator.mjs\n46045 50:35 /Users/example/appleworm/bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff",
    (s) => String(s || "").trim(),
  );
  const digest = lastDigest();
  assert.equal(digest.active, 1, "missing digest line must not hide live hunter process");
  assert.equal(digest.active_work, 1, "missing digest line must expose live yield-plan work");
  assert.equal(digest.providers, "providers=claude:capped/k3:cooldown/codex:ok/mlx:not-ready", "provider-state fallback lost providers");
}

{
  const doctorStart = source.indexOf("function doctorRuntimeSourceClean");
  const doctorEnd = source.indexOf("function lastDigest", doctorStart);
  assert.ok(doctorStart >= 0 && doctorEnd > doctorStart, "could not locate doctor helper block");
  const { selfAuditRuntimeSourceDirtyWarn, selfAuditApplewormMemBinarySourceWarn, resolveDoctorState } = new Function(
    `${source.slice(doctorStart, doctorEnd)}\nreturn { selfAuditRuntimeSourceDirtyWarn, selfAuditApplewormMemBinarySourceWarn, resolveDoctorState };`,
  )();
  const staleSelfAuditDirty = {
    source: "self-audit",
    warn: ["[WARN] appleworm-mem — doctor WARN: [WARN] runtime source dirty — 2 dirty/untracked row(s): M cmd/appleworm-mem/yield_next.go"],
    key: ["[WARN] appleworm-mem — doctor WARN: [WARN] runtime source dirty — 2 dirty/untracked row(s): M cmd/appleworm-mem/yield_next.go"],
  };
  const liveClean = {
    healthy: true,
    warn: [],
    key: [
      "[PASS] runtime source dirty — clean",
      "[PASS] appleworm-mem binary/source parity — binary=1f4b75a4deee contains source=1f4b75a4deee",
    ],
    source: "doctor",
  };
  assert.equal(selfAuditRuntimeSourceDirtyWarn(staleSelfAuditDirty), true, "runtime source dirty self-audit WARN must be recognized as live-checkable");
  assert.equal(resolveDoctorState({ selfAudit: staleSelfAuditDirty, doctor: () => liveClean }), liveClean, "live doctor clean must replace stale self-audit runtime-source dirty WARN");
  const staleSelfAuditBinary = {
    source: "self-audit",
    warn: ["[WARN] appleworm-mem — doctor WARN: [WARN] appleworm-mem binary/source vcs.modified=true"],
    key: ["[WARN] appleworm-mem — doctor WARN: [WARN] appleworm-mem binary/source vcs.modified=true"],
  };
  assert.equal(selfAuditApplewormMemBinarySourceWarn(staleSelfAuditBinary), true, "binary/source self-audit WARN must be recognized as live-checkable");
  assert.equal(resolveDoctorState({ selfAudit: staleSelfAuditBinary, doctor: () => liveClean }), liveClean, "live doctor clean must replace stale self-audit binary/source WARN");
  const unrelatedSelfAuditWarn = { source: "self-audit", warn: ["[WARN] apple-cve-miss-review — debt"], key: [] };
  assert.equal(resolveDoctorState({ selfAudit: unrelatedSelfAuditWarn, doctor: () => { throw new Error("unrelated self-audit warn should not force live doctor"); } }), unrelatedSelfAuditWarn, "unrelated self-audit WARNs must stay self-audit sourced");
}
assert.ok(source.includes("status_snapshot_age_sec: ageSec"), "status digest must expose cached pipeline age for operator diagnostics");
assert.ok(source.includes("function pipelineSnapshotDependencyMtimeMs()"), "status digest must invalidate cached pipeline snapshots after control-plane binary/source changes");
const pipelineSnapshotSource = source.slice(source.indexOf("function pipelineSnapshotFromDisk("), source.indexOf("\nfunction latestPipelineSnapshot("));
assert.ok(pipelineSnapshotSource.includes("if ((ageStale || dependencyStale || headStale) && !opts.allowStale) return null;"), "fresh snapshot path must still reject stale or wrong-head cache");
assert.ok(pipelineSnapshotSource.includes("opts.allowStale && STATUS_PIPELINE_STALE_MAX_AGE_SEC"), "stale snapshot path must be bounded instead of unbounded cache reuse");
assert.ok(source.includes("function pipelineSnapshotFreshnessLabel("), "status digest must render cached pipeline freshness explicitly");
assert.ok(!pipelineSnapshotSource.includes('git", ["rev-parse", "HEAD"]'), "fresh status telemetry snapshots must not be rejected solely because an unrelated git commit advanced HEAD");
assert.ok(source.includes("function compactStatusPipeline("), "status digest must compact the disk/operator status pipeline snapshot");
assert.ok(source.includes("STATUS_PIPELINE_DISPLAY_QUEUE_LIMIT = 24"), "status digest must keep status-only display queue projection bounded");
assert.ok(source.includes("const displayRows = fullDisplayRows.slice(0, STATUS_PIPELINE_DISPLAY_QUEUE_LIMIT)"), "status digest must downsample display queue rows only after preserving full display metadata");
assert.ok(source.includes("yield_queue_full_count: fullCount"), "compacted status pipeline must preserve full raw queue count");
assert.ok(source.includes("yield_queue_compacted: true"), "compacted status pipeline must mark that yield_queue is a display projection");
assert.ok(source.includes("yield_queue_display_omitted: displayOmitted"), "compacted status pipeline must preserve omitted display row count after downsampling");
assert.ok(source.includes("const { yield_queue: _fullQueue, escalations: _fullEscalations, ...rest } = pipeline"), "compacted status pipeline must omit duplicate raw/display yield_queue and full escalation fields from status.json");
assert.ok(source.includes("yield_queue_display: displayRows"), "compacted status pipeline must keep display queue rows under yield_queue_display");
assert.ok(!source.includes("yield_queue: displayRows"), "compacted status pipeline must not duplicate display rows under yield_queue");
assert.ok(source.includes("STATUS_PIPELINE_ESCALATION_LIMIT = 24"), "status digest must keep embedded pipeline escalations bounded");
assert.ok(source.includes("function compactStatusEscalations("), "status digest must compact the embedded pipeline escalation backlog");
assert.ok(source.includes("escalations: _fullEscalations"), "compacted status pipeline must omit the duplicate full escalation backlog from status.json");
assert.ok(source.includes("escalations_full_count: escalations.full_count"), "compacted status pipeline must preserve full escalation count");
assert.ok(source.includes("escalations_stuck_hardware_included"), "compacted status pipeline must preserve stuck hardware rows beyond the display cap");
assert.ok(source.includes("const escalationCount = Number.isFinite(Number(m.escalations_full_count))"), "compact Slack rendering must use the full escalation count when the pipeline is compacted");
assert.ok(source.includes("const displayQueue = Array.isArray(m.yield_queue_display)"), "compact Slack rendering must consume yield_queue_display when raw yield_queue is omitted");
assert.ok(source.includes("const topQueue = displayQueue[0]"), "compact Slack top queue must not index m.yield_queue directly");
assert.ok(source.includes("function displayQueueFromRows("), "status digest must normalize display queue rows separately from package handoff");
assert.ok(source.includes("pipeline?.status_snapshot_stale"), "status digest must not trust stale pipeline snapshots for package handoff decisions");
assert.ok(source.includes('source: "pipeline.yield_queue.stale"'), "stale pipeline package handoff must be typed unavailable instead of reporting old blockers");
assert.ok(source.includes('source: "yield-plan-fallback-stale-pipeline"'), "stale pipeline status display must use a bounded live queue fallback");
assert.ok(source.includes("const pipelineForStatus = {"), "status digest must build a status pipeline view after resolving display queue freshness");
assert.ok(source.includes("yield_queue_display: displayQueueSnapshot.rows"), "status pipeline must render the fresh display queue, not a stale embedded queue");
assert.ok(source.includes("yield_queue_display_source: displayQueueSnapshot.source"), "status pipeline must expose whether display queue came from pipeline or live fallback");
assert.ok(!source.includes("pipeline: compactStatusPipeline(pipeline),"), "status digest must not render stale pipeline queue display after fresh fallback rows were resolved");
assert.ok(source.includes("function packageHandoffSnapshotFromPipeline("), "status digest package handoff must reuse the embedded pipeline queue instead of launching a wide planner");
assert.ok(source.includes("filter((r) => r.kind !== QUEUE_KIND.PACKAGE_READY)"), "status digest autonomous queue must drop only human portal-upload rows");
assert.ok(source.includes("const displayQueueSnapshot = statusDisplayQueueSnapshot(pipeline, 8)"), "top status queue must reuse the pipeline display projection in the normal path");
assert.ok(!source.includes("const displayQueueSnapshot = yieldQueueSnapshot({ autonomous: false, n: 8 })"), "top status queue must not launch a duplicate yield-plan probe in the normal path");
assert.ok(source.includes("yieldQueueSnapshot({ autonomous: true, n })"), "status digest fallback queue must use autonomous hunter semantics");
assert.ok(!source.includes("yieldQueueSnapshot({ autonomous: false, n })"), "status digest fallback queue must not report non-autonomous work as hunter top queue");
assert.ok(source.includes('source: "yield-plan-fallback"'), "status digest must retain a bounded fallback planner if embedded display data is absent");
assert.ok(!source.includes("const packageHandoffQueue = yieldQueue({ autonomous: false, n: PACKAGE_HANDOFF_QUEUE_LIMIT })"), "status digest must not make top queue depend on one wide yield-plan call");
assert.ok(source.includes("const packageHandoffSnapshot = packageHandoffSnapshotFromPipeline(pipeline, displayQueueSnapshot.rows)"), "package rows must use the embedded pipeline queue snapshot");
assert.ok(source.includes("pipeline: compactStatusPipeline(pipelineForStatus)"), "status digest must store compact status pipeline only after package handoff consumed the full queue");
assert.ok(source.indexOf("const packageHandoffSnapshot = packageHandoffSnapshotFromPipeline(pipeline, displayQueueSnapshot.rows)") < source.indexOf("pipeline: compactStatusPipeline(pipelineForStatus)"), "status digest must compute package handoff before compacting the stored status pipeline");
assert.ok(source.includes("display_source: displayQueueSnapshot.source"), "status digest must expose whether display rows came from pipeline or fallback");
assert.ok(source.includes("blockers: Array.isArray(r.blockers)"), "status digest must preserve structured package blockers");
assert.ok(source.includes("blocker_codes: Array.isArray(r.blocker_codes)"), "status digest must preserve typed package blocker codes");
assert.ok(source.includes("status_note: clip(r.status_note"), "status digest must preserve package status notes");
assert.ok(source.includes("failure_class: clip(r.failure_class"), "status digest must preserve typed failure classes");
assert.ok(source.includes("blocker_class: clip(r.blocker_class"), "status digest must preserve queue blocker contracts");
assert.ok(source.includes("owner: clip(r.owner"), "status digest must preserve package blocker owner");
assert.ok(source.includes("const queue = displayQueueFromRows(displaySourceRows, 8)"), "status digest top queue must not depend on the wide handoff scan succeeding");
assert.ok(source.includes("submissionInbox(packageHandoffSnapshot.rows"), "status digest must keep package handoff separate from autonomous queue display");
assert.ok(source.includes("package_queue_complete: handoffComplete"), "status digest must expose whether package-ready gating had a full queue snapshot");
assert.ok(source.includes("package_queue_error:"), "status digest must preserve handoff queue collection failure detail");
assert.ok(source.includes('handoff_source: packageHandoffSnapshot.source'), "status digest must expose the package handoff source");
assert.ok(source.includes("package_ready_hidden_count"), "status digest must count submit-ready PACKAGE_STATUS rows hidden by handoff queue failure");
assert.ok(source.includes("hidden until package handoff queue is available"), "status digest must render hidden submit-ready rows without sending package-ready cards");
assert.ok(source.includes("package-ready hidden"), "Slack/status text must make hidden submit-ready packages visible");
assert.ok(!source.includes("PACKAGE_HANDOFF_QUEUE_LIMIT"), "status digest must not run a separate large package handoff planner");
assert.ok(!source.includes("/^(package-ready|package-blocker|chain-upgrade|retackle|infra-blocker|target-flag|yield)"), "status digest must not whitelist queue kinds by text regex");

assert.ok(source.includes("PACKAGE_READY_NOTIFIED_FILE"), "package-ready Slack reminders must be deduped by state file");
assert.ok(source.includes("PACKAGE_READY_REMINDER_SEC"), "package-ready Slack reminders must have an explicit interval");
assert.ok(source.includes("24 * 3600"), "package-ready Slack reminder default must be 24h");
assert.ok(source.includes("return !d.doctor.healthy;"), "full status digest must not post hourly persistent package rows");
assert.ok(source.includes("await notifyPackageReady(data, args)"), "Slack digest path must send package-ready reminder cards");
assert.ok(source.includes('postSlack(text, data, new Set([...args, "--force-slack"]))'), "package-ready cards must bypass general status-digest opt-in");
assert.ok(source.includes("packageReadyName("), "package-ready reminders must track status-derived package names");
assert.ok(source.includes("const next = row.next_command || (row.kind === QUEUE_KIND.PACKAGE_READY ? defaultNext : row.next || defaultNext);"), "package-ready Slack reminders must use executable next_command before clipped display text");

assert.ok(hunter.includes("Submit-ready Slack is owned by status-digest"), "hunter must not own submit-ready Slack cards");
assert.ok(hunter.includes('const PACKAGE_REMINDER_STATUSES = new Set([])'), "hunter must not send duplicate submit-ready reminders");
assert.ok(hunter.includes("SUBMIT READY - status digest queue-gated"), "hunter submit-ready status must point at the queue-gated notifier");
assert.ok(hunter.includes("silent: true"), "hunter submit-ready status must stay silent");

{
  const helpersStart = source.indexOf("const PACKAGE_STATUS_FILE");
  const helpersEnd = source.indexOf("function escalationQueue(", helpersStart);
  assert.ok(helpersStart >= 0 && helpersEnd > helpersStart, "could not locate package status helpers");
  const normalizeStart = source.indexOf("function normalizeYieldQueueRow");
  const normalizeEnd = source.indexOf("function escalationIdentity", normalizeStart);
  assert.ok(normalizeStart >= 0 && normalizeEnd > normalizeStart, "could not locate queue row normalizer");
  const { activeDigestPackageBlocker, packageNeedsHumanAction, packagePathInQuarantine, packageReadyBlockedByQueue, packageStatusFile } = new Function(
    "path",
    "ROOT",
    "fs",
    `${source.slice(helpersStart, helpersEnd)}\nreturn { activeDigestPackageBlocker, packageNeedsHumanAction, packagePathInQuarantine, packageReadyBlockedByQueue, packageStatusFile };`,
  )(path, root, fs);
  const normalizeYieldQueueRow = new Function(
    "clip",
    `${source.slice(normalizeStart, normalizeEnd)}\nreturn normalizeYieldQueueRow;`,
  )((s, n = 180) => {
    s = String(s || "").replace(/\s+/g, " ").trim();
    return s.length > n ? `${s.slice(0, n - 3)}...` : s;
  });
  const statusTmp = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-status-digest-"));
  const validStatusDir = path.join(statusTmp, "valid-status");
  const malformedStatusDir = path.join(statusTmp, "malformed-status");
  fs.mkdirSync(validStatusDir, { recursive: true });
  fs.mkdirSync(malformedStatusDir, { recursive: true });
  fs.writeFileSync(path.join(validStatusDir, "PACKAGE_STATUS.json"), JSON.stringify({ status: "hold", note: "operator blocker" }) + "\n");
  fs.writeFileSync(path.join(malformedStatusDir, "PACKAGE_STATUS.json"), "Status: sent\n");
  assert.equal(packageStatusFile(validStatusDir).status, "hold", "valid PACKAGE_STATUS.json must parse");
  assert.equal(packageStatusFile(malformedStatusDir), null, "malformed text-form PACKAGE_STATUS.json must not be accepted as terminal status");
  fs.rmSync(statusTmp, { recursive: true, force: true });
  assert.equal(packagePathInQuarantine("submissions/quarantine/1784000001-recoverable-package"), true, "relative quarantine package paths must be recognized");
  assert.equal(packagePathInQuarantine(path.join(root, "submissions", "quarantine", "1784000001-recoverable-package")), true, "absolute quarantine package paths must be recognized");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000001-recoverable-package",
    package_dir: "submissions/quarantine/1784000001-recoverable-package",
    status: "draft",
  }), false, "status digest must not count restored-lead quarantine rows as active package blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000001-active-package",
    package_dir: "submissions/1784000001-active-package",
    status: "draft",
  }), true, "status digest must still count active package repair rows outside quarantine");
  for (const kind of ["chain-upgrade", "chain-lane-cluster", "combined-vicinity", "conversion-pressure", "stale-stage"]) {
    assert.equal(activeDigestPackageBlocker({
      kind,
      lead_key: `submissions/1784000010-${kind}`,
      target: `submissions/1784000010-${kind}`,
      status: "open",
    }), true, `${kind} rows that suppress package-ready must be visible as submission blockers`);
    assert.equal(activeDigestPackageBlocker({
      kind,
      lead_key: `${kind}:not-a-package`,
      target: `${kind}:not-a-package`,
      status: "open",
    }), false, `${kind} rows without a submissions path must not be noisy submission blockers`);
  }
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000002-operator-gated-package",
    status: "gated-review",
    owner: "operator",
  }), false, "operator-owned gated-review packages must not count as active digest blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000002-external-gated-package",
    status: "gated-review",
    owner: "external",
  }), false, "external-owned gated-review packages must not count as active digest blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000002-autonomous-gated-package",
    status: "gated-review",
    owner: "autonomous",
    blocker_class: "repackage-needed",
  }), true, "autonomous gated-review repairs must remain visible in digest blockers");
  assert.equal(packageNeedsHumanAction({ status: "review-ready" }), true, "review-ready alias must page the human-action handoff like triage-ready");
  assert.equal(packageNeedsHumanAction({ status: "gated" }), true, "gated alias must page the human-action handoff like gated-review");
  assert.equal(packageNeedsHumanAction({ status: "blocked" }), true, "blocked alias must page the human-action handoff like gated-review");
  assert.equal(packageNeedsHumanAction({ status: "hold", blocker_class: "operator-review" }), false, "structured hold remains quiet after human-action canonicalization");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000002-sent-package",
    status: "sent",
    owner: "autonomous",
    blocker_class: "package-lint",
  }), false, "terminal sent packages must not be reopened by stale autonomous repair metadata");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000003-duplicate-package",
    status: "duplicate-suppressed",
    owner: "autonomous",
    blocker_class: "package-lint",
  }), false, "terminal duplicate package statuses must stay quiet in digest blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000003-duplicate-substatus-package",
    status: "open",
    status_substatus: "duplicate-submitted",
    owner: "autonomous",
    blocker_class: "package-lint",
  }), false, "terminal duplicate package substatuses must stay quiet in digest blockers");
  assert.equal(activeDigestPackageBlocker(normalizeYieldQueueRow({
    kind: "package-repair",
    lead_key: "submissions/1784000003-normalized-duplicate-substatus-package",
    status: "open",
    status_substatus: "duplicate-submitted",
    owner: "autonomous",
    blocker_class: "package-lint",
  })), false, "normalized package handoff rows must preserve terminal substatuses before blocker classification");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000003-follow-up-package",
    status: "follow-up",
    owner: "autonomous",
    blocker_class: "package-lint",
  }), false, "follow-up package statuses must stay quiet in digest blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000003-follow-up-substatus-package",
    status: "open",
    status_substatus: "follow-up-evidence",
    owner: "autonomous",
    blocker_class: "package-lint",
  }), false, "follow-up package substatuses must stay quiet in digest blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-upgrade",
    lead_key: "submissions/1784000003-addendum-package",
    status: "addendum",
    owner: "autonomous",
    blocker_class: "package-lint",
  }), false, "addendum package statuses must stay quiet in digest blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-upgrade",
    lead_key: "submissions/1784000003-quarantined-substatus-package",
    status: "open",
    status_substatus: "quarantined",
    owner: "autonomous",
    blocker_class: "package-lint",
  }), false, "quarantined package substatuses must stay quiet in digest blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-quarantine",
    lead_key: "submissions/1784000008-chain-only-package",
    package_dir: "submissions/1784000008-chain-only-package",
    status: "not-ready",
    blocker_reason: "chain-only",
  }), true, "active package-quarantine rows must remain visible in digest package blockers");
  assert.equal(activeDigestPackageBlocker({
    kind: "package-repair",
    lead_key: "submissions/1784000004-repairable-hold",
    status: "hold",
    owner: "autonomous",
    blocker_class: "package-lint",
  }), true, "repairable autonomous hold packages must remain visible");
  assert.equal(activeDigestPackageBlocker({
    kind: "target-flag-upgrade",
    lead_key: "submissions/1784000005-hold-needs-flag",
    status: "hold",
    required_artifact: "real Target Flag capture",
  }), true, "hold Target Flag conversion rows must remain visible without owner metadata");
  assert.equal(activeDigestPackageBlocker({
    kind: "impact-upgrade",
    lead_key: "submissions/1784000006-hold-needs-impact",
    status: "hold",
    required_artifact: "protected bytes or protected-state mutation",
  }), true, "hold impact conversion rows must remain visible without owner metadata");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000003-duplicate-package" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000003-duplicate-package",
      status: "duplicate-submitted",
      owner: "autonomous",
      blocker_class: "package-lint",
    }],
  ), false, "duplicate-submitted queue rows must not suppress same-package ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000003-duplicate-substatus-package" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000003-duplicate-substatus-package",
      status: "open",
      status_substatus: "duplicate-submitted",
      owner: "autonomous",
      blocker_class: "package-lint",
    }],
  ), false, "duplicate-submitted substatus queue rows must not suppress same-package ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000003-follow-up-package" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000003-follow-up-package",
      status: "follow-up-evidence",
      owner: "autonomous",
      blocker_class: "package-lint",
    }],
  ), false, "follow-up evidence queue rows must not suppress same-package ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000003-follow-up-substatus-package" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000003-follow-up-substatus-package",
      status: "open",
      status_substatus: "follow-up-evidence",
      owner: "autonomous",
      blocker_class: "package-lint",
    }],
  ), false, "follow-up evidence substatus queue rows must not suppress same-package ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000003-addendum-package" },
    [{
      kind: "package-upgrade",
      lead_key: "submissions/1784000003-addendum-package",
      status: "addendum-ready",
      owner: "autonomous",
      blocker_class: "package-lint",
    }],
  ), false, "addendum-ready queue rows must not suppress same-package ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000007-submit-ready-package" },
    [{
      kind: "package-upgrade",
      lead_key: "submissions/1784000007-submit-ready-package",
      status: "submit-ready",
      blocker_reason: "upgrade-review",
      required_artifact: "pending human portal upload",
    }],
  ), false, "same-package submit-ready handoff rows must not suppress ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000008-restored-ready-package" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000008-restored-ready-package",
      package_dir: "submissions/quarantine/1784000008-restored-ready-package",
      status: "draft",
      blocker_class: "package-lint",
    }],
  ), false, "quarantined package rows must not suppress active ready package reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000008-quarantined-substatus-ready-package" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000008-quarantined-substatus-ready-package",
      status: "open",
      status_substatus: "quarantined",
      blocker_class: "package-lint",
    }],
  ), false, "quarantined package substatus rows must not suppress active ready package reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000002-operator-gated-package" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000002-operator-gated-package",
      status: "gated-review",
      owner: "operator",
    }],
  ), false, "stale operator-owned gated-review rows must not suppress submit-ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000002-external-gated-package" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000002-external-gated-package",
      status: "gated-review",
      owner: "external",
    }],
  ), false, "stale external-owned gated-review rows must not suppress submit-ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000004-repairable-hold" },
    [{
      kind: "package-repair",
      lead_key: "submissions/1784000004-repairable-hold",
      status: "hold",
      owner: "autonomous",
      blocker_class: "package-lint",
    }],
  ), true, "active autonomous hold repair rows must still suppress same-package ready reminders");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000005-hold-needs-flag" },
    [{
      kind: "target-flag-upgrade",
      lead_key: "submissions/1784000005-hold-needs-flag",
      status: "hold",
      required_artifact: "real Target Flag capture",
    }],
  ), true, "hold Target Flag conversion rows must suppress same-package ready reminders even without owner metadata");
  assert.equal(packageReadyBlockedByQueue(
    { lead_key: "submissions/1784000006-hold-needs-impact" },
    [{
      kind: "impact-upgrade",
      lead_key: "submissions/1784000006-hold-needs-impact",
      status: "hold",
      required_artifact: "protected bytes or protected-state mutation",
    }],
  ), true, "hold impact conversion rows must suppress same-package ready reminders even without owner metadata");
}

{
  const compactStart = source.indexOf("const YIELD_QUEUE_TIMEOUT_MS");
  const compactEnd = source.indexOf("function packageHandoffSnapshotFromPipeline", compactStart);
  assert.ok(compactStart >= 0 && compactEnd > compactStart, "could not locate status pipeline compaction helpers");
  const clipForTest = (s, n = 180) => {
    s = String(s || "").replace(/\s+/g, " ").trim();
    return s.length > n ? `${s.slice(0, n - 3)}...` : s;
  };
  const { compactStatusPipeline, normalizeYieldQueueRow } = new Function(
    "process",
    "clip",
    "pipelineQueueRowCount",
    `${source.slice(compactStart, compactEnd)}\nreturn { compactStatusPipeline, normalizeYieldQueueRow };`,
  )(process, clipForTest, (m) => Array.isArray(m.yield_queue) ? m.yield_queue.length : 0);
  const longNextCommand = `./bin/appleworm-mem package-status -dir submissions/${"long-package-name-".repeat(8)} -status sent -note OE...`;
  const normalizedPackageReady = normalizeYieldQueueRow({
    kind: "package-ready",
    package_dir: "submissions/long-package",
    next_command: longNextCommand,
  });
  assert.equal(normalizedPackageReady.next_command, longNextCommand, "status digest must preserve executable package-ready next_command separately from clipped display text");
  assert.ok(normalizedPackageReady.next.endsWith("..."), "status digest display next can stay clipped when next_command is preserved");
  const pipeline = {
    yield_queue: Array.from({ length: 40 }, (_, i) => ({ kind: "high-reward-lead", target: `queue-${i}`, priority: 100 - i })),
    yield_queue_display: Array.from({ length: 40 }, (_, i) => ({ kind: "high-reward-lead", target: `display-${i}`, priority: 100 - i })),
    yield_queue_display_total: 40,
    escalations: Array.from({ length: 30 }, (_, i) => ({
      lead: i === 29 ? "stuck-hardware-beyond-cap" : `lead-${i}`,
      stage: "primitive",
      since_progress: i === 29 ? 41 : i,
      next: "x".repeat(600),
      hardware_gated: i === 29,
      hardware_label: i === 29 ? "paired device" : "",
      hardware_synthesis: i === 29 ? "operator reset/reconnect" : "",
    })),
  };
  const compact = compactStatusPipeline(pipeline);
  assert.equal(compact.yield_queue, undefined, "compact status pipeline must omit full yield_queue");
  assert.equal(compact.escalations_full_count, 30, "compact status pipeline must preserve full escalation count");
  assert.equal(compact.escalations.length, 25, "compact status pipeline should keep 24 display rows plus one stuck hardware row");
  assert.equal(compact.escalations_omitted, 5, "compact status pipeline must report omitted escalation rows after hardware preservation");
  assert.equal(compact.escalations_stuck_hardware_included, 1, "compact status pipeline must count preserved stuck hardware rows");
  assert.ok(compact.escalations.some((r) => r.lead === "stuck-hardware-beyond-cap" && r.hardware_gated), "stuck hardware escalation beyond display cap must survive compaction");
  assert.ok(compact.escalations.every((r) => String(r.next || "").length <= 180), "compacted escalation next text must be clipped");
}

console.log("ok - test-status-digest-package-status");
